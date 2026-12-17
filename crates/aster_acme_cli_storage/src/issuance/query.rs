//! Bounded file query planner: narrow names and generation prefixes before journal reads.
use crate::issuance::{
    CertificateName, Generation, IssueError, generation_of, managed_file_present, read_journal,
    selection, valid_operation_id,
};
use crate::issuance::{corrupt, file_error, io_error};
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile, StoreLimit};
use aster_acme::storage::query::{IssueQuery, IssueView};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

pub(super) fn read(root: &Path, query: &IssueQuery) -> Result<Vec<Generation>, IssueError> {
    if let Some(id) = query
        .operation_id
        .as_deref()
        .filter(|id| !valid_operation_id(id))
    {
        return Err(IssueError::from(CertStoreError::NotFound {
            entry: StoreEntry::Request(id.escape_debug().to_string()),
            path: root.to_path_buf(),
        }));
    }
    if !root
        .try_exists()
        .map_err(|_| io_error(root, StoreFile::Catalog, "cannot inspect the catalog"))?
    {
        return Ok(Vec::new());
    }
    crate::state_file::ensure_directory(root).map_err(file_error(&root, StoreFile::Catalog))?;
    let slots = match &query.name {
        Some(name) => vec![root.join(name.as_str())],
        None => directories(root, 1024)?,
    };
    let mut records = Vec::new();
    let mut scanned = 0;
    for slot in slots {
        // A due query reads every generation of each certificate, as renewal
        // admission does; its budget is per certificate, like `renew`'s own
        // read, so another certificate's history cannot exhaust it.
        let mut own = 0;
        let budget = if query.renewal_due_at.is_some() {
            &mut own
        } else {
            &mut scanned
        };
        records.extend(read_identity(&slot, query, budget)?);
    }
    records.sort_by(|a, b| {
        b.record
            .created_at
            .cmp(&a.record.created_at)
            .then(a.record.operation_id.cmp(&b.record.operation_id))
    });
    if query.view == IssueView::Managed {
        records.sort_by(|a, b| a.record.name.as_str().cmp(b.record.name.as_str()));
    }
    Ok(records)
}

fn read_identity(
    slot: &Path,
    query: &IssueQuery,
    scanned: &mut usize,
) -> Result<Vec<Generation>, IssueError> {
    if !managed_file_present(&slot.join("cert.toml"))? {
        return Ok(Vec::new());
    }
    crate::state_file::ensure_directory(slot).map_err(file_error(&slot, StoreFile::Catalog))?;
    let config = selection(slot)?;
    let name =
        CertificateName::new(slot.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            corrupt(
                slot,
                StoreFile::Catalog,
                "a certificate directory name is invalid",
            )
        })?)?;
    if config.cert.name != name {
        return Err(corrupt(
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "the saved name does not match its directory",
        ));
    }
    if query.in_use == Some(true) && config.cert.in_use.is_none() {
        return Ok(Vec::new());
    }
    // Renewal due-ness depends on the certificate's unfinished renewals, so a
    // due query reads every generation instead of pruning to one directory.
    let operation = match query.view {
        _ if query.renewal_due_at.is_some() => None,
        IssueView::All => query.operation_id.as_deref().or_else(|| {
            if query.in_use == Some(true) {
                config.cert.in_use.as_deref()
            } else {
                None
            }
        }),
        IssueView::Managed | IssueView::CurrentOrUnfinished => config.cert.in_use.as_deref(),
    };
    let mut versions = Vec::new();
    let mut seen = HashSet::new();
    for path in directories(slot, 4096)? {
        if let Some(id) = operation {
            let suffix = &id[..8];
            if !path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(suffix))
            {
                continue;
            }
        }
        if !managed_file_present(&path.join("operation.toml"))? {
            continue;
        }
        *scanned += 1;
        if *scanned > 4096 {
            return Err(IssueError::from(CertStoreError::Limit {
                limit: StoreLimit::Scan,
                path: slot.to_path_buf(),
            }));
        }
        let record = read_journal(&path.join("operation.toml"))?;
        if record.name != name
            || path.file_name().and_then(|n| n.to_str()) != Some(record.generation_name().as_str())
        {
            return Err(corrupt(
                path.join("operation.toml"),
                StoreFile::Journal,
                "the generation does not match the certificate definition",
            ));
        }
        if !seen.insert(record.operation_id.clone()) {
            return Err(corrupt(
                path,
                StoreFile::Generation,
                "two generations share one operation ID",
            ));
        }
        versions.push(generation_of(record, &config));
    }
    if let Some(selected) = config.cert.in_use.as_ref()
        && (query.in_use == Some(true) || !matches!(query.view, IssueView::All))
        && !versions
            .iter()
            .any(|version| &version.record.operation_id == selected)
    {
        return Err(IssueError::from(CertStoreError::Missing {
            file: StoreFile::Generation,
            path: slot.to_path_buf(),
        }));
    }
    let records = versions
        .iter()
        .map(|version| version.record.clone())
        .collect::<Vec<_>>();
    Ok(query
        .view
        .project(versions)?
        .into_iter()
        .filter(|version| query.matches(version, &records))
        .collect())
}

fn directories(root: &Path, limit: usize) -> Result<Vec<PathBuf>, IssueError> {
    let mut paths = Vec::new();
    for (index, entry) in fs::read_dir(root)
        .map_err(|_| io_error(root, StoreFile::Catalog, "cannot enumerate entries"))?
        .enumerate()
    {
        if index >= limit {
            return Err(IssueError::from(CertStoreError::Limit {
                limit: StoreLimit::Scan,
                path: root.to_path_buf(),
            }));
        }
        let entry =
            entry.map_err(|_| corrupt(root, StoreFile::Catalog, "an entry name is invalid"))?;
        if entry
            .file_type()
            .map_err(|_| io_error(root, StoreFile::Catalog, "cannot inspect an entry"))?
            .is_dir()
        {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}
