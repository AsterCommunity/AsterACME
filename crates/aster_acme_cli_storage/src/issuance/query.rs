//! Bounded file query planner: narrow names and generation prefixes before journal reads.
use crate::issuance::snapshot::RenewalSnapshot;
use crate::issuance::{
    CertificateName, Generation, IssueError, generation_of, managed_file_present, read_journal,
    selection, valid_operation_id,
};
use crate::issuance::{corrupt, file_error, io_error};
use crate::issuance::{data_dir, shown};
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile, StoreLimit};
use aster_acme::storage::query::{IssueQuery, IssueView};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use time::OffsetDateTime;

pub(super) fn read(root: &Path, query: &IssueQuery) -> Result<Vec<Generation>, IssueError> {
    // `root` is the catalog `<data-dir>/certs`.
    let data = root.parent().unwrap_or(root);
    if let Some(id) = query
        .operation_id
        .as_deref()
        .filter(|id| !valid_operation_id(id))
    {
        return Err(IssueError::from(CertStoreError::NotFound {
            entry: StoreEntry::Request(id.escape_debug().to_string()),
            path: shown(data, root),
        }));
    }
    if !catalog_exists(data, root)? {
        return Ok(Vec::new());
    }
    let slots = match &query.name {
        Some(name) => vec![root.join(name.as_str())],
        None => directories(data, root, 1024)?,
    };
    let mut records = Vec::new();
    let mut scanned = 0;
    for slot in slots {
        records.extend(match query.renewal_due_at {
            Some(now) => due(&slot, query, now)?,
            None => read_identity(&slot, query, &mut scanned)?,
        });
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

/// Names of the managed certificates in the catalog, sorted.
pub(super) fn names(root: &Path) -> Result<Vec<CertificateName>, IssueError> {
    let data = root.parent().unwrap_or(root);
    if !catalog_exists(data, root)? {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for slot in directories(data, root, 1024)? {
        if managed_file_present(data, &slot.join("cert.toml"), StoreFile::Configuration)? {
            names.push(slot_name(data, &slot)?);
        }
    }
    names.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    Ok(names)
}

fn catalog_exists(data: &Path, root: &Path) -> Result<bool, IssueError> {
    if !root
        .try_exists()
        .map_err(|_| io_error(data, root, StoreFile::Catalog, "cannot inspect the catalog"))?
    {
        return Ok(false);
    }
    crate::state_file::ensure_directory(root).map_err(file_error(
        data,
        &root,
        StoreFile::Catalog,
    ))?;
    Ok(true)
}

// The scheduler's view of one certificate: its renewal snapshot decides due-ness,
// as `renew` decides admission, with the same per-certificate read budget. A
// certificate whose history cannot be read is not dropped and does not stop the
// others: its in_use generation goes to `renew`, which reports the error under
// its lease. An in_use generation that is itself missing is an error.
fn due(
    slot: &Path,
    query: &IssueQuery,
    now: OffsetDateTime,
) -> Result<Vec<Generation>, IssueError> {
    let data = data_dir(slot);
    if !managed_file_present(data, &slot.join("cert.toml"), StoreFile::Configuration)? {
        return Ok(Vec::new());
    }
    let name = slot_name(data, slot)?;
    let others = IssueQuery {
        renewal_due_at: None,
        ..query.clone()
    };
    let due = RenewalSnapshot::read(slot, &name).and_then(|snapshot| {
        if snapshot.due(now)? {
            Ok(Some(snapshot))
        } else {
            Ok(None)
        }
    });
    let candidates = match due {
        Ok(Some(snapshot)) => snapshot
            .generations()
            .iter()
            .filter(|generation| generation.in_use())
            .filter(|generation| others.matches(generation, snapshot.records()))
            .cloned()
            .collect(),
        Ok(None) => Vec::new(),
        Err(error) => {
            tracing::warn!(
                certificate = name.as_str(),
                %error,
                "cannot decide whether the certificate is due; renewing it to report the error"
            );
            let current = IssueQuery {
                in_use: Some(true),
                view: IssueView::All,
                ..others.clone()
            };
            read_identity(slot, &current, &mut 0)?
                .into_iter()
                .filter(|generation| others.matches(generation, &[]))
                .collect()
        }
    };
    query.view.project(candidates)
}

fn slot_name(data: &Path, slot: &Path) -> Result<CertificateName, IssueError> {
    CertificateName::new(slot.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        corrupt(
            data,
            slot,
            StoreFile::Catalog,
            "a certificate directory name is invalid",
        )
    })?)
}

fn read_identity(
    slot: &Path,
    query: &IssueQuery,
    scanned: &mut usize,
) -> Result<Vec<Generation>, IssueError> {
    let data = data_dir(slot);
    if !managed_file_present(data, &slot.join("cert.toml"), StoreFile::Configuration)? {
        return Ok(Vec::new());
    }
    let (config, name) = definition(data, slot)?;
    if query.in_use == Some(true) && config.cert.in_use.is_none() {
        return Ok(Vec::new());
    }
    let operation = match query.view {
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
    for path in directories(data, slot, 4096)? {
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
        if !managed_file_present(data, &path.join("operation.toml"), StoreFile::Journal)? {
            continue;
        }
        *scanned += 1;
        if *scanned > 4096 {
            return Err(IssueError::from(CertStoreError::Limit {
                limit: StoreLimit::Scan,
                path: shown(data, slot),
            }));
        }
        let record = read_journal(&path.join("operation.toml"))?;
        if record.name != name
            || path.file_name().and_then(|n| n.to_str()) != Some(record.generation_name().as_str())
        {
            return Err(corrupt(
                data,
                path.join("operation.toml"),
                StoreFile::Journal,
                "the generation does not match the certificate definition",
            ));
        }
        if !seen.insert(record.operation_id.clone()) {
            return Err(corrupt(
                data,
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
        return Err(crate::issuance::generation::missing_in_use(slot, selected));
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

/// The certificate definition in `slot`, checked against the directory name.
fn definition(
    data: &Path,
    slot: &Path,
) -> Result<(crate::issuance::CertificateConfig, CertificateName), IssueError> {
    crate::state_file::ensure_directory(slot).map_err(file_error(
        data,
        &slot,
        StoreFile::Catalog,
    ))?;
    let config = selection(slot)?;
    let name = slot_name(data, slot)?;
    if config.cert.name != name {
        return Err(corrupt(
            data,
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "the saved name does not match its directory",
        ));
    }
    Ok((config, name))
}

fn directories(data: &Path, root: &Path, limit: usize) -> Result<Vec<PathBuf>, IssueError> {
    let mut paths = Vec::new();
    for (index, entry) in fs::read_dir(root)
        .map_err(|_| io_error(data, root, StoreFile::Catalog, "cannot enumerate entries"))?
        .enumerate()
    {
        if index >= limit {
            return Err(IssueError::from(CertStoreError::Limit {
                limit: StoreLimit::Scan,
                path: shown(data, root),
            }));
        }
        let entry = entry
            .map_err(|_| corrupt(data, root, StoreFile::Catalog, "an entry name is invalid"))?;
        if entry
            .file_type()
            .map_err(|_| io_error(data, root, StoreFile::Catalog, "cannot inspect an entry"))?
            .is_dir()
        {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}
