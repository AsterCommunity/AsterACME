//! Scoped local certificate removal under the same lease used by issuance and revocation.
use crate::issuance::read_private;
use crate::issuance::{
    CertificateConfig, CertificateName, CliIssueStore, IssueError, IssueRecord, publication,
    read_generations, selection, write_selection,
};
use crate::issuance::{corrupt, file_error, io_error};
use crate::issuance::{data_dir, journal_data_dir, shown};
use crate::toml_file::FileLease;
use aster_acme::storage::issuance::{CertStoreError, RemovalMarker, StoreEntry, StoreFile};
use aster_acme::storage::query::{IssueQuery, IssueView};
use std::{
    fs,
    io::Write as _,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};

mod history;

pub use history::{RetainedGeneration, RetainedReason};

/// Every file this store keeps in a generation directory. Removal leaves other
/// files alone; it also deletes the temporary copies atomic writes leave behind.
const GENERATION_FILES: [&str; 8] = [
    "operation.toml",
    "private-key.pk8",
    "request.der",
    "material.sha256",
    "fullchain.pem",
    "cert.pem",
    "ca.pem",
    "private-key.pem",
];

/// Path of the marker retained while a non-history removal is incomplete.
const REMOVING: &str = ".removing";
const ALL_MARKER: &[u8] = b"all\n";
const OPERATION_MARKER: &[u8] = b"operation\n";
const REVOKED_MARKER: &[u8] = b"revoked\n";
const FAILED_MARKER: &[u8] = b"failed\n";

/// Whether the store wrote this file: a generation file, or the temporary copy
/// `.<file>.<nonce>.tmp` that a crash during an atomic write leaves behind. The
/// nonce is a UUID on Unix and 16 random bytes in base64url elsewhere.
pub(super) fn managed(name: &str) -> bool {
    let written = name
        .strip_prefix('.')
        .and_then(|name| name.strip_suffix(".tmp"))
        .and_then(|name| name.rsplit_once('.'))
        .filter(|(_, nonce)| valid_nonce(nonce))
        .map_or(name, |(file, _)| file);
    GENERATION_FILES.contains(&written)
}

fn valid_nonce(nonce: &str) -> bool {
    match nonce.len() {
        22 => nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        36 => nonce.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        }),
        _ => false,
    }
}

fn marker_contents(scope: &RemovalScope) -> &'static [u8] {
    match scope {
        RemovalScope::Operation(_) => OPERATION_MARKER,
        RemovalScope::Revoked => REVOKED_MARKER,
        RemovalScope::All => ALL_MARKER,
        RemovalScope::Failed => FAILED_MARKER,
        RemovalScope::History { .. } => b"incomplete\n",
    }
}

/// Report the marker that holds an incomplete removal, with its recorded meaning.
pub(super) fn removal_incomplete(slot: &Path, marker: RemovalMarker) -> IssueError {
    IssueError::from(CertStoreError::RemovalIncomplete {
        path: shown(data_dir(slot), slot.join(REMOVING)),
        marker,
    })
}

/// The current removal marker, if any. Only a regular private file whose content
/// is exactly `all` is resumable; empty alpha.4 directories and other markers stay
/// ambiguous and are refused.
pub(super) fn marker(slot: &Path) -> Result<Option<RemovalMarker>, IssueError> {
    let path = slot.join(REMOVING);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(io_error(
                data_dir(slot),
                &path,
                StoreFile::Marker,
                "cannot inspect the cleanup marker",
            ));
        }
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Ok(Some(RemovalMarker::Other));
            }
        }
    }
    match read_private(&path, 32) {
        Ok(bytes) if bytes == ALL_MARKER => Ok(Some(RemovalMarker::All)),
        _ => Ok(Some(RemovalMarker::Other)),
    }
}

fn create_marker(slot: &Path, scope: &RemovalScope) -> Result<(), IssueError> {
    let data = data_dir(slot);
    let path = slot.join(REMOVING);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|_| {
        io_error(
            data,
            &path,
            StoreFile::Marker,
            "cannot create the removal marker",
        )
    })?;
    let written = file
        .write_all(marker_contents(scope))
        .and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = fs::remove_file(&path);
        return Err(io_error(
            data,
            &path,
            StoreFile::Marker,
            "cannot write the removal marker",
        ));
    }
    sync_directory(data, slot)
}

fn remove_marker(slot: &Path) -> Result<(), IssueError> {
    let data = data_dir(slot);
    let path = slot.join(REMOVING);
    fs::remove_file(&path).map_err(|_| {
        io_error(
            data,
            &path,
            StoreFile::Marker,
            "cannot remove the removal marker",
        )
    })?;
    sync_directory(data, slot)
}

/// Explicit deletion scope; names group independent requests, not one CA order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovalScope {
    /// One exact local request and its artifacts.
    Operation(String),
    /// Issued versions older than the newest `keep`, counting `in_use` as one
    /// of them. `in_use`, unfinished requests and every version listed in
    /// [`CertificateRemoval::retained`] stay.
    History {
        /// Issued versions to keep; 1 keeps only `in_use`.
        keep: NonZeroUsize,
    },
    /// Versions whose revocation was confirmed by a saved CA response, including `in_use`.
    Revoked,
    /// All requests and artifacts under this local name.
    All,
    /// Unissued requests with terminal failure evidence; never uncertain results.
    Failed,
}

impl RemovalScope {
    /// Inventory snapshot of what this scope removes, read before the lease is
    /// taken to resolve a name and show the operator what will be deleted.
    /// `prepare_removal` repeats the same selection under the lease; the `All`
    /// preview lists every saved generation so a missing `in_use` never blocks it.
    #[must_use]
    pub fn preview_query(&self, name: Option<CertificateName>) -> IssueQuery {
        let base = IssueQuery {
            name,
            ..IssueQuery::default()
        };
        match self {
            Self::Operation(id) => IssueQuery {
                operation_id: Some(id.clone()),
                ..base
            },
            Self::History { .. } => IssueQuery {
                in_use: Some(false),
                unfinished: Some(false),
                ..base
            },
            Self::Revoked => IssueQuery {
                revocation: Some(aster_acme_core::revocation::RevocationState::Confirmed),
                ..base
            },
            Self::All => IssueQuery {
                view: IssueView::All,
                ..base
            },
            Self::Failed => IssueQuery {
                in_use: Some(false),
                failed_at: Some(time::OffsetDateTime::now_utc()),
                ..base
            },
        }
    }
}

/// What a removal does to the certificate definition and its `in_use` selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CatalogEffect {
    /// The definition and its `in_use` selection stay.
    Retain,
    /// The selected generation is removed; `in_use` is cleared and no older
    /// generation is promoted.
    ClearInUse,
    /// Every generation is removed together with the definition.
    RemoveCatalog,
}

/// Prepared removal retains the execution lease through confirmation and blocking cleanup.
pub struct CertificateRemoval {
    name: CertificateName,
    slot: PathBuf,
    records: Vec<IssueRecord>,
    retained: Vec<RetainedGeneration>,
    files: Vec<PathBuf>,
    links: Vec<PathBuf>,
    effect: CatalogEffect,
    removes_in_use: bool,
    scope: RemovalScope,
    resuming: bool,
    lease: Arc<FileLease>,
}

impl CliIssueStore {
    /// Validate the selected scope before confirmation, without decoding private keys.
    ///
    /// # Errors
    /// Rejects missing identity, unsafe managed paths, invalid `in_use`, interrupted cleanup or contention.
    pub async fn prepare_removal(
        &self,
        name: &CertificateName,
        scope: RemovalScope,
    ) -> Result<CertificateRemoval, IssueError> {
        let slot = self.slot(name);
        let task_slot = slot.clone();
        crate::state_file::ensure_directory(&slot).map_err(file_error(
            data_dir(&slot),
            &slot,
            StoreFile::Catalog,
        ))?;
        // `--all` continues its own marker without requiring catalog recovery;
        // every other scope keeps the normal lease checks and refuses markers.
        let lease = if matches!(scope, RemovalScope::All) {
            self.lock(name).await?
        } else {
            self.lease(name).await?
        };
        let name = name.clone();
        tokio::task::spawn_blocking(move || prepare_slot(&slot, &name, scope, lease))
            .await
            .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
}

fn prepare_slot(
    slot: &Path,
    name: &CertificateName,
    scope: RemovalScope,
    lease: Arc<FileLease>,
) -> Result<CertificateRemoval, IssueError> {
    crate::state_file::ensure_directory(slot).map_err(file_error(
        data_dir(slot),
        slot,
        StoreFile::Catalog,
    ))?;
    let current_marker = check_markers(slot, &scope)?;
    let config_path = slot.join("cert.toml");
    let config_present = match fs::symlink_metadata(&config_path) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => {
            return Err(io_error(
                data_dir(slot),
                &config_path,
                StoreFile::Configuration,
                "cannot inspect the certificate configuration",
            ));
        }
    };
    let resuming =
        matches!(scope, RemovalScope::All) && (current_marker.is_some() || !config_present);
    let config = if resuming {
        None
    } else {
        let config = selection(slot)?;
        if config.cert.name != *name {
            return Err(corrupt(
                data_dir(slot),
                &config_path,
                StoreFile::Configuration,
                "the saved name does not match its directory",
            ));
        }
        Some(config)
    };
    let inventory = read_generations(slot, name)?;
    let Selected { records, retained } = if matches!(scope, RemovalScope::All) {
        Selected {
            records: inventory.clone(),
            retained: Vec::new(),
        }
    } else {
        let Some(config) = config.as_ref() else {
            return Err(CertStoreError::Missing {
                file: StoreFile::Configuration,
                path: shown(data_dir(slot), &config_path),
            }
            .into());
        };
        select_records(slot, &inventory, config, &scope)?
    };
    let links = managed_links(slot, &inventory, &records, resuming)?;
    let removes_in_use = config.as_ref().is_some_and(|config| {
        config
            .cert
            .in_use
            .as_ref()
            .is_some_and(|id| records.iter().any(|record| &record.operation_id == id))
    }) || links
        .iter()
        .any(|path| path.file_name().is_some_and(|name| name == "in_use"));
    let effect = if matches!(scope, RemovalScope::All)
        || (!records.is_empty() && records.len() == inventory.len())
    {
        CatalogEffect::RemoveCatalog
    } else if removes_in_use {
        CatalogEffect::ClearInUse
    } else {
        CatalogEffect::Retain
    };
    if !resuming {
        validate_file(&config_path)?;
    }
    // A history cleanup takes whole directories away, so one unexpected
    // file must not refuse the other versions; deleting it reports it.
    let files = if matches!(scope, RemovalScope::History { .. }) {
        Vec::new()
    } else {
        artifact_paths(slot, &records)?
    };
    Ok(CertificateRemoval {
        name: name.clone(),
        slot: slot.to_path_buf(),
        records,
        retained,
        files,
        links,
        effect,
        removes_in_use,
        scope,
        resuming,
        lease,
    })
}

/// Check whether the requested scope may proceed past the current marker.
fn check_markers(slot: &Path, scope: &RemovalScope) -> Result<Option<RemovalMarker>, IssueError> {
    let current = marker(slot)?;
    if matches!(scope, RemovalScope::All) {
        if let Some(RemovalMarker::Other) = current {
            return Err(removal_incomplete(slot, RemovalMarker::Other));
        }
        Ok(current)
    } else {
        if let Some(current) = current {
            return Err(removal_incomplete(slot, current));
        }
        Ok(None)
    }
}

impl CertificateRemoval {
    /// Selected local certificate group name.
    #[must_use]
    pub fn name(&self) -> &CertificateName {
        &self.name
    }

    /// Original directory; extra content and the original lock inode remain here.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.slot
    }

    /// Exact deletion scope, independently of how many requests currently match it.
    #[must_use]
    pub fn scope(&self) -> &RemovalScope {
        &self.scope
    }

    /// Selected requests, suitable for confirmation; no private material is exposed.
    #[must_use]
    pub fn records(&self) -> &[IssueRecord] {
        &self.records
    }

    /// Old issued versions a [`RemovalScope::History`] removal leaves in place
    /// although they are older than the kept ones, newest first. Empty for
    /// every other scope.
    #[must_use]
    pub fn retained(&self) -> &[RetainedGeneration] {
        &self.retained
    }

    /// Number of requests which will be removed.
    #[must_use]
    pub fn generations(&self) -> usize {
        self.records.len()
    }

    /// Whether the current `in_use` certificate is among the removed files,
    /// whether by clearing the selection or by removing the whole definition.
    /// Historical versions are never automatically promoted.
    #[must_use]
    pub const fn removes_in_use(&self) -> bool {
        self.removes_in_use
    }

    /// Delete the prepared scope. No network, account mutation or DNS cleanup.
    ///
    /// # Errors
    /// Failed cleanup keeps `.removing` to prevent reusing partial material after restart.
    /// A failed [`RemovalScope::All`] cleanup can be finished by running the same scope again.
    /// A failed [`RemovalScope::History`] cleanup blocks nothing; the next one finishes it.
    pub async fn remove(self) -> Result<(), IssueError> {
        if let Some(pending) = self
            .records
            .iter()
            .find(|record| has_pending_dns_cleanup(record))
        {
            return Err(IssueError::from(CertStoreError::CleanupPending {
                path: shown(
                    data_dir(&self.slot),
                    self.slot.join(pending.generation_name()),
                ),
            }));
        }
        let task_slot = self.slot.clone();
        tokio::task::spawn_blocking(move || {
            let _lease = self.lease;
            let data = data_dir(&self.slot);
            if matches!(self.scope, RemovalScope::History { .. }) {
                for link in self.links {
                    publication::NATIVE.remove(&link)?;
                }
                return history::remove(&self.slot, &self.records);
            }
            if self.records.is_empty() && self.effect != CatalogEffect::RemoveCatalog {
                return Ok(());
            }
            if self.effect == CatalogEffect::RemoveCatalog {
                // An interrupted history cleanup may still hold private keys.
                // They go first, while a failure leaves everything else as it
                // was and the same removal can simply run again.
                history::finish(&self.slot)?;
            }
            if self.resuming {
                match marker(&self.slot)? {
                    Some(RemovalMarker::All) => {}
                    Some(RemovalMarker::Other) => {
                        return Err(io_error(
                            data,
                            self.slot.join(REMOVING),
                            StoreFile::Marker,
                            "cannot create the removal marker",
                        ));
                    }
                    None => create_marker(&self.slot, &self.scope)?,
                }
            } else {
                create_marker(&self.slot, &self.scope)?;
            }
            if self.effect == CatalogEffect::ClearInUse {
                let mut config = selection(&self.slot)?;
                config.cert.in_use = None;
                write_selection(&self.slot, &config)?;
            }
            if self.effect == CatalogEffect::RemoveCatalog {
                ensure_configuration(&self.slot, self.resuming)?;
            }
            for link in self.links {
                publication::NATIVE.remove(&link)?;
            }
            delete_files(&self.slot, &self.files)?;
            remove_generations(&self.slot, &self.records)?;
            sync_directory(data, &self.slot)?;
            // The metadata goes last so an interrupted `--all` can always be
            // resumed from the remaining files or the retained marker.
            if self.effect == CatalogEffect::RemoveCatalog {
                let config_path = self.slot.join("cert.toml");
                match fs::remove_file(&config_path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound && self.resuming => {
                    }
                    Err(_) => {
                        return Err(io_error(
                            data,
                            &config_path,
                            StoreFile::Configuration,
                            "cannot remove the configuration; the .removing marker is retained",
                        ));
                    }
                }
                sync_directory(data, &self.slot)?;
            }
            remove_marker(&self.slot)?;
            if self.effect == CatalogEffect::RemoveCatalog {
                remove_catalog_directory(&self.slot)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
}

fn ensure_configuration(slot: &Path, resuming: bool) -> Result<(), IssueError> {
    let data = data_dir(slot);
    let path = slot.join("cert.toml");
    match fs::symlink_metadata(&path) {
        Ok(_) if resuming => Ok(()),
        Ok(_) => {
            let _bytes =
                zeroize::Zeroizing::new(read_private(&path, 64 * 1024).map_err(file_error(
                    data,
                    &path,
                    StoreFile::Configuration,
                ))?);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && resuming => Ok(()),
        Err(_) => Err(io_error(
            data,
            &path,
            StoreFile::Configuration,
            "cannot remove the configuration; the .removing marker is retained",
        )),
    }
}

/// Delete prepared files grouped by generation, taking `operation.toml` last
/// so an interrupted removal still discovers the generation. The emptied
/// directory goes right after its files; unknown user files keep it in place.
fn delete_files(slot: &Path, files: &[PathBuf]) -> Result<(), IssueError> {
    let data = data_dir(slot);
    let mut index = 0;
    while index < files.len() {
        let parent = files[index].parent().map(Path::to_path_buf);
        let start = index;
        while index < files.len() && files[index].parent() == parent.as_deref() {
            index += 1;
        }
        for file in &files[start..index] {
            fs::remove_file(file).map_err(|_| {
                io_error(
                    data,
                    file,
                    StoreFile::Generation,
                    "cleanup is incomplete; the .removing marker is retained",
                )
            })?;
        }
        if let Some(parent) = parent
            && parent.as_path() != slot
        {
            remove_generation_directory(slot, &parent)?;
        }
    }
    Ok(())
}

/// Remove the emptied certificate directory; one still holding unknown files is kept.
fn remove_catalog_directory(slot: &Path) -> Result<(), IssueError> {
    let data = data_dir(slot);
    match fs::remove_dir(slot) {
        Ok(()) => sync_directory(
            data,
            slot.parent().ok_or_else(|| {
                io_error(
                    data,
                    slot,
                    StoreFile::Catalog,
                    "the certificate directory has no parent",
                )
            })?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(()),
        Err(_) => Err(io_error(
            data,
            slot,
            StoreFile::Catalog,
            "files were removed but the empty directory remains",
        )),
    }
}

/// Remove emptied generation directories; one still holding unknown files is kept.
fn remove_generations(slot: &Path, records: &[IssueRecord]) -> Result<(), IssueError> {
    for record in records {
        remove_generation_directory(slot, &slot.join(record.generation_name()))?;
    }
    Ok(())
}

fn remove_generation_directory(slot: &Path, generation: &Path) -> Result<(), IssueError> {
    match fs::remove_dir(generation) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            sync_directory(data_dir(slot), generation)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(io_error(
            data_dir(slot),
            generation,
            StoreFile::Generation,
            "cleanup is incomplete; the .removing marker is retained",
        )),
    }
}

fn has_pending_dns_cleanup(record: &IssueRecord) -> bool {
    match crate::issuance::SavedSolver::of(&record.solver_id, &record.solver_config) {
        crate::issuance::SavedSolver::DnsProvider(_) => record.authorizations.iter().any(|auth| {
            matches!(
                auth.publication,
                aster_acme_core::publication::PublicationState::Routed { .. }
                    | aster_acme_core::publication::PublicationState::Published { .. }
            )
        }),
        crate::issuance::SavedSolver::Other => false,
    }
}

/// What a scope removes, with the old versions a history cleanup leaves.
struct Selected {
    records: Vec<IssueRecord>,
    retained: Vec<RetainedGeneration>,
}

fn select_records(
    slot: &Path,
    records: &[IssueRecord],
    config: &CertificateConfig,
    scope: &RemovalScope,
) -> Result<Selected, IssueError> {
    let in_use = config.cert.in_use.as_deref();
    let records = match scope {
        RemovalScope::All => records.to_vec(),
        RemovalScope::Failed => {
            let now = time::OffsetDateTime::now_utc();
            records
                .iter()
                .filter(|record| {
                    in_use != Some(record.operation_id.as_str()) && record.failed_unresumable(now)
                })
                .cloned()
                .collect()
        }
        RemovalScope::Revoked => records
            .iter()
            .filter(|record| {
                matches!(
                    record.revocation.state(),
                    aster_acme_core::revocation::RevocationState::Confirmed
                )
            })
            .cloned()
            .collect(),
        RemovalScope::Operation(id) => records
            .iter()
            .find(|r| &r.operation_id == id)
            .cloned()
            .map(|r| vec![r])
            .ok_or_else(|| {
                IssueError::from(CertStoreError::NotFound {
                    entry: StoreEntry::Request(id.escape_debug().to_string()),
                    path: shown(data_dir(slot), slot),
                })
            })?,
        RemovalScope::History { keep } => {
            return history::select(slot, records, config, *keep, &publication::NATIVE);
        }
    };
    Ok(Selected {
        records,
        retained: Vec::new(),
    })
}

fn artifact_rank(path: &Path) -> (bool, &str) {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    (name == "operation.toml", name)
}

fn artifact_paths(slot: &Path, records: &[IssueRecord]) -> Result<Vec<PathBuf>, IssueError> {
    let mut files = Vec::new();
    for record in records {
        let generation = slot.join(record.generation_name());
        crate::state_file::prepare_directory(&generation).map_err(file_error(
            data_dir(slot),
            &generation,
            StoreFile::Generation,
        ))?;
        for entry in fs::read_dir(&generation).map_err(|_| {
            io_error(
                data_dir(slot),
                &generation,
                StoreFile::Generation,
                "cannot inspect the generation",
            )
        })? {
            let entry = entry.map_err(|_| {
                io_error(
                    data_dir(slot),
                    &generation,
                    StoreFile::Artifacts,
                    "cannot inspect an artifact",
                )
            })?;
            if entry.file_name().to_str().is_some_and(managed) {
                files.push(entry.path());
            }
        }
    }
    // Deterministic order across generations, with each journal removed last.
    files.sort_by(|a, b| {
        a.parent()
            .cmp(&b.parent())
            .then_with(|| artifact_rank(a).cmp(&artifact_rank(b)))
    });
    for file in &files {
        validate_file(file)?;
    }
    Ok(files)
}

pub(super) fn ensure_idle(slot: &Path) -> Result<(), IssueError> {
    match marker(slot)? {
        None => Ok(()),
        Some(marker) => Err(removal_incomplete(slot, marker)),
    }
}

fn validate_file(path: &Path) -> Result<(), IssueError> {
    let _bytes = zeroize::Zeroizing::new(read_private(path, 1024 * 1024).map_err(file_error(
        journal_data_dir(path),
        path,
        StoreFile::Artifacts,
    ))?);
    Ok(())
}

fn managed_links(
    slot: &Path,
    inventory: &[IssueRecord],
    selected: &[IssueRecord],
    allow_removed_generation: bool,
) -> Result<Vec<PathBuf>, IssueError> {
    let mut links = Vec::new();
    for filename in std::iter::once("in_use".to_owned()).chain(
        inventory
            .iter()
            .map(|r| format!(".in_use-{}", r.operation_id)),
    ) {
        let path = slot.join(&filename);
        if let Some(target) = publication::NATIVE.target(&path)? {
            let tracked = inventory.iter().any(|record| {
                target == record.generation_name()
                    && (filename == "in_use"
                        || filename == format!(".in_use-{}", record.operation_id))
            });
            if !tracked {
                // A resumed `--all` may find the view already pointing at a
                // generation removed by an earlier interrupted run.
                if allow_removed_generation && generation_like(&target) {
                    links.push(path);
                    continue;
                }
                return Err(corrupt(
                    data_dir(slot),
                    &path,
                    StoreFile::View,
                    "the view does not point to a managed generation",
                ));
            }
            if selected
                .iter()
                .any(|record| target == record.generation_name())
            {
                links.push(path);
            }
        }
    }
    Ok(links)
}

fn generation_like(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 25
        && bytes[8] == b'T'
        && bytes[15] == b'Z'
        && bytes[16] == b'-'
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 15 | 16 => true,
            0..=7 | 9..=15 => byte.is_ascii_digit(),
            _ => byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'),
        })
}

fn sync_directory(data: &Path, path: &Path) -> Result<(), IssueError> {
    crate::state_file::sync_directory(path)
        .map_err(|_| io_error(data, path, StoreFile::Catalog, "cannot sync after removal"))
}
