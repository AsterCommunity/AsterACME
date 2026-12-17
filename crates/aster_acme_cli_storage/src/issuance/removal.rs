//! Scoped local certificate removal under the same lease used by issuance and revocation.
use crate::issuance::read_private;
use crate::issuance::{
    CertificateName, CertificateSelection, CliIssueStore, IssueError, IssueRecord, publication,
    read_generations, selection, write_selection,
};
use crate::issuance::{corrupt, file_error, io_error};
use crate::issuance::{data_dir, journal_data_dir, shown};
use crate::toml_file::FileLease;
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile};
use aster_acme::storage::query::{IssueQuery, IssueView};
use std::{
    fs,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};

mod history;

pub use history::{RetainedGeneration, RetainedReason};

/// Every file this store writes into a generation directory. Removal deletes
/// these and nothing else.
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
    /// preview lists one entry per certificate name.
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
                view: IssueView::Managed,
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
        let lease = self.lease(name).await?;
        let name = name.clone();
        tokio::task::spawn_blocking(move || {
            crate::state_file::ensure_directory(&slot).map_err(file_error(
                data_dir(&slot),
                &slot,
                StoreFile::Catalog,
            ))?;
            ensure_idle(&slot)?;
            if matches!(scope, RemovalScope::History { .. }) {
                // A crash right after a promotion leaves the new version's last
                // journal write open; finish it as a renewal would.
                crate::issuance::session::recover_catalog_download(&slot)?;
            }
            let config = selection(&slot)?;
            if config.cert.name != name {
                return Err(corrupt(
                    data_dir(&slot),
                    slot.join("cert.toml"),
                    StoreFile::Configuration,
                    "the saved name does not match its directory",
                ));
            }
            let inventory = read_generations(&slot, &name)?;
            let Selected { records, retained } =
                select_records(&slot, &inventory, &config.cert, &scope)?;
            let links = managed_links(&slot, &inventory, &records)?;
            let removes_in_use = config
                .cert
                .in_use
                .as_ref()
                .is_some_and(|id| records.iter().any(|r| &r.operation_id == id))
                || links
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
            validate_file(&slot.join("cert.toml"))?;
            // A history cleanup takes whole directories away, so one unexpected
            // file must not refuse the other versions; deleting it reports it.
            let files = if matches!(scope, RemovalScope::History { .. }) {
                Vec::new()
            } else {
                artifact_paths(&slot, &records)?
            };
            Ok(CertificateRemoval {
                name,
                slot,
                records,
                retained,
                files,
                links,
                effect,
                removes_in_use,
                scope,
                lease,
            })
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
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
            let marker = self.slot.join(".removing");
            fs::create_dir(&marker).map_err(|_| {
                io_error(
                    data,
                    &marker,
                    StoreFile::Marker,
                    "cannot create the removal marker",
                )
            })?;
            crate::state_file::prepare_directory(&marker).map_err(file_error(
                data,
                &marker,
                StoreFile::Marker,
            ))?;
            sync_directory(data, &self.slot)?;
            match self.effect {
                CatalogEffect::RemoveCatalog => {
                    fs::remove_file(self.slot.join("cert.toml")).map_err(|_| {
                        io_error(
                            data,
                            self.slot.join("cert.toml"),
                            StoreFile::Configuration,
                            "cannot remove the configuration; the .removing marker is retained",
                        )
                    })?;
                }
                CatalogEffect::ClearInUse => {
                    let mut config = selection(&self.slot)?;
                    config.cert.in_use = None;
                    write_selection(&self.slot, &config)?;
                }
                CatalogEffect::Retain => {}
            }
            for link in self.links {
                publication::NATIVE.remove(&link)?;
            }
            for file in self.files {
                fs::remove_file(&file).map_err(|_| {
                    io_error(
                        data,
                        &file,
                        StoreFile::Generation,
                        "cleanup is incomplete; the .removing marker and directory are retained",
                    )
                })?;
            }
            remove_generations(&self.slot, &self.records)?;
            sync_directory(data, &self.slot)?;
            fs::remove_dir(&marker).map_err(|_| {
                io_error(
                    data,
                    &marker,
                    StoreFile::Marker,
                    "cannot remove the removal marker",
                )
            })?;
            sync_directory(data, &self.slot)?;
            if self.effect == CatalogEffect::RemoveCatalog {
                remove_catalog_directory(&self.slot)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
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
        let generation = slot.join(record.generation_name());
        match fs::remove_dir(&generation) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                sync_directory(data_dir(slot), &generation)?;
            }
            Err(_) => {
                return Err(io_error(
                    data_dir(slot),
                    &generation,
                    StoreFile::Generation,
                    "cleanup is incomplete; the .removing marker is retained",
                ));
            }
        }
    }
    Ok(())
}

fn has_pending_dns_cleanup(record: &IssueRecord) -> bool {
    match crate::issuance::SavedSolver::of(&record.solver_id, &record.solver_config) {
        crate::issuance::SavedSolver::DnsProvider(_) => record
            .authorizations
            .iter()
            .any(|auth| auth.cleanup_pending && auth.publication_plan.is_some()),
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
    definition: &CertificateSelection,
    scope: &RemovalScope,
) -> Result<Selected, IssueError> {
    let in_use = definition.in_use.as_deref();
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
            return history::select(slot, records, definition, *keep);
        }
    };
    Ok(Selected {
        records,
        retained: Vec::new(),
    })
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
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| GENERATION_FILES.contains(&name))
            {
                files.push(entry.path());
            }
        }
    }
    for file in &files {
        validate_file(file)?;
    }
    Ok(files)
}

pub(super) fn ensure_idle(slot: &Path) -> Result<(), IssueError> {
    match fs::symlink_metadata(slot.join(".removing")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(IssueError::from(CertStoreError::RemovalIncomplete {
            path: shown(data_dir(slot), slot.join(".removing")),
        })),
        Err(_) => Err(io_error(
            data_dir(slot),
            slot.join(".removing"),
            StoreFile::Marker,
            "cannot inspect the cleanup marker",
        )),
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
) -> Result<Vec<PathBuf>, IssueError> {
    let mut links = Vec::new();
    for filename in std::iter::once("in_use".to_owned()).chain(
        inventory
            .iter()
            .map(|r| format!(".in_use-{}", r.operation_id)),
    ) {
        let path = slot.join(&filename);
        if let Some(target) = publication::NATIVE.target(&path)? {
            if !inventory.iter().any(|record| {
                target == record.generation_name()
                    && (filename == "in_use"
                        || filename == format!(".in_use-{}", record.operation_id))
            }) {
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

fn sync_directory(data: &Path, path: &Path) -> Result<(), IssueError> {
    crate::state_file::sync_directory(path)
        .map_err(|_| io_error(data, path, StoreFile::Catalog, "cannot sync after removal"))
}
