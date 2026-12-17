//! Resident daemon process lease, independent of per-certificate transactions.
use crate::toml_file::{self, FileLease, LockMode, ObjectKind};
use aster_acme::issuance::{IssueError, LeaseKind};
use aster_acme::storage::issuance::StoreFile;
use std::path::PathBuf;

/// Exclusive resident process for a state root. Drop releases the OS lock;
/// the lock file remains in place so waiters keep a stable synchronization identity.
pub struct DaemonLease {
    _lease: FileLease,
}

impl DaemonLease {
    /// Acquire one resident daemon per data directory, without loading certificate keys.
    /// Foreground commands and run-once use the existing account/certificate leases.
    ///
    /// # Errors
    /// Reports contention separately from unsafe paths and I/O errors.
    pub async fn acquire(root: PathBuf) -> Result<Self, IssueError> {
        let task_root = root.clone();
        tokio::task::spawn_blocking(move || {
            let path = toml_file::object_lock(&root, ObjectKind::Daemon, "instance").map_err(
                crate::issuance::file_error(&root, root.join(".locks/daemon"), StoreFile::Lock),
            )?;
            let lease = toml_file::lock(&path, LockMode::Exclusive)
                .map_err(|error| toml_file::lease_error(error, &root, &path, LeaseKind::Daemon))?;
            Ok(Self { _lease: lease })
        })
        .await
        .map_err(|_| crate::issuance::worker(&task_root, &task_root))?
    }
}

#[cfg(test)]
mod tests;
