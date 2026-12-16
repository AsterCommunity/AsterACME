//! Resident daemon process lease, independent of per-certificate transactions.
use crate::toml_file::{self, FileLease, LockError, LockMode, ObjectKind};
use aster_acme::issuance::{IssueError, LeaseKind};
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use std::{path::PathBuf, time::Duration};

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
    /// Reports contention separately from unsafe paths, invalid timeout and I/O errors.
    pub async fn acquire(root: PathBuf, timeout: Duration) -> Result<Self, IssueError> {
        tokio::task::spawn_blocking(move || {
            let path = toml_file::object_lock(&root, ObjectKind::Daemon, "instance").map_err(
                |_| CertStoreError::Io {
                    file: StoreFile::Lock,
                    detail: "cannot prepare the daemon lock",
                },
            )?;
            let lease = toml_file::lock(&path, timeout, LockMode::Exclusive).map_err(
                |error| match error {
                    LockError::Busy => IssueError::LeaseUnavailable(LeaseKind::Daemon),
                    LockError::Io | LockError::InvalidTimeout => CertStoreError::Io {
                        file: StoreFile::Lock,
                        detail: "cannot lock the daemon instance",
                    }
                    .into(),
                },
            )?;
            Ok(Self { _lease: lease })
        })
        .await
        .map_err(|_| CertStoreError::Worker)?
    }
}

#[cfg(test)]
mod tests;
