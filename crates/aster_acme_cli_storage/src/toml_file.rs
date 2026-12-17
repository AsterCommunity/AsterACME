//! TOML file lifecycle: bounded reads, shared lock policy, atomic writes and durable sync.
//! Callers own schemas and edits; configuration preserves trivia, account state is regenerated.
//!
//! TODO(AsterFs #3/#4): replace only missing safe-file/durability primitives after
//! delivery. Keep TOML edits, limits, lock deadlines and cancellation leases here;
//! Rust 1.89+ standard-library locks need no `AsterFs` compatibility adapter.
//! <https://github.com/AsterCommunity/AsterFs/issues/3>
//! <https://github.com/AsterCommunity/AsterFs/issues/4>

use crate::issuance::shown;
use crate::state_file::FileError;
use aster_acme::issuance::{IssueError, LeaseKind};
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    time::Duration,
};

/// Create private state directories and sync each new entry in its parent.
/// Syncing a child alone cannot make its name durable across a power loss.
pub(crate) fn durable_private_dir(path: &Path) -> Result<(), FileError> {
    if !path.is_absolute() {
        let absolute = std::env::current_dir()
            .map_err(|_| FileError::Io)?
            .join(path);
        return durable_private_dir(&absolute);
    }
    if !path.exists() {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or(FileError::NotFound)?;
        if !parent.exists() {
            durable_private_dir(parent)?;
        }
        match std::fs::create_dir(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(FileError::Io),
        }
    }
    crate::state_file::prepare_directory(path)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        crate::state_file::sync_directory(parent).map_err(|_| FileError::Io)?;
    }
    Ok(())
}

/// Stable synchronization identity lives outside deletable product directories.
#[derive(Clone, Copy)]
pub(crate) enum ObjectKind {
    Account,
    Certificate,
    Provider,
    Daemon,
}

pub(crate) fn object_lock(root: &Path, kind: ObjectKind, name: &str) -> Result<PathBuf, FileError> {
    let category = match kind {
        ObjectKind::Account => "accounts",
        ObjectKind::Certificate => "certificates",
        ObjectKind::Provider => "providers",
        ObjectKind::Daemon => "daemon",
    };
    for directory in [
        root.to_path_buf(),
        root.join(".locks"),
        root.join(".locks").join(category),
    ] {
        durable_private_dir(&directory)?;
    }
    Ok(root
        .join(".locks")
        .join(category)
        .join(format!("{name}.lock")))
}

pub(crate) struct FileLease(pub(crate) File);
impl Drop for FileLease {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Whether a lease admits other readers of the same lock file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockMode {
    /// Readers that only need the protected set to stay stable, such as
    /// certificate references to the provider registry.
    Shared,
    /// Writers and whole-object operations.
    Exclusive,
}

/// Why a bounded process lock was not acquired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LockError {
    /// Another process held a conflicting lease through the whole timeout.
    #[error("state lock is held by another operation")]
    Busy,
    /// The lock file or its directory could not be opened safely, or locking failed.
    #[error("cannot open or lock the state lock file")]
    Io,
}

// Configuration and provider-profile edits keep an `io::Result` surface for the CLI;
// contention stays recognizable there as the inner [`LockError::Busy`].
impl From<LockError> for io::Error {
    fn from(error: LockError) -> Self {
        Self::other(error)
    }
}

/// Outcome of one non-blocking attempt on an open lock file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Round {
    /// This handle now holds the lease.
    Acquired,
    /// Another handle holds a conflicting lease.
    Held,
}

/// Try the lease once without waiting; [`lock`] repeats this until its deadline.
pub(crate) fn round(file: &File, mode: LockMode) -> Result<Round, LockError> {
    let attempt = match mode {
        LockMode::Shared => file.try_lock_shared(),
        LockMode::Exclusive => file.try_lock(),
    };
    match attempt {
        Ok(()) => Ok(Round::Acquired),
        Err(std::fs::TryLockError::WouldBlock) => Ok(Round::Held),
        Err(std::fs::TryLockError::Error(_)) => Err(LockError::Io),
    }
}

/// Contention through the lock timeout is a lease wait that never counts as a
/// failed attempt; an unusable lock file is a storage failure.
pub(crate) fn lease_error(
    error: LockError,
    data: &Path,
    path: &Path,
    kind: LeaseKind,
) -> IssueError {
    match error {
        LockError::Busy => IssueError::LeaseUnavailable(kind),
        LockError::Io => CertStoreError::Io {
            file: StoreFile::Lock,
            path: shown(data, path),
            detail: "cannot open or lock the lock file",
        }
        .into(),
    }
}

pub(crate) fn open_lock(path: &Path) -> io::Result<File> {
    let (directory, name) = crate::state_file::location(path)?;
    directory.open_lock(name)
}

/// How long every storage lock waits for a competing holder. Production has
/// exactly one value, so callers no longer pass it.
pub(crate) const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// The one bounded process lock used by accounts, certificates, providers, the
/// daemon and configuration edits. Polls until [`LOCK_TIMEOUT`] elapses.
///
/// # Errors
/// [`LockError::Busy`] after the timeout and [`LockError::Io`] for unsafe or
/// unopenable lock files.
pub(crate) fn lock(path: &Path, mode: LockMode) -> Result<FileLease, LockError> {
    let parent = path.parent().ok_or(LockError::Io)?;
    std::fs::create_dir_all(parent).map_err(|_| LockError::Io)?;
    crate::state_file::prepare_directory(parent).map_err(|_| LockError::Io)?;
    let file = open_lock(path).map_err(|_| LockError::Io)?;
    let deadline = std::time::Instant::now() + LOCK_TIMEOUT;
    loop {
        match round(&file, mode)? {
            Round::Acquired => return Ok(FileLease(file)),
            Round::Held if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Round::Held => return Err(LockError::Busy),
        }
    }
}

/// Update the latest document under its sidecar lock, preserving concurrent edits.
/// A callback error leaves the previous document intact. The blocking task owns the lease
/// through cancellation and syncs both the replacement file and its directory.
///
/// # Errors
/// Reports missing/unsafe files, callback failure, 64 KiB limits, lock timeout or I/O errors.
pub async fn update<F>(path: PathBuf, edit: F) -> io::Result<()>
where
    F: FnOnce(&str) -> io::Result<String> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let path = absolute(path)?;
        let _lease = lock(&sidecar(&path)?, LockMode::Exclusive)?;
        let bytes = read_text(&path, 65536)?;
        let text = edit(std::str::from_utf8(&bytes).map_err(io::Error::other)?)?;
        Ok(write_text(&path, &text, 65536)?)
    })
    .await
    .map_err(|_| io::Error::other("TOML update worker failed"))?
}

/// Read an existing document byte for byte or initialize it under the same sidecar lock.
///
/// # Errors
/// Rejects unsafe files, files/templates over 64 KiB, lock timeout or I/O failures.
pub async fn load_or_create(path: PathBuf, template: String) -> io::Result<Vec<u8>> {
    if template.len() > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TOML template exceeds its size limit",
        ));
    }
    tokio::task::spawn_blocking(move || {
        let path = absolute(path)?;
        match read_text(&path, 65536) {
            Ok(bytes) => return Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let _lease = lock(&sidecar(&path)?, LockMode::Exclusive)?;
        match read_text(&path, 65536) {
            Ok(bytes) => Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                write_text(&path, &template, 65536)?;
                Ok(template.into_bytes())
            }
            Err(error) => Err(error),
        }
    })
    .await
    .map_err(|_| io::Error::other("TOML initialization worker failed"))?
}

fn absolute(path: PathBuf) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn sidecar(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("invalid TOML filename"))?;
    Ok(path.with_file_name(format!("{name}.lock")))
}

fn read_text(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let (directory, name) = crate::state_file::location(path)?;
    directory.read(name, max)
}

/// Atomically replace a bounded UTF-8 document. The caller must hold its operation lease;
/// account operations retain it across network and persistence, configuration across edits.
pub(crate) fn write_text(path: &Path, text: &str, max: usize) -> Result<(), FileError> {
    if text.len() > max {
        return Err(FileError::TooLarge);
    }
    crate::state_file::atomic_write(path, text.as_bytes())
}

#[cfg(all(test, unix))]
mod tests;
