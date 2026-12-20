//! Cleanup of old issued versions, shared by `cert remove --history` and the
//! daemon: which versions go, and a deletion that blocks nothing when it is
//! interrupted.
//!
//! Every other scope marks the certificate `.removing` and stays blocked until
//! an operator finishes it. A cleanup nobody asked for must not stop renewals
//! that way, so each version first leaves the certificate in one rename, into
//! [`REMOVED`]. Nothing looks for generations there: every scan reads only the
//! direct children of the certificate directory that hold an `operation.toml`.
use crate::issuance::removal::{Selected, has_pending_dns_cleanup, managed};
use crate::issuance::snapshot::committed;
use crate::issuance::{
    CertificateConfig, CertificateSelection, IssueError, IssueRecord, publication,
};
use crate::issuance::{corrupt, data_dir, file_error, io_error, shown};
use crate::state_file::FileError;
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile};
use aster_acme_core::revocation::RevocationState;
use std::{fs, io, num::NonZeroUsize, path::Path};

/// Directory for versions that are no longer part of the certificate but whose
/// files are not all deleted yet.
const REMOVED: &str = ".removed";

/// Why a history cleanup leaves an old issued version in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainedReason {
    /// Its revocation was submitted and the CA has not confirmed it.
    RevocationUnconfirmed,
    /// A deployment last published it, or is waiting to.
    Deployment,
    /// The retained previous copy view still holds it.
    PreviousView,
    /// An unfinished request renews it, and nothing proves that request failed.
    UnfinishedRenewal,
    /// Its DNS provider records are not cleaned up, and its journal is the only
    /// record of what to delete.
    DnsCleanup,
}

/// An old issued version that a history cleanup leaves in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedGeneration {
    /// Its exact local request.
    pub operation_id: String,
    /// The first reason that applies.
    pub reason: RetainedReason,
}

/// Select the issued versions older than the newest `keep`. `in_use` is always
/// one of the kept ones, whatever its age. `visible` is the platform's view
/// implementation: it decides the active-view consistency check and whether a
/// retained previous copy still holds a version, so tests can drive the copy
/// rules directly on every platform.
pub(super) fn select(
    slot: &Path,
    records: &[IssueRecord],
    config: &CertificateConfig,
    keep: NonZeroUsize,
    visible: &publication::Publication,
) -> Result<Selected, IssueError> {
    let definition = &config.cert;
    let Some(in_use) = definition
        .in_use
        .as_deref()
        .and_then(|id| records.iter().find(|r| r.operation_id == id))
    else {
        // Without a current version nothing is selected, but what an earlier
        // cleanup already took out of the certificate still has to go.
        finish(slot)?;
        return Err(CertStoreError::NotFound {
            entry: StoreEntry::InUse,
            path: shown(data_dir(slot), slot.join("cert.toml")),
        }
        .into());
    };
    // A promotion interrupted before its last journal write counts as done, as it
    // does for renewals. Finishing it belongs to a resumed issuance, which also
    // deploys the new version and cleans up its validation records.
    let current = committed(slot, config, in_use.clone())?.record;
    if current.unfinished() || !visible.matches(slot, &current, &slot.join("in_use"))? {
        return Err(corrupt(
            data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "the in_use selection is inconsistent",
        ));
    }
    let mut old = records
        .iter()
        .filter(|record| record.operation_id != in_use.operation_id && !record.unfinished())
        .collect::<Vec<_>>();
    old.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then(a.operation_id.cmp(&b.operation_id))
    });
    let now = time::OffsetDateTime::now_utc();
    // A previous copy view is only settled when reconciliation completes; the
    // generation it names must survive until then or the view cannot be verified.
    let previous = if visible.kind == crate::state_file::ViewKind::Copy {
        visible.view_target(&slot.join(".in_use.previous"))?
    } else {
        None
    };
    let mut selected = Selected {
        records: Vec::new(),
        retained: Vec::new(),
    };
    for record in old.into_iter().skip(keep.get() - 1) {
        match retained_reason(record, records, definition, previous.as_deref(), now) {
            Some(reason) => selected.retained.push(RetainedGeneration {
                operation_id: record.operation_id.clone(),
                reason,
            }),
            None => selected.records.push(record.clone()),
        }
    }
    Ok(selected)
}

fn retained_reason(
    record: &IssueRecord,
    records: &[IssueRecord],
    definition: &CertificateSelection,
    previous: Option<&str>,
    now: time::OffsetDateTime,
) -> Option<RetainedReason> {
    let generation = record.generation_name();
    if record.revocation.state() == RevocationState::Pending {
        Some(RetainedReason::RevocationUnconfirmed)
    } else if definition.deployments.iter().any(|binding| {
        [
            &binding.checkpoint.generation,
            &binding.checkpoint.pending_generation,
        ]
        .into_iter()
        .any(|used| used.as_deref() == Some(generation.as_str()))
    }) {
        Some(RetainedReason::Deployment)
    } else if previous == Some(generation.as_str()) {
        Some(RetainedReason::PreviousView)
    } else if records.iter().any(|other| {
        // A request with terminal failure evidence needs no predecessor: it is
        // never resumed, and its promotion would be refused as `Stale` because
        // `in_use` has moved on. Resumable requests and unknown results, such
        // as a submitted finalize without an answer, still protect theirs.
        other.unfinished()
            && !other.failed_unresumable(now)
            && other
                .renewal_of
                .as_ref()
                .is_some_and(|previous| previous.operation_id == record.operation_id)
    }) {
        Some(RetainedReason::UnfinishedRenewal)
    } else if has_pending_dns_cleanup(record) {
        Some(RetainedReason::DnsCleanup)
    } else {
        None
    }
}

/// Take the versions out of the certificate, then delete their files together
/// with whatever an earlier cleanup left. A version that fails stops neither
/// the others nor the deletion; the first failure is returned.
pub(super) fn remove(slot: &Path, records: &[IssueRecord]) -> Result<(), IssueError> {
    let mut first_failure = Ok(());
    if !records.is_empty() {
        let removed = slot.join(REMOVED);
        crate::toml_file::durable_private_dir(&removed).map_err(file_error(
            data_dir(slot),
            &removed,
            StoreFile::Catalog,
        ))?;
        for record in records {
            let generation = slot.join(record.generation_name());
            let result = fs::rename(&generation, removed.join(record.generation_name()));
            first_failure = first_failure.and(result.map_err(|_| {
                io_error(
                    data_dir(slot),
                    &generation,
                    StoreFile::Generation,
                    "cannot take it out of the certificate",
                )
            }));
        }
        sync(slot, &removed)?;
        sync(slot, slot)?;
    }
    first_failure.and(finish(slot))
}

/// Delete the files of every version already taken out of the certificate.
/// One that cannot be deleted does not stop the others.
pub(super) fn finish(slot: &Path) -> Result<(), IssueError> {
    let removed = slot.join(REMOVED);
    match crate::state_file::ensure_directory(&removed) {
        Ok(()) => {}
        Err(FileError::NotFound) => return Ok(()),
        Err(error) => {
            return Err(file_error(data_dir(slot), &removed, StoreFile::Catalog)(
                error,
            ));
        }
    }
    let unreadable = |_| {
        io_error(
            data_dir(slot),
            &removed,
            StoreFile::Catalog,
            "cannot enumerate removed versions",
        )
    };
    let mut versions = Vec::new();
    for entry in fs::read_dir(&removed).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        if entry.file_type().map_err(unreadable)?.is_dir() {
            versions.push(entry.file_name());
        }
    }
    // Oldest first, so the reported failure does not depend on directory order.
    versions.sort();
    let mut first_failure = Ok(());
    for version in versions {
        let result = delete(slot, &removed.join(&version), &slot.join(&version));
        first_failure = first_failure.and(result);
    }
    first_failure?;
    remove_empty(slot, &removed, StoreFile::Catalog)?;
    sync(slot, slot)
}

/// Delete one removed version. A directory that still holds files this store
/// does not manage returns to its place, where it is no longer a generation.
fn delete(slot: &Path, version: &Path, original: &Path) -> Result<(), IssueError> {
    let incomplete = |path: &Path| {
        io_error(
            data_dir(slot),
            path,
            StoreFile::Generation,
            "cannot delete a removed version; the next history cleanup tries again",
        )
    };
    // Enumerate first: deleting while reading a directory may skip entries.
    // Sorted, so which file a failure leaves behind does not depend on
    // directory order.
    let mut files = fs::read_dir(version)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<io::Result<Vec<_>>>()
        })
        .map_err(|_| incomplete(version))?;
    files.sort();
    for file in files {
        if file
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(managed)
        {
            fs::remove_file(&file).map_err(|_| incomplete(&file))?;
        }
    }
    if remove_empty(slot, version, StoreFile::Generation)? {
        Ok(())
    } else {
        fs::rename(version, original).map_err(|_| incomplete(version))
    }
}

/// Whether the directory was empty and is gone.
fn remove_empty(slot: &Path, path: &Path, file: StoreFile) -> Result<bool, IssueError> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(false),
        Err(_) => Err(io_error(
            data_dir(slot),
            path,
            file,
            "files were removed but the empty directory remains",
        )),
    }
}

fn sync(slot: &Path, path: &Path) -> Result<(), IssueError> {
    crate::issuance::removal::sync_directory(data_dir(slot), path)
}

#[cfg(test)]
mod tests;
