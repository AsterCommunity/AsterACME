//! Automatic cleanup of old issued versions, after a cycle's renewals and
//! deployments. It selects like `cert remove --history`, and nothing it
//! reports changes a renewal result, its backoff or the cycle's status.
use aster_acme::issuance::{CertificateName, IssueError};
use aster_acme::storage::issuance::{CertStoreError, IssueStore as _, StoreEntry};
use aster_acme::storage::query::IssueQuery;
use aster_acme_cli_storage::issuance::{CliIssueStore, removal::RemovalScope};
use std::num::NonZeroUsize;
use tokio_util::sync::CancellationToken;

/// Which certificates a cycle cleans up.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CleanupScope {
    /// Every managed certificate: `run-once`, and a resident daemon's first
    /// completed cycle, so an upgrade or a lower `keep_generations` applies.
    All,
    /// Certificates that got a new version in this cycle, and these, whose
    /// previous cleanup did not finish.
    Renewed { unfinished: Vec<CertificateName> },
}

impl CleanupScope {
    /// What the next cycle of a resident daemon cleans up after `entries`.
    pub(super) fn after(entries: &[CleanupEntry]) -> Self {
        let unfinished = entries
            .iter()
            .filter(|entry| !matches!(entry.outcome, CleanupOutcome::Removed(_)))
            .map(|entry| entry.name.clone())
            .collect::<Option<Vec<_>>>();
        // `None`: the certificates could not even be listed.
        unfinished.map_or(Self::All, |unfinished| Self::Renewed { unfinished })
    }
}

/// Cleanup of one certificate; one with nothing to delete has no entry.
pub(crate) struct CleanupEntry {
    /// `None` when the certificates themselves could not be listed.
    pub(crate) name: Option<CertificateName>,
    pub(crate) outcome: CleanupOutcome,
}

pub(crate) enum CleanupOutcome {
    /// Operation IDs of the deleted versions.
    Removed(Vec<String>),
    /// Another command holds the certificate; a later cleanup tries again.
    Busy,
    Failed {
        /// Versions that are no longer part of the certificate all the same.
        removed: Vec<String>,
        message: String,
    },
}

/// Keep the newest `keep` issued versions of each certificate in scope.
pub(super) async fn run(
    store: &CliIssueStore,
    scope: &CleanupScope,
    renewed: Vec<CertificateName>,
    keep: Option<NonZeroUsize>,
    cancellation: &CancellationToken,
) -> Vec<CleanupEntry> {
    let Some(keep) = keep else {
        return Vec::new();
    };
    let names = match scope {
        CleanupScope::Renewed { unfinished } if unfinished.is_empty() => renewed,
        CleanupScope::All | CleanupScope::Renewed { .. } => {
            let mut names = match store.certificate_names().await {
                Ok(names) => names,
                Err(error) => {
                    return vec![CleanupEntry {
                        name: None,
                        outcome: failed(&error, Vec::new()),
                    }];
                }
            };
            // Read from the catalog: an unfinished certificate may be removed by now.
            if let CleanupScope::Renewed { unfinished } = scope {
                names.retain(|name| renewed.contains(name) || unfinished.contains(name));
            }
            names
        }
    };
    let mut entries = Vec::new();
    for name in names {
        if cancellation.is_cancelled() {
            break;
        }
        if let Some(outcome) = clean(store, &name, keep).await {
            entries.push(CleanupEntry {
                name: Some(name),
                outcome,
            });
        }
    }
    entries
}

fn failed(error: &IssueError, removed: Vec<String>) -> CleanupOutcome {
    CleanupOutcome::Failed {
        removed,
        message: crate::common::error::diagnostic(error).0,
    }
}

/// `None` when there was nothing to delete.
async fn clean(
    store: &CliIssueStore,
    name: &CertificateName,
    keep: NonZeroUsize,
) -> Option<CleanupOutcome> {
    let removal = match store
        .prepare_removal(name, RemovalScope::History { keep })
        .await
    {
        Ok(removal) => removal,
        // No current version to count from.
        Err(IssueError::Store(CertStoreError::NotFound {
            entry: StoreEntry::InUse,
            ..
        })) => return None,
        Err(IssueError::LeaseUnavailable(_)) => return Some(CleanupOutcome::Busy),
        Err(error) => return Some(failed(&error, Vec::new())),
    };
    let mut ids = removal
        .records()
        .iter()
        .map(|record| record.operation_id.clone())
        .collect::<Vec<_>>();
    match removal.remove().await {
        Ok(()) if ids.is_empty() => None,
        Ok(()) => Some(CleanupOutcome::Removed(ids)),
        Err(error) => {
            let query = IssueQuery {
                name: Some(name.clone()),
                ..IssueQuery::default()
            };
            match store.query(query).await {
                Ok(saved) => ids.retain(|id| {
                    saved
                        .iter()
                        .all(|generation| generation.record.operation_id != *id)
                }),
                // Unknown which ones are gone; the message names the failure.
                Err(_) => ids.clear(),
            }
            Some(failed(&error, ids))
        }
    }
}

#[cfg(test)]
mod tests;
