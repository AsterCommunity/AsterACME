//! Automatic cleanup of old issued versions, after a cycle's renewals and
//! deployments. It selects like `cert remove --history`, and nothing it
//! reports changes a renewal result, its backoff or the cycle's status.
use aster_acme::issuance::{CertificateName, IssueError};
use aster_acme::storage::issuance::{CertStoreError, StoreEntry};
use aster_acme_cli_storage::issuance::{CliIssueStore, removal::RemovalScope};
use std::num::NonZeroUsize;
use tokio_util::sync::CancellationToken;

/// Which certificates a cycle cleans up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CleanupScope {
    /// Every managed certificate: `run-once`, and a resident daemon's first
    /// completed cycle, so an upgrade or a lower `keep_generations` applies.
    All,
    /// Only certificates that got a new version in this cycle.
    Renewed,
}

/// Cleanup of one certificate; one with nothing to delete has no entry.
pub(crate) struct CleanupEntry {
    /// `None` when the certificates themselves could not be listed.
    pub(crate) name: Option<String>,
    pub(crate) outcome: CleanupOutcome,
}

pub(crate) enum CleanupOutcome {
    /// Operation IDs of the deleted versions.
    Removed(Vec<String>),
    /// Another command holds the certificate; a later cleanup tries again.
    Busy,
    Failed(String),
}

/// Keep the newest `keep` issued versions of each certificate in scope.
pub(super) async fn run(
    store: &CliIssueStore,
    scope: CleanupScope,
    renewed: Vec<CertificateName>,
    keep: Option<NonZeroUsize>,
    cancellation: &CancellationToken,
) -> Vec<CleanupEntry> {
    let Some(keep) = keep else {
        return Vec::new();
    };
    let names = match scope {
        CleanupScope::All => match store.certificate_names().await {
            Ok(names) => names,
            Err(error) => {
                return vec![CleanupEntry {
                    name: None,
                    outcome: failed(&error),
                }];
            }
        },
        CleanupScope::Renewed => renewed,
    };
    let mut entries = Vec::new();
    for name in names {
        if cancellation.is_cancelled() {
            break;
        }
        let outcome = match clean(store, &name, keep).await {
            Ok(removed) if removed.is_empty() => continue,
            Ok(removed) => CleanupOutcome::Removed(removed),
            // Nothing is issued yet, so there is nothing old either.
            Err(IssueError::Store(CertStoreError::NotFound {
                entry: StoreEntry::InUse,
                ..
            })) => continue,
            Err(IssueError::LeaseUnavailable(_)) => CleanupOutcome::Busy,
            Err(error) => failed(&error),
        };
        entries.push(CleanupEntry {
            name: Some(name.as_str().into()),
            outcome,
        });
    }
    entries
}

fn failed(error: &IssueError) -> CleanupOutcome {
    CleanupOutcome::Failed(crate::common::error::diagnostic(error).0)
}

async fn clean(
    store: &CliIssueStore,
    name: &CertificateName,
    keep: NonZeroUsize,
) -> Result<Vec<String>, IssueError> {
    let removal = store
        .prepare_removal(name, RemovalScope::History { keep })
        .await?;
    let ids = removal
        .records()
        .iter()
        .map(|record| record.operation_id.clone())
        .collect();
    removal.remove().await?;
    Ok(ids)
}

#[cfg(test)]
mod tests;
