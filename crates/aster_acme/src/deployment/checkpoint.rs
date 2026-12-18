//! Deployment checkpoint value and admission predicates, independent of files and processes.
use crate::deployment::{DeploymentIntent, DeploymentPhase, SnapshotMatch};
use aster_acme_core::retry::Backoff;
use time::OffsetDateTime;

/// Complete durable deployment state; storage adapters map this to their own schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentCheckpoint {
    /// Generation last attempted by this binding.
    pub generation: Option<String>,
    /// Issued generation still waiting for publication.
    pub pending_generation: Option<String>,
    /// Last observed execution phase.
    pub phase: DeploymentPhase,
    /// Reload invocations for the attempted generation.
    pub attempts: u8,
    /// Consecutive failures and the earliest automatic retry.
    pub backoff: Backoff,
    /// Host diagnostic, excluding captured process output.
    pub last_error: Option<String>,
}

impl DeploymentCheckpoint {
    /// No pending publication remains after a confirmed deployment.
    #[must_use]
    pub fn is_deployed(&self) -> bool {
        self.phase == DeploymentPhase::Deployed && self.pending_generation.is_none()
    }

    /// Inventory predicate; callers must repeat admission under their object lease.
    #[must_use]
    pub fn due(&self, current: &str, now: OffsetDateTime) -> bool {
        if self.pending_generation.as_deref() == Some(current) {
            return !self.phase.reload_uncertain() && self.backoff.ready(now);
        }
        self.generation.as_deref() == Some(current)
            && self.phase.automatically_retryable()
            && self.backoff.ready(now)
    }

    /// Admission after the adapter has compared the complete configuration snapshot.
    #[must_use]
    pub fn admits(
        &self,
        current: &str,
        intent: DeploymentIntent<'_>,
        snapshot: SnapshotMatch,
        now: OffsetDateTime,
    ) -> bool {
        match intent {
            DeploymentIntent::Explicit => true,
            DeploymentIntent::AfterIssuance { generation } => {
                generation == current
                    && !self.phase.reload_uncertain()
                    && (self.generation.as_deref() != Some(current)
                        || (self.phase != DeploymentPhase::Deployed && self.backoff.ready(now)))
            }
            DeploymentIntent::Retry { generation } => {
                generation == current && snapshot == SnapshotMatch::Same && self.due(current, now)
            }
        }
    }
}
