//! Deployment checkpoint state machine and retry admission policy shared by hosts and storage adapters.
aster_forge_macros::str_enum! {
    /// Durable deployment phase, independent from issuance and CA order state.
    pub enum DeploymentPhase {
        /// Configured but not published for a generation.
        Configured => "configured",
        /// File publication has begun and may need reconciliation.
        Publishing => "publishing",
        /// File publication failed before it completed.
        PublishFailed => "publish_failed",
        /// Files are published and reload has not started.
        PublicationComplete => "publication_complete",
        /// Reload was started; its external effect may be unknown after interruption.
        Reloading => "reloading",
        /// Reload returned a known failure.
        ReloadFailed => "reload_failed",
        /// Reload outcome could not be confirmed and must not be replayed automatically.
        ReloadUncertain => "reload_uncertain",
        /// Publication and configured reload completed.
        Deployed => "deployed",
    }
}

impl DeploymentPhase {
    /// A previous reload may have affected a service and requires explicit reconciliation.
    #[must_use]
    pub const fn reload_uncertain(self) -> bool {
        matches!(self, Self::Reloading | Self::ReloadUncertain)
    }

    /// Whether this saved phase represents a failure safe for automatic retry.
    #[must_use]
    pub const fn automatically_retryable(self) -> bool {
        matches!(
            self,
            Self::Publishing | Self::PublishFailed | Self::PublicationComplete | Self::ReloadFailed
        )
    }
}

/// Why a host requests deployment execution; the adapter compares its own snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentIntent<'a> {
    /// Operator explicitly requested publication/reload, including reconciliation.
    Explicit,
    /// Deploy this exact generation after a successful issuance.
    AfterIssuance {
        /// Generation identifier of the newly issued certificate.
        generation: &'a str,
    },
    /// Retry one observed binding snapshot after rechecking it under the object lease.
    Retry {
        /// Generation identifier the snapshot was captured under.
        generation: &'a str,
    },
}

/// Result of comparing a live binding with a previously observed snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotMatch {
    /// Configuration and checkpoint equal the observed snapshot.
    Same,
    /// At least one field changed since the snapshot was captured.
    Changed,
}

mod checkpoint;
mod machine;
pub use checkpoint::DeploymentCheckpoint;
pub use machine::{
    DeploymentEffect, DeploymentEvent, DeploymentMachine, DeploymentRefusal, ReloadPlan, next,
};

#[cfg(test)]
mod tests;
