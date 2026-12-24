//! Deployment checkpoint state machine and retry admission policy shared by hosts and storage adapters.
//!
//! The full transition table lives on [`next`]
//! (`transitions.md`, rendered there); this section states how a caller
//! drives the machine and where replaying is dangerous.
//!
//! # Event order
//!
//! 1. [`DeploymentEvent::Queued`] registers an issued generation as pending and
//!    persists the intent.
//! 2. [`DeploymentEvent::PublishStarted`] records publication intent before any file
//!    side effect. A run cancelled before that effect starts reports
//!    [`DeploymentEvent::NotStarted`], which restores the phase the round started
//!    from; skipping it leaves a stale `Publishing` checkpoint behind.
//! 3. The caller publishes files, then reports
//!    [`DeploymentEvent::PublishFailed`] or [`DeploymentEvent::Published`]. A reload
//!    plan of `Absent` finishes the round as `Deployed`; `Configured` enters the
//!    reload loop, and cancellation or deadline on the way defers it with
//!    [`DeploymentEvent::ReloadDeferred`], recording the retry time in the same
//!    write.
//! 4. Each reload attempt reports [`DeploymentEvent::ReloadStarted`] with a
//!    one-based attempt number — 1 for a new round or after a reload barrier,
//!    consecutive after a known failure — and ends with
//!    [`DeploymentEvent::ReloadSucceeded`], [`DeploymentEvent::ReloadFailed`],
//!    `ReloadSpawnFailed`, or [`DeploymentEvent::ReloadUnobservable`]. Retry
//!    attempts exhausted from a known `ReloadFailed` close the round with
//!    [`DeploymentEvent::GaveUp`]; that event is refused in every other state.
//!
//! # Uncertainty rules
//!
//! - [`DeploymentEvent::ReloadUnobservable`] is not a known failure. It lands in
//!   the `ReloadUncertain` phase, where `Queued` and automatic admission are
//!   refused; the only way forward is an explicit reconciliation
//!   [`DeploymentEvent::PublishStarted`], which carries the round through a fresh,
//!   confirmed reload result while keeping the reload barrier in place. Reporting
//!   an unobservable reload as `ReloadFailed` to dodge that barrier would replay a
//!   reload that may already have taken effect.
//! - Every event's [`DeploymentEffect::Persist`] must be durable before the next
//!   side effect starts. Storage adapters do this inside their single `apply`
//!   entry; hand-rolled adapters must replicate the ordering.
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
