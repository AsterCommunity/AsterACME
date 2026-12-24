//! Persisted issuance contracts. Protocol effects belong to the service, files to adapters.

use crate::{account::AccountRecord, crypto::JwsSigner, solver::ExecutionContext};
use std::{sync::Arc, time::Duration};

mod authorization;
pub mod certificate;
pub mod chain;

pub mod progress;
pub mod publication;
pub mod service;
pub mod workflow;

mod error;
mod generation;
mod record;
mod request;
mod retry;
mod status;
mod validation;

pub use chain::{
    ChainDecision, ChainFallback, ChainFallbackReason, ChainIdentity, ChainName, ChainSelection,
    ChainSelector,
};
pub use error::{
    InteractionPurpose, IssueError, LeaseKind, ListenerFailure, ListenerKind, ProfileError,
    PublicationError, ViolationKind,
};
pub use generation::{Generation, Selection};
pub use record::{DefinitionIdentity, GenerationIdentity, IssueLifecycle, IssueRecord};
pub use request::{CertificateName, IssueRequest};
pub use retry::{
    BlockedReason, NotResumable, PollWaitSource, RenewalPredecessor, RenewalRetryState,
    RequestFailure,
};
pub use status::{IssueStatus, TerminalReason, Uncertainty};
pub use validation::AuthorizationRecord;

/// One invocation's controls; deadlines are monotonic and never persisted as Instants.
pub struct IssueExecution {
    /// Maximum order-poll rounds in this invocation; excludes discovery and mutations.
    /// Must be 1..=1000. Hitting the limit fails the invocation with `PollLimit`
    /// while the order stays valid: resume the saved request to continue, and the
    /// round count restarts from zero.
    pub max_polls: u32,
    /// Cancellation and overall execution budget. Expiry ends the invocation, not
    /// the order: the record sits at its last durable checkpoint and can be resumed.
    pub context: ExecutionContext,

    /// Default polling delay when the CA omits Retry-After. Must be nonzero. A CA
    /// `Retry-After` overrides this delay — its deadline is persisted on the record
    /// and honored again after a resume — and `poll_interval` never shortens it.
    pub poll_interval: Duration,
}

/// A foreground invocation can finish or yield durable manual action without an error.
/// The owned snapshot is boxed to avoid inlining the full journal into each async result.
pub enum IssueOutcome {
    /// Caller must publish the method-specific requirements then resume.
    ///
    /// Resuming means re-running [`crate::issuance::workflow::Workflow::run`] with
    /// the same session in this process, or reopening the generation with
    /// [`crate::storage::issuance::IssueStore::open`] after a restart. This is a
    /// normal `Ok` outcome, not a failure: the saved order stays valid, and
    /// abandoning it to create a new one burns its authorizations and the CA's
    /// rate-limit budget.
    ActionRequired {
        /// Durable issuance record to resume once publications are in place.
        record: Box<IssueRecord>,
        /// Outstanding manual publication requirements, one per required record.
        records: Vec<crate::challenge::ChallengeMaterial>,
    },
    /// Persisted certificate and independent manual cleanup instructions.
    Completed {
        /// Durable issuance record holding the saved certificate.
        record: Box<IssueRecord>,
        /// Publication requirements the solver could not confirm cleaning. The
        /// library has already cleaned its own publication state through the
        /// solver; what remains is caller-side material to keep or remove.
        cleanup: Vec<crate::challenge::ChallengeMaterial>,
    },
}

/// An account binding used by a service invocation, verified against the saved generation.
pub struct IssueIdentity {
    /// Account's latest persisted registration metadata.
    pub account: AccountRecord,
    /// Signing boundary; may be backed by an HSM or remote service.
    pub signer: Arc<dyn JwsSigner>,
}

#[cfg(test)]
mod tests;
