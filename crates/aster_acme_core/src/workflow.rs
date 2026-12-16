//! Local workflow checkpoints, independent of server resource statuses.

use serde::{Deserialize, Serialize};

/// Last persisted issuance phase; failure does not discard this checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuancePhase {
    /// Create or reconcile an order.
    CreatingOrder,
    /// Complete outstanding authorizations.
    Authorizing,
    /// Wait until the CA accepts finalization.
    AwaitingOrderReady,
    /// Submit or reconcile the CSR.
    Finalizing,
    /// Wait for issuance.
    AwaitingCertificate,
    /// Download and inspect the issued chain.
    Downloading,
    /// Issued certificate has been persisted, independently of cleanup/deployment.
    Completed,
}

/// Whether a protocol mutation has a durable submission intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionState {
    /// No request was submitted; the orchestrator may persist intent and send it.
    NotSubmitted,
    /// Request may already have taken effect; observe without automatically replaying.
    Submitted,
}
