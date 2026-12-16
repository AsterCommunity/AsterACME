//! Object-safe certificate persistence sessions and typed inventory queries.
use crate::storage::query::IssueQuery;
use crate::{
    account::AccountRecord,
    issuance::{CertificateName, IssueError, IssueRecord, IssueRequest, RenewalRetryState},
};
use async_trait::async_trait;

mod error;
pub use error::{
    CertStoreError, DeploymentStage, StaleState, StoreEntry, StoreFile, StoreLimit,
};

/// Locked recoverable generation. Blocking persistence must retain its lease on cancellation.
#[async_trait]
pub trait IssueSession: Send + Sync {
    /// Latest durable snapshot under the generation/certificate lease, including prior calls.
    ///
    /// # Errors
    /// Reports journal, identity and pending persistence failures.
    async fn record(&self) -> Result<IssueRecord, IssueError>;
    /// Persist the next checkpoint before performing an external mutation.
    ///
    /// # Errors
    /// Reports identity, journal and durability failures.
    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError>;
    /// Load the fixed DER CSR; never generate a replacement on read failure.
    ///
    /// # Errors
    /// Missing, unsafe or corrupt CSR is an error.
    async fn csr(&self) -> Result<Vec<u8>, IssueError>;
    /// Load the fixed PKCS#8 certificate key, used to validate candidate
    /// certificate chains ([RFC 8555 §7.4.2](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2))
    /// before selection. Never generate a replacement on read failure.
    ///
    /// # Errors
    /// Missing, unsafe or corrupt key material is an error.
    async fn certificate_key(&self) -> Result<Vec<u8>, IssueError>;
    /// Persist a validated chain then atomically select this generation. Reopening a
    /// catalog-selected generation with an unfinished final journal write must validate
    /// and finish that same publication without replacing its artifacts. Populate the
    /// returned record's `renewal` with `RenewalPlan::from_certificate` before promotion
    /// so every adapter durably establishes a fallback independently of ARI availability.
    ///
    /// # Errors
    /// Failure must retain the previous `in_use` generation and recoverable checkpoint.
    async fn complete(&self, record: &IssueRecord, chain: &[u8])
    -> Result<IssueRecord, IssueError>;
    /// Persist a failed renewal's retry deadline on its still-selected predecessor.
    /// The generation lease must remain held while this operation updates the predecessor.
    /// `ca_retry_at` is an absolute lower bound supplied by an explicit CA response.
    /// A `blocked_reason` records an outcome that must not start a new order automatically.
    ///
    /// # Errors
    /// Rejects non-renewal sessions, stale predecessors and journal write failures.
    async fn record_renewal_failure(
        &self,
        failure: crate::renewal::admission::RenewalFailure,
    ) -> Result<RenewalRetryState, IssueError>;
}

/// Object-safe generation storage contract for files, databases and embedded services.
#[async_trait]
pub trait IssueStore: Send + Sync {
    /// Create a new managed certificate and its first fixed key/CSR generation.
    /// Existing managed names are rejected atomically; this never appends a version.
    ///
    /// # Errors
    /// Rejects unsafe names, storage errors and incomplete local initialization.
    async fn create(
        &self,
        request: &IssueRequest,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError>;
    /// Prepare another generation using the existing certificate's immutable definition.
    /// This is storage groundwork for renewal, not a CA request or a scheduler.
    ///
    /// # Errors
    /// Rejects missing definitions, changed account bindings and persistence failures.
    async fn renew(
        &self,
        name: &CertificateName,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError>;
    /// Open one exact generation and acquire an exclusive execution lease.
    ///
    /// # Errors
    /// Rejects missing, mismatched, unsafe or contended generations.
    async fn open(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError>;
    /// Open a locked metadata observation session without loading signing/key material.
    /// Execution sessions still use `open` and validate their fixed key/CSR artifacts.
    /// # Errors
    /// Rejects missing identity, inconsistent catalogs and unavailable leases.
    /// Implementations must bound lease acquisition without abandoning started IO.
    async fn open_observation(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError>;

    /// Query local snapshots only; never load private keys or contact a CA.
    /// Implementations should apply the filters before materializing unrelated records.
    ///
    /// # Errors
    /// Rejects invalid filters and unsafe, oversized or corrupt matching journals.
    async fn query(&self, query: IssueQuery) -> Result<Vec<IssueRecord>, IssueError>;
}
