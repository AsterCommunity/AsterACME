//! Object-safe certificate persistence sessions and typed inventory queries.
use crate::storage::query::IssueQuery;
use crate::{
    account::AccountRecord,
    issuance::{
        CertificateName, Generation, IssueError, IssueRecord, IssueRequest, RenewalRetryState,
    },
    renewal::admission::RenewalRequest,
};
use async_trait::async_trait;

mod error;
pub use error::{
    CertStoreError, DeploymentStage, RemovalMarker, StaleState, StoreEntry, StoreFile, StoreLimit,
};

/// A locked generation opened only to read it and save metadata such as its
/// renewal plan. It cannot reach key material or complete issuance.
#[async_trait]
pub trait ObservationSession: Send + Sync {
    /// Latest durable journal under the generation/certificate lease, including
    /// prior calls, with the definition's selection. There is one read; callers
    /// that only need the journal take `.record`.
    ///
    /// # Errors
    /// Reports journal, catalog, identity and pending persistence failures.
    async fn generation(&self) -> Result<Generation, IssueError>;
    /// Persist the next checkpoint before performing an external mutation.
    ///
    /// # Errors
    /// Reports identity, journal and durability failures.
    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError>;
}

/// Locked recoverable generation. Blocking persistence must retain its lease on cancellation.
#[async_trait]
pub trait IssueSession: ObservationSession {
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
    /// Accept a `Promoting` checkpoint, persist the validated chain and select this
    /// generation. Call `IssueRecord::committed` only after selection and return
    /// the durable `Completed` checkpoint. Reopening a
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
///
/// # Selecting create, renew, or open
///
/// Callers decide from the saved records — queried with [`IssueQuery`] on
/// [`crate::storage::query::IssueView::Managed`] — instead of keeping their own
/// order state:
///
/// 1. No record for the name: [`Self::create`] starts the first issuance.
/// 2. A record that is [`IssueRecord::unfinished`] and
///    [`IssueRecord::resume_candidate`] is reopened with [`Self::open`]. A `Planned`
///    record — one that crashed before its order existed — starts its order on
///    reopen; an in-flight order keeps its authorizations and the CA's rate-limit
///    budget, so `create` is never a fallback for a resumable record.
/// 3. Unfinished but not a resume candidate: [`IssueRecord::check_recovery`]
///    surfaces the saved CA diagnostic. With a completed `in_use` generation,
///    [`Self::renew`] replaces the request; without one — a dead first issuance —
///    `renew` refuses and the caller reconciles explicitly instead, for example by
///    removing the dead request or resuming it after operator action.
/// 4. [`Self::create`] reporting [`IssueError::NameAlreadyExists`] means a record for
///    that name already exists: query it and decide by its state instead of falling
///    back blindly.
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
    /// Prepare or resume a renewal of the `in_use` generation under its
    /// certificate lease, applying [`crate::renewal::admission::evaluate`] to the
    /// live snapshot before creating keys or any remote side effect.
    ///
    /// [`RenewalPreparation::Ready`] hands the session to
    /// [`crate::issuance::workflow::Workflow::run`] exactly like a first issuance.
    /// When `run` fails, classify the error with
    /// [`crate::renewal::admission::RenewalFailure`] and persist the retry deadline
    /// through [`IssueSession::record_renewal_failure`] while this session's lease
    /// is still held — without that write the predecessor never records backoff and
    /// every maintenance cycle retries the CA. Cancellation, lease contention and
    /// key-algorithm conflicts must not count toward that backoff
    /// ([`IssueError::attempt_outcome`]); every other failure counts once.
    ///
    /// # Errors
    /// Rejects a stale `expected_in_use`, changed account bindings, the admission
    /// barriers and persistence failures. `NotDue` writes nothing. A CA-imposed
    /// retry deadline cannot be bypassed, including by an explicit immediate
    /// renewal request.
    async fn renew(
        &self,
        name: &CertificateName,
        request: &RenewalRequest,
        account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError>;
    /// Open one exact generation and acquire an exclusive execution lease.
    ///
    /// # Errors
    /// Rejects missing, mismatched, unsafe or contended generations.
    async fn open(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError>;
    /// Lock one exact generation for observation without loading key material.
    ///
    /// # Errors
    /// Rejects missing identity, inconsistent catalogs and unavailable leases.
    /// Implementations must bound lease acquisition without abandoning started IO.
    async fn observe(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn ObservationSession>, IssueError>;

    /// Names of the managed certificates in the catalog, sorted.
    /// Callers that must isolate one unreadable certificate read each name separately.
    ///
    /// # Errors
    /// Returns an error only when the catalog itself cannot be enumerated.
    async fn certificate_names(&self) -> Result<Vec<CertificateName>, IssueError>;
    /// Query local snapshots only; never load private keys or contact a CA.
    /// Implementations should apply the filters before materializing unrelated records.
    ///
    /// # Errors
    /// Rejects invalid filters and unsafe, oversized or corrupt matching journals.
    async fn query(&self, query: IssueQuery) -> Result<Vec<Generation>, IssueError>;
}

/// A renewal check can legitimately finish without a new generation.
pub enum RenewalPreparation {
    /// The `in_use` generation is not due; no request or key artifacts were created.
    /// A normal result, not an error: the returned record is the unchanged
    /// predecessor and the next check repeats the admission decision.
    NotDue(Box<IssueRecord>),
    /// A new or resumed generation; run it through
    /// [`crate::issuance::workflow::Workflow::run`] like a first issuance.
    Ready {
        /// The generation with its exclusive lease.
        session: Box<dyn IssueSession>,
        /// Key choices to show the operator, from the admitted snapshot.
        keys: crate::renewal::key_history::KeyHistory,
    },
}
