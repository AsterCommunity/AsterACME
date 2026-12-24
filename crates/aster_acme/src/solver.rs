//! Runtime contracts for independently implemented challenge solvers.

use std::future::Future;
use std::time::Instant;

use async_trait::async_trait;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::challenge::ChallengeKind;

/// One authorization publication with its stable retry identity and saved receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengePublication {
    /// Canonical certificate identifier, including any DNS wildcard prefix.
    pub identifier: crate::identifier::Identifier,
    /// Stable ID persisted before invoking any external provider.
    pub publication_id: aster_acme_dns::PublicationId,
    /// Exact ACME-derived public validation material.
    pub requirement: crate::challenge::ChallengeMaterial,
    /// Provider receipt saved from an earlier successful present operation.
    pub receipt: Option<aster_acme_dns::PublicationReceipt>,
    /// DNS route saved before the first provider side effect.
    pub plan: Option<aster_acme_dns::DnsRecord>,
}

/// DNS route update returned by read-only preparation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationPlanUpdate {
    /// Publication identity supplied by the caller.
    pub publication_id: aster_acme_dns::PublicationId,
    /// Exact route and record persisted before provider invocation.
    pub plan: aster_acme_dns::DnsRecord,
}

/// Receipt update produced by a successful provider present operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationReceiptUpdate {
    /// Publication ID from the invocation.
    pub publication_id: aster_acme_dns::PublicationId,
    /// Exact provider record identity and ownership.
    pub receipt: aster_acme_dns::PublicationReceipt,
}

/// What one restore or readiness call did, with the receipts and provider
/// deadline it observed. Receipts and `retry_at` are saved before the caller
/// looks at `outcome`, so successful records survive a failure elsewhere in
/// the same call. Only a [`DnsPublication`] solver returns receipts; receipts
/// from any other solver are refused as a contract violation.
#[derive(Debug)]
pub struct PublicationReport<T> {
    /// Call-specific result.
    pub outcome: T,
    /// Receipts that must be saved before the caller continues.
    ///
    /// Each update must name a publication ID saved for this request, without
    /// duplicates; the record ID inside a receipt must be non-empty, at most 1024
    /// bytes and free of control characters. Updates are applied atomically — one
    /// invalid entry rejects the whole batch.
    pub receipts: Vec<PublicationReceiptUpdate>,
    /// Earliest permitted retry after a provider rate limit.
    ///
    /// Saved by merging with any stored deadline (the later wins) and enforced
    /// before later solver calls — the next round's preparation, restore, and
    /// cleanup — surviving process restarts. Within the invocation that reported
    /// it, `wait_ready` still runs after a `Ready` outcome. Returning a deadline
    /// farther out than the provider actually imposes wedges publication until then.
    pub retry_at: Option<time::OffsetDateTime>,
}

impl<T> PublicationReport<T> {
    /// A report with no receipts and no provider deadline.
    #[must_use]
    pub const fn new(outcome: T) -> Self {
        Self {
            outcome,
            receipts: Vec::new(),
            retry_at: None,
        }
    }
}

/// Whether published material may be acknowledged to the CA.
#[derive(Debug)]
pub enum ReadyOutcome {
    /// Every record is in place.
    Ready,
    /// The operator must act first; the caller keeps action-required state and
    /// does not acknowledge.
    ActionRequired,
    /// Publication failed after any successful receipts were reported.
    Failed(crate::issuance::IssueError),
}

/// Cleanup progress: identities safe to clear from the journal, even when
/// another record failed. Cleanup never creates records, so it has no receipts.
#[derive(Debug, Default)]
pub struct CleanupOutcome {
    /// Publication IDs whose cleanup is complete, including preexisting values retained.
    ///
    /// Must be a duplicate-free subset of the requested publication IDs; anything
    /// else is refused as `SolverContract`. IDs omitted here remain pending for the
    /// next cleanup attempt.
    pub completed: Vec<aster_acme_dns::PublicationId>,
    /// Sanitized failure while other cleanup work may have completed.
    pub failure: Option<crate::issuance::IssueError>,
    /// Earliest permitted retry after a provider rate limit; merged and enforced
    /// exactly like [`PublicationReport::retry_at`], including across restarts.
    pub retry_at: Option<time::OffsetDateTime>,
}

/// Time budget of one invocation, on the monotonic clock (never persisted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deadline {
    /// The invocation stops at this instant.
    At(Instant),
    /// No time budget: only cancellation stops the invocation. Manual
    /// deployment uses this because a person, not a timer, ends the wait.
    Unbounded,
}

impl Deadline {
    /// Whether the budget has run out at `now`.
    #[must_use]
    pub fn expired(self, now: Instant) -> bool {
        matches!(self, Self::At(deadline) if now >= deadline)
    }

    /// The earlier of this deadline and `limit`, for APIs that need a finite instant.
    #[must_use]
    pub fn at_most(self, limit: Instant) -> Instant {
        match self {
            Self::At(deadline) => deadline.min(limit),
            Self::Unbounded => limit,
        }
    }

    /// Completes when the budget runs out; never completes when unbounded.
    pub async fn reached(self) {
        match self {
            Self::At(deadline) => tokio::time::sleep_until(deadline.into()).await,
            Self::Unbounded => std::future::pending().await,
        }
    }
}

/// Execution scope with its cancellation and time budget, provided separately
/// for preparation, readiness, and cleanup.
#[derive(Debug, Clone)]
pub struct ExecutionContext {
    /// Cooperative cancellation signal; solvers must observe it during I/O and waits.
    pub cancellation: CancellationToken,
    /// Time budget for this invocation.
    pub deadline: Deadline,
}

impl ExecutionContext {
    /// Check cancellation and deadline before executing a side effect.
    ///
    /// # Errors
    /// Returns cancellation or deadline expiry; solvers must also enforce these during I/O.
    pub fn check(&self) -> Result<(), SolverError> {
        if self.cancellation.is_cancelled() {
            return Err(SolverError::Cancelled);
        }
        if self.deadline.expired(Instant::now()) {
            return Err(SolverError::DeadlineExceeded);
        }
        Ok(())
    }

    /// Run `future` until it completes, the invocation is cancelled or the deadline passes.
    /// Cancellation wins a tie so a cancelled invocation never reports completed work.
    ///
    /// # Errors
    /// Returns cancellation or deadline expiry, checked before polling `future`.
    pub async fn run<T>(&self, future: impl Future<Output = T>) -> Result<T, SolverError> {
        self.check()?;
        tokio::select! {
            biased;
            () = self.cancellation.cancelled() => Err(SolverError::Cancelled),
            // A completed future beats an expiring deadline, as `timeout_at` did.
            value = future => Ok(value),
            () = self.deadline.reached() => Err(SolverError::DeadlineExceeded),
        }
    }
}

impl From<SolverError> for crate::issuance::IssueError {
    fn from(error: SolverError) -> Self {
        match error {
            SolverError::Cancelled => Self::Cancelled,
            SolverError::DeadlineExceeded => Self::TimedOut,
        }
    }
}

/// Solver failure; whether to retry is decided using the operation's side effects.
#[derive(Debug, Error)]
pub enum SolverError {
    /// Cooperative cancellation, without implying that cleanup has completed.
    #[error("solver invocation cancelled")]
    Cancelled,
    /// The invocation's execution budget expired.
    #[error("solver invocation deadline exceeded")]
    DeadlineExceeded,
}

/// Application publication boundary. ACME persists requirements before calling it,
/// then owns CA acknowledgement/polling. Implementations must reconcile publication
/// with the same saved operation identity; they never send an ACME request themselves.
///
/// # Call sequence
///
/// [`Self::kind`] is checked against the saved request before any network contact;
/// a mismatch aborts offline as `SolverContract`. Each authorization round then runs:
///
/// 1. [`DnsPublication::prepare`] (DNS solvers only) plans routes read-only; returned
///    plans are persisted before any provider side effect.
/// 2. [`Self::ready`] publishes material. Returned receipts and `retry_at` are
///    persisted before the report outcome is inspected, so successful records survive
///    a failure elsewhere in the same call.
/// 3. A `ReadyOutcome::Ready` from a [`DnsPublication`] solver is accepted only
///    when, after persisting the report's receipts and merging them with receipts
///    already persisted for this round, every outstanding publication carries one;
///    otherwise the invocation fails as `SolverContract` and the CA is never
///    acknowledged.
/// 4. [`Self::wait_ready`] runs the read-only readiness policy, only after receipts
///    are durable.
/// 5. The caller acknowledges the challenge only after `wait_ready` succeeds.
///
/// A resumed pending order first re-runs preparation and [`Self::restore`] to
/// restart invocation-local services; already-acknowledged challenges are not
/// acknowledged again, while challenges still pending confirmation continue
/// through the sequence above. [`Self::cleanup`] runs after a terminal CA outcome
/// (order valid or invalid) or a failed authorization; while cleaning up, the
/// framework may call [`Self::ready`] again to recover a saved plan whose receipt
/// never arrived, so `ready` must be idempotent and tolerate a cleanup-context
/// invocation.
#[async_trait]
pub trait ChallengeSolver: Send + Sync {
    /// Protocol method implemented by this adapter; checked before network mutations.
    fn kind(&self) -> ChallengeKind;

    /// The DNS provider side of this solver, when it publishes through one.
    fn dns_publication(&self) -> Option<&dyn DnsPublication> {
        None
    }

    /// Restore invocation-local services when a pending order is resumed.
    ///
    /// Runs after preparation re-applied the saved plans, and only for authorizations
    /// that are still pending with incomplete publication state; completed rounds are
    /// never re-served and acknowledged challenges are not acknowledged again.
    /// `outcome` carries a failure that happened after receipts were observed; the
    /// receipts are saved regardless.
    ///
    /// # Errors
    /// Returns the restored service's failure; receipts from a non-DNS solver are
    /// refused as `SolverContract`.
    async fn restore(
        &self,
        _publications: &[ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<
        PublicationReport<Result<(), crate::issuance::IssueError>>,
        crate::issuance::IssueError,
    > {
        Ok(PublicationReport::new(Ok(())))
    }

    /// Stop invocation-local services and finish owned child-process shutdown.
    async fn shutdown(&self) {}

    /// Publish material. Receipts are saved even if another publication fails.
    ///
    /// May be invoked again from a later cleanup to recover a saved plan whose
    /// receipt never arrived, so implementations must be idempotent about already
    /// published records. A `ReadyOutcome::Ready` from a [`DnsPublication`] solver
    /// is only believed when, after merging [`PublicationReport::receipts`] with
    /// receipts already persisted for this round, every outstanding publication
    /// carries one; a `Ready` that leaves a receipt missing fails the invocation as
    /// `SolverContract` before the CA sees anything.
    ///
    /// # Errors
    /// Returned through [`ReadyOutcome::Failed`] for publication failures;
    /// a non-DNS solver returning receipts is refused as `SolverContract`.
    async fn ready(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, crate::issuance::IssueError>;

    /// Read-only readiness policy, run after successful receipts are persisted and
    /// before the CA is acknowledged. Propagation waits belong here, not in `ready`.
    async fn wait_ready(
        &self,
        _publications: &[ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<(), crate::issuance::IssueError> {
        Ok(())
    }

    /// Remove only owned publication after a terminal CA outcome.
    ///
    /// [`CleanupOutcome::completed`] must name only requested publication IDs,
    /// without duplicates; unknown or repeated identities fail the invocation as
    /// `SolverContract`. Identities left out stay pending and are retried by the
    /// next cleanup.
    ///
    /// # Errors
    /// Returned through [`CleanupOutcome::failure`] for sanitized provider failures;
    /// completed identities are retained even when another record failed.
    async fn cleanup(
        &self,
        _publications: &[ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<CleanupOutcome, crate::issuance::IssueError> {
        Ok(CleanupOutcome::default())
    }
}

/// Publication through a DNS provider: the exact route is planned and saved
/// before any provider mutation, and every record needs a durable provider
/// receipt before the CA is acknowledged.
#[async_trait]
pub trait DnsPublication: Send + Sync {
    /// Plan publication without mutating DNS. Returned routes are persisted before ready.
    ///
    /// The returned plan must not change the saved publication identity: each update
    /// keeps the supplied `publication_id`, the exact ACME-derived TXT value and
    /// canonical challenge name, and a non-empty `cname_chain` starts at the challenge
    /// name and ends at the record name. Duplicate or unknown publication IDs are
    /// rejected as `InvalidInput` before anything is validated against the saved
    /// routes; a plan that changes an already-saved route is refused as
    /// `SolverContract`. In both cases nothing is persisted.
    ///
    /// # Errors
    /// Returns planning failures; plans are only persisted when every update is valid.
    async fn prepare(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<Vec<PublicationPlanUpdate>, crate::issuance::IssueError>;
}
#[cfg(test)]
mod tests;
