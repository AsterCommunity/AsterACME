//! One precedence order for the durable lifecycle, CA observations and expiry.
use crate::issuance::{
    BlockedReason, IssueError, IssueLifecycle, IssueRecord, NotResumable, RequestFailure,
};
use crate::transport::ResponseClass;
use aster_acme_core::{protocol::OrderStatus, workflow::SubmissionState};
use time::OffsetDateTime;

/// A local view, never a second persisted copy of CA resource state.
#[derive(Debug, Clone, Copy)]
pub enum IssueStatus<'a> {
    /// Work remains; admission still checks identity and material.
    Active,
    /// The catalog selected this generation.
    Completed,
    /// A new order may already exist.
    Uncertain(Uncertainty<'a>),
    /// Recovery of this request is no longer possible.
    Terminal(TerminalReason<'a>),
}
impl IssueStatus<'_> {
    /// Missing Location remains selectable so recovery can explain the uncertainty.
    pub(crate) const fn candidate(self) -> bool {
        matches!(
            self,
            Self::Active | Self::Uncertain(Uncertainty::LocationMissing)
        )
    }
}
/// The kind of uncertain order creation.
#[derive(Debug, Clone, Copy)]
pub enum Uncertainty<'a> {
    /// Saved intent but no usable answer.
    LocationMissing,
    /// A saved answer without definitive acceptance or refusal.
    OutcomeUnknown(&'a RequestFailure),
}
impl Uncertainty<'_> {
    /// Barrier recorded on the selected predecessor.
    #[must_use]
    pub const fn blocked_reason(self) -> BlockedReason {
        match self {
            Self::LocationMissing => BlockedReason::NewOrderLocationMissing,
            Self::OutcomeUnknown(_) => BlockedReason::NewOrderOutcomeUnknown,
        }
    }
}
/// Evidence preventing further progress on the same request.
#[derive(Debug, Clone, Copy)]
pub enum TerminalReason<'a> {
    /// Fixed CSR refused.
    CsrRejected(&'a RequestFailure),
    /// Explicit new order refusal.
    CreationRefused(&'a RequestFailure),
    /// CA asked for a later attempt.
    CreationDeferred(&'a RequestFailure),
    /// Order resource is invalid.
    OrderInvalid,
    /// A challenge or authorization failed.
    AuthorizationFailed,
    /// Local observation of expiry before issuance.
    Expired,
}

impl IssueRecord {
    /// Classify the saved evidence at a single instant. Resource validity is
    /// independent of which local checkpoint was last persisted.
    #[must_use]
    pub fn status(&self, now: OffsetDateTime) -> IssueStatus<'_> {
        self.classify(Some(now))
    }

    fn classify(&self, now: Option<OffsetDateTime>) -> IssueStatus<'_> {
        use IssueStatus::{Terminal, Uncertain};
        use TerminalReason as Reason;
        match &self.lifecycle {
            IssueLifecycle::CsrRejected { failure, .. } => Terminal(Reason::CsrRejected(failure)),
            IssueLifecycle::CreationFailed { failure } => match failure.outcome() {
                ResponseClass::Rejected => Terminal(Reason::CreationRefused(failure)),
                ResponseClass::Deferred => Terminal(Reason::CreationDeferred(failure)),
                ResponseClass::Accepted | ResponseClass::Unknown => {
                    Uncertain(Uncertainty::OutcomeUnknown(failure))
                }
            },
            _ if self
                .order
                .as_ref()
                .is_some_and(|order| order.status == OrderStatus::Invalid) =>
            {
                Terminal(Reason::OrderInvalid)
            }
            IssueLifecycle::OrderIntentSaved => Uncertain(Uncertainty::LocationMissing),
            _ if self.authorization_failure().is_some() => Terminal(Reason::AuthorizationFailed),
            _ if now.is_some_and(|at| self.expired(at)) => Terminal(Reason::Expired),
            IssueLifecycle::Completed { .. } => IssueStatus::Completed,
            _ => IssueStatus::Active,
        }
    }

    /// Check saved evidence before discovery or any network effects.
    /// # Errors
    /// Returns the original CA diagnostic or the specific local recovery barrier.
    pub fn check_recovery(&self, now: OffsetDateTime) -> Result<(), IssueError> {
        use TerminalReason as Reason;
        match self.status(now) {
            IssueStatus::Active | IssueStatus::Completed => Ok(()),
            IssueStatus::Uncertain(Uncertainty::LocationMissing) => {
                Err(IssueError::CreationUncertain)
            }
            IssueStatus::Uncertain(Uncertainty::OutcomeUnknown(f))
            | IssueStatus::Terminal(
                Reason::CsrRejected(f) | Reason::CreationRefused(f) | Reason::CreationDeferred(f),
            ) => Err(f.error()),
            IssueStatus::Terminal(Reason::OrderInvalid) => Err(IssueError::InvalidOrder {
                problem: self.failure_problem().cloned().map(Box::new),
            }),
            IssueStatus::Terminal(Reason::AuthorizationFailed) => Err(self
                .authorization_failure()
                .unwrap_or(IssueError::Transition(
                    aster_acme_core::issuance::IssuanceRefusal::Unexpected,
                ))),
            IssueStatus::Terminal(Reason::Expired) => Err(IssueError::Expired),
        }
    }
    /// Expiry is deliberately left for execution to report.
    #[must_use]
    pub fn resume_candidate(&self) -> bool {
        self.classify(None).candidate()
    }

    /// Why a renewal cannot resume this unfinished request.
    #[must_use]
    pub fn not_resumable(&self, now: OffsetDateTime) -> Option<NotResumable> {
        use TerminalReason as Reason;
        if !self.unfinished() {
            return None;
        }
        Some(match self.status(now) {
            IssueStatus::Active
            | IssueStatus::Completed
            | IssueStatus::Uncertain(Uncertainty::LocationMissing) => return None,
            IssueStatus::Uncertain(Uncertainty::OutcomeUnknown(_)) => NotResumable::OrderUncertain,
            IssueStatus::Terminal(reason) => match reason {
                Reason::CsrRejected(_) => NotResumable::CsrRefused,
                Reason::CreationRefused(_) => NotResumable::OrderRefused,
                Reason::CreationDeferred(_) => NotResumable::OrderDeferred,
                Reason::AuthorizationFailed => NotResumable::ValidationFailed,
                Reason::OrderInvalid => NotResumable::OrderInvalid,
                Reason::Expired => NotResumable::OrderExpired,
            },
        })
    }
    /// Deletion needs affirmative proof of failure, not merely exclusion from resume.
    #[must_use]
    pub fn failed_unresumable(&self, now: OffsetDateTime) -> bool {
        self.certificate_not_after().is_none()
            && !self
                .order
                .as_ref()
                .is_some_and(|order| order.status == OrderStatus::Valid)
            && match self.not_resumable(now) {
                Some(NotResumable::OrderExpired) => {
                    self.lifecycle.finalize() == SubmissionState::NotSubmitted
                }
                Some(
                    NotResumable::OrderRefused
                    | NotResumable::CsrRefused
                    | NotResumable::OrderInvalid
                    | NotResumable::ValidationFailed,
                ) => true,
                None | Some(NotResumable::OrderDeferred | NotResumable::OrderUncertain) => false,
            }
    }
    /// Expiry alone does not authorize cleanup after a possible finalization.
    #[must_use]
    pub fn publication_cleanup_eligible(&self, now: OffsetDateTime) -> bool {
        use TerminalReason as Reason;
        match self.status(now) {
            IssueStatus::Completed
            | IssueStatus::Terminal(
                Reason::CsrRejected(_) | Reason::OrderInvalid | Reason::AuthorizationFailed,
            ) => true,
            IssueStatus::Terminal(Reason::Expired) => {
                self.lifecycle.finalize() == SubmissionState::NotSubmitted
                    && self.order.as_ref().is_some_and(|order| {
                        matches!(order.status, OrderStatus::Pending | OrderStatus::Ready)
                    })
            }
            _ => false,
        }
    }
}
