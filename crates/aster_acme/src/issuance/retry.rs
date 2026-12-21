//! Issuance retry contracts.
use crate::challenge::ChallengeMaterial;
use crate::issuance::IssueError;
use aster_acme_core::renewal::RetryEvidence;
use serde::{Deserialize, Serialize};

/// Immutable predecessor linking a renewal generation to its original `in_use` certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalPredecessor {
    /// Exact previous local generation, not a DNS name or CA order identifier.
    pub operation_id: String,
    /// [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) identifier, absent when the certificate cannot provide one.
    pub certificate_id: Option<String>,
    /// Confirmed persistent records captured under the predecessor lease.
    /// They retain historical-key binding across account rollover without
    /// assuming that a freshly derived record has already been published.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retained_validation: Vec<ChallengeMaterial>,
}

aster_forge_macros::str_enum! {
    /// Source of the saved deadline, not an unparsed HTTP header.
    pub enum PollWaitSource {
        /// The CA's deadline won over the configured interval.
        RetryAfter => "retry_after",
        /// The configured polling interval applied.
        LocalInterval => "local_interval",
    }
}

aster_forge_macros::str_enum! {
    /// A durable barrier to automatic renewal, independent of its human wording.
    pub enum BlockedReason {
        /// No usable Location was saved.
        NewOrderLocationMissing => "new_order_location_missing",
        /// A response did not establish the order's outcome.
        NewOrderOutcomeUnknown => "new_order_outcome_unknown",
        /// No representable retry deadline.
        RetryDeadlineOverflow => "retry_deadline_overflow",
    }
}
impl BlockedReason {
    /// Human diagnostic; never used for classification.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::NewOrderLocationMissing => {
                "newOrder may have been accepted but no Location was saved"
            }
            Self::NewOrderOutcomeUnknown => {
                "newOrder response does not establish whether the CA accepted the order"
            }
            Self::RetryDeadlineOverflow => "retry deadline overflow",
        }
    }
}

/// Why a saved request is not resumed. This alone does not prove that the CA
/// issued nothing; see [`IssueRecord::failed_unresumable`](crate::issuance::IssueRecord::failed_unresumable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotResumable {
    /// The CA refused to create the order.
    #[error("the CA refused the order")]
    OrderRefused,
    /// The CA asked for a later attempt instead of creating the order.
    #[error("the CA deferred the order")]
    OrderDeferred,
    /// The answer does not show whether the CA created the order.
    #[error("the order result is unknown")]
    OrderUncertain,
    /// The CA refused the fixed key or CSR at finalization.
    #[error("the CA refused the certificate request")]
    CsrRefused,
    /// An authorization or challenge failed.
    #[error("validation failed")]
    ValidationFailed,
    /// The CA reports the order as invalid.
    #[error("order invalid")]
    OrderInvalid,
    /// The order expired before its certificate was saved.
    #[error("order expired")]
    OrderExpired,
}

/// Durable HTTP error evidence, independent of any ACME resource status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestFailure {
    /// Actual HTTP status, independent of the optional problem body.
    pub status: u16,
    /// Structured [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) problem, including unknown extensions and subproblems.
    pub problem: Option<aster_acme_protocol::problem::Problem>,
    /// Absolute retry deadline computed when the response was received.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub retry_at: Option<time::OffsetDateTime>,
}

impl RequestFailure {
    /// Retain complete HTTP failures only; dropped/malformed responses remain uncertain.
    pub(crate) fn from_error(error: &IssueError) -> Option<Self> {
        use crate::transport::{RetryAfter, TransportError};
        let (status, problem, retry) = match error {
            IssueError::Transport(TransportError::Problem {
                status,
                problem,
                retry_after,
            }) => (*status, Some(*problem.clone()), retry_after),
            IssueError::Transport(TransportError::HttpStatus {
                status,
                retry_after,
            }) => (*status, None, retry_after),
            _ => return None,
        };
        let retry_at = retry.as_ref().and_then(|retry| match retry {
            RetryAfter::Delay(delay) => time::Duration::try_from(*delay)
                .ok()
                .and_then(|delay| time::OffsetDateTime::now_utc().checked_add(delay)),
            RetryAfter::At(at) => Some(time::OffsetDateTime::from(*at)),
        });
        Some(Self {
            status,
            problem,
            retry_at,
        })
    }

    /// Classify the saved response with the same table as a live submission.
    pub(crate) fn outcome(&self) -> crate::transport::ResponseClass {
        crate::transport::ResponseClass::of(self.status, self.problem.as_ref())
    }

    /// Recreate the original response diagnostic without inventing an HTTP status.
    #[must_use]
    pub fn error(&self) -> IssueError {
        let retry_after = self
            .retry_at
            .map(|at| crate::transport::RetryAfter::At(at.into()));
        match &self.problem {
            Some(problem) => crate::transport::TransportError::Problem {
                status: self.status,
                problem: Box::new(problem.clone()),
                retry_after,
            }
            .into(),
            None => crate::transport::TransportError::HttpStatus {
                status: self.status,
                retry_after,
            }
            .into(),
        }
    }
}

/// Automatic renewal retry state attached to the still-selected predecessor.
/// Historical issue records remain the source of the failed attempt details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalRetryState {
    /// Consecutive failed attempts for this selected certificate generation.
    pub failures: u32,
    /// Earliest automatic retry; absent when the remote outcome needs inspection.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub retry_at: Option<time::OffsetDateTime>,
    /// CA-provided minimum deadline; an immediate renewal request cannot bypass it.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub ca_retry_at: Option<time::OffsetDateTime>,
    /// A mutation outcome that cannot safely be replayed automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<BlockedReason>,
}

impl RenewalRetryState {
    /// Classify persisted barriers without reducing the timestamp precision.
    #[must_use]
    pub fn admission(
        &self,
        now: time::OffsetDateTime,
        timing: aster_acme_core::renewal::RenewalTiming,
    ) -> aster_acme_core::renewal::RetryAdmission {
        aster_acme_core::renewal::retry_admission(
            if self.blocked_reason.is_some() {
                RetryEvidence::Uncertain
            } else {
                RetryEvidence::Clear
            },
            self.retry_at,
            self.ca_retry_at,
            now,
            timing,
        )
    }

    /// Advance one failed invocation without erasing earlier CA deadlines or
    /// uncertainty. All callers persist this while owning the certificate lease.
    #[must_use]
    pub fn after_failure(
        previous: Option<&Self>,
        now: time::OffsetDateTime,
        ca_retry_at: Option<time::OffsetDateTime>,
        blocked_reason: Option<BlockedReason>,
    ) -> Self {
        let base = aster_acme_core::retry::Backoff {
            failures: previous.map_or(0, |state| state.failures),
            retry_at: None,
        };
        let (failures, retry_at) = match base.after_failure(now) {
            Ok(next) => (next.failures, next.retry_at),
            Err(_) => (base.failures.saturating_add(1), None),
        };
        let blocked_reason = previous
            .and_then(|state| state.blocked_reason)
            .or(blocked_reason)
            .or_else(|| {
                retry_at
                    .is_none()
                    .then_some(BlockedReason::RetryDeadlineOverflow)
            });
        Self {
            failures,
            retry_at: blocked_reason.is_none().then_some(retry_at).flatten(),
            ca_retry_at: previous
                .and_then(|state| state.ca_retry_at)
                .into_iter()
                .chain(ca_retry_at)
                .max(),
            blocked_reason,
        }
    }
}
