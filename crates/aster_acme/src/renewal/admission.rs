//! Renewal eligibility and recovery from saved observations; no clocks, locks or files.
use crate::crypto::key_algorithm::KeyAlgorithm;
use crate::issuance::{Generation, IssueError, IssueRecord, RenewalRetryState};
use aster_acme_core::renewal::{
    PendingRenewal, RenewalDecision, RenewalTiming, RetryAdmission, renewal_decision,
};
use time::OffsetDateTime;

/// Failure evidence the execution host asks the storage session to checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalFailure {
    /// When the failed foreground attempt was classified.
    pub occurred_at: OffsetDateTime,
    /// CA-signalled retry deadline from the saved failure, if any.
    pub ca_retry_at: Option<OffsetDateTime>,
    /// Durable explanation of an uncertain blocked state, if any.
    pub blocked_reason: Option<String>,
}

impl IssueRecord {
    /// Classify a failed foreground attempt from its saved protocol evidence.
    /// Returns None for initial issuance or terminal/completed records.
    #[must_use]
    pub fn renewal_failure(&self, occurred_at: OffsetDateTime) -> Option<RenewalFailure> {
        if self.renewal_of.is_none() || !self.unfinished() {
            return None;
        }
        let blocked_reason = if self.new_order_intent_saved
            && self.order_url.is_none()
            && self.creation_failure.is_none()
        {
            Some("newOrder may have been accepted but no Location was saved".into())
        } else if self.creation_failure.as_ref().is_some_and(uncertain) {
            Some("newOrder response does not establish whether the CA accepted the order".into())
        } else {
            None
        };
        let ca_retry_at = [
            self.creation_failure
                .as_ref()
                .and_then(|failure| failure.retry_at),
            self.finalize_rejection
                .as_ref()
                .and_then(|failure| failure.retry_at),
        ]
        .into_iter()
        .flatten()
        .max()
        .or_else(|| {
            (self.poll_wait_source == Some(crate::issuance::PollWaitSource::RetryAfter))
                .then_some(self.next_poll_at)
                .flatten()
        });
        Some(RenewalFailure {
            occurred_at,
            ca_retry_at,
            blocked_reason,
        })
    }
}

/// Whether a saved newOrder failure leaves the CA-side result unknown; rejected
/// and deferred responses only impose their Retry-After deadline.
fn uncertain(failure: &crate::issuance::RequestFailure) -> bool {
    use crate::transport::ResponseClass;
    match failure.outcome() {
        ResponseClass::Rejected | ResponseClass::Deferred => false,
        ResponseClass::Accepted | ResponseClass::Unknown => true,
    }
}

/// A renewal admission failure, independent of storage and publication adapters.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionError {
    /// Only the definition's completed `in_use` generation can be renewed.
    #[error("only the in_use certificate can be renewed")]
    NotInUse,
    /// An earlier attempt may have changed the CA and needs explicit reconciliation.
    #[error("automatic renewal is blocked by an uncertain prior result: {0}")]
    Uncertain(String),
    /// Operator intent, including an immediate renewal request, cannot
    /// override a CA-imposed minimum deadline.
    #[error("CA Retry-After has not elapsed; an immediate renewal cannot bypass it")]
    CaBackoff,
    /// The selected certificate does not carry an issuance-owned renewal plan.
    #[error("in_use certificate has no renewal plan")]
    MissingPlan,
    /// Revocation must be reconciled before another issuance is admitted.
    #[error("certificate revocation is unconfirmed; resolve it before renewing")]
    RevocationUncertain,
    /// Choosing between saved requests requires explicit operator input.
    #[error("several unfinished renewals match in_use; select an exact operation")]
    Ambiguous,
    /// An explicit key choice never resumes material generated for another algorithm;
    /// the caller resumes the unfinished renewal with its own algorithm or removes it.
    #[error(
        "an unfinished renewal uses {}; resume it with that key type or remove it before requesting {}",
        pending.as_str(),
        requested.as_str()
    )]
    KeyAlgorithmConflict {
        /// Algorithm of the unfinished renewal's fixed key and CSR.
        pending: KeyAlgorithm,
        /// Algorithm the caller explicitly requested.
        requested: KeyAlgorithm,
    },
}

/// What storage needs to prepare a renewal under its certificate lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalRequest {
    /// Operation ID the caller observed as `in_use`; a different live selection
    /// is stale and rejected before anything is written.
    pub expected_in_use: String,
    /// At the saved time, or now.
    pub timing: RenewalTiming,
    /// Explicit algorithm for a new generation; `None` keeps the definition's.
    pub key_algorithm: Option<KeyAlgorithm>,
}

/// An admitted renewal action; refusals are returned as typed errors.
#[derive(Debug, Clone, Copy)]
pub enum RenewalAdmission<'a> {
    /// Preserve the selected certificate without allocating another generation.
    NotDue,
    /// Allocate a new fixed key/CSR generation.
    Start,
    /// Reuse this unfinished renewal without regenerating its material.
    Resume(&'a IssueRecord),
}

/// The one renewal admission rule. `generations` are the certificate's saved
/// generations, or empty when only the due time matters (inventory filters);
/// storage repeats this under its certificate lease with the live snapshot.
///
/// A `key_algorithm` that differs from the current one is an early request
/// like `RenewalTiming::Now`: it bypasses the saved renewal time and local
/// backoff, never the other barriers.
///
/// # Errors
/// Rejects a generation that is not the completed `in_use` one, uncertain
/// attempts, unelapsed CA deadlines, missing plans, uncertain revocation,
/// unknown newOrder results of an unfinished renewal, ambiguous unfinished
/// renewals and one generated for another explicitly requested algorithm.
pub fn evaluate<'a>(
    current: &Generation,
    generations: &'a [IssueRecord],
    timing: RenewalTiming,
    key_algorithm: Option<KeyAlgorithm>,
    now: OffsetDateTime,
) -> Result<RenewalAdmission<'a>, IssueError> {
    let record = &current.record;
    if !current.in_use() || (record.unfinished() && !current.publication_recovery_pending()) {
        return Err(AdmissionError::NotInUse.into());
    }
    let timing = if key_algorithm.is_some_and(|requested| requested != record.key_algorithm) {
        RenewalTiming::Now
    } else {
        timing
    };
    if let Some(retry) = &record.renewal_retry {
        match retry.admission(now, timing) {
            RetryAdmission::Uncertain => {
                return Err(AdmissionError::Uncertain(
                    retry.blocked_reason.clone().unwrap_or_default(),
                )
                .into());
            }
            RetryAdmission::CaBackoff => return Err(AdmissionError::CaBackoff.into()),
            RetryAdmission::LocalBackoff => return Ok(RenewalAdmission::NotDue),
            RetryAdmission::Ready => {}
        }
    }
    let children = generations
        .iter()
        .filter(|child| {
            child.unfinished()
                && child
                    .renewal_of
                    .as_ref()
                    .is_some_and(|previous| previous.operation_id == record.operation_id)
        })
        .collect::<Vec<_>>();
    let mut pending = children
        .iter()
        .copied()
        .filter(|child| child.resume_candidate() && !child.expired(now));
    let resumable = pending.next();
    let plan = record.renewal.as_ref().ok_or(AdmissionError::MissingPlan)?;
    match renewal_decision(
        if resumable.is_some() {
            PendingRenewal::Exists
        } else {
            PendingRenewal::Absent
        },
        record.revocation.state(),
        plan.renew_at,
        now,
        timing,
    ) {
        RenewalDecision::RevocationUncertain => {
            return Err(AdmissionError::RevocationUncertain.into());
        }
        RenewalDecision::NotDue => return Ok(RenewalAdmission::NotDue),
        RenewalDecision::Start | RenewalDecision::Resume => {}
    }
    // A child that may already have reached the CA blocks both resuming and
    // starting over until its outcome or deadline is known.
    for child in &children {
        if let Some(response) = &child.finalize_rejection
            && response.retry_at.is_some_and(|at| at > now)
        {
            return Err(response.error());
        }
        if let Some(response) = &child.creation_failure {
            if uncertain(response) {
                return Err(IssueError::MutationUncertain(
                    "previous newOrder outcome is unconfirmed",
                ));
            }
            if response.retry_at.is_some_and(|at| at > now) {
                return Err(response.error());
            }
        } else if child.new_order_intent_saved && child.order_url.is_none() {
            return Err(IssueError::CreationUncertain);
        }
    }
    if pending.next().is_some() {
        return Err(AdmissionError::Ambiguous.into());
    }
    let Some(child) = resumable else {
        return Ok(RenewalAdmission::Start);
    };
    if let Some(requested) = key_algorithm
        && child.key_algorithm != requested
    {
        return Err(AdmissionError::KeyAlgorithmConflict {
            pending: child.key_algorithm,
            requested,
        }
        .into());
    }
    Ok(RenewalAdmission::Resume(child))
}

/// Calculate a retry checkpoint for one admitted preparation failure.
/// Identity and previous-checkpoint comparisons remain the adapter's atomic write condition.
#[must_use]
pub fn preparation_failure(
    current: &IssueRecord,
    timing: RenewalTiming,
    now: OffsetDateTime,
) -> Option<RenewalRetryState> {
    if !current.deployment_eligible()
        || current
            .renewal
            .as_ref()
            .is_none_or(|plan| timing == RenewalTiming::Scheduled && plan.renew_at > now)
        || current
            .renewal_retry
            .as_ref()
            .is_some_and(|retry| retry.admission(now, timing) != RetryAdmission::Ready)
    {
        return None;
    }
    Some(RenewalRetryState::after_failure(
        current.renewal_retry.as_ref(),
        now,
        None,
        None,
    ))
}

/// Whether a failed renewal attempt advances the certificate's retry backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// The attempt failed and delays the next one.
    Counted,
    /// The attempt was refused or interrupted before it could fail; the caller
    /// corrects or retries it without delay.
    NotCounted,
}

impl IssueError {
    /// Whether this failure of a renewal attempt counts toward its backoff.
    /// Cancellation, lease contention and a refused key-type change happen
    /// before any material or CA request and never delay the certificate.
    #[must_use]
    pub const fn attempt_outcome(&self) -> AttemptOutcome {
        match self {
            Self::Cancelled
            | Self::LeaseUnavailable(_)
            | Self::RenewalAdmission(AdmissionError::KeyAlgorithmConflict { .. }) => {
                AttemptOutcome::NotCounted
            }
            Self::RenewalAdmission(
                AdmissionError::NotInUse
                | AdmissionError::Uncertain(_)
                | AdmissionError::CaBackoff
                | AdmissionError::MissingPlan
                | AdmissionError::RevocationUncertain
                | AdmissionError::Ambiguous,
            )
            | Self::MaintenanceReadback { .. }
            | Self::AuthorizationFailed { .. }
            | Self::InvalidInput(_)
            | Self::ProtocolViolation(..)
            | Self::IdentifierKindMismatch { .. }
            | Self::SolverContract(_)
            | Self::ChainUnavailable { .. }
            | Self::Profile(_)
            | Self::Publication(_)
            | Self::Interaction { .. }
            | Self::DnsProvider(_)
            | Self::DnsRouting(_)
            | Self::DnsPropagation(_)
            | Self::DnsRetryAt(_)
            | Self::NameAlreadyExists(_)
            | Self::Revocation(_)
            | Self::CreationUncertain
            | Self::MutationUncertain(_)
            | Self::Expired
            | Self::PollLimit { .. }
            | Self::InvalidOrder { .. }
            | Self::TimedOut
            | Self::Transport(_)
            | Self::Store(_)
            | Self::AccountStore(_)
            | Self::Identifier(_)
            | Self::State(_)
            | Self::Challenge(_)
            | Self::Crypto(_) => AttemptOutcome::Counted,
        }
    }
}

#[cfg(test)]
mod tests;
