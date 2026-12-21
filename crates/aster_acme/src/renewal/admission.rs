//! Renewal eligibility and recovery from saved observations; no clocks, locks or files.
use crate::crypto::key_algorithm::KeyAlgorithm;
use crate::issuance::{
    BlockedReason, Generation, IssueError, IssueRecord, IssueStatus, PollWaitSource,
    RenewalRetryState, TerminalReason, Uncertainty,
};
use aster_acme_core::renewal::{
    PendingRenewal, RenewalDecision, RenewalTiming, RetryAdmission, renewal_decision,
};
use time::OffsetDateTime;

/// Failure evidence the execution host asks the storage session to checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewalFailure {
    /// When the failed foreground attempt was classified.
    pub occurred_at: OffsetDateTime,
    /// CA-signalled retry deadline from the saved failure, if any.
    pub ca_retry_at: Option<OffsetDateTime>,
    /// Durable explanation of an uncertain blocked state, if any.
    pub blocked_reason: Option<BlockedReason>,
}

impl IssueRecord {
    // A query delay and a request failure may both carry CA evidence. A local
    // poll interval is never a barrier to creating another generation.
    fn ca_deadline(&self) -> Option<OffsetDateTime> {
        self.lifecycle
            .failure()
            .and_then(|failure| failure.retry_at)
            .max(
                self.next_poll_at
                    .filter(|_| self.poll_wait_source == Some(PollWaitSource::RetryAfter)),
            )
    }

    /// Classify a failed foreground attempt from its saved protocol evidence.
    /// Returns None for initial issuance or a completed renewal.
    #[must_use]
    pub fn renewal_failure(&self, occurred_at: OffsetDateTime) -> Option<RenewalFailure> {
        if self.renewal_of.is_none() || !self.unfinished() {
            return None;
        }
        Some(RenewalFailure {
            occurred_at,
            ca_retry_at: self.ca_deadline(),
            blocked_reason: match self.status(occurred_at) {
                IssueStatus::Uncertain(reason) => Some(reason.blocked_reason()),
                _ => None,
            },
        })
    }
}

// Active orders enforce their own poll deadlines. Terminal children cannot do so.
fn barrier(child: &IssueRecord, now: OffsetDateTime) -> Option<IssueError> {
    match child.status(now) {
        IssueStatus::Uncertain(Uncertainty::LocationMissing) => Some(IssueError::CreationUncertain),
        IssueStatus::Uncertain(Uncertainty::OutcomeUnknown(_)) => Some(
            IssueError::MutationUncertain("previous newOrder outcome is unconfirmed"),
        ),
        IssueStatus::Terminal(
            TerminalReason::CsrRejected(f)
            | TerminalReason::CreationRefused(f)
            | TerminalReason::CreationDeferred(f),
        ) if f.retry_at.is_some_and(|at| at > now) => Some(f.error()),
        // A crash can leave the child as the only evidence. Its own poll loop
        // enforces the deadline while active; a replacement has no such loop.
        IssueStatus::Terminal(_) if child.ca_deadline().is_some_and(|at| at > now) => {
            Some(AdmissionError::CaBackoff.into())
        }
        _ => None,
    }
}

/// A different explicit algorithm is an early request like `RenewalTiming::Now`.
/// Admission and the backoff checkpoint both decide timing here.
pub(crate) fn effective_timing(
    current: &IssueRecord,
    timing: RenewalTiming,
    key_algorithm: Option<KeyAlgorithm>,
) -> RenewalTiming {
    match key_algorithm {
        Some(requested) if requested != current.key_algorithm => RenewalTiming::Now,
        Some(_) | None => timing,
    }
}

/// A renewal admission failure, independent of storage and publication adapters.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionError {
    /// Only the definition's completed `in_use` generation can be renewed.
    #[error("only the in_use certificate can be renewed")]
    NotInUse,
    /// An earlier attempt may have changed the CA and needs explicit reconciliation.
    #[error("automatic renewal is blocked by an uncertain prior result: {}", .0.description())]
    Uncertain(BlockedReason),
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
    let timing = effective_timing(record, timing, key_algorithm);
    if let Some(retry) = &record.renewal_retry {
        if let Some(reason) = retry.blocked_reason {
            return Err(AdmissionError::Uncertain(reason).into());
        }
        match retry.admission(now, timing) {
            RetryAdmission::Uncertain => {
                return Err(IssueError::InvalidInput("missing renewal barrier evidence"));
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
        .filter(|child| child.status(now).candidate());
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
    if let Some(barrier) = children.iter().find_map(|child| barrier(child, now)) {
        return Err(barrier);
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

/// The retry checkpoint for a renewal that failed before its generation
/// opened. It is written exactly when `admission`, evaluated for the failed
/// request over the same snapshot, started or resumed a renewal: whatever
/// made the certificate due (its renewal time, a resumable unfinished renewal,
/// an early request) also delays the next attempt, so a failure that recurs on
/// every attempt is counted once per backoff period instead of once per pass.
/// Identity and previous-checkpoint comparisons remain the adapter's atomic
/// write condition.
#[must_use]
pub fn preparation_failure(
    current: &IssueRecord,
    admission: &RenewalAdmission<'_>,
    now: OffsetDateTime,
) -> Option<RenewalRetryState> {
    let ca_retry_at = match admission {
        RenewalAdmission::NotDue => return None,
        RenewalAdmission::Start => None,
        RenewalAdmission::Resume(child) => child.ca_deadline(),
    };
    Some(RenewalRetryState::next(
        current.renewal_retry.as_ref(),
        RenewalFailure {
            occurred_at: now,
            ca_retry_at,
            blocked_reason: None,
        },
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
    /// Cancellation, lease contention and a refused key-type change are not
    /// counted: the caller corrects or retries them without delay. Every other
    /// failure, including the other admission refusals, counts once. This is
    /// the set the CLI used before the library owned the decision.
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
            | Self::Transition(_)
            | Self::Acknowledgement(_)
            | Self::State(_)
            | Self::Deployment(_)
            | Self::Challenge(_)
            | Self::Crypto(_) => AttemptOutcome::Counted,
        }
    }
}

#[cfg(test)]
mod tests;
