//! Pure renewal-information scheduling decisions; clocks and I/O remain caller-owned.

/// Whether a caller should perform an ARI query, independently of certificate renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalAction {
    /// No advertised endpoint or no certificate identifier; retain the fallback.
    Unavailable,
    /// The saved query deadline has not arrived; do not redraw the renewal time.
    Wait,
    /// Initial query or a due refresh.
    Query,
}

/// Whether ARI can be queried for a certificate at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AriEndpoint {
    /// The CA advertises `renewalInfo` and the certificate has an ARI identifier.
    Advertised,
    /// No endpoint or no certificate identifier; the fallback schedule stays.
    Unavailable,
}

/// Decide from persisted observations without performing I/O or consulting a clock.
/// Both times must use the same ordered representation; callers retain their precision.
#[must_use]
pub fn renewal_action<T: Ord + Copy>(
    endpoint: AriEndpoint,
    next_check: Option<T>,
    now: T,
) -> RenewalAction {
    match (endpoint, next_check) {
        (AriEndpoint::Unavailable, _) => RenewalAction::Unavailable,
        (AriEndpoint::Advertised, Some(at)) if at > now => RenewalAction::Wait,
        (AriEndpoint::Advertised, Some(_) | None) => RenewalAction::Query,
    }
}

/// Whether a durable renewal of this certificate is already in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingRenewal {
    /// No unfinished renewal generation exists.
    Absent,
    /// An unfinished renewal generation can be resumed.
    Exists,
}

/// What the last renewal attempt left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryEvidence {
    /// Its outcome is known; ordinary delays apply.
    Clear,
    /// A mutation outcome is unknown and must not be replayed automatically.
    Uncertain,
}

/// Decision for one explicit renewal invocation; I/O and clocks stay outside core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalDecision {
    /// The renewal window has not arrived, or a confirmed revocation stays unless explicitly renewed.
    NotDue,
    /// Due or explicitly requested; begin a new renewal.
    Start,
    /// A durable pending renewal exists; resume it before considering a new one.
    Resume,
    /// A revocation is pending with unknown outcome; no renewal may bypass the wait.
    RevocationUncertain,
}

/// When the operator wants a renewal: at its saved time, or now. `Now` bypasses
/// the saved renewal time and the local retry delay, never a CA deadline,
/// an uncertain earlier attempt or an uncertain revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalTiming {
    /// At the saved renewal time, after any local retry delay.
    Scheduled,
    /// As an explicit early request.
    Now,
}

/// Delay after a failed issuance attempt, capped at one retry per day.
/// `failure_count` is one-based: the first failure schedules the first retry.
#[must_use]
pub const fn renewal_retry_delay_seconds(failure_count: u32) -> i64 {
    match failure_count {
        0 | 1 => 60,
        2 => 10 * 60,
        3 => 100 * 60,
        _ => 24 * 60 * 60,
    }
}

/// Resume a durable renewal before considering a new one; `Now` never bypasses an
/// uncertain revocation. Confirmed revoked certificates require an explicit early request.
#[must_use]
pub fn renewal_decision<T: Ord + Copy>(
    pending: PendingRenewal,
    revocation: crate::revocation::RevocationState,
    renew_at: T,
    now: T,
    timing: RenewalTiming,
) -> RenewalDecision {
    use crate::revocation::RevocationState;
    let immediate = match timing {
        RenewalTiming::Now => true,
        RenewalTiming::Scheduled => false,
    };
    match revocation {
        RevocationState::Pending => RenewalDecision::RevocationUncertain,
        RevocationState::NotRequested | RevocationState::Confirmed
            if pending == PendingRenewal::Exists =>
        {
            RenewalDecision::Resume
        }
        RevocationState::Confirmed if !immediate => RenewalDecision::NotDue,
        RevocationState::NotRequested | RevocationState::Confirmed
            if immediate || now >= renew_at =>
        {
            RenewalDecision::Start
        }
        RevocationState::NotRequested | RevocationState::Confirmed => RenewalDecision::NotDue,
    }
}

/// Independent barriers to another renewal attempt, in precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryAdmission {
    /// No barrier applies; another attempt may proceed now.
    Ready,
    /// The local retry delay has not elapsed; an explicit early request bypasses this barrier.
    LocalBackoff,
    /// The CA signaled a retry-after deadline; explicit early requests do not bypass it.
    CaBackoff,
    /// The last attempt outcome is unknown; neither automatic nor explicit requests proceed.
    Uncertain,
}

/// An explicit early request bypasses only the local delay, never CA or uncertainty barriers.
#[must_use]
pub fn retry_admission<T: Ord + Copy>(
    evidence: RetryEvidence,
    local_deadline: Option<T>,
    ca_deadline: Option<T>,
    now: T,
    timing: RenewalTiming,
) -> RetryAdmission {
    let local_backoff_applies = match timing {
        RenewalTiming::Scheduled => true,
        RenewalTiming::Now => false,
    };
    if evidence == RetryEvidence::Uncertain {
        RetryAdmission::Uncertain
    } else if ca_deadline.is_some_and(|at| at > now) {
        RetryAdmission::CaBackoff
    } else if local_backoff_applies && local_deadline.is_some_and(|at| at > now) {
        RetryAdmission::LocalBackoff
    } else {
        RetryAdmission::Ready
    }
}

#[cfg(test)]
mod tests;
