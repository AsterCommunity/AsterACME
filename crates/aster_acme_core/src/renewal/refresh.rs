//! Bounded ARI attempts. The executor validates advice and normalizes HTTP dates.
use time::OffsetDateTime;

/// Only this invocation may use the short retry budget after journaling intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Eligibility was checked under the lease.
    Due,
    /// The first GET has durable intent.
    First,
    /// One immediate retry was authorized.
    Second,
    /// The last request in this invocation.
    Last,
    /// Return to the durable schedule.
    Finished,
}

/// A deadline is independent of the validity of the renewal advice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<A> {
    /// No ARI endpoint was advertised.
    Unavailable,
    /// The directory could not be loaded.
    DiscoveryFailed(Option<OffsetDateTime>),
    /// The endpoint and certificate identifier are usable.
    Begin,
    /// Valid advice, with or without a valid next-check hint.
    Advice(A, Option<OffsetDateTime>),
    /// The certificate reached its expiry boundary before a GET.
    Expired,
    /// A timeout or server error with no retry hint.
    Transient,
    /// No usable advice; a supplied lower bound still applies.
    Failed(Option<OffsetDateTime>),
}

/// Work the refresh executor performs under the certificate lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect<A> {
    /// Defer discovery without recording a GET.
    Unavailable,
    /// Keep the previous plan and report the discovery error.
    DiscoveryFailed(Option<OffsetDateTime>),
    /// Save the conservative deadline before dispatch.
    SaveIntent,
    /// Wait this many seconds within the invocation budget, then query again.
    RetryIn(u8),
    /// Apply advice without treating a missing hint as a successful schedule.
    Apply(A, Option<OffsetDateTime>),
    /// Undo provisional query evidence when the first GET never started.
    RestoreUnsent,
    /// Stop without another GET or a new write.
    SkipExpired,
    /// Do not discard a longer deadline even if the response was unusable.
    Retain(Option<OffsetDateTime>),
}

/// A result cannot be delivered before intent or after completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unexpected;

/// Decide the next effect without reading a clock or sampling a renewal window.
#[doc = include_str!("refresh/transitions.md")]
/// # Errors
/// Rejects observations outside their owning attempt.
pub fn next<A>(state: State, event: Event<A>) -> Result<(State, Effect<A>), Unexpected> {
    use State::{Due, Finished, First, Last, Second};
    Ok(match (state, event) {
        (Due, Event::Unavailable) => (Finished, Effect::Unavailable),
        (Due, Event::DiscoveryFailed(at)) => (Finished, Effect::DiscoveryFailed(at)),
        (Due, Event::Begin) => (First, Effect::SaveIntent),
        (First, Event::Expired) => (Finished, Effect::RestoreUnsent),
        (Due | Second | Last, Event::Expired) => (Finished, Effect::SkipExpired),
        (First, Event::Transient) => (Second, Effect::RetryIn(1)),
        (Second, Event::Transient) => (Last, Effect::RetryIn(2)),
        (Last, Event::Transient) => (Finished, Effect::Retain(None)),
        (First | Second | Last, Event::Failed(at)) => (Finished, Effect::Retain(at)),
        (First | Second | Last, Event::Advice(plan, at)) => (Finished, Effect::Apply(plan, at)),
        _ => return Err(Unexpected),
    })
}

#[cfg(test)]
mod tests;
