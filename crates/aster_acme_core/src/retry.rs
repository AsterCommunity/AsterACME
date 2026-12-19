//! Shared failure backoff for renewal and deployment retry decisions.
//!
//! Timestamps keep full nanosecond precision; callers persist the fields in
//! their own schemas and supply the current wall clock.

use thiserror::Error;
use time::OffsetDateTime;

/// The retry deadline does not fit in the representable time range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("retry deadline overflow")]
pub struct RetryOverflow;

/// Consecutive failures and the earliest time an automatic retry is allowed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backoff {
    /// Consecutive failed attempts; saturates instead of wrapping.
    pub failures: u32,
    /// Earliest automatic retry; absent when no retry is scheduled.
    pub retry_at: Option<OffsetDateTime>,
}

impl Backoff {
    /// Count one failure and schedule the next retry from `now`.
    ///
    /// # Errors
    /// Returns [`RetryOverflow`] when the deadline cannot be represented.
    pub fn after_failure(self, now: OffsetDateTime) -> Result<Self, RetryOverflow> {
        let failures = self.failures.saturating_add(1);
        let retry_at = now
            .checked_add(retry_delay(failures))
            .ok_or(RetryOverflow)?;
        Ok(Self {
            failures,
            retry_at: Some(retry_at),
        })
    }

    /// Whether the saved retry deadline has arrived at `now`.
    #[must_use]
    pub fn ready(self, now: OffsetDateTime) -> bool {
        self.retry_at.is_none_or(|at| at <= now)
    }
}

/// Delay after a failure, capped at one retry per day.
/// `failure_count` is one-based: the first failure schedules the first retry.
#[must_use]
pub const fn retry_delay(failure_count: u32) -> time::Duration {
    match failure_count {
        0 | 1 => time::Duration::seconds(60),
        2 => time::Duration::seconds(600),
        3 => time::Duration::seconds(6000),
        _ => time::Duration::seconds(86400),
    }
}

#[cfg(test)]
mod tests;
