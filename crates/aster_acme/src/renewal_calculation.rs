//! Local renewal-time calculation independent of ARI transport and persistence.
//!
//! The fallback first derives an intended renewal point from the certificate's
//! actual validity interval, then samples the preceding day. This keeps client
//! renewals distributed while guaranteeing that the selected time precedes the
//! intended point and never precedes the time this local plan is created.

use crate::issuance::IssueError;
use aws_lc_rs::rand;
use time::{Duration, OffsetDateTime};

const SHORT_CERTIFICATE: Duration = Duration::days(10);
const RANDOM_WINDOW: Duration = Duration::days(1);

/// Calculate a randomized fallback time from the leaf certificate validity.
pub(crate) fn fallback_renew_at(
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    issued_at: OffsetDateTime,
) -> Result<OffsetDateTime, IssueError> {
    if issued_at >= not_after {
        return Err(IssueError::InvalidInput(
            "certificate was already expired when its renewal plan was created",
        ));
    }
    let target = renewal_target(not_before, not_after)?;
    if issued_at >= target {
        return Ok(issued_at);
    }
    let window_start = target
        .checked_sub(RANDOM_WINDOW)
        .unwrap_or(not_before)
        .max(not_before)
        .max(issued_at);
    match sample_in(window_start, target, Bounds::Exclusive)? {
        Some(renew_at) => Ok(renew_at),
        None => Ok(issued_at),
    }
}

fn renewal_target(
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> Result<OffsetDateTime, IssueError> {
    let validity = not_after - not_before;
    if validity <= Duration::ZERO {
        return Err(IssueError::InvalidInput(
            "invalid certificate renewal validity",
        ));
    }
    let elapsed = if validity < SHORT_CERTIFICATE {
        validity.whole_nanoseconds() / 2
    } else {
        validity.whole_nanoseconds() * 2 / 3
    };
    not_before
        .checked_add(Duration::nanoseconds_i128(elapsed))
        .ok_or(IssueError::InvalidInput(
            "certificate renewal time is out of range",
        ))
}

/// Which ends of a sampling interval may be chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bounds {
    /// `[start, end)`: an ARI window starts at its first permitted instant.
    StartInclusive,
    /// `(start, end)`: a fallback must precede its target and follow its start.
    Exclusive,
}

/// Uniformly sample a nanosecond inside `start..end` without modulo bias; `None`
/// when the bounds leave no instant to choose.
///
/// Rejection sampling also covers subsecond windows. Randomness failure is an
/// error rather than a fixed point, so clients never collapse onto one instant.
pub(crate) fn sample_in(
    start: OffsetDateTime,
    end: OffsetDateTime,
    bounds: Bounds,
) -> Result<Option<OffsetDateTime>, IssueError> {
    let width = (end - start).whole_nanoseconds();
    let (first, count) = match bounds {
        Bounds::StartInclusive => (0, width),
        Bounds::Exclusive => (1, width - 1),
    };
    let Ok(count) = u128::try_from(count) else {
        return Ok(None);
    };
    if count == 0 {
        return Ok(None);
    }
    let threshold = count.wrapping_neg() % count;
    loop {
        let mut bytes = [0_u8; 16];
        rand::fill(&mut bytes).map_err(|_| crate::crypto::CryptoError::Randomness)?;
        let value = u128::from_be_bytes(bytes);
        if value >= threshold {
            let offset = i128::try_from(value % count)
                .map_err(|_| IssueError::InvalidInput("invalid renewal window"))?;
            return start
                .checked_add(Duration::nanoseconds_i128(first + offset))
                .map(Some)
                .ok_or(IssueError::InvalidInput("renewal time is out of range"));
        }
    }
}

#[cfg(test)]
mod tests;
