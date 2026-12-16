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
    match sample_exclusive(window_start, target)? {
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

/// Uniformly sample nanosecond precision in `(start, end)` without modulo bias.
fn sample_exclusive(
    start: OffsetDateTime,
    end: OffsetDateTime,
) -> Result<Option<OffsetDateTime>, IssueError> {
    let width = (end - start).whole_nanoseconds();
    if width <= 1 {
        return Ok(None);
    }
    let width = u128::try_from(width - 1)
        .map_err(|_| IssueError::InvalidInput("invalid renewal window"))?;
    let threshold = width.wrapping_neg() % width;
    loop {
        let mut bytes = [0_u8; 16];
        rand::fill(&mut bytes)
            .map_err(|_| IssueError::InvalidInput("renewal randomness unavailable"))?;
        let value = u128::from_be_bytes(bytes);
        if value >= threshold {
            let offset = i128::try_from(value % width)
                .map_err(|_| IssueError::InvalidInput("invalid renewal window"))?;
            return end
                .checked_sub(Duration::nanoseconds_i128(offset + 1))
                .map(Some)
                .ok_or(IssueError::InvalidInput("renewal time is out of range"));
        }
    }
}

#[cfg(test)]
mod tests;
