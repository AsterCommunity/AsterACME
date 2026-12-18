//! Shared backoff boundaries: schedule, saturation, overflow and readiness.
use crate::retry::{Backoff, RetryOverflow, retry_delay};

#[test]
fn retry_schedule_grows_then_caps_at_one_day() {
    assert_eq!(retry_delay(0).whole_seconds(), 60);
    assert_eq!(retry_delay(1).whole_seconds(), 60);
    assert_eq!(retry_delay(2).whole_seconds(), 600);
    assert_eq!(retry_delay(3).whole_seconds(), 6000);
    assert_eq!(retry_delay(4).whole_seconds(), 86400);
    assert_eq!(retry_delay(u32::MAX).whole_seconds(), 86400);
}

#[test]
fn after_failure_increments_saturates_and_preserves_nanoseconds() {
    let now = time::OffsetDateTime::UNIX_EPOCH + time::Duration::nanoseconds(123);
    let mut backoff = Backoff::default();
    assert!(backoff.ready(now));
    for (count, seconds) in [(1, 60), (2, 600), (3, 6000), (4, 86400), (5, 86400)] {
        backoff = backoff.after_failure(now).unwrap();
        assert_eq!(backoff.failures, count);
        assert_eq!(
            backoff.retry_at,
            Some(now + time::Duration::seconds(seconds))
        );
    }
    backoff.failures = u32::MAX;
    let saturated = backoff.after_failure(now).unwrap();
    assert_eq!(saturated.failures, u32::MAX);
    assert_eq!(
        saturated.retry_at,
        Some(now + time::Duration::seconds(86400))
    );
}

#[test]
fn readiness_checks_the_exact_saved_deadline() {
    let now = time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(100);
    for (retry_at, ready) in [
        (None, true),
        (Some(now - time::Duration::nanoseconds(1)), true),
        (Some(now), true),
        (Some(now + time::Duration::nanoseconds(1)), false),
    ] {
        assert_eq!(
            Backoff {
                failures: 2,
                retry_at
            }
            .ready(now),
            ready
        );
    }
}

#[test]
fn deadline_overflow_is_reported_without_wrapping() {
    let max = time::PrimitiveDateTime::MAX.assume_utc();
    assert_eq!(
        Backoff {
            failures: 7,
            retry_at: Some(time::OffsetDateTime::UNIX_EPOCH),
        }
        .after_failure(max),
        Err(RetryOverflow)
    );
    assert_eq!(RetryOverflow.to_string(), "retry deadline overflow");
}
