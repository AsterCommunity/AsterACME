use crate::renewal_calculation::*;

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}

#[test]
fn uses_two_thirds_for_ten_days_or_longer_and_randomizes_the_previous_day() {
    let before = at(0);
    let after = before + Duration::days(90);
    let target = before + Duration::days(60);
    for _ in 0..128 {
        let chosen = fallback_renew_at(before, after, before).unwrap();
        assert!(chosen > target - RANDOM_WINDOW);
        assert!(chosen < target);
        assert!(chosen > before);
        assert!(chosen < after);
    }
}

#[test]
fn uses_half_for_certificates_shorter_than_ten_days() {
    for days in [1_i64, 2, 9] {
        let before = at(1_000);
        let after = before + Duration::days(days);
        let target = before + (after - before) / 2;
        let window_start: OffsetDateTime = target - RANDOM_WINDOW;
        for _ in 0..32 {
            let chosen = fallback_renew_at(before, after, before).unwrap();
            assert!(chosen > window_start.max(before));
            assert!(chosen < target);
            assert!(chosen > before);
            assert!(chosen < after);
        }
    }
}

#[test]
fn exactly_ten_days_uses_two_thirds_and_clamps_window_to_issue_time() {
    let before = at(0);
    let after = before + SHORT_CERTIFICATE;
    let target = before + SHORT_CERTIFICATE * 2 / 3;
    let chosen = fallback_renew_at(before, after, before).unwrap();
    assert!(chosen > before);
    assert!(chosen < target);
}

#[test]
fn random_window_starts_after_plan_creation_even_when_not_before_is_backdated() {
    let before = at(0);
    let after = before + Duration::days(90);
    let issued_at = at(59 * 86400 + 12 * 3600);
    let target = at(60 * 86400);
    for _ in 0..64 {
        let chosen = fallback_renew_at(before, after, issued_at).unwrap();
        assert!(chosen > issued_at);
        assert!(chosen < target);
        assert!(chosen < after);
    }
}

#[test]
fn past_target_schedules_immediately_but_never_after_expiration() {
    let before = at(0);
    let after = before + Duration::days(2);
    let issued_at = at(36 * 3600);
    assert_eq!(
        fallback_renew_at(before, after, issued_at).unwrap(),
        issued_at
    );
    assert!(issued_at < after);
    assert!(fallback_renew_at(before, after, after).is_err());
    assert!(fallback_renew_at(before, after, after + Duration::nanoseconds(1)).is_err());
}

#[test]
fn threshold_switches_at_exactly_ten_days() {
    let before = at(0);
    let threshold = SHORT_CERTIFICATE.whole_nanoseconds();
    let below = before + Duration::nanoseconds_i128(threshold - 1);
    let exact = before + SHORT_CERTIFICATE;
    let above = exact + Duration::nanoseconds(1);
    assert_eq!(
        renewal_target(before, below).unwrap(),
        before + (below - before) / 2
    );
    assert_eq!(
        renewal_target(before, exact).unwrap(),
        before + SHORT_CERTIFICATE * 2 / 3
    );
    assert_eq!(
        renewal_target(before, above).unwrap(),
        before + (above - before) * 2 / 3
    );
}

#[test]
fn rejects_invalid_and_too_short_intervals_without_returning_expired_times() {
    let issued_at = at(0);
    assert!(fallback_renew_at(at(1), at(1), issued_at).is_err());
    assert!(fallback_renew_at(at(2), at(1), issued_at).is_err());
    assert_eq!(
        fallback_renew_at(issued_at, issued_at + Duration::nanoseconds(1), issued_at).unwrap(),
        issued_at
    );
    assert_eq!(
        fallback_renew_at(issued_at, issued_at + Duration::nanoseconds(2), issued_at).unwrap(),
        issued_at
    );
    let short_expiry = issued_at + Duration::days(9);
    let plan_created = issued_at + Duration::days(5);
    assert_eq!(
        fallback_renew_at(issued_at, short_expiry, plan_created).unwrap(),
        plan_created
    );
}
