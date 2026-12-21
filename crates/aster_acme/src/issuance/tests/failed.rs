//! Terminal evidence drives failed cleanup; resume exclusion alone is insufficient.
use crate::issuance::*;
use crate::renewal::admission::RenewalFailure;
use aster_acme_protocol::order::OrderObject;

fn record() -> IssueRecord {
    serde_json::from_value(serde_json::json!({"operation_id":"a".repeat(43),"name":"test","created_at":"2026-11-12T00:00:00Z","account_name":"default","account_id":"a".repeat(43),"directory":"https://ca.example/directory","account_url":"https://ca.example/account/1","account_thumbprint":"a".repeat(43),"key_algorithm":"ecdsa-p256","identifiers":["example.com"],"solver_id":"manual_dns","solver_config":{},"challenge":"dns-01","lifecycle":{"state":"planned"},"authorizations":[]})).unwrap()
}

#[test]
fn retry_preserves_precision_ca_deadline_and_uncertainty_at_extremes() {
    let now = time::OffsetDateTime::UNIX_EPOCH + time::Duration::nanoseconds(123_456_789);
    let failure = RenewalFailure {
        occurred_at: now,
        ca_retry_at: None,
        blocked_reason: None,
    };
    let mut state = RenewalRetryState::next(
        None,
        RenewalFailure {
            ca_retry_at: Some(now + time::Duration::hours(1)),
            ..failure
        },
    );
    assert_eq!(state.retry_at, Some(now + time::Duration::minutes(1)));
    for (failures, seconds) in [(2, 600), (3, 6000), (4, 86400), (5, 86400)] {
        state = RenewalRetryState::next(Some(&state), failure);
        assert_eq!(state.failures, failures);
        assert_eq!(state.retry_at, Some(now + time::Duration::seconds(seconds)));
        assert_eq!(state.ca_retry_at, Some(now + time::Duration::hours(1)));
    }
    state.failures = u32::MAX;
    state.blocked_reason = Some(crate::issuance::BlockedReason::NewOrderOutcomeUnknown);
    let blocked = RenewalRetryState::next(
        Some(&state),
        RenewalFailure {
            ca_retry_at: Some(now),
            ..failure
        },
    );
    assert_eq!(blocked.failures, u32::MAX);
    assert_eq!(
        blocked.blocked_reason,
        Some(BlockedReason::NewOrderOutcomeUnknown)
    );
    assert!(blocked.retry_at.is_none());
    let max = time::PrimitiveDateTime::MAX.assume_utc();
    let overflow = RenewalRetryState::next(
        None,
        RenewalFailure {
            occurred_at: max,
            ..failure
        },
    );
    assert!(overflow.retry_at.is_none());
    assert_eq!(
        overflow.blocked_reason,
        Some(BlockedReason::RetryDeadlineOverflow)
    );
}
fn order(status: &str) -> OrderObject {
    serde_json::from_value(serde_json::json!({"status":status,"expires":"2026-11-12T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":[],"finalize":"https://ca.example/finalize"})).unwrap()
}
#[test]
fn terminal_order_expiry_authorization_and_csr_failures_are_distinct_from_uncertainty() {
    let now = time::OffsetDateTime::parse(
        "2026-11-13T00:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let mut base = record();
    assert!(!base.failed_unresumable(now));
    base.lifecycle = crate::issuance::IssueLifecycle::OrderIntentSaved;
    assert!(!base.failed_unresumable(now)); // lost newOrder response
    base.lifecycle = crate::issuance::IssueLifecycle::Planned;
    for status in ["invalid", "pending", "processing", "ready"] {
        let mut saved = base.clone();
        saved.order = Some(order(status));
        assert!(saved.failed_unresumable(now)); // all expired, invalid also terminal
        saved.order.as_mut().unwrap().expires = Some(now + time::Duration::days(1));
        assert_eq!(saved.failed_unresumable(now), status == "invalid");
    }
    let mut saved = base.clone();
    saved.lifecycle = crate::issuance::IssueLifecycle::CsrRejected {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        failure: RequestFailure {
            status: 403,
            problem: None,
            retry_at: None,
        },
    };
    assert!(saved.failed_unresumable(now));
    // Each independent proof of issuance must block removal even in the
    // presence of conflicting affirmative failure evidence.
    saved.order = Some(order("valid"));
    assert!(!saved.failed_unresumable(now), "valid order retained");
    saved.order = None;
    saved.renewal = Some(crate::renewal::RenewalPlan {
        certificate_id: None,
        not_before: now - time::Duration::days(1),
        not_after: now + time::Duration::days(30),
        renew_at: now + time::Duration::days(20),
        source: crate::renewal::RenewalSource::Fallback,
        suggested_window: None,
        explanation_url: None,
        last_checked_at: None,
        next_check_at: None,
        last_query_failed: false,
    });
    assert!(!saved.failed_unresumable(now), "verified leaf retained");
    saved.lifecycle = IssueLifecycle::Completed {
        order_url: saved.lifecycle.order_url().unwrap().clone(),
    };
    assert!(
        matches!(saved.status(now), IssueStatus::Completed),
        "catalog selection completed"
    );
    assert!(!saved.failed_unresumable(now));
    for status in ["invalid", "expired", "deactivated", "revoked"] {
        let mut saved = base.clone();
        saved.authorizations = serde_json::from_value(serde_json::json!([{"url":"https://ca.example/auth","resource":{"identifier":{"type":"dns","value":"example.com"},"status":status,"challenges":[]},"challenge_url":null,"validation_requirement":null,"publication":{"state":"not_prepared"},"acknowledgement":"not_submitted"}])).unwrap();
        assert!(
            saved.failed_unresumable(now),
            "terminal authorization: {status}"
        );
    }
}

// Each kind of evidence has its own reason, and a saved failure outranks
// expiry. Only some of the reasons prove that nothing was issued.
#[test]
fn reasons_name_the_evidence_and_only_proof_allows_deletion() {
    let now = time::OffsetDateTime::parse(
        "2026-11-13T00:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let failure = |status: u16| RequestFailure {
        status,
        problem: Some(
            serde_json::from_value(
                serde_json::json!({"type": "urn:ietf:params:acme:error:malformed"}),
            )
            .unwrap(),
        ),
        retry_at: None,
    };
    let check = |saved: &IssueRecord, reason: Option<NotResumable>, deletable: bool| {
        assert_eq!(saved.not_resumable(now), reason);
        assert_eq!(saved.failed_unresumable(now), deletable, "{reason:?}");
        assert_eq!(
            saved.resume_candidate() && !saved.expired(now),
            reason.is_none()
        );
    };
    let mut saved = record();
    check(&saved, None, false);
    saved.order = Some(order("pending"));
    check(&saved, Some(NotResumable::OrderExpired), true);
    let mut submitted = saved.clone();
    submitted.lifecycle = crate::issuance::IssueLifecycle::FinalizeSubmitted {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    check(&submitted, Some(NotResumable::OrderExpired), false);
    saved.order = Some(order("invalid"));
    check(&saved, Some(NotResumable::OrderInvalid), true);
    saved.lifecycle = crate::issuance::IssueLifecycle::CsrRejected {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        failure: failure(400),
    };
    check(&saved, Some(NotResumable::CsrRefused), true);
    for (status, reason, deletable) in [
        (400, NotResumable::OrderRefused, true),
        (429, NotResumable::OrderDeferred, false),
        (500, NotResumable::OrderUncertain, false),
    ] {
        let mut saved = record();
        saved.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
            failure: failure(status),
        };
        check(&saved, Some(reason), deletable);
    }
}

#[test]
fn every_predecessor_barrier_is_sticky_across_counted_renewal_failures() {
    use BlockedReason::{NewOrderLocationMissing, NewOrderOutcomeUnknown, RetryDeadlineOverflow};
    use std::fmt::Write as _;
    let reasons = [
        None,
        Some(NewOrderLocationMissing),
        Some(NewOrderOutcomeUnknown),
        Some(RetryDeadlineOverflow),
    ];
    let now = time::OffsetDateTime::UNIX_EPOCH;
    let later = now + time::Duration::hours(1);
    let mut table =
        String::from("| Previous | Failure barrier | Persisted barrier |\n|---|---|---|\n");
    for old in std::iter::once(None).chain(reasons.map(|blocked_reason| {
        Some(RenewalRetryState {
            failures: 1,
            retry_at: blocked_reason.is_none().then_some(now),
            ca_retry_at: Some(later),
            blocked_reason,
        })
    })) {
        for reason in reasons {
            let event = RenewalFailure {
                occurred_at: now,
                ca_retry_at: Some(now),
                blocked_reason: reason,
            };
            let after = RenewalRetryState::next(old.as_ref(), event);
            let expected = match old.as_ref().and_then(|s| s.blocked_reason) {
                Some(earlier) => Some(earlier),
                None => reason,
            };
            assert_eq!(after.blocked_reason, expected);
            assert_eq!(after.retry_at.is_some(), expected.is_none());
            assert_eq!(
                after.ca_retry_at,
                Some(if old.is_some() { later } else { now })
            );
            let label = old.as_ref().map_or("initial", |s| {
                s.blocked_reason.map_or("backoff", |r| r.as_str())
            });
            writeln!(
                table,
                "| `{label}` | `{reason:?}` | `{:?}` |",
                after.blocked_reason
            )
            .unwrap();
        }
    }
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/issuance/retry/transitions.md");
    if std::env::var_os("ASTER_ACME_UPDATE_ISSUANCE_TABLES").is_some() {
        std::fs::write(&path, &table).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), table);
}
