//! Terminal evidence drives failed cleanup; resume exclusion alone is insufficient.
use crate::issuance::*;
use aster_acme_protocol::order::OrderObject;

fn record() -> IssueRecord {
    serde_json::from_value(serde_json::json!({"operation_id":"a".repeat(43),"name":"test","created_at":"2026-11-12T00:00:00Z","account_name":"default","account_id":"a".repeat(43),"directory":"https://ca.example/directory","account_url":"https://ca.example/account/1","account_thumbprint":"a".repeat(43),"key_algorithm":"ecdsa-p256","identifiers":["example.com"],"solver_id":"manual_dns","solver_config":{},"challenge":"dns-01","lifecycle":{"state":"planned"},"authorizations":[]})).unwrap()
}

#[test]
fn retry_preserves_precision_ca_deadline_and_uncertainty_at_extremes() {
    let now = time::OffsetDateTime::UNIX_EPOCH + time::Duration::nanoseconds(123_456_789);
    let mut state =
        RenewalRetryState::after_failure(None, now, Some(now + time::Duration::hours(1)), None);
    assert_eq!(state.retry_at, Some(now + time::Duration::minutes(1)));
    for (failures, seconds) in [(2, 600), (3, 6000), (4, 86400), (5, 86400)] {
        state = RenewalRetryState::after_failure(Some(&state), now, None, None);
        assert_eq!(state.failures, failures);
        assert_eq!(state.retry_at, Some(now + time::Duration::seconds(seconds)));
        assert_eq!(state.ca_retry_at, Some(now + time::Duration::hours(1)));
    }
    state.failures = u32::MAX;
    state.blocked_reason = Some(crate::issuance::BlockedReason::NewOrderOutcomeUnknown);
    let blocked = RenewalRetryState::after_failure(Some(&state), now, Some(now), None);
    assert_eq!(blocked.failures, u32::MAX);
    assert_eq!(
        blocked.blocked_reason,
        Some(BlockedReason::NewOrderOutcomeUnknown)
    );
    assert!(blocked.retry_at.is_none());
    let max = time::PrimitiveDateTime::MAX.assume_utc();
    let overflow = RenewalRetryState::after_failure(None, max, None, None);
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
    saved.order = Some(order("valid"));
    saved.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: RequestFailure {
            status: 400,
            problem: None,
            retry_at: None,
        },
    };
    assert!(!saved.failed_unresumable(now)); // downloadable certificate retained
    saved = base.clone();
    saved.lifecycle = crate::issuance::IssueLifecycle::CsrRejected {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        failure: RequestFailure {
            status: 403,
            problem: None,
            retry_at: None,
        },
    };
    assert!(saved.failed_unresumable(now));
    saved.lifecycle = crate::issuance::IssueLifecycle::Completed {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    assert!(!saved.failed_unresumable(now));
    saved = base.clone();
    saved.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: RequestFailure {
            status: 400,
            problem: None,
            retry_at: None,
        },
    };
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
    assert!(!saved.failed_unresumable(now)); // issued even if phase is damaged
    for status in ["invalid", "expired", "deactivated", "revoked"] {
        let mut saved = base.clone();
        saved.authorizations = serde_json::from_value(serde_json::json!([{"url":"https://ca.example/auth","resource":{"identifier":{"type":"dns","value":"example.com"},"status":status,"challenges":[]},"challenge_url":null,"validation_requirement":null,"publication":{"state":"not_prepared"},"acknowledgement":"not_submitted"}])).unwrap();
        assert!(saved.failed_unresumable(now), "{status}");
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
