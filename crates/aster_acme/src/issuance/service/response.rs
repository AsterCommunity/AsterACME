//! CA response parsing, retry scheduling and completed snapshots.
use crate::issuance::ViolationKind;
use crate::issuance::{IssueError, IssueOutcome, IssueRecord};
use crate::{identifier::Identifier, transport::AcmeResponse};
use aster_acme_core::protocol::OrderStatus;
use aster_acme_protocol::{order::OrderObject, url::AcmeUrl};
use std::time::Duration;

/// Reject a CA response whose status RFC 8555 fixes for this request.
pub(super) fn require_status(
    response: &AcmeResponse,
    expected: reqwest::StatusCode,
    kind: ViolationKind,
) -> Result<(), IssueError> {
    if response.status == expected {
        Ok(())
    } else {
        Err(IssueError::ProtocolViolation(
            kind,
            "unexpected HTTP status",
        ))
    }
}

/// RFC 8555 §7.1.3: a valid order carries its certificate URL.
pub(super) fn certificate_url(order: &OrderObject) -> Result<&AcmeUrl, IssueError> {
    order
        .certificate
        .as_ref()
        .ok_or(IssueError::ProtocolViolation(
            ViolationKind::Order,
            "valid order omitted certificate URL",
        ))
}

pub(super) fn parse_order(
    response: &AcmeResponse,
    record: &IssueRecord,
) -> Result<OrderObject, IssueError> {
    let order: OrderObject = serde_json::from_slice(&response.body)
        .map_err(|_| IssueError::ProtocolViolation(ViolationKind::Order, "malformed order"))?;
    let expected = record
        .identifiers
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let mut actual = std::collections::BTreeSet::new();
    for wire in &order.identifiers {
        let identifier = Identifier::try_from(wire.clone())?;
        if !actual.insert(identifier) {
            return Err(IssueError::ProtocolViolation(
                ViolationKind::Order,
                "duplicate order identifiers",
            ));
        }
    }
    // The order identity is fixed at request time. When the request carries
    // an explicit profile, the CA must echo it (draft-ietf-acme-profiles §4):
    // a missing field means the CA ignored the selection and would issue
    // under its default — rejected instead of silently downgraded. A profile
    // on a request that asked for none is informational.
    if record.profile.is_some() && order.profile.as_ref() != record.profile.as_ref() {
        return Err(IssueError::ProtocolViolation(
            ViolationKind::Order,
            "CA order omitted or selected a different certificate profile than requested",
        ));
    }
    if expected != actual
        || order.authorizations.len() > 100
        || order
            .authorizations
            .iter()
            .map(AcmeUrl::as_str)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != order.authorizations.len()
        || matches!(order.status, OrderStatus::Pending | OrderStatus::Valid)
            && order.expires.is_none()
    {
        return Err(IssueError::ProtocolViolation(
            ViolationKind::Order,
            "CA order identifiers, authorization URLs or expiry are invalid",
        ));
    }
    // RFC 8555 §7.4 allows the server to reorder arrays; compare authorization
    // URLs as a set while still rejecting a changed URL set or finalize URL.
    if let Some(previous) = &record.order {
        let previous_authz = previous
            .authorizations
            .iter()
            .map(AcmeUrl::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let current_authz = order
            .authorizations
            .iter()
            .map(AcmeUrl::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        if previous.finalize != order.finalize || previous_authz != current_authz {
            return Err(IssueError::ProtocolViolation(
                ViolationKind::Order,
                "order's immutable resource URLs changed",
            ));
        }
    }
    // RFC 9773 section 5 requires the exact submitted predecessor on every order
    // observation. Use durable request identity even if directory capabilities change.
    if let Some(expected) = &record.submitted_replaces
        && order.replaces.as_ref() != Some(expected)
    {
        return Err(IssueError::ProtocolViolation(
            ViolationKind::Order,
            "CA order omitted or changed the renewal replaces identifier",
        ));
    }
    Ok(order)
}

pub(super) fn schedule(record: &mut IssueRecord, response: &AcmeResponse, fallback: Duration) {
    let retry = crate::transport::retry_after(&response.headers);
    schedule_retry(record, retry.as_ref(), fallback);
}

pub(super) fn schedule_retry(
    record: &mut IssueRecord,
    retry: Option<&crate::transport::RetryAfter>,
    fallback: Duration,
) {
    let now = time::OffsetDateTime::now_utc();
    tracing::debug!(retry_after = ?retry, local_interval_ms = fallback.as_millis(), "Scheduling next CA poll");
    let (next, source) = poll_deadline(now, retry, fallback);
    if record.next_poll_at.is_none_or(|previous| next >= previous) {
        record.next_poll_at = Some(next);
        record.poll_wait_source = Some(source);
    }
}

// A zero or elapsed hint is not authority to delay a different order. Only
// the local anti-spin floor keeps this order from polling immediately.
fn poll_deadline(
    now: time::OffsetDateTime,
    retry: Option<&crate::transport::RetryAfter>,
    fallback: Duration,
) -> (time::OffsetDateTime, crate::issuance::PollWaitSource) {
    use crate::issuance::PollWaitSource::{LocalInterval, RetryAfter};
    let minimum = now.saturating_add(time::Duration::milliseconds(100));
    match retry.map(|hint| hint.deadline(now)) {
        Some(at) if at >= minimum => (at, RetryAfter),
        Some(_) => (minimum, LocalInterval),
        None => (
            now.saturating_add(time::Duration::try_from(fallback).unwrap_or(time::Duration::MAX))
                .max(minimum),
            LocalInterval,
        ),
    }
}

pub(super) fn completed(record: IssueRecord) -> IssueOutcome {
    let cleanup = record
        .authorizations
        .iter()
        .filter(|auth| auth.publication.cleanup_pending())
        .filter_map(|auth| auth.validation_requirement.clone())
        .collect();
    IssueOutcome::Completed {
        record: Box::new(record),
        cleanup,
    }
}

#[cfg(test)]
mod tests {
    use crate::issuance::service::response::{parse_order, poll_deadline};
    use crate::transport::AcmeResponse;
    use serde_json::json;

    fn record_with_profile(profile: Option<&str>) -> crate::issuance::IssueRecord {
        serde_json::from_value(json!({
            "challenge": "http-01",
            "solver_config": {},
            "solver_id": "standalone",
            "operation_id": "a".repeat(43),
            "name": "web",
            "created_at": "2026-01-01T00:00:00Z",
            "account_name": "default",
            "account_id": "stable",
            "account_thumbprint": "key",
            "directory": "https://ca.example/directory",
            "account_url": "https://ca.example/account",
            "key_algorithm": "ecdsa-p256",
            "identifiers": ["example.com"],
            "profile": profile,
            "lifecycle":{"state":"authorizing","order_url":"https://ca.example/order"},
            "authorizations": []
        }))
        .unwrap()
    }

    fn order_body(profile: Option<&str>) -> AcmeResponse {
        let mut body = json!({
            "status": "pending",
            "expires": "2099-01-01T00:00:00Z",
            "identifiers": [{"type": "dns", "value": "example.com"}],
            "authorizations": ["https://ca.example/authz"],
            "finalize": "https://ca.example/finalize"
        });
        if let Some(profile) = profile {
            body["profile"] = json!(profile);
        }
        AcmeResponse {
            status: reqwest::StatusCode::OK,
            headers: reqwest::header::HeaderMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
        }
    }

    #[test]
    fn poll_floor_is_local_even_when_a_zero_or_elapsed_hint_was_supplied() {
        use crate::issuance::PollWaitSource::{LocalInterval, RetryAfter as Server};
        use crate::transport::RetryAfter;
        use std::time::Duration;
        let now = time::OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1);
        let floor = now + time::Duration::milliseconds(100);
        let fallback = Duration::from_secs(5);
        // Vary the local clock, not the HTTP-date: Windows SystemTime has 100 ns ticks.
        let hint = RetryAfter::At(floor.into());
        for (observed, source) in [
            (floor, LocalInterval),
            (now + time::Duration::nanoseconds(1), LocalInterval),
            (now, Server),
            (now - time::Duration::nanoseconds(1), Server),
        ] {
            assert_eq!(
                poll_deadline(observed, Some(&hint), fallback),
                (
                    floor.max(observed + time::Duration::milliseconds(100)),
                    source
                )
            );
        }
        assert_eq!(
            poll_deadline(now, Some(&RetryAfter::Delay(Duration::ZERO)), fallback),
            (floor, LocalInterval)
        );
        assert_eq!(
            poll_deadline(now, None, fallback),
            (now + time::Duration::seconds(5), LocalInterval)
        );
    }

    #[test]
    fn order_authorization_lists_may_reorder_without_changing_urls() {
        let mut record = record_with_profile(None);
        record.identifiers = vec![
            crate::identifier::Identifier::new("a.example").unwrap(),
            crate::identifier::Identifier::new("b.example").unwrap(),
        ];
        let response = |authz: [&str; 2], finalize: &str| AcmeResponse {
            status: reqwest::StatusCode::OK,
            headers: reqwest::header::HeaderMap::new(),
            body: serde_json::to_vec(&json!({
                "status": "pending",
                "expires": "2099-01-01T00:00:00Z",
                "identifiers": [
                    {"type": "dns", "value": "a.example"},
                    {"type": "dns", "value": "b.example"}
                ],
                "authorizations": authz,
                "finalize": finalize
            }))
            .unwrap(),
        };
        // RFC 8555 §7.4 explicitly allows servers to reorder order arrays.
        let previous = parse_order(
            &response(
                ["https://ca.example/authz/1", "https://ca.example/authz/2"],
                "https://ca.example/finalize",
            ),
            &record,
        )
        .unwrap();
        record.order = Some(previous);
        parse_order(
            &response(
                ["https://ca.example/authz/2", "https://ca.example/authz/1"],
                "https://ca.example/finalize",
            ),
            &record,
        )
        .unwrap();
        // A changed set or finalize URL is still an immutable identity change.
        assert!(
            parse_order(
                &response(
                    ["https://ca.example/authz/1", "https://ca.example/authz/3"],
                    "https://ca.example/finalize",
                ),
                &record,
            )
            .is_err()
        );
        assert!(
            parse_order(
                &response(
                    ["https://ca.example/authz/1", "https://ca.example/authz/2"],
                    "https://ca.example/other-finalize",
                ),
                &record,
            )
            .is_err()
        );
    }

    #[test]
    fn explicit_profile_requires_an_echoing_order() {
        let record = record_with_profile(Some("shortlived"));
        parse_order(&order_body(Some("shortlived")), &record).unwrap();
        // Omitted echo or a different profile both change certificate content.
        for observed in [None, Some("classic")] {
            assert!(parse_order(&order_body(observed), &record).is_err());
        }
        // Without an explicit request, absence stays informational.
        let record = record_with_profile(None);
        parse_order(&order_body(Some("classic")), &record).unwrap();
        parse_order(&order_body(None), &record).unwrap();
    }
}
