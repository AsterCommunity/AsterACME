use crate::{
    challenge::ChallengeKind,
    issuance::{IssueError, IssueRecord, authorization::prepare},
};
use aster_acme_protocol::directory::DirectoryMeta;
use serde_json::json;

fn record(method: ChallengeKind, expires: time::OffsetDateTime) -> IssueRecord {
    let mut challenge =
        json!({"type":method,"url":"https://ca.example/challenge","status":"pending"});
    match method {
        ChallengeKind::DnsPersist01 => challenge["issuerDomainNames"] = json!(["ca.example"]),
        ChallengeKind::Dns01 | ChallengeKind::Http01 | ChallengeKind::TlsAlpn01 => {
            challenge["token"] = json!("long-enough-opaque-challenge-token");
        }
    }
    serde_json::from_value(json!({
        "key_algorithm":"ecdsa-p256","challenge":method,"solver_config":{},"solver_id":"test","operation_id":"a".repeat(43),"name":"web",
        "created_at":"2026-11-14T00:00:00Z","account_name":"default","account_id":"stable","account_thumbprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "directory":"https://ca.example/directory","account_url":"https://ca.example/acct/123","identifiers":["example.com"],
        "phase":"authorizing","new_order_intent_saved":true,"finalize_submitted":"not_submitted",
        "authorizations":[{"url":"https://ca.example/auth","resource":{"identifier":{"type":"dns","value":"example.com"},
            "status":"pending","expires":expires.format(&time::format_description::well_known::Rfc3339).unwrap(),"challenges":[challenge]},
            "challenge_url":null,"validation_requirement":null,"cleanup_pending":false,"acknowledgement":"not_submitted"}]
    })).unwrap()
}

#[test]
fn authorization_expiry_is_deterministic_at_the_exact_instant_for_every_method() {
    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let directory: DirectoryMeta =
        serde_json::from_value(json!({"accountHashPrefix":"https://ca.example/hash/"})).unwrap();
    for method in [
        ChallengeKind::Dns01,
        ChallengeKind::DnsPersist01,
        ChallengeKind::Http01,
        ChallengeKind::TlsAlpn01,
    ] {
        for delta in [-1, 0, 1] {
            let mut record = record(method, now + time::Duration::nanoseconds(delta));
            let result = prepare(&mut record, &directory, now);
            if delta <= 0 {
                assert!(matches!(result, Err(IssueError::Expired)));
                assert_eq!(record.authorizations[0].validation_requirement, None);
            } else {
                assert_eq!(result.unwrap()[0].kind(), method);
                assert_eq!(
                    record.authorizations[0].cleanup_pending,
                    method.publication_lifetime()
                        == crate::challenge::PublicationLifetime::Temporary
                );
            }
        }
    }
}

/// The helper's DNS identifiers replaced by an IP: the record `identifiers`
/// parse back through the String serde path into the IP variant, and the
/// authorization resource carries RFC 8738 wire type "ip".
fn ip_record(method: ChallengeKind, expires: time::OffsetDateTime) -> IssueRecord {
    let mut value = serde_json::to_value(record(method, expires)).unwrap();
    value["identifiers"] = json!(["192.0.2.1"]);
    value["authorizations"][0]["resource"]["identifier"] = json!({"type":"ip","value":"192.0.2.1"});
    serde_json::from_value(value).unwrap()
}

#[test]
fn dns01_guard_rejects_ip_identifiers_before_any_material_is_derived() {
    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let directory: DirectoryMeta =
        serde_json::from_value(json!({"accountHashPrefix":"https://ca.example/hash/"})).unwrap();
    let mut record = ip_record(ChallengeKind::Dns01, now + time::Duration::hours(1));
    let message = match prepare(&mut record, &directory, now) {
        Err(IssueError::InvalidInput(message)) => message,
        other => panic!("dns-01 must not acknowledge an IP identifier: {other:?}"),
    };
    assert!(
        message.contains("cannot validate"),
        "unexpected guard message: {message}"
    );
    // Nothing was derived or acknowledged ahead of the identifier-kind guard.
    assert_eq!(record.authorizations[0].validation_requirement, None);
    assert_eq!(record.authorizations[0].challenge_url, None);
}

#[test]
fn http01_prepares_ip_identifiers_through_the_same_prepare_path() {
    use aster_acme_protocol::url::AcmeUrl;
    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let directory: DirectoryMeta =
        serde_json::from_value(json!({"accountHashPrefix":"https://ca.example/hash/"})).unwrap();
    let mut record = ip_record(ChallengeKind::Http01, now + time::Duration::hours(1));
    let outstanding = prepare(&mut record, &directory, now).unwrap();
    assert_eq!(outstanding.len(), 1);
    assert_eq!(outstanding[0].kind(), ChallengeKind::Http01);
    // The offered http-01 challenge was selected and acknowledged.
    assert_eq!(
        record.authorizations[0]
            .challenge_url
            .as_ref()
            .map(AcmeUrl::as_str),
        Some("https://ca.example/challenge")
    );
    assert!(record.authorizations[0].validation_requirement.is_some());
}
