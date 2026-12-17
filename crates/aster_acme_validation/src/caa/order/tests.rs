//! Directory/account/method adaptation is reusable by embedded workflows, not CLI.
use crate::caa::{LookupError, order::*};
use aster_acme_core::caa::{Observation as CaaObservation, Property};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
struct Fake {
    calls: AtomicUsize,
    slow: bool,
}
#[async_trait]
impl Lookup for Fake {
    async fn lookup(&self, _: &str) -> Result<Vec<Property>, LookupError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.slow {
            return std::future::pending().await;
        }
        Ok(vec![Property {
            critical: false,
            tag: "issue".into(),
            value: b"ca.example; accounturi=https://ca.example/account/1; validationmethods=dns-01"
                .to_vec(),
        }])
    }
}
fn record() -> IssueRecord {
    serde_json::from_value(serde_json::json!({"operation_id":"a".repeat(43),"name":"web","created_at":"2026-11-12T00:00:00Z","account_name":"default","account_id":"a".repeat(43),"directory":"https://ca.example/directory","account_url":"https://ca.example/account/1","account_thumbprint":"a".repeat(43),"key_algorithm":"ecdsa-p256","identifiers":["example.com"],"solver_id":"manual_dns","solver_config":{},"challenge":"dns-01","phase":"creating_order","new_order_intent_saved":false,"authorizations":[],"finalize_submitted":"not_submitted"})).unwrap()
}
#[tokio::test]
async fn directory_identity_is_required_and_request_inputs_reach_the_evaluator() {
    let lookup = Fake {
        calls: AtomicUsize::new(0),
        slow: false,
    };
    let checker = OrderCaa::new(&lookup, Runner::default());
    let mut directory = Directory {
        new_nonce: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/nonce").unwrap(),
        new_account: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/account").unwrap(),
        new_order: None,
        key_change: Some(
            aster_acme_protocol::url::AcmeUrl::new("https://ca.example/key-change").unwrap(),
        ),
        revoke_cert: None,
        renewal_info: None,
        meta: aster_acme_protocol::directory::DirectoryMeta::default(),
        extensions: std::collections::BTreeMap::new(),
    };
    let execution = ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(5)),
    };
    let mut saved = record();
    let report = checker.check(&directory, &saved, &execution).await.unwrap();
    assert!(matches!(
        report.observations[0].result,
        Err(Failure::Unavailable(
            Unavailability::CaaIdentitiesNotAdvertised
        ))
    ));
    assert_eq!(
        report.observations[0]
            .result
            .as_ref()
            .unwrap_err()
            .to_string(),
        "precheck configuration unavailable: CA directory does not advertise caaIdentities"
    );
    assert_eq!(lookup.calls.load(Ordering::SeqCst), 0);
    directory.meta.caa_identities = vec!["alternate.example".into(), "ca.example".into()];
    let report = checker.check(&directory, &saved, &execution).await.unwrap();
    assert_eq!(
        report.observations[0].result.as_ref().unwrap().observation,
        CaaObservation::Matches
    );
    saved.challenge = aster_acme::challenge::ChallengeKind::Http01;
    let report = checker.check(&directory, &saved, &execution).await.unwrap();
    assert_eq!(
        report.observations[0].result.as_ref().unwrap().observation,
        CaaObservation::NoMatch
    );
    execution.cancellation.cancel();
    assert!(matches!(
        checker.check(&directory, &saved, &execution).await,
        Err(Error::Interrupted)
    ));
}

#[test]
fn resolver_initialization_cause_survives_every_unavailable_report_entry() {
    let error = crate::resolver::InitializationError::SystemConfiguration(
        "failed to parse nameserver address: invalid IP address syntax".into(),
    );
    let reason = Unavailability::Resolver {
        detail: error.to_string(),
    };
    let report = unavailable(3, &reason);
    assert_eq!(report.observations.len(), 3);
    for (index, item) in report.observations.iter().enumerate() {
        assert_eq!(item.index, index);
        assert_eq!(
            item.result.as_ref().unwrap_err(),
            &Failure::Unavailable(reason.clone())
        );
    }
    assert_eq!(unavailable(0, &reason).observations.len(), 0);
}

struct Methods(&'static str);
#[async_trait]
impl Lookup for Methods {
    async fn lookup(&self, _: &str) -> Result<Vec<Property>, LookupError> {
        Ok(vec![Property {
            critical: false,
            tag: "issue".into(),
            value: format!("ca.example; validationmethods={}", self.0).into_bytes(),
        }])
    }
}

#[tokio::test]
async fn each_challenge_type_matches_its_rfc_8657_method_label() {
    use aster_acme::challenge::ChallengeKind;
    let mut directory = Directory {
        new_nonce: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/nonce").unwrap(),
        new_account: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/account").unwrap(),
        new_order: None,
        key_change: None,
        revoke_cert: None,
        renewal_info: None,
        meta: aster_acme_protocol::directory::DirectoryMeta::default(),
        extensions: std::collections::BTreeMap::new(),
    };
    directory.meta.caa_identities = vec!["ca.example".into()];
    let execution = ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(5)),
    };
    for (challenge, label) in [
        (ChallengeKind::Http01, "http-01"),
        (ChallengeKind::Dns01, "dns-01"),
        (ChallengeKind::DnsPersist01, "dns-persist-01"),
        (ChallengeKind::TlsAlpn01, "tls-alpn-01"),
    ] {
        let mut saved = record();
        saved.challenge = challenge;
        for (other, expected) in [
            (label, CaaObservation::Matches),
            ("other-01", CaaObservation::NoMatch),
        ] {
            let lookup = Methods(other);
            let report = OrderCaa::new(&lookup, Runner::default())
                .check(&directory, &saved, &execution)
                .await
                .unwrap();
            assert_eq!(
                report.observations[0].result.as_ref().unwrap().observation,
                expected,
                "{label} against {other}"
            );
        }
    }
}
