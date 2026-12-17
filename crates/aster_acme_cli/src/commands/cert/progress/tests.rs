use crate::commands::cert::progress::*;
use std::time::Duration;

#[test]
fn progress_displays_only_the_published_chain() {
    let (output, _, stderr) = crate::common::session::tests::session(false);
    let progress = Progress::new(output);
    progress.observe(&IssueEvent::ChainCandidatesObserved {
        available: vec![aster_acme::issuance::ChainIdentity {
            dn: "CN=Other".into(),
            common_name: Some("Other".into()),
            fingerprint_sha256: "00".repeat(32),
        }],
    });
    progress.observe(&IssueEvent::ChainSelected {
        chain: "CN=Published".into(),
    });
    assert_eq!(stderr.text().lines().count(), 1);
    assert!(stderr.text().contains("Certificate chain: CN=Published"));
}

#[test]
fn saved_events_identify_each_certificate_and_keep_json_silent() {
    for json in [false, true] {
        let (output, stdout, stderr) = crate::common::session::tests::session(json);
        let progress = Progress::new(output);
        for name in ["cdn.example.com-first", "cdn.example.com-second"] {
            progress.observe(&IssueEvent::CertificateSaved {
                name: aster_acme::issuance::CertificateName::new(name).unwrap(),
            });
        }
        assert_eq!(stdout.text(), "");
        let text = stderr.text();
        if json {
            assert_eq!(text, "");
        } else {
            assert_eq!(text.lines().count(), 2);
            for name in ["cdn.example.com-first", "cdn.example.com-second"] {
                assert!(text.contains(&format!("[OK]    Certificate {name} verified and saved")));
            }
        }
    }
}
#[test]
fn json_suppresses_progress_but_every_wait_source_is_visible() {
    let json = Progress::new(crate::common::session::OutputSession::new(true));
    assert!(!json.should_display(&IssueEvent::CreatingOrder {
        method: aster_acme::challenge::ChallengeKind::Dns01,
        solver_id: "manual_dns".into()
    }));
    let progress = Progress::new(crate::common::session::OutputSession::new(false));
    let wait = IssueEvent::Waiting {
        attempt: 1,
        limit: 30,
        source: aster_acme::issuance::PollWaitSource::RetryAfter,
        delay: Duration::from_secs(2),
    };
    assert!(progress.should_display(&wait));
    assert!(progress.should_display(&wait));
    let authorization = IssueEvent::AuthorizationObserved {
        identifier: "example.com".into(),
        status: AuthorizationStatus::Pending,
    };
    assert!(progress.should_display(&authorization));
    assert!(!progress.should_display(&authorization));
    assert!(progress.should_display(&IssueEvent::AuthorizationObserved {
        identifier: "example.com".into(),
        status: AuthorizationStatus::Valid
    }));
}
#[test]
fn advertised_capabilities_are_distinct_from_the_selected_renewal_strategy() {
    let mut directory:aster_acme_protocol::directory::Directory=serde_json::from_value(serde_json::json!({"newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account","newOrder":"https://ca.example/order","keyChange":"https://ca.example/key-change"})).unwrap();
    let mut record:aster_acme::issuance::IssueRecord=serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"web","created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key","directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],"phase":"creating_order","new_order_intent_saved":false,"authorizations":[],"finalize_submitted":"not_submitted"
    })).unwrap();
    assert!(protocol_messages(&directory, &record)[1].contains("Issuance strategy: RFC 8555"));
    record.renewal_of = Some(aster_acme::issuance::RenewalPredecessor {
        retained_validation: Vec::new(),
        operation_id: "old".into(),
        certificate_id: Some("a.b".into()),
    });
    let messages = protocol_messages(&directory, &record);
    assert!(messages[1].contains("does not advertise"));
    assert!(messages[2].contains("half") || messages[2].contains("2/3"));
    directory.renewal_info =
        Some(aster_acme_protocol::url::AcmeUrl::new("https://ca.example/ari").unwrap());
    let messages = protocol_messages(&directory, &record);
    assert!(messages[0].contains("RFC 9773 ARI"));
    assert!(messages[1].contains("RFC 9773 replaces"));
    record.renewal_of.as_mut().unwrap().certificate_id = None;
    assert!(protocol_messages(&directory, &record)[1].contains("no usable certificate identifier"));
}

#[test]
fn advertised_profiles_and_selected_profile_are_surfaced_to_the_operator() {
    let with_profiles: aster_acme_protocol::directory::Directory = serde_json::from_value(
        serde_json::json!({
            "newNonce": "https://ca.example/nonce", "newAccount": "https://ca.example/account",
            "newOrder": "https://ca.example/order", "keyChange": "https://ca.example/key-change",
            "renewalInfo": "https://ca.example/ari",
            "meta": {"profiles": {"classic": "https://ca.example/classic", "shortlived": "https://ca.example/shortlived"}}
        }),
    )
    .unwrap();
    let record_with_profile: aster_acme::issuance::IssueRecord =
        serde_json::from_value(serde_json::json!({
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
            "profile": "shortlived",
            "phase": "authorizing",
            "new_order_intent_saved": true,
            "finalize_submitted": "not_submitted",
            "authorizations": []
        }))
        .unwrap();
    let lines = protocol_messages(&with_profiles, &record_with_profile);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("CA certificate profiles (advertised): classic, shortlived")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("Certificate profile: shortlived")),
        "{lines:?}"
    );

    // No advertisement and no explicit selection: neither line appears.
    let plain: aster_acme_protocol::directory::Directory =
        serde_json::from_value(serde_json::json!({
            "newNonce": "https://ca.example/nonce", "newAccount": "https://ca.example/account",
            "newOrder": "https://ca.example/order", "keyChange": "https://ca.example/key-change",
            "renewalInfo": "https://ca.example/ari"
        }))
        .unwrap();
    let record_plain: aster_acme::issuance::IssueRecord =
        serde_json::from_value(serde_json::json!({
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
            "phase": "authorizing",
            "new_order_intent_saved": true,
            "finalize_submitted": "not_submitted",
            "authorizations": []
        }))
        .unwrap();
    let lines = protocol_messages(&plain, &record_plain);
    assert!(!lines.iter().any(|line| line.contains("profile")));
    let lines = protocol_messages(&plain, &record_plain);
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("Certificate profile:"))
    );
}
#[test]
fn chain_preference_and_selected_chain_are_surfaced_to_the_operator() {
    let directory: aster_acme_protocol::directory::Directory =
        serde_json::from_value(serde_json::json!({
            "newNonce": "https://ca.example/nonce", "newAccount": "https://ca.example/account",
            "newOrder": "https://ca.example/order", "keyChange": "https://ca.example/key-change",
            "renewalInfo": "https://ca.example/ari"
        }))
        .unwrap();
    let record: aster_acme::issuance::IssueRecord = serde_json::from_value(serde_json::json!({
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
        "chain_selection": {"named": {"chain": "CN=Mock Default CA", "remember": true}},
        "selected_chain": {
            "dn": "CN=Mock Default CA",
            "common_name": "Mock Default CA",
            "fingerprint_sha256": "00"
        },
        "phase": "authorizing",
        "new_order_intent_saved": true,
        "finalize_submitted": "not_submitted",
        "authorizations": []
    }))
    .unwrap();
    let lines = protocol_messages(&directory, &record);
    assert!(
        lines.iter().any(|line| {
            line.contains("Preferred certificate chain: soft preferred CN=Mock Default CA")
        }),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("Certificate chain: CN=Mock Default CA (sha256:00")),
        "{lines:?}"
    );

    // A CA-default preference reads differently from a named one.
    let default_only: aster_acme::issuance::IssueRecord =
        serde_json::from_value(serde_json::json!({
            "challenge": "http-01", "solver_config": {}, "solver_id": "standalone",
            "operation_id": "a".repeat(43), "name": "web",
            "created_at": "2026-01-01T00:00:00Z", "account_name": "default",
            "account_id": "stable", "account_thumbprint": "key",
            "directory": "https://ca.example/directory",
            "account_url": "https://ca.example/account", "key_algorithm": "ecdsa-p256",
            "identifiers": ["example.com"],
        "chain_selection": "default",
            "phase": "authorizing", "new_order_intent_saved": true,
            "finalize_submitted": "not_submitted", "authorizations": []
        }))
        .unwrap();
    let lines = protocol_messages(&directory, &default_only);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("Preferred certificate chain: CA default")),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("Certificate chain:")),
        "{lines:?}"
    );
}

#[test]
fn every_challenge_method_is_shown_with_its_uppercase_label() {
    use aster_acme::challenge::ChallengeKind;
    for (method, label) in [
        (ChallengeKind::Http01, "HTTP-01"),
        (ChallengeKind::Dns01, "DNS-01"),
        (ChallengeKind::DnsPersist01, "DNS-PERSIST-01"),
        (ChallengeKind::TlsAlpn01, "TLS-ALPN-01"),
    ] {
        let (output, _, stderr) = crate::common::session::tests::session(false);
        let progress = Progress::new(output);
        progress.observe(&IssueEvent::CreatingOrder {
            method,
            solver_id: "manual_dns".into(),
        });
        progress.observe(&IssueEvent::PublicationReady { method });
        let text = stderr.text();
        assert!(
            text.contains(&format!("Creating ACME order using manual_dns ({label})")),
            "{text}"
        );
        assert!(
            text.contains(&format!("{label} publication ready")),
            "{text}"
        );
    }
}
