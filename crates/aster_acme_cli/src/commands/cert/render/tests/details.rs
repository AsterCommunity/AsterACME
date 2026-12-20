//! Saved CA constraints and authorization instructions stay visible after module moves.
use crate::commands::cert::render::details::{authorization_lines, renewal_lines, request_lines};
use crate::commands::cert::render::tests::detailed_record;
use aster_acme::challenge::ChallengeMaterial;
use aster_acme::issuance::RenewalRetryState;
use aster_acme::issuance::Selection;
use time::Duration;

#[test]
fn renewal_details_show_saved_ari_and_effective_retry_without_rescheduling_history() {
    let mut record = detailed_record();
    let selection = Selection::InUse;
    let now = record.created_at;
    let plan = record.renewal.as_mut().unwrap();
    plan.source = aster_acme::renewal::RenewalSource::Ari;
    plan.suggested_window = Some(aster_acme_protocol::renewal::SuggestedWindow {
        start: now,
        end: now + Duration::days(1),
    });
    plan.next_check_at = Some(now + Duration::hours(1));
    plan.last_query_failed = true;
    plan.explanation_url = Some("https://ca.example/notice".into());
    record.renewal_retry = Some(RenewalRetryState {
        failures: 2,
        retry_at: Some(now + Duration::minutes(1)),
        ca_retry_at: Some(now + Duration::hours(2)),
        blocked_reason: None,
    });
    let text = renewal_lines(&record, selection, now, false).join("\n");
    for field in [
        "ARI window:",
        "ARI next check:",
        "query incomplete or failed; saved renewal time retained",
        "Renewal failures:",
        "CA Retry-After:",
        "https://ca.example/notice",
    ] {
        assert!(text.contains(field), "missing {field}: {text}");
    }
    let effective = crate::common::time::timestamp(Some(now + Duration::hours(2)));
    assert_eq!(text.matches(&effective).count(), 2);
    record.renewal_retry.as_mut().unwrap().blocked_reason =
        Some(aster_acme::issuance::BlockedReason::NewOrderOutcomeUnknown);
    let blocked = renewal_lines(&record, selection, now, false).join("\n");
    assert!(blocked.contains(
        "blocked: newOrder response does not establish whether the CA accepted the order"
    ));
    assert!(!blocked.contains("CA Retry-After:"));
    let selection = Selection::Historical;
    let history = renewal_lines(&record, selection, now, false).join("\n");
    assert!(history.contains("not scheduled (historical version)"));
    assert!(!history.contains("Automatic retry:"));
}

#[test]
fn authorization_details_escape_materials_and_keep_wildcard_and_status_observations() {
    let mut record = detailed_record();
    let selection = Selection::InUse;
    let token = aster_acme::challenge::ChallengeToken::new("token-with-enough-entropy-01").unwrap();
    let identifier = aster_acme::identifier::Identifier::new("example.com").unwrap();
    let thumbprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for (status, requirement) in [
        (
            "pending",
            ChallengeMaterial::Http01(
                aster_acme::challenge::http01::Http01Response::derive(
                    &identifier,
                    &token,
                    thumbprint,
                )
                .unwrap(),
            ),
        ),
        (
            "valid",
            ChallengeMaterial::TlsAlpn01(
                aster_acme::challenge::tls_alpn01::TlsAlpn01Response::derive(
                    &identifier,
                    &token,
                    thumbprint,
                )
                .unwrap(),
            ),
        ),
        (
            "expired",
            // TXT values are free text in a saved journal; they must be escaped.
            ChallengeMaterial::Dns01(aster_acme::challenge::dns01::Dns01Record {
                record_name: aster_acme::identifier::DnsName::new("_acme-challenge.example.com")
                    .unwrap(),
                txt_value: "exact\nbytes".into(),
            }),
        ),
    ] {
        record.authorizations = vec![serde_json::from_value(serde_json::json!({
            "url":"https://ca.example/auth", "resource":{"identifier":{"type":"dns","value":"example.com"},"status":status,"wildcard":true,"challenges":[]},
            "challenge_url":null,"validation_requirement":requirement,"publication":{"state":"not_prepared"},"acknowledgement":"not_submitted"
        })).unwrap()];
        let lines = authorization_lines(&record, false).join("\n");
        assert!(lines.contains(&format!("*.example.com | {status}")));
        assert!(lines.contains("Saved validation:"));
        assert!(!lines.contains("exact\nbytes"));
        if status == "pending" {
            assert!(
                lines.contains("File: .well-known/acme-challenge/token-with-enough-entropy-01")
            );
            assert!(lines.contains("Content (exact, no newline required):"));
        }
    }
    record.solver_id = "webroot".into();
    record.challenge = aster_acme::challenge::ChallengeKind::Http01;
    record.solver_config = serde_json::json!({"root":"/srv/www"});
    assert!(
        request_lines(&record, selection, record.created_at, false)
            .join("\n")
            .contains("Webroot:")
    );
    record.solver_id = "standalone".into();
    record.solver_config = serde_json::json!({"listen_address":"127.0.0.1:80"});
    assert!(
        request_lines(&record, selection, record.created_at, false)
            .join("\n")
            .contains("127.0.0.1:80")
    );
}

#[test]
fn request_details_display_the_published_chain_and_preference() {
    use aster_acme::issuance::{ChainIdentity, ChainName, ChainSelection};
    let mut record = detailed_record();
    let selection = Selection::InUse;
    record.chain_selection = Some(ChainSelection::Named {
        chain: ChainName::new("Root CA").unwrap(),
        remember: true,
        fingerprint_sha256: None,
    });
    record.selected_chain = Some(ChainIdentity {
        dn: "CN=Root CA,O=Issuer".into(),
        common_name: Some("Root CA".into()),
        fingerprint_sha256: "ab".repeat(32),
    });
    let text = request_lines(&record, selection, record.created_at, false).join("\n");
    assert!(text.contains("Preferred chain:") && text.contains("Published chain:"));
    assert!(text.contains(&format!("CN=Root CA,O=Issuer (sha256:{})", "ab".repeat(32))));
    record.chain_selection = Some(ChainSelection::Named {
        chain: ChainName::new("One-time CA").unwrap(),
        remember: false,
        fingerprint_sha256: None,
    });
    let once = request_lines(&record, selection, record.created_at, false).join("\n");
    assert!(once.contains("One-time chain:"));
    assert!(!once.contains("Preferred chain:"));
    record.chain_selection = Some(ChainSelection::Default);
    let default = request_lines(&record, selection, record.created_at, false).join("\n");
    assert!(default.contains("Chain policy:") && default.contains("CA default"));

    record.lifecycle = aster_acme::issuance::IssueLifecycle::Downloading {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    let selection = Selection::Historical;
    let pending = request_lines(&record, selection, record.created_at, false).join("\n");
    assert!(pending.contains("Selected chain:"));
    assert!(!pending.contains("Published chain:"));
}

#[test]
fn chain_fallback_is_preserved_in_single_and_batch_json_results() {
    use crate::commands::cert::render::{batch::batch, outcome::outcome};
    use crate::commands::cert::report::{
        CertificateResult, RenewalBatch, RenewalEntry, RenewalResult,
    };
    use crate::common::session::Format;
    use aster_acme::issuance::{ChainFallback, ChainFallbackReason, ChainName, IssueOutcome};

    for reason in [
        ChainFallbackReason::Unavailable,
        ChainFallbackReason::Ambiguous,
    ] {
        let mut record = detailed_record();
        record.chain_fallback = Some(ChainFallback {
            requested: ChainName::new("CN=Same CA").unwrap(),
            reason,
        });
        let issued = IssueOutcome::Completed {
            record: Box::new(record),
            cleanup: Vec::new(),
        };
        let root = std::path::Path::new("/data");
        let json: serde_json::Value =
            serde_json::from_str(&outcome(&issued, Format::plain(true), root).unwrap()).unwrap();
        let expected = serde_json::json!({"requested": "CN=Same CA", "reason": reason});
        assert_eq!(json["operation"]["chain_fallback"], expected);
        let (output, stdout, stderr) = crate::common::session::tests::session(true);
        let progress = crate::commands::cert::progress::Progress::new(output.clone());
        aster_acme::issuance::progress::IssueObserver::observe(
            &progress,
            &aster_acme::issuance::progress::IssueEvent::ChainSelectionUnavailable {
                requested: "CN=Same CA".into(),
                using: "CN=Same CA".into(),
                reason,
            },
        );
        output
            .finish(
                &serde_json::to_string(&json).unwrap(),
                crate::common::session::FinalChannel::Result,
            )
            .unwrap();
        assert_eq!(stderr.text(), "");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stdout.text()).unwrap(),
            json
        );
        let report = RenewalBatch {
            entries: vec![RenewalEntry {
                name: "example.com".into(),
                result: RenewalResult::Outcome(CertificateResult::Issuance(issued)),
            }],
            cancelled: false,
        };
        let batch_json: serde_json::Value =
            serde_json::from_str(&batch(&report, Format::plain(true), root).unwrap()).unwrap();
        assert_eq!(
            batch_json["results"][0]["result"]["operation"]["chain_fallback"],
            expected
        );
    }
}
