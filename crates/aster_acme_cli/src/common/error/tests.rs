use crate::common::error::*;
use aster_acme_protocol::problem::ProblemKind;

#[test]
fn unavailable_chain_lists_each_candidate_on_its_own_row() {
    let error = ContextError {
        context: "Issuance".into(),
        source: Box::new(aster_acme::issuance::IssueError::ChainUnavailable {
            requested: "Missing".into(),
            available: ["CN=Default,O=CA", "CN=Alternate,O=CA\nunsafe"]
                .map(|dn| aster_acme::issuance::ChainIdentity {
                    dn: dn.into(),
                    common_name: None,
                    fingerprint_sha256: "ab".repeat(32),
                })
                .into(),
        }),
    };
    let human = render(&error, crate::common::session::Format::plain(false)).unwrap();
    let fingerprint = "ab".repeat(32);
    assert!(
        human.contains(&format!(
            "\n    - CN=Default,O=CA — sha256:{fingerprint} (CA default)\n    - CN=Alternate,O=CA\\nunsafe — sha256:{fingerprint}\n"
        )),
        "{human}"
    );
    let machine = render(&error, crate::common::session::Format::plain(true)).unwrap();
    let json: serde_json::Value = serde_json::from_str(&machine).unwrap();
    assert!(
        json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("CN=Default,O=CA")
    );
}

#[test]
fn rejected_bad_nonce_retry_keeps_rejection_and_preparation_failure_in_json() {
    use aster_acme::account::ContactUpdateError;
    for source in [
        TransportError::MissingNonce,
        TransportError::Crypto(aster_acme::crypto::CryptoError::Signing),
    ] {
        let rejection = TransportError::Problem {
            status: 400,
            problem: Box::new(aster_acme_protocol::problem::Problem {
                kind: ProblemKind::BadNonce,
                detail: Some("nonce expired".into()),
                instance: None,
                subproblems: vec![],
                extensions: serde_json::Map::new(),
            }),
            retry_after: None,
        };
        let error = ContactUpdateError::Rejected(Box::new(AccountError::Transport(
            TransportError::RetryPreparation {
                rejection: Box::new(rejection),
                source: Box::new(source),
            },
        )));
        let json: serde_json::Value = serde_json::from_str(
            &render(&error, crate::common::session::Format::plain(true)).unwrap(),
        )
        .unwrap();
        let message = json["error"]["message"].as_str().unwrap();
        assert!(message.contains("explicitly rejected"), "{message}");
        assert!(
            message.contains("HTTP 400") && message.contains("nonce expired"),
            "{message}"
        );
        assert!(
            message.contains("no replacement request was sent"),
            "{message}"
        );
        assert!(
            message.contains("Replay-Nonce") || message.contains("signing failed"),
            "{message}"
        );
        assert!(!message.contains("were not submitted"), "{message}");
    }
}

#[test]
fn contact_errors_keep_submission_phase_and_actionable_ca_diagnostics() {
    use aster_acme::account::ContactUpdateError;
    let source = || Box::new(AccountError::InvalidContact);
    for error in [
        ContactUpdateError::NotSubmitted(source()),
        ContactUpdateError::Rejected(source()),
    ] {
        let (message, hint) = diagnostic(&error);
        assert!(message.contains("not changed") || message.contains("did not change"));
        assert!(hint.unwrap().contains("--contact"));
    }
    let (_, hint) = diagnostic(&ContactUpdateError::Unconfirmed(Box::new(
        AccountError::InvalidResponse,
    )));
    assert!(hint.unwrap().contains("do not automatically replay"));
}

#[test]
fn contextual_errors_retain_cancellation_and_typed_recovery_hints() {
    let cancelled = ContextError {
        context: "the terms delegation was not saved".into(),
        source: Box::new(crate::common::terminal::Canceled),
    };
    let nested = ContextError {
        context: "Contacts were updated at the CA".into(),
        source: Box::new(cancelled),
    };
    assert_eq!(
        exit_status(&nested),
        crate::common::session::ExitStatus::Cancelled
    );
    let (message, _) = diagnostic(&nested);
    assert!(message.contains("Contacts were updated at the CA"));
    assert_eq!(message.matches("Canceled;").count(), 1);

    let failed = ContextError {
        context: "the terms delegation was not saved".into(),
        source: Box::new(AccountError::IdentityMismatch(
            aster_acme::account::MismatchKind::Snapshot,
        )),
    };
    assert_eq!(
        exit_status(&failed),
        crate::common::session::ExitStatus::Failed
    );
    let json = render(&failed, crate::common::session::Format::plain(true)).unwrap();
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(
        json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("does not match")
    );
    assert!(
        json["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("original account key")
    );
}

#[test]
fn missing_account_is_actionable_and_not_a_debug_dump() {
    let error = TransportError::Problem {
        status: 400,
        problem: Box::new(aster_acme_protocol::problem::Problem {
            kind: ProblemKind::AccountDoesNotExist,
            detail: Some("No account exists with the provided key".into()),
            instance: None,
            subproblems: vec![],
            extensions: serde_json::Map::new(),
        }),
        retry_after: None,
    };
    let (message, hint) = diagnostic(&AccountError::Transport(error));
    assert!(message.contains("not registered"));
    assert!(hint.unwrap().contains("--accept-terms"));
    assert!(!message.contains("Problem {"));
}
#[test]
fn terms_required_hint_offers_explicit_consent_and_delegation() {
    let url = "https://ca.example/terms".to_owned();
    let (message, hint) = diagnostic(&AccountError::TermsRequired(url));
    assert!(message.contains("agreement"), "{message}");
    let hint = hint.unwrap();
    assert!(hint.contains("--accept-terms"), "{hint}");
    assert!(
        hint.contains("account update --auto-accept-new-terms"),
        "{hint}"
    );
}

#[test]
fn terminal_controls_are_escaped_and_plain_output_has_no_ansi() {
    assert_eq!(safe("bad\x1b[2J\n"), "bad\\u{1b}[2J\\n");
    assert_eq!(styled("error", Style::Red, false), "error");
    assert!(styled("error", Style::Red, true).starts_with('\x1b'));
}

#[test]
fn rate_limit_guidance_formats_delays_dates_and_missing_headers() {
    assert!(
        retry_hint(Some(&RetryAfter::Delay(std::time::Duration::from_secs(60))))
            .contains("60 seconds")
    );
    assert!(
        retry_hint(Some(&RetryAfter::At(std::time::UNIX_EPOCH)))
            .contains("1970-01-01 00:00:00 UTC")
    );
    assert!(!retry_hint(None).contains("None"));
}

#[test]
fn dns_provider_diagnostics_keep_safe_provider_codes_and_hide_raw_messages() {
    let mut provider = aster_acme_dns::ProviderError::new(
        aster_acme_dns::ProviderErrorCode::InvalidRequest,
        "DNS API rejected or did not confirm the request",
        aster_acme_dns::SideEffect::None,
    );
    provider.api_operation = Some("DescribeRecordList".into());
    provider.provider_code = Some("InvalidParameterValue.DomainId".into());
    let error = aster_acme::issuance::IssueError::DnsProvider(
        aster_acme_dns::ProviderFailure::Provider(provider),
    );
    let (message, hint) = diagnostic(&error);
    // The context is rendered once, by the provider error itself.
    assert_eq!(message.matches("InvalidParameterValue.DomainId").count(), 1);
    assert!(message.contains("API request: DescribeRecordList"));
    assert!(hint.unwrap().contains("API request"));
    assert!(!message.contains("secret"));
    let mut provider = aster_acme_dns::ProviderError::new(
        aster_acme_dns::ProviderErrorCode::InvalidRequest,
        "DNS API rejected",
        aster_acme_dns::SideEffect::None,
    );
    provider.provider_code = Some("bad code\nsecret".into());
    let unsafe_provider = aster_acme::issuance::IssueError::DnsProvider(
        aster_acme_dns::ProviderFailure::Provider(provider),
    );
    let (message, _) = diagnostic(&unsafe_provider);
    assert!(!message.contains("bad code"));
    assert!(!message.contains("secret"));
}

#[test]
fn missing_local_account_points_to_name_and_data_directory_in_a_separate_hint() {
    let error = MissingLocalAccount {
        name: "work".into(),
    };
    let (message, hint) = diagnostic(&error);
    assert_eq!(message, "No local account named 'work'.");
    let hint = hint.unwrap();
    assert!(hint.contains("--data-dir"));
    assert!(hint.contains("--name"));
    assert!(hint.contains("account list"));
    assert!(!hint.contains("--ca-directory"));
}

#[test]
fn invalid_resource_problem_is_not_reported_as_http_failure_or_a_resume_action() {
    let problem = serde_json::from_value(serde_json::json!({"type":"urn:ietf:params:acme:error:unauthorized","detail":"HTTP returned 404","subproblems":[{"type":"urn:ietf:params:acme:error:connection","detail":"Connection refused","identifier":{"type":"dns","value":"example.com"}}]})).unwrap();
    let error = aster_acme::issuance::IssueError::InvalidOrder {
        problem: Some(Box::new(problem)),
    };
    let (message, hint) = diagnostic(&error);
    assert!(
        message.contains("HTTP returned 404")
            && message.contains("example.com")
            && message.contains("Connection refused")
    );
    assert!(!message.contains("HTTP 400"));
    assert!(hint.unwrap().contains("cannot be resumed"));
    let (message, _) =
        diagnostic(&aster_acme::issuance::IssueError::InvalidOrder { problem: None });
    assert!(message.contains("did not provide problem details"));
}

#[test]
fn cancellation_timeout_and_uncertain_mutations_share_recovery_guidance() {
    for error in [
        aster_acme::issuance::IssueError::Cancelled,
        aster_acme::issuance::IssueError::TimedOut,
        aster_acme::issuance::IssueError::MutationUncertain("finalize"),
    ] {
        let (message, hint) = diagnostic(&error);
        assert_ne!(message, "");
        let hint = hint.unwrap();
        assert!(hint.contains("cert issue --resume"));
        assert!(hint.contains("--operation"));
        assert!(hint.contains("Saved validation files"));
    }
}

#[test]
fn maintenance_readback_renders_both_causes_with_their_provider_codes_once() {
    use aster_acme::issuance::IssueError;
    let provider = || {
        let mut error = aster_acme_dns::ProviderError::new(
            aster_acme_dns::ProviderErrorCode::InvalidRequest,
            "DNS API rejected or did not confirm the request",
            aster_acme_dns::SideEffect::None,
        );
        error.provider_code = Some("Record.Conflict".into());
        IssueError::DnsProvider(aster_acme_dns::ProviderFailure::Provider(error))
    };
    let (message, _) = diagnostic(&provider());
    assert_eq!(message.matches("provider code: Record.Conflict").count(), 1);
    let readback = IssueError::MaintenanceReadback {
        operation: Box::new(provider()),
        readback: Box::new(IssueError::Store(
            aster_acme::storage::issuance::CertStoreError::Worker {
                path: "certs/web".into(),
            },
        )),
    };
    let (message, _) = diagnostic(&readback);
    assert_eq!(
        message.matches("provider code: Record.Conflict").count(),
        1,
        "{message}"
    );
    assert!(message.contains("latest saved state could not be read"));
}

#[test]
fn an_ip_identifier_mismatch_names_the_method_in_its_display_spelling() {
    let error = aster_acme::issuance::IssueError::IdentifierKindMismatch {
        method: aster_acme::challenge::ChallengeKind::Dns01,
    };
    assert_eq!(error.to_string(), "dns-01 cannot validate IP identifiers");
    let (message, hint) = diagnostic(&error);
    assert_eq!(message, "DNS-01 cannot validate IP identifiers.");
    assert!(hint.unwrap().contains("tls_alpn"));
}
