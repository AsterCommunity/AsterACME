//! Recovery ambiguity and primary-domain command contracts.

use crate::app::Args;
use aster_acme::issuance::Selection;
use clap::Parser;

#[test]
fn issue_arguments_keep_resume_and_new_requests_separate() {
    for arguments in [
        vec!["cert", "issue", "-c", "manual_dns"],
        vec![
            "cert",
            "issue",
            "-d",
            "Example.com",
            "-d",
            "*.example.com",
            "-c",
            "manual_dns",
        ],
        vec!["cert", "issue", "--resume", "example.com"],
        vec![
            "cert",
            "issue",
            "-d",
            "example.com",
            "-a",
            "work",
            "-n",
            "example",
            "-c",
            "manual_dns",
        ],
    ] {
        assert!(Args::try_parse_from(std::iter::once("aster-acme").chain(arguments)).is_ok());
    }
    for arguments in [
        vec![
            "cert",
            "issue",
            "--resume",
            "example.com",
            "-d",
            "other.com",
        ],
        vec![
            "cert",
            "issue",
            "-d",
            "example.com",
            "--operation",
            "id",
            "-c",
            "manual_dns",
        ],
        vec!["order", "create"],
        vec!["order", "show", "example.com", "--skip-dns-check"],
    ] {
        let parsed = Args::try_parse_from(std::iter::once("aster-acme").chain(arguments.clone()));
        assert!(parsed.is_err(), "unexpectedly accepted {arguments:?}");
    }
}

/// A historical generation; tests select one explicitly.
fn record(id: char, created: &str) -> aster_acme::issuance::Generation {
    aster_acme::issuance::Generation {
        record: saved(id, created),
        selection: Selection::Historical,
        deployments: 0,
    }
}

fn saved(id: char, created: &str) -> aster_acme::issuance::IssueRecord {
    serde_json::from_value(serde_json::json!({
        "operation_id":id.to_string().repeat(43),"name":"example.com","created_at":created,
        "account_name":"default","account_id":"account","directory":"https://ca.example/directory",
        "account_url":"https://ca.example/account","account_thumbprint":"key","identifiers":["example.com"],
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","lifecycle":{"state":"planned"},"order":null,
        "authorizations":[],"next_poll_at":null
    })).unwrap()
}

#[test]
fn recovery_uses_exact_request_when_ambiguous_and_does_not_guess_newest() {
    let name = aster_acme::issuance::CertificateName::new("example.com").unwrap();
    let first = record('a', "2026-01-01T00:00:00Z");
    let mut second = record('b', "2026-02-01T00:00:00Z");
    assert!(
        select_projected(
            vec![first.clone(), second.clone()],
            &name,
            None,
            TestSelection::Unfinished,
            &crate::common::session::OutputSession::new(true)
        )
        .is_err()
    );
    assert_eq!(
        select_projected(
            vec![first.clone(), second.clone()],
            &name,
            Some(&first.record.operation_id),
            TestSelection::Unfinished,
            &crate::common::session::OutputSession::new(true)
        )
        .unwrap()
        .record
        .operation_id,
        first.record.operation_id
    );
    assert!(
        select_projected(
            vec![first.clone()],
            &name,
            Some("missing"),
            TestSelection::Unfinished,
            &crate::common::session::OutputSession::new(true)
        )
        .is_err()
    );
    second.record.lifecycle = aster_acme::issuance::IssueLifecycle::Completed {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    assert_eq!(
        select_projected(
            vec![first.clone(), second],
            &name,
            None,
            TestSelection::Unfinished,
            &crate::common::session::OutputSession::new(true)
        )
        .unwrap()
        .record
        .operation_id,
        first.record.operation_id
    );
    assert!(
        select_projected(
            vec![],
            &name,
            None,
            TestSelection::Unfinished,
            &crate::common::session::OutputSession::new(true)
        )
        .is_err()
    );
    let text = crate::commands::cert::render::inspection::show(
        &crate::commands::cert::render::tests::inspected(std::slice::from_ref(&first)),
        crate::common::session::Format::plain(false),
        false,
        crate::commands::cert::render::inspection::DetailView::InUse,
    )
    .unwrap();
    assert!(
        text.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .contains("Requested: 2026-01-01")
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &crate::commands::cert::render::inspection::show(
                &crate::commands::cert::render::tests::inspected(&[first]),
                crate::common::session::Format::plain(true),
                false,
                crate::commands::cert::render::inspection::DetailView::InUse
            )
            .unwrap()
        )
        .unwrap()[0]["created_at"],
        "2026-01-01T00:00:00Z"
    );
}

#[test]
fn one_challenge_option_selects_publication_without_exposing_wire_method() {
    use clap::CommandFactory;
    for arguments in [
        vec!["cert", "issue", "-d", "example.com", "-c", "manual_dns"],
        vec!["cert", "issue", "-d", "example.com", "-c", "manual_dns"],
    ] {
        let parsed = Args::try_parse_from(std::iter::once("aster-acme").chain(arguments)).unwrap();
        let crate::app::Command::Cert { command } = parsed.command else {
            panic!("expected certificate command");
        };
        let crate::commands::cert::args::CertCommand::Issue(args) = command else {
            panic!("expected issue");
        };
        assert!(matches!(
            args.challenge,
            Some(crate::commands::cert::validation::ValidationMethod::ManualDns)
        ));
    }
    for flag in [
        vec!["-c", "dns-01"],
        vec!["--solver", "manual_dns"],
        vec!["-c", "standalone"],
    ] {
        assert!(
            Args::try_parse_from(
                [
                    "aster-acme",
                    "cert",
                    "issue",
                    "-d",
                    "example.com",
                    "-c",
                    "manual_dns"
                ]
                .into_iter()
                .chain(flag)
            )
            .is_err()
        );
    }
    let mut root = Args::command();
    let cert = root.find_subcommand_mut("cert").unwrap();
    let issue = cert.find_subcommand_mut("issue").unwrap();
    let help = issue.render_long_help().to_string();
    assert!(help.contains("manual_dns"));
    assert!(!help.contains("--solver"));
    assert!(!help.contains("dns-01"));
}

#[test]
fn manual_action_is_a_warning_but_json_retains_a_typed_action_result() {
    let record = saved('a', "2026-01-01T00:00:00Z");
    let outcome = aster_acme::issuance::IssueOutcome::ActionRequired {
        record: Box::new(record),
        records: vec![aster_acme::challenge::ChallengeMaterial::Dns01(
            aster_acme::challenge::dns01::Dns01Record {
                record_name: aster_acme::identifier::DnsName::new("_acme-challenge.example.com")
                    .unwrap(),
                txt_value: "opaque-TXT-value".into(),
            },
        )],
    };
    let root = std::path::Path::new("/private/tmp/fixture");
    let text = crate::commands::cert::render::outcome::outcome(
        &outcome,
        crate::common::session::Format::plain(false),
        root,
    )
    .unwrap();
    assert!(text.starts_with("[WARN] Action required for example.com"));
    assert!(text.contains("opaque-TXT-value"));
    assert!(text.contains("--resume 'example.com'"));
    let json = crate::commands::cert::render::outcome::outcome(
        &outcome,
        crate::common::session::Format::plain(true),
        root,
    )
    .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["status"], "action_required");
    assert!(!json.contains("[WARN]"));
    assert!(!json.contains('\x1b'));
}

#[test]
fn issued_certificate_has_a_done_summary_and_independent_manual_cleanup() {
    let outcome = aster_acme::issuance::IssueOutcome::Completed {
        record: Box::new(saved('a', "2026-01-01T00:00:00Z")),
        cleanup: vec![aster_acme::challenge::ChallengeMaterial::Dns01(
            aster_acme::challenge::dns01::Dns01Record {
                record_name: aster_acme::identifier::DnsName::new("_acme-challenge.example.com")
                    .unwrap(),
                txt_value: "manual-value".into(),
            },
        )],
    };
    let text = crate::commands::cert::render::outcome::outcome(
        &outcome,
        crate::common::session::Format::plain(false),
        std::path::Path::new("/private/tmp/fixture"),
    )
    .unwrap();
    assert!(text.starts_with("[DONE] Issued certificate example.com"));
    assert!(text.contains("manual-value"));
    assert!(text.contains("fullchain.pem"));
    assert!(text.contains("private-key.pem"));
    let json = crate::commands::cert::render::outcome::outcome(
        &outcome,
        crate::common::session::Format::plain(true),
        std::path::Path::new("/private/tmp/fixture"),
    )
    .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap()["status"],
        "completed"
    );
    assert!(!json.contains("[DONE]"));
}

#[test]
fn order_list_is_a_compact_aligned_table_and_show_keeps_full_details() {
    let mut first = record('a', "2026-01-01T00:00:00Z");
    let second = record('b', "2026-02-01T00:00:00Z");
    first.record.name = aster_acme::issuance::CertificateName::new("long.example.com").unwrap();
    let text = crate::commands::cert::render::inspection::list(
        &crate::commands::cert::render::tests::listed(&[first.clone(), second.clone()]),
        crate::common::session::Format::plain(false),
    )
    .unwrap();
    let lines = text.lines().collect::<Vec<_>>();
    assert!(lines[1].contains("REQUESTED (UTC)"));
    assert_eq!(lines[2].find("2026-01-01"), lines[3].find("2026-02-01"));
    assert!(!text.contains("https://"));
    assert!(!text.contains(&first.record.operation_id));
    assert!(!text.contains("  Request:"));
    assert!(
        crate::commands::cert::render::inspection::show(
            &crate::commands::cert::render::tests::inspected(std::slice::from_ref(&first)),
            crate::common::session::Format::plain(false),
            false,
            crate::commands::cert::render::inspection::DetailView::InUse
        )
        .unwrap()
        .contains(&first.record.operation_id)
    );
    let json = crate::commands::cert::render::inspection::list(
        &crate::commands::cert::render::tests::listed(&[first, second]),
        crate::common::session::Format::plain(true),
    )
    .unwrap();
    assert!(
        serde_json::from_str::<serde_json::Value>(&json)
            .unwrap()
            .is_array()
    );
    assert_eq!(
        crate::commands::cert::render::inspection::list(
            &crate::commands::cert::render::tests::listed(&[]),
            crate::common::session::Format::plain(false)
        )
        .unwrap(),
        "No saved certificate requests."
    );
}

#[test]
fn selection_labels_only_show_primary_domain_fixed_time_and_status() {
    let first = record('a', "2026-01-01T00:00:00.123456Z");
    let second = record('b', "2026-01-01T00:00:00.999999Z");
    let name_label = crate::commands::cert::selection::certificate_label(
        &first,
        crate::commands::cert::selection::CertificateLabel::Standard,
    );
    assert_eq!(
        name_label,
        "example.com | example.com | 2026-01-01 00:00:00 UTC | creating order"
    );
    let mut in_use = first.clone();
    in_use.selection = Selection::InUse;
    assert!(
        !crate::commands::cert::selection::certificate_label(
            &in_use,
            crate::commands::cert::selection::CertificateLabel::Standard
        )
        .ends_with(" | in use")
    );
    assert!(crate::commands::cert::selection::choice_label(&in_use).ends_with(" | in use"));
    let label = crate::commands::cert::selection::choice_label(&first);
    assert_eq!(
        label,
        "example.com | 2026-01-01 00:00:00 UTC | creating order"
    );
    assert_eq!(
        label,
        crate::commands::cert::selection::choice_label(&second)
    );
    assert!(!label.contains("https://"));
    assert!(!label.contains(&first.record.operation_id));
}

#[test]
fn deployment_labels_show_binding_count_without_changing_standard_labels() {
    let mut record = record('a', "2026-01-01T00:00:00Z");
    let standard = crate::commands::cert::selection::certificate_label(
        &record,
        crate::commands::cert::selection::CertificateLabel::Standard,
    );
    for (count, expected) in [(0, "none"), (1, "1"), (2, "2")] {
        record.deployments = count;
        let label = crate::commands::cert::selection::certificate_label(
            &record,
            crate::commands::cert::selection::CertificateLabel::Deployment,
        );
        assert_eq!(label, format!("{standard} | deployments: {expected}"));
        assert_eq!(
            crate::commands::cert::selection::certificate_label(
                &record,
                crate::commands::cert::selection::CertificateLabel::Standard
            ),
            standard
        );
    }
    record.record.lifecycle = aster_acme::issuance::IssueLifecycle::Authorizing {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    record.deployments = 0;
    let label = crate::commands::cert::selection::certificate_label(
        &record,
        crate::commands::cert::selection::CertificateLabel::Deployment,
    );
    assert!(label.contains("authorizing domains | deployments: none"));
}

#[test]
fn cert_show_without_name_defers_to_interaction_but_never_prompts_scripts() {
    assert!(Args::try_parse_from(["aster-acme", "cert", "show"]).is_ok());
    let first = record('a', "2026-01-01T00:00:00Z");
    assert!(
        crate::commands::cert::selection::certificate_name(
            std::slice::from_ref(&first),
            None,
            None,
            crate::commands::cert::selection::CertificateLabel::Standard,
            &crate::common::session::OutputSession::new(true)
        )
        .is_err()
    );
    assert_eq!(
        crate::commands::cert::selection::certificate_name(
            std::slice::from_ref(&first),
            None,
            Some(&first.record.operation_id),
            crate::commands::cert::selection::CertificateLabel::Standard,
            &crate::common::session::OutputSession::new(true)
        )
        .unwrap(),
        first.record.name
    );
    assert_eq!(
        crate::commands::cert::selection::certificate_name(
            &[],
            Some("example.com"),
            None,
            crate::commands::cert::selection::CertificateLabel::Standard,
            &crate::common::session::OutputSession::new(true)
        )
        .unwrap()
        .as_str(),
        "example.com"
    );
    assert!(
        crate::commands::cert::selection::certificate_name(
            &[],
            None,
            Some("missing"),
            crate::commands::cert::selection::CertificateLabel::Standard,
            &crate::common::session::OutputSession::new(true)
        )
        .is_err()
    );
    for arguments in [
        ["aster-acme", "order", "list"],
        ["aster-acme", "order", "show"],
    ] {
        assert!(Args::try_parse_from(arguments).is_err());
    }
}

#[test]
fn deployment_selection_only_resolves_names_from_storage_candidates() {
    let current = record('a', "2026-01-01T00:00:00Z");
    assert!(
        crate::commands::cert::selection::deployment_certificate_name(
            &[],
            None,
            &crate::common::session::OutputSession::new(true),
        )
        .unwrap_err()
        .to_string()
        .contains("No completed, non-revoked in-use certificates")
    );
    assert_eq!(
        crate::commands::cert::selection::deployment_certificate_name(
            std::slice::from_ref(&current),
            Some("example.com"),
            &crate::common::session::OutputSession::new(true),
        )
        .unwrap(),
        current.record.name
    );
    assert!(
        crate::commands::cert::selection::deployment_certificate_name(
            std::slice::from_ref(&current),
            Some("other.example.com"),
            &crate::common::session::OutputSession::new(true),
        )
        .is_err()
    );
}

#[test]
fn verification_source_is_explicit_in_text_and_json() {
    use aster_acme_core::revocation::RevocationState;
    let mut record = record('a', "2026-01-01T00:00:00Z");
    for state in [
        RevocationState::NotRequested,
        RevocationState::Pending,
        RevocationState::Confirmed,
    ] {
        record.record.revocation = crate::commands::cert::render::tests::revocation_in(state);
        for verified in [false, true] {
            let text = crate::commands::cert::render::inspection::show(
                &crate::commands::cert::render::tests::inspected(std::slice::from_ref(&record)),
                crate::common::session::Format::plain(false),
                verified,
                crate::commands::cert::render::inspection::DetailView::InUse,
            )
            .unwrap();
            let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(normalized.contains(if verified {
                "CA query: order and authorizations refreshed"
            } else {
                "CA query: not performed (local data only)"
            }));
            let (source, label) = match state {
                RevocationState::Confirmed => {
                    ("saved_ca_response", "Revocation source: saved CA response")
                }
                RevocationState::NotRequested | RevocationState::Pending => {
                    ("local_state", "Revocation source: local state")
                }
            };
            assert!(normalized.contains(label));
            assert!(!text.contains("verified with CA"));
            let json = crate::commands::cert::render::inspection::show(
                &crate::commands::cert::render::tests::inspected(std::slice::from_ref(&record)),
                crate::common::session::Format::plain(true),
                verified,
                crate::commands::cert::render::inspection::DetailView::InUse,
            )
            .unwrap();
            let json: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(json[0]["ca_query"]["order_refreshed"], verified);
            assert_eq!(json[0]["ca_query"]["authorizations_refreshed"], verified);
            assert_eq!(json[0]["revocation_source"], source);
            assert!(json[0].get("verified").is_none());
            assert!(json[0].get("source").is_none());
        }
    }
}

#[test]
fn certificate_yes_has_short_and_long_forms_without_implying_force_or_other_permissions() {
    for flag in ["-y", "--yes"] {
        let parsed = Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "--resume",
            "example.com",
            flag,
        ])
        .unwrap();
        let crate::app::Command::Cert { command } = parsed.command else {
            panic!("expected cert");
        };
        let crate::commands::cert::args::CertCommand::Issue(args) = command else {
            panic!("expected issue");
        };
        assert!(args.run.yes);
        assert!(!args.run.local.json);
    }
    for command in ["list", "show"] {
        assert!(Args::try_parse_from(["aster-acme", "cert", command, "--yes"]).is_err());
    }
}

#[test]
fn selectors_distinguish_revoked_and_unconfirmed_certificate_generations() {
    let mut request = record('a', "2026-01-01T00:00:00Z");
    request.record.lifecycle = aster_acme::issuance::IssueLifecycle::Completed {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    request.record.revocation = crate::commands::cert::render::tests::revocation_in(
        aster_acme_core::revocation::RevocationState::Pending,
    );
    assert!(
        crate::commands::cert::selection::choice_label(&request).contains("revocation pending")
    );
    request.record.revocation = crate::commands::cert::render::tests::revocation_in(
        aster_acme_core::revocation::RevocationState::Confirmed,
    );
    assert!(crate::commands::cert::selection::choice_label(&request).contains("revoked"));
}

#[test]
fn selectors_and_table_share_san_summary_and_in_use_marker_with_full_details_retained() {
    let mut request = record('a', "2026-01-01T00:00:00Z");
    request.record.identifiers = [
        "example.com",
        "*.example.com",
        "api.example.com",
        "unrelated.example.net",
        "extra.example.org",
    ]
    .map(|name| {
        aster_acme::identifier::Identifier::Dns(
            aster_acme::identifier::DnsIdentifier::new(name).unwrap(),
        )
    })
    .to_vec();
    request.selection = Selection::InUse;
    let label = crate::commands::cert::selection::choice_label(&request);
    assert!(label.contains("example.com, *.example.com, api.example.com, +2"));
    assert!(label.ends_with(" | in use"));
    assert!(!label.contains("unrelated.example.net"));
    let table = crate::commands::cert::render::inspection::list(
        &crate::commands::cert::render::tests::listed(std::slice::from_ref(&request)),
        crate::common::session::Format::plain(false),
    )
    .unwrap();
    assert!(table.contains("IDENTIFIERS"));
    assert!(!table.contains("IN_USE"));
    assert!(table.contains("example.com, *.example.com, api.example.com, +2"));
    let details = crate::commands::cert::render::inspection::show(
        &crate::commands::cert::render::tests::inspected(std::slice::from_ref(&request)),
        crate::common::session::Format::plain(false),
        false,
        crate::commands::cert::render::inspection::DetailView::InUse,
    )
    .unwrap();
    assert!(details.contains("unrelated.example.net"));
    assert!(details.contains("extra.example.org"));
    let machine: serde_json::Value = serde_json::from_str(
        &crate::commands::cert::render::inspection::show(
            &crate::commands::cert::render::tests::inspected(&[request]),
            crate::common::session::Format::plain(true),
            false,
            crate::commands::cert::render::inspection::DetailView::InUse,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(machine[0]["in_use"], true);
    assert_eq!(machine[0]["identifiers"].as_array().unwrap().len(), 5);
}

#[test]
fn managed_inventory_and_default_show_prefer_in_use_without_scheduling_history() {
    let mut old = record('a', "2026-01-01T00:00:00Z");
    old.record.lifecycle = aster_acme::issuance::IssueLifecycle::Completed {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    let mut in_use = old.clone();
    in_use.record.operation_id = "b".repeat(43);
    in_use.selection = Selection::InUse;
    let pending = record('c', "2026-03-01T00:00:00Z");
    let records = vec![pending.clone(), old.clone(), in_use.clone()];
    let grouped = aster_acme::storage::query::IssueView::Managed
        .project(records.clone())
        .unwrap();
    assert_eq!(grouped.len(), 1);
    assert_eq!(grouped[0].record.operation_id, in_use.record.operation_id);
    let name = in_use.record.name.clone();
    assert_eq!(
        select_projected(
            records.clone(),
            &name,
            None,
            TestSelection::InUse,
            &crate::common::session::OutputSession::new(true)
        )
        .unwrap()
        .record
        .operation_id,
        in_use.record.operation_id
    );
    assert_eq!(
        select_projected(
            records,
            &name,
            None,
            TestSelection::Unfinished,
            &crate::common::session::OutputSession::new(true)
        )
        .unwrap()
        .record
        .operation_id,
        pending.record.operation_id
    );
    assert!(
        select_projected(
            vec![old.clone()],
            &name,
            None,
            TestSelection::InUse,
            &crate::common::session::OutputSession::new(true)
        )
        .is_err()
    );
    assert_eq!(
        select_projected(
            vec![old.clone()],
            &name,
            Some(&old.record.operation_id),
            TestSelection::InUse,
            &crate::common::session::OutputSession::new(true)
        )
        .unwrap()
        .record
        .operation_id,
        old.record.operation_id
    );
    assert_eq!(
        select_projected(
            vec![old, pending.clone()],
            &name,
            None,
            TestSelection::InUse,
            &crate::common::session::OutputSession::new(true)
        )
        .unwrap()
        .record
        .operation_id,
        pending.record.operation_id
    );
    let mut duplicate = in_use.clone();
    duplicate.record.operation_id = "d".repeat(43);
    assert!(
        aster_acme::storage::query::IssueView::Managed
            .project(vec![in_use, duplicate])
            .is_err()
    );
}

#[test]
fn historical_list_and_show_are_explicit_and_do_not_conflict_with_exact_operation() {
    assert!(Args::try_parse_from(["aster-acme", "cert", "list", "--history"]).is_ok());
    assert!(
        Args::try_parse_from(["aster-acme", "cert", "show", "example.com", "--history"]).is_ok()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "cert",
            "show",
            "--history",
            "--operation",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ])
        .is_err()
    );
}

#[test]
fn stored_csr_rejection_stays_visible_even_when_order_observation_later_becomes_valid() {
    use aster_acme_protocol::problem::{Problem, ProblemKind};
    let mut request = record('a', "2026-01-01T00:00:00Z");
    request.record.lifecycle = aster_acme::issuance::IssueLifecycle::CsrRejected {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        failure: aster_acme::issuance::RequestFailure {
            status: 400,
            retry_at: None,
            problem: Some(Problem {
                kind: ProblemKind::BadCsr,
                detail: Some("ECDSA curve P-521 not allowed".into()),
                instance: None,
                subproblems: vec![],
                extensions: serde_json::Map::new(),
            }),
        },
    };
    let text = crate::commands::cert::render::inspection::show(
        &crate::commands::cert::render::tests::inspected(std::slice::from_ref(&request)),
        crate::common::session::Format::plain(false),
        true,
        crate::commands::cert::render::inspection::DetailView::InUse,
    )
    .unwrap();
    assert!(text.contains("CSR rejected"));
    assert!(text.contains("ECDSA curve P-521 not allowed"));
    assert!(crate::commands::cert::selection::choice_label(&request).contains("CSR rejected"));
    let json: serde_json::Value = serde_json::from_str(
        &crate::commands::cert::render::inspection::show(
            &crate::commands::cert::render::tests::inspected(&[request]),
            crate::common::session::Format::plain(true),
            true,
            crate::commands::cert::render::inspection::DetailView::InUse,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        json[0]["lifecycle"]["failure"]["problem"]["type"],
        "urn:ietf:params:acme:error:badCSR"
    );
}

#[test]
fn selected_version_details_show_in_use_only_when_explicitly_requested() {
    let mut saved = record('a', "2026-01-01T00:00:00Z");
    for selected in [false, true] {
        saved.selection = if selected {
            Selection::InUse
        } else {
            Selection::Historical
        };
        let ordinary = crate::commands::cert::render::inspection::show(
            &crate::commands::cert::render::tests::inspected(std::slice::from_ref(&saved)),
            crate::common::session::Format::plain(false),
            false,
            crate::commands::cert::render::inspection::DetailView::InUse,
        )
        .unwrap();
        assert!(!ordinary.contains("In use:"));
        let history = crate::commands::cert::render::inspection::show(
            &crate::commands::cert::render::tests::inspected(std::slice::from_ref(&saved)),
            crate::common::session::Format::plain(false),
            false,
            crate::commands::cert::render::inspection::DetailView::Version,
        )
        .unwrap();
        let normalized = history.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(normalized.contains(if selected {
            "In use: yes"
        } else {
            "In use: no"
        }));
    }
}

fn select_projected(
    records: Vec<aster_acme::issuance::Generation>,
    name: &aster_acme::issuance::CertificateName,
    id: Option<&str>,
    mode: TestSelection,
    output: &crate::common::session::OutputSession,
) -> crate::common::error::CliResult<aster_acme::issuance::Generation> {
    use crate::commands::cert::selection::choose;
    use aster_acme::storage::query::{IssueQuery, IssueView};
    let query = IssueQuery {
        name: Some(name.clone()),
        operation_id: id.map(str::to_owned),
        resumable: if matches!(mode, TestSelection::Unfinished) {
            Some(true)
        } else {
            None
        },
        view: if matches!(mode, TestSelection::InUse) && id.is_none() {
            IssueView::CurrentOrUnfinished
        } else {
            IssueView::All
        },
        ..IssueQuery::default()
    };
    let records = query
        .view
        .project(records)?
        .into_iter()
        .filter(|r| query.matches(r, &[]))
        .collect();
    choose(records, name, id, output)
}

#[derive(Clone, Copy)]
enum TestSelection {
    Unfinished,
    InUse,
}
