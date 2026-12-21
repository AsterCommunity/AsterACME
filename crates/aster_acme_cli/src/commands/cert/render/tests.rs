//! Render regression tests.

use crate::commands::cert::render::batch::batch;
use crate::commands::cert::render::deployment::{DeploymentStatusView, deployment_report};
use crate::commands::cert::render::inspection::{
    DetailView, list, local_status_style, order_status_style, show, show_text,
};
use crate::commands::cert::render::lifecycle::{removed, revoked};
use crate::commands::cert::render::outcome::{issued_result, not_due, outcome};
use crate::commands::cert::render::*;
use crate::commands::cert::report::{CertificateResult, Inspected, Listing, RenewalBatch};
use crate::common::output;
use crate::common::output::Style;
use crate::common::session::Format;
use aster_acme::challenge::ChallengeMaterial;
use aster_acme::issuance::Selection;
use aster_acme::issuance::{IssueOutcome, IssueRecord};
use aster_acme_core::revocation::RevocationState;

mod contract;

#[test]
fn deployment_list_empty_and_json_match_other_local_lists() {
    let report = crate::commands::cert::report::DeploymentReport {
        events: Vec::new(),
        name: "web".into(),
        entries: Vec::new(),
        attempted: false,
    };
    let text = deployment_report(&report, Format::plain(false)).unwrap();
    assert!(text.starts_with("No deployment targets configured for web."));
    assert!(!text.contains("GENERATION"));
    assert!(text.contains("Tips:"));
    assert!(!text.contains('\x1b'));
    let json: serde_json::Value =
        serde_json::from_str(&deployment_report(&report, Format::plain(true)).unwrap()).unwrap();
    assert_eq!(json["certificate"], "web");
    assert_eq!(json["deployments"], serde_json::json!([]));
}

#[test]
fn deployment_list_uses_shared_alignment_and_semantic_styles_for_every_phase() {
    use aster_acme::deployment::DeploymentPhase;
    use aster_acme_cli_storage::issuance::{DeploymentBinding, DeploymentTarget};
    let phases = [
        DeploymentPhase::Configured,
        DeploymentPhase::Publishing,
        DeploymentPhase::PublishFailed,
        DeploymentPhase::PublicationComplete,
        DeploymentPhase::Reloading,
        DeploymentPhase::ReloadFailed,
        DeploymentPhase::ReloadUncertain,
        DeploymentPhase::Deployed,
    ];
    let mut report = crate::commands::cert::report::DeploymentReport {
        events: Vec::new(),
        name: "web\n".into(),
        entries: phases
            .iter()
            .enumerate()
            .map(|(index, phase)| DeploymentBinding {
                permissions: aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
                id: format!("target-{index}"),
                target: DeploymentTarget::Directory {
                    path: "/tmp".into(),
                },
                reload_command: vec!["secret-command".into()],
                timeout_seconds: 30,
                max_retries: 0,
                checkpoint: aster_acme::deployment::DeploymentCheckpoint {
                    generation: None,
                    pending_generation: None,
                    phase: *phase,
                    attempts: 0,
                    backoff: aster_acme_core::retry::Backoff::default(),
                    last_error: Some("error\nvalue".into()),
                },
            })
            .collect(),
        attempted: false,
    };
    report.entries[0].checkpoint.phase = DeploymentPhase::Deployed;
    report.entries[0].checkpoint.generation = Some("generation-old".into());
    report.entries[0].checkpoint.pending_generation = Some("generation-next".into());
    let plain = deployment_report(&report, Format::plain(false)).unwrap();
    let colored = deployment_report(
        &report,
        Format {
            json: false,
            color: true,
        },
    )
    .unwrap();
    assert!(plain.starts_with("Local deployments for web\\n (saved execution status):"));
    assert!(plain.contains("reload unconfirmed"));
    assert!(plain.contains("pending deployment"));
    assert!(plain.contains("error\\nvalue"));
    assert!(!plain.contains("secret-command"));
    assert!(colored.contains("\x1b[1;36mDEPLOYMENT"));
    assert!(colored.contains("\x1b[31mreload failed"));
    assert!(colored.contains("\x1b[32mdeployed"));
    assert!(colored.contains("\x1b[33mpending deployment"));
    let header = plain.lines().nth(1).unwrap();
    for line in plain
        .lines()
        .skip(2)
        .filter(|line| !line.starts_with("Tips:"))
    {
        use unicode_width::UnicodeWidthStr as _;
        assert_eq!(
            line[..line.find("error\\nvalue").unwrap()].width(),
            header[..header.find("ERROR").unwrap()].width()
        );
    }
}

/// Generations as inspection shows them, due as the scheduler decides
/// without unfinished renewals.
pub(crate) fn inspected(generations: &[aster_acme::issuance::Generation]) -> Vec<Inspected> {
    let now = time::OffsetDateTime::now_utc();
    generations
        .iter()
        .map(|generation| Inspected {
            renewal_due: aster_acme::renewal::renewal_due(generation, &[], now),
            generation: generation.clone(),
        })
        .collect()
}

pub(crate) fn listed(generations: &[aster_acme::issuance::Generation]) -> Listing {
    Listing {
        generations: inspected(generations),
        unreadable: Vec::new(),
    }
}

pub(crate) fn in_use(record: &IssueRecord) -> aster_acme::issuance::Generation {
    aster_acme::issuance::Generation {
        record: record.clone(),
        selection: Selection::InUse,
        deployments: 0,
    }
}

fn detailed_record() -> IssueRecord {
    let record:IssueRecord=serde_json::from_value(serde_json::json!({
            "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"example.com",
            "created_at":"2026-01-01T00:00:00.123456Z","account_name":"default","account_id":"id","account_thumbprint":"key",
            "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],
            "lifecycle":{"state":"completed","order_url":"https://ca.example/order"},
            "order":{"status":"valid","expires":"2099-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":[],"finalize":"https://ca.example/finalize"},
            "authorizations":[]
        })).unwrap();
    let mut record = record;
    record.renewal = Some(serde_json::from_value(serde_json::json!({
            "certificate_id":"a.b","not_before":"2026-01-01T00:00:00Z","not_after":"2099-01-01T00:00:00Z",
            "renew_at":"2026-02-01T00:00:00Z","source":"fallback","suggested_window":null,"explanation_url":null,
            "last_checked_at":null,"next_check_at":null,"last_query_failed":false
        })).unwrap());
    record
}

#[test]
fn details_style_statuses_and_keep_human_times_fixed_without_altering_json() {
    let record = detailed_record();
    let colored = show_text(
        &in_use(&record),
        time::OffsetDateTime::now_utc(),
        true,
        false,
    );
    assert!(colored.contains("\x1b[32mcompleted\x1b[0m"));
    assert!(colored.contains("\x1b[32mvalid\x1b[0m"));
    assert!(colored.contains("2026-01-01 00:00:00 UTC"));
    assert!(!colored.contains(".123456"));
    let plain = show_text(
        &in_use(&record),
        time::OffsetDateTime::now_utc(),
        false,
        false,
    );
    assert!(plain.contains("Key type:"));
    assert!(plain.contains("ecdsa-p256"));
    assert!(
        list(
            &listed(std::slice::from_ref(&in_use(&record))),
            crate::common::session::Format::plain(false)
        )
        .unwrap()
        .contains("KEY TYPE")
    );
    assert!(!plain.contains('\x1b'));
    assert!(plain.contains("Next renewal:"));
    assert!(plain.contains("2026-02-01 00:00:00 UTC"));
    assert!(plain.contains("fallback (randomized before validity threshold)"));
    assert!(
        list(
            &listed(std::slice::from_ref(&in_use(&record))),
            crate::common::session::Format::plain(false)
        )
        .unwrap()
        .contains("NEXT RENEWAL (UTC)")
    );
    let machine = show(
        &inspected(std::slice::from_ref(&in_use(&record))),
        crate::common::session::Format::plain(true),
        false,
        DetailView::InUse,
    )
    .unwrap();
    assert!(machine.contains("2026-01-01T00:00:00.123456Z"));
    assert!(!machine.contains('\x1b'));
    let result = IssueOutcome::Completed {
        record: Box::new(record),
        cleanup: vec![],
    };
    let human = outcome(
        &result,
        crate::common::session::Format::plain(false),
        std::path::Path::new("/data"),
    )
    .unwrap();
    assert!(human.contains("Next renewal:"));
    assert!(human.contains("2026-02-01 00:00:00 UTC"));
    assert!(human.find("Private key:").unwrap() < human.find("Next renewal:").unwrap());
    let output = outcome(
        &result,
        crate::common::session::Format::plain(true),
        std::path::Path::new("/data"),
    )
    .unwrap();
    let fields: serde_json::Value = serde_json::from_str(&output).unwrap();
    for (key, file) in [
        ("fullchain", "fullchain.pem"),
        ("certificate", "cert.pem"),
        ("ca_chain", "ca.pem"),
        ("private_key", "private-key.pem"),
    ] {
        assert_eq!(
            fields["artifacts"][key],
            std::path::Path::new("/data")
                .join("certs")
                .join("example.com")
                .join("in_use")
                .join(file)
                .to_string_lossy()
                .as_ref()
        );
    }
}

#[test]
fn revoked_and_pending_records_suspend_scheduling_without_claiming_fresh_verification() {
    let record = Box::new(detailed_record());
    for state in [RevocationState::Pending, RevocationState::Confirmed] {
        let mut record = record.as_ref().clone();
        record.revocation = crate::commands::cert::render::tests::revocation_in(state);
        let human = show_text(
            &in_use(&record),
            time::OffsetDateTime::now_utc(),
            false,
            false,
        );
        assert!(human.contains(match state {
            RevocationState::Pending => "suspended (revocation unconfirmed)",
            RevocationState::Confirmed => "disabled (revoked)",
            RevocationState::NotRequested => unreachable!(),
        }));
        assert!(!human.contains("2026-02-01 00:00:00 UTC"));
        let json: serde_json::Value = serde_json::from_str(
            &show(
                &inspected(std::slice::from_ref(&in_use(&record))),
                crate::common::session::Format::plain(true),
                false,
                DetailView::InUse,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(json[0]["renewal_due"], false);
        if matches!(state, RevocationState::Confirmed) {
            assert!(
                revoked(&record, crate::common::session::Format::plain(false))
                    .unwrap()
                    .contains("Next renewal:")
            );
            assert!(
                revoked(&record, crate::common::session::Format::plain(false))
                    .unwrap()
                    .contains("disabled (revoked)")
            );
        }
    }
}

// The renderer shows the due-ness storage decided from the certificate's
// renewal snapshot; it never decides it again from a partial view.
#[test]
fn renewal_due_is_shown_as_decided() {
    for decided in [true, false] {
        let json: serde_json::Value = serde_json::from_str(
            &show(
                &[Inspected {
                    generation: in_use(&detailed_record()),
                    renewal_due: decided,
                }],
                Format::plain(true),
                false,
                DetailView::InUse,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(json[0]["renewal_due"].as_bool(), Some(decided));
    }
}

#[test]
fn local_deletion_output_does_not_assert_a_remote_certificate_status() {
    let machine: serde_json::Value = serde_json::from_str(
        &removed(
            "example.com",
            &aster_acme_cli_storage::issuance::removal::RemovalScope::All,
            &["a".into(), "b".into(), "c".into()],
            &[],
            true,
            crate::common::session::Format::plain(true),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(machine["removed_locally"], true);
    assert_eq!(machine["generations"], 3);
    assert_eq!(machine["ca_request_performed"], false);
    assert!(machine.get("ca_revoked").is_none());
    let human = removed(
        "example.com",
        &aster_acme_cli_storage::issuance::removal::RemovalScope::All,
        &["a".into(), "b".into(), "c".into()],
        &[],
        true,
        crate::common::session::Format::plain(false),
    )
    .unwrap();
    assert!(human.contains("Removed all local certificate requests for example.com."));
    assert!(!human.contains("Revoked"));
}
#[test]
fn rejected_csr_local_failure_keeps_ready_order_status_and_distinct_colors() {
    use aster_acme_protocol::problem::{Problem, ProblemKind};
    let mut record:IssueRecord=serde_json::from_value(serde_json::json!({
            "key_algorithm":"ecdsa-p521","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"example.com",
            "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
            "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],
            "lifecycle":{"state":"finalize_submitted","order_url":"https://ca.example/order"},
            "order":{"status":"ready","expires":"2099-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":[],"finalize":"https://ca.example/finalize"},"authorizations":[]
        })).unwrap();
    record.lifecycle = aster_acme::issuance::IssueLifecycle::CsrRejected {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        failure: aster_acme::issuance::RequestFailure {
            status: 400,
            retry_at: None,
            problem: Some(Problem {
                kind: ProblemKind::BadCsr,
                detail: Some("P-521 not allowed".into()),
                instance: None,
                subproblems: vec![],
                extensions: serde_json::Map::new(),
            }),
        },
    };
    let now = time::OffsetDateTime::now_utc();
    assert_eq!(
        request_status(&record, Selection::InUse, now),
        "failed (CSR rejected)"
    );
    assert_eq!(local_status_style(&record, now), Style::Red);
    assert_eq!(
        order_status_style(record.order.as_ref().map(|order| &order.status)),
        Style::Blue
    );
    let table = list(
        &listed(std::slice::from_ref(&in_use(&record))),
        crate::common::session::Format::plain(false),
    )
    .unwrap();
    assert!(table.contains("STATUS"));
    assert!(!table.contains("PHASE"));
    assert!(table.contains("failed (CSR rejected)"));
    assert!(table.contains("ready"));
    let details = show_text(&in_use(&record), now, true, false);
    assert!(details.contains("\x1b[31mfailed (CSR rejected)\x1b[0m"));
    assert!(details.contains("\x1b[34mready\x1b[0m"));
    let json: serde_json::Value = serde_json::from_str(
        &show(
            &inspected(&[in_use(&record)]),
            crate::common::session::Format::plain(true),
            false,
            DetailView::InUse,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(json[0]["order"]["status"], "ready");
}
#[test]
fn final_output_variants_cannot_mix_manual_actions_artifacts_or_not_due_results() {
    let record:IssueRecord=serde_json::from_value(serde_json::json!({
            "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"web","created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key","directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],"lifecycle":{"state":"authorizing","order_url":"https://ca.example/order"},"authorizations":[]
        })).unwrap();
    let pending = IssueOutcome::ActionRequired {
        record: Box::new(record.clone()),
        records: vec![ChallengeMaterial::Dns01(
            aster_acme::challenge::dns01::Dns01Record {
                record_name: aster_acme::identifier::DnsName::new("_acme-challenge.example.com")
                    .unwrap(),
                txt_value: "txt-value".into(),
            },
        )],
    };
    let root = std::path::Path::new("/data");
    let json: serde_json::Value = serde_json::from_str(
        &outcome(&pending, crate::common::session::Format::plain(true), root).unwrap(),
    )
    .unwrap();
    assert_eq!(json["status"], "action_required");
    assert!(json.get("artifacts").is_none());
    assert!(
        outcome(&pending, crate::common::session::Format::plain(false), root)
            .unwrap()
            .contains("[WARN]")
    );
    assert!(
        !outcome(&pending, crate::common::session::Format::plain(false), root)
            .unwrap()
            .contains("[DONE]")
    );
    for renewal in [false, true] {
        let mut complete = record.clone();
        complete.lifecycle = aster_acme::issuance::IssueLifecycle::Completed {
            order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        };
        if renewal {
            complete.renewal_of = Some(aster_acme::issuance::RenewalPredecessor {
                retained_validation: Vec::new(),
                operation_id: "old".into(),
                certificate_id: None,
            });
        }
        let completed = IssueOutcome::Completed {
            record: Box::new(complete),
            cleanup: vec![],
        };
        let human = outcome(
            &completed,
            crate::common::session::Format::plain(false),
            root,
        )
        .unwrap();
        assert!(human.contains(if renewal {
            "Renewed certificate"
        } else {
            "Issued certificate"
        }));
        let json: serde_json::Value = serde_json::from_str(
            &outcome(
                &completed,
                crate::common::session::Format::plain(true),
                root,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(json["status"], "completed");
        assert!(json.get("resume").is_none());
        assert!(json.get("artifacts").is_some());
    }
    let json: serde_json::Value = serde_json::from_str(
        &not_due(&record, crate::common::session::Format::plain(true)).unwrap(),
    )
    .unwrap();
    assert_eq!(json["status"], "not_due");
    assert!(json.get("resume").is_none());
    assert!(json.get("artifacts").is_none());
    for state in [RevocationState::NotRequested, RevocationState::Pending] {
        let mut record = record.clone();
        record.revocation = crate::commands::cert::render::tests::revocation_in(state);
        assert!(revoked(&record, crate::common::session::Format::plain(true)).is_err());
    }
}

#[test]
fn authorizing_status_and_order_status_keep_their_own_aligned_columns_with_or_without_color() {
    let mut record = detailed_record();
    record.lifecycle = aster_acme::issuance::IssueLifecycle::Authorizing {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    record.order.as_mut().unwrap().status = aster_acme_core::protocol::OrderStatus::Pending;
    for color in [false, true] {
        let rendered = list(
            &listed(std::slice::from_ref(&in_use(&record))),
            Format { json: false, color },
        )
        .unwrap();
        let plain = rendered
            .replace("\x1b[1;36m", "")
            .replace("\x1b[33m", "")
            .replace("\x1b[0m", "");
        let header = plain
            .lines()
            .find(|line| line.contains("ORDER STATUS"))
            .unwrap();
        let row = plain
            .lines()
            .find(|line| line.contains("authorizing domains"))
            .unwrap();
        assert!(row.contains("authorizing domains  "));
        assert_eq!(row.find("pending"), header.find("ORDER STATUS"));
    }
}
#[test]
fn new_order_errors_have_local_status_without_inventing_a_ca_order() {
    for (status, label) in [
        (400, "creation rejected"),
        (403, "creation rejected"),
        (409, "creation rejected"),
        (408, "creation deferred"),
        (429, "creation deferred"),
        (503, "creation unconfirmed"),
    ] {
        let mut record = detailed_record();
        record.order = None;

        record.authorizations.clear();
        record.lifecycle=aster_acme::issuance::IssueLifecycle::CreationFailed{failure:aster_acme::issuance::RequestFailure {
                status, retry_at: None, problem: Some(serde_json::from_value(serde_json::json!({"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"forbidden by policy"})).unwrap()),
            }};
        assert_eq!(
            request_status(&record, Selection::InUse, time::OffsetDateTime::now_utc()),
            label
        );
        for (kind, expected) in [
            (
                aster_acme_protocol::problem::ProblemKind::RateLimited,
                "creation rejected",
            ),
            (
                aster_acme_protocol::problem::ProblemKind::ServerInternal,
                "creation rejected",
            ),
        ] {
            let mut atypical = record.clone();
            let aster_acme::issuance::IssueLifecycle::CreationFailed { failure } =
                &mut atypical.lifecycle
            else {
                panic!("missing creation evidence")
            };
            failure.status = 400;
            failure.problem.as_mut().unwrap().kind = kind;
            assert_eq!(
                request_status(&atypical, Selection::InUse, time::OffsetDateTime::now_utc()),
                expected
            );
        }
        let human = show(
            &inspected(std::slice::from_ref(&in_use(&record))),
            crate::common::session::Format::plain(false),
            false,
            DetailView::InUse,
        )
        .unwrap();
        assert!(human.contains(label));
        assert!(human.contains("not observed"));
        assert!(human.contains("forbidden by policy"));
        assert!(human.contains("newOrder HTTP:"));
        let json: serde_json::Value = serde_json::from_str(
            &show(
                &inspected(&[in_use(&record)]),
                crate::common::session::Format::plain(true),
                false,
                DetailView::InUse,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(json[0]["order"].is_null());
        assert_eq!(json[0]["lifecycle"]["failure"]["status"], status);
        assert_eq!(
            json[0]["lifecycle"]["failure"]["problem"]["detail"],
            "forbidden by policy"
        );
    }
}

#[test]
fn deployment_json_status_never_serializes_reload_command_arguments() {
    let entry = aster_acme_cli_storage::issuance::DeploymentBinding {
        permissions: aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
        id: "nginx".into(),
        target: aster_acme_cli_storage::issuance::DeploymentTarget::Directory {
            path: std::path::PathBuf::from("/etc/nginx/certs"),
        },
        reload_command: vec!["systemctl".into(), "--password=secret".into()],
        timeout_seconds: 30,
        max_retries: 3,
        checkpoint: aster_acme::deployment::DeploymentCheckpoint {
            generation: Some("generation-1".into()),
            pending_generation: None,
            phase: aster_acme::deployment::DeploymentPhase::Deployed,
            attempts: 1,
            backoff: aster_acme_core::retry::Backoff::default(),
            last_error: None,
        },
    };
    let serialized = serde_json::to_string(&DeploymentStatusView::from(&entry)).unwrap();
    assert!(serialized.contains("generation-1"));
    assert!(!serialized.contains("systemctl"));
    assert!(!serialized.contains("secret"));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Keep single and batch deployment status parity in one outcome matrix"
)]
fn issued_deployment_failure_is_visible_in_single_and_batch_json_and_exit_status() {
    use crate::commands::cert::report::{CertificateReport, RenewalEntry, RenewalResult};
    use aster_acme::deployment::DeploymentPhase;
    use aster_acme_cli_storage::issuance::{DeploymentBinding, DeploymentTarget};
    for (phase, pending_generation) in [
        (DeploymentPhase::Deployed, None),
        (DeploymentPhase::ReloadFailed, None),
        (DeploymentPhase::ReloadUncertain, None),
        (DeploymentPhase::Deployed, Some("generation-next")),
    ] {
        let result_value = CertificateResult::Issued {
            deployment_events: Vec::new(),
            outcome: IssueOutcome::Completed {
                record: Box::new(detailed_record()),
                cleanup: Vec::new(),
            },
            deployments: vec![DeploymentBinding {
                permissions: aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
                id: "nginx".into(),
                target: DeploymentTarget::Directory {
                    path: "/tmp".into(),
                },
                reload_command: vec!["secret-command".into()],
                timeout_seconds: 30,
                max_retries: 0,
                checkpoint: aster_acme::deployment::DeploymentCheckpoint {
                    generation: Some("generation".into()),
                    pending_generation: pending_generation.map(str::to_owned),
                    phase,
                    attempts: 1,
                    backoff: aster_acme_core::retry::Backoff::default(),
                    last_error: None,
                },
            }],
        };
        let failed = phase != DeploymentPhase::Deployed || pending_generation.is_some();
        let report = CertificateReport::Result {
            result: result_value,
            data_dir: "/tmp".into(),
        };
        assert!(matches!(
            (report.exit_status(), failed),
            (crate::common::session::ExitStatus::Failed, true)
                | (crate::common::session::ExitStatus::Success, false)
        ));
        let text = render(&report, Format::plain(true)).unwrap();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["deployments"][0]["id"], "nginx");
        assert!(!text.contains("secret-command"));
        let CertificateReport::Result { result, .. } = report else {
            panic!("expected result");
        };
        let batch_report = RenewalBatch {
            entries: vec![RenewalEntry {
                name: "web".into(),
                result: RenewalResult::Outcome(result),
            }],
            cancelled: false,
        };
        assert_eq!(batch_report.summary().failed, usize::from(failed));
        assert_eq!(batch_report.summary().completed, usize::from(!failed));
        assert_eq!(
            batch_report.disposition(),
            if failed {
                crate::commands::cert::report::BatchDisposition::PartialFailure
            } else {
                crate::commands::cert::report::BatchDisposition::Completed
            }
        );
        let json: serde_json::Value = serde_json::from_str(
            &batch(
                &batch_report,
                Format::plain(true),
                std::path::Path::new("/tmp"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            json["status"],
            if failed {
                "partial_failure"
            } else {
                "completed"
            }
        );
        assert_eq!(
            json["results"][0]["result"]["deployments"][0]["id"],
            "nginx"
        );
        let text = batch(
            &batch_report,
            Format::plain(false),
            std::path::Path::new("/tmp"),
        )
        .unwrap();
        assert!(text.contains(if failed {
            "deployment failed"
        } else {
            "completed"
        }));
        assert_eq!(
            CertificateReport::Batch {
                report: batch_report,
                data_dir: "/tmp".into(),
            }
            .exit_status(),
            if failed {
                crate::common::session::ExitStatus::Failed
            } else {
                crate::common::session::ExitStatus::Success
            }
        );
    }
}
#[test]
fn automatic_deployment_uses_same_table_and_orders_events_after_certificate_summary() {
    use crate::commands::cert::report::{DeploymentLogEvent, DeploymentReport};
    use aster_acme::deployment::DeploymentPhase;
    use aster_acme_cli_storage::issuance::{DeploymentBinding, DeploymentTarget};
    let record = detailed_record();
    let entry = DeploymentBinding {
        permissions: aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
        id: "nginx".into(),
        target: DeploymentTarget::Directory {
            path: "/tmp".into(),
        },
        reload_command: vec!["private-command".into()],
        timeout_seconds: 30,
        max_retries: 0,
        checkpoint: aster_acme::deployment::DeploymentCheckpoint {
            generation: Some("generation".into()),
            pending_generation: None,
            phase: DeploymentPhase::Deployed,
            attempts: 1,
            backoff: aster_acme_core::retry::Backoff::default(),
            last_error: None,
        },
    };
    let events = vec![DeploymentLogEvent {
        pkcs12_path: None,
        cancelled: false,
        deployment: Some("nginx".into()),
        kind: output::MessageKind::Info,
        message: "Started deployment 'nginx'".into(),
        at: record.created_at,
    }];
    let manual = deployment_report(
        &DeploymentReport {
            events: Vec::new(),
            name: record.name.as_str().into(),
            entries: vec![entry.clone()],
            attempted: true,
        },
        Format::plain(false),
    )
    .unwrap();
    let outcome = IssueOutcome::Completed {
        record: Box::new(record),
        cleanup: Vec::new(),
    };
    let automatic = issued_result(
        &outcome,
        &[entry],
        &events,
        Format::plain(false),
        std::path::Path::new("/tmp"),
    )
    .unwrap();
    assert!(automatic.ends_with(&manual));
    assert!(automatic.contains("\n\n[2026-01-01 00:00:00 UTC] [INFO]"));
    assert!(automatic.find("[DONE]").unwrap() < automatic.find("Started deployment").unwrap());
    assert!(!automatic.contains("Deployment targets:"));
    assert!(!automatic.contains("private-command"));
}

mod details;
mod maintenance;

/// A saved revocation in `state`, bound to a placeholder certificate.
pub(crate) fn revocation_in(
    state: aster_acme_core::revocation::RevocationState,
) -> aster_acme::revocation::RevocationRecord {
    use aster_acme_core::revocation::{Revocation, RevocationState};
    let binding = aster_acme::revocation::RevocationBinding {
        reason: None,
        certificate_sha256: "placeholder".into(),
        directory: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/directory").unwrap(),
        signer: aster_acme::revocation::RevocationSigner::CertificateKey {
            key_thumbprint: "placeholder".into(),
        },
    };
    let at = time::OffsetDateTime::UNIX_EPOCH;
    match state {
        RevocationState::NotRequested => Revocation::NotRequested,
        RevocationState::Pending => Revocation::Pending {
            binding,
            requested_at: at,
        },
        RevocationState::Confirmed => Revocation::Confirmed {
            binding,
            requested_at: at,
            confirmed_at: at,
        },
    }
}

#[test]
fn observation_precedence_and_missing_problem_use_the_recovery_labels() {
    use aster_acme::issuance::{IssueLifecycle, RequestFailure};
    use aster_acme_core::protocol::OrderStatus;
    let mut record = detailed_record();
    let now = record.created_at;
    let order_url = record.lifecycle.order_url().unwrap().clone();
    record.lifecycle = IssueLifecycle::FinalizeDeferred {
        order_url: order_url.clone(),
    };
    let mut order = record.order.take().unwrap();
    assert_eq!(
        request_status(&record, Selection::Historical, now),
        "finalization deferred"
    );
    assert_eq!(
        serde_json::to_value(&record).unwrap()["lifecycle"]["state"],
        "finalize_deferred"
    );
    record.lifecycle = IssueLifecycle::Authorizing { order_url };
    assert_eq!(
        request_status(&record, Selection::Historical, now),
        "authorizing domains"
    );
    order.status = OrderStatus::Invalid;
    order.expires = Some(now);
    record.order = Some(order);
    assert_eq!(
        request_status(&record, Selection::Historical, now),
        "order invalid"
    );
    assert_eq!(local_status_style(&record, now), Style::Red);
    record.order.as_mut().unwrap().status = OrderStatus::Pending;
    assert_eq!(
        request_status(&record, Selection::Historical, now),
        "expired locally"
    );
    record.authorizations=serde_json::from_value(serde_json::json!([{
        "url":"https://ca.example/auth", "resource":{"identifier":{"type":"dns","value":"example.com"},"status":"invalid","challenges":[]},
        "publication":{"state":"not_prepared"},"acknowledgement":"not_submitted"
    }])).unwrap();
    assert_eq!(
        request_status(&record, Selection::Historical, now),
        "authorization failed"
    );
    record.order = None;
    record.authorizations.clear();
    record.lifecycle = IssueLifecycle::CreationFailed {
        failure: RequestFailure {
            status: 400,
            problem: None,
            retry_at: None,
        },
    };
    assert_eq!(
        request_status(&record, Selection::Historical, now),
        "creation unconfirmed"
    );
}
