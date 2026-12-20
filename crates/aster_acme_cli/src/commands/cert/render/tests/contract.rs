//! Byte-for-byte report and exit-status fixtures, including the v2 issuance projection.

use crate::commands::cert::render::tests::detailed_record;
use crate::commands::cert::render::{self, inspection::DetailView};
use crate::commands::cert::report::{
    CertificateReport, CertificateResult, DeploymentLogEvent, DeploymentReport, RenewalBatch,
    RenewalEntry, RenewalResult, SkipReason,
};
use crate::common::{output::MessageKind, session::Format};
use aster_acme::issuance::IssueOutcome;
use aster_acme_cli_storage::issuance::{
    DeploymentBinding, DeploymentPermissions, DeploymentTarget,
    removal::{RemovalScope, RetainedGeneration, RetainedReason},
};
use aster_acme_core::revocation::RevocationState;

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "One baseline matrix covers every certificate report in text, color and JSON"
)]
fn certificate_reports_match_saved_bytes_and_exit_statuses() {
    let record = detailed_record();
    let binding = DeploymentBinding {
        permissions: DeploymentPermissions::default(),
        id: "nginx".into(),
        target: DeploymentTarget::Directory {
            path: "/certificates".into(),
        },
        reload_command: vec!["reload-service".into()],
        timeout_seconds: 30,
        max_retries: 3,
        checkpoint: aster_acme::deployment::DeploymentCheckpoint {
            generation: Some(record.generation_name()),
            pending_generation: None,
            phase: aster_acme::deployment::DeploymentPhase::Deployed,
            attempts: 1,
            backoff: aster_acme_core::retry::Backoff::default(),
            last_error: None,
        },
    };
    let event = DeploymentLogEvent {
        pkcs12_path: None,
        cancelled: false,
        deployment: Some("nginx".into()),
        kind: MessageKind::Success,
        message: "Reload succeeded\nservice is ready".into(),
        at: record.created_at,
    };
    let completed = || IssueOutcome::Completed {
        record: Box::new(record.clone()),
        cleanup: vec![],
    };
    let mut revoked = record.clone();
    revoked.revocation =
        crate::commands::cert::render::tests::revocation_in(RevocationState::Confirmed);
    let mut reports = vec![
        (
            "list",
            CertificateReport::List(crate::commands::cert::render::tests::listed(&[
                crate::commands::cert::render::tests::in_use(&record),
            ])),
        ),
        (
            "empty-list",
            CertificateReport::List(crate::commands::cert::report::Listing::default()),
        ),
        (
            "show",
            CertificateReport::Show {
                record: Box::new(
                    crate::commands::cert::render::tests::inspected(&[
                        crate::commands::cert::render::tests::in_use(&record),
                    ])
                    .remove(0),
                ),
                verified: false,
                view: DetailView::InUse,
            },
        ),
        (
            "verified-version",
            CertificateReport::Show {
                record: Box::new(
                    crate::commands::cert::render::tests::inspected(&[
                        crate::commands::cert::render::tests::in_use(&record),
                    ])
                    .remove(0),
                ),
                verified: true,
                view: DetailView::Version,
            },
        ),
        (
            "completed",
            CertificateReport::Result {
                result: CertificateResult::Issuance(completed()),
                data_dir: "/data".into(),
            },
        ),
        (
            "not-due",
            CertificateReport::Result {
                result: CertificateResult::NotDue(Box::new(record.clone())),
                data_dir: "/data".into(),
            },
        ),
        (
            "action-required",
            CertificateReport::Result {
                result: CertificateResult::Issuance(IssueOutcome::ActionRequired {
                    record: Box::new(record.clone()),
                    records: vec![aster_acme::challenge::ChallengeMaterial::Dns01(
                        aster_acme::challenge::dns01::Dns01Record {
                            record_name: aster_acme::identifier::DnsName::new(
                                "_acme-challenge.example.com",
                            )
                            .unwrap(),
                            txt_value: "txt-value".into(),
                        },
                    )],
                }),
                data_dir: "/data".into(),
            },
        ),
        (
            "issued-deployed",
            CertificateReport::Result {
                result: CertificateResult::Issued {
                    outcome: completed(),
                    deployments: vec![binding.clone()],
                    deployment_events: vec![event.clone()],
                },
                data_dir: "/data".into(),
            },
        ),
        (
            "deployment",
            CertificateReport::Deployment(DeploymentReport {
                name: "example.com".into(),
                entries: vec![binding.clone()],
                events: vec![event.clone()],
                attempted: true,
            }),
        ),
        (
            "deployment-details",
            CertificateReport::DeploymentDetails {
                name: "example.com".into(),
                binding: Box::new(binding.clone()),
            },
        ),
        (
            "deployment-updated",
            CertificateReport::DeploymentUpdated {
                name: "example.com".into(),
                binding: Box::new(binding.clone()),
            },
        ),
        (
            "deployment-removed",
            CertificateReport::DeploymentRemoved {
                name: "example.com".into(),
                id: "nginx".into(),
            },
        ),
        ("revoked", CertificateReport::Revoked(Box::new(revoked))),
    ];
    for (label, scope) in [
        (
            "removed-request",
            RemovalScope::Operation("operation".into()),
        ),
        (
            "removed-history",
            RemovalScope::History {
                keep: std::num::NonZeroUsize::MIN,
            },
        ),
        ("removed-all", RemovalScope::All),
        ("removed-revoked", RemovalScope::Revoked),
        ("removed-failed", RemovalScope::Failed),
    ] {
        reports.push((
            label,
            CertificateReport::Removed {
                name: "example.com".into(),
                retained: if matches!(scope, RemovalScope::History { .. }) {
                    [
                        RetainedReason::RevocationUnconfirmed,
                        RetainedReason::Deployment,
                        RetainedReason::UnfinishedRenewal,
                        RetainedReason::DnsCleanup,
                    ]
                    .map(|reason| RetainedGeneration {
                        operation_id: "older".into(),
                        reason,
                    })
                    .into()
                } else {
                    Vec::new()
                },
                scope,
                ids: vec!["operation".into()],
                in_use_removed: true,
            },
        ));
    }
    let batch = RenewalBatch {
        entries: vec![
            RenewalEntry {
                name: "completed".into(),
                result: RenewalResult::Outcome(CertificateResult::Issuance(completed())),
            },
            RenewalEntry {
                name: "skipped".into(),
                result: RenewalResult::Skipped(SkipReason::ManualValidation),
            },
            RenewalEntry {
                name: "failed".into(),
                result: RenewalResult::Failed {
                    message: "request failed\ninspect state".into(),
                    hint: Some("retry explicitly".into()),
                },
            },
            RenewalEntry {
                name: "cancelled".into(),
                result: RenewalResult::Cancelled,
            },
        ],
        cancelled: false,
    };
    reports.push((
        "batch",
        CertificateReport::Batch {
            report: batch,
            data_dir: "/data".into(),
        },
    ));
    let mut captured = std::collections::BTreeMap::new();
    for (label, report) in reports {
        for (mode, format) in [
            ("text", Format::plain(false)),
            ("json", Format::plain(true)),
            (
                "color",
                Format {
                    json: false,
                    color: true,
                },
            ),
        ] {
            let text = render::render(&report, format).unwrap();
            captured.insert(format!("{label}/{mode}"), serde_json::json!({ "output": text, "exit_status": format!("{:?}", report.exit_status()) }));
        }
    }
    let actual = serde_json::to_string_pretty(&captured).unwrap();
    assert_eq!(actual, platform_snapshot());
}

fn platform_snapshot() -> String {
    let snapshot = include_str!("snapshots/cert-reports.json");
    if cfg!(not(windows)) {
        return snapshot.into();
    }
    // Adapt complete paths and permission labels only in the expected output.
    let mut expected: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_str(snapshot).unwrap();
    let bases = [
        (
            "/data/certs/example.com/in_use",
            std::path::Path::new("/data")
                .join("certs")
                .join("example.com")
                .join("in_use"),
        ),
        ("/certificates", std::path::PathBuf::from("/certificates")),
    ];
    for (label, entry) in &mut expected {
        let mut output = entry["output"].as_str().unwrap().to_owned();
        for (base, native_base) in &bases {
            for file in ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"] {
                output = replace_expected_path(
                    &output,
                    &format!("{base}/{file}"),
                    &native_base.join(file).display().to_string(),
                    label.ends_with("/json"),
                );
            }
        }
        if !label.ends_with("/json") {
            output = output
                .replace("0600 (default)", "platform inherited permissions")
                .replace("0644", "platform inherited permissions");
        }
        entry["output"] = output.into();
    }
    serde_json::to_string_pretty(&expected).unwrap()
}

fn replace_expected_path(output: &str, original: &str, native: &str, json: bool) -> String {
    if json {
        output.replace(
            &serde_json::to_string(original).unwrap(),
            &serde_json::to_string(native).unwrap(),
        )
    } else {
        output.replace(original, native)
    }
}

#[test]
fn windows_expected_paths_include_the_file_separator_and_keep_json_valid() {
    let original = "/data/certs/example.com/in_use/fullchain.pem";
    let native = r"/data\certs\example.com\in_use\fullchain.pem";
    assert_eq!(
        replace_expected_path(&format!("Full chain: {original}"), original, native, false),
        format!("Full chain: {native}")
    );
    let output = serde_json::json!({"fullchain": original}).to_string();
    let adapted = replace_expected_path(&output, original, native, true);
    let decoded: serde_json::Value = serde_json::from_str(&adapted).unwrap();
    assert_eq!(decoded["fullchain"], native);
}
