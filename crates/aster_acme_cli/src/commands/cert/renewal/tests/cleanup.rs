//! Old issued versions, deleted by `cert remove --history` and by the daemon.
use crate::commands::cert::renewal::tests::LocalFixture;
use crate::commands::cert::report::{CertificateReport, RenewalBatch, RenewalEntry, RenewalResult};
use crate::commands::cert::test_support::RenewNow as _;
use crate::commands::cert::validation::ValidationMethod;
use crate::commands::daemon::cleanup::{CleanupEntry, CleanupOutcome};
use crate::common::error::CliResult;
use crate::common::session::{ExitStatus, Format};
use aster_acme::issuance::{IssueRecord, RequestFailure};
use aster_acme::storage::issuance::IssueStore as _;
use aster_acme::storage::query::IssueQuery;

impl LocalFixture {
    /// Issue `count` more versions of the certificate, oldest first.
    pub(crate) async fn issue_more(&self, first: &IssueRecord, count: usize) -> Vec<IssueRecord> {
        let mut issued = Vec::new();
        for _ in 0..count {
            let session = self
                .store
                .renew_now(&first.name, &self.account)
                .await
                .unwrap();
            issued.push(self.issue(session.as_ref()).await);
        }
        issued
    }

    /// `count` issued versions of a new certificate, oldest first.
    pub(crate) async fn versions(&self, name: &str, count: usize) -> Vec<IssueRecord> {
        let mut issued = vec![self.seed(name, true).await];
        issued.extend(self.issue_more(&issued[0], count - 1).await);
        issued
    }

    pub(crate) fn configure(&self, setting: &str) {
        std::fs::write(
            self.settings.data_dir.join("config.toml"),
            format!("version = 1\n[config]\n{setting}\n"),
        )
        .unwrap();
    }

    /// Saved operation IDs of one certificate, sorted.
    pub(crate) async fn saved(&self, record: &IssueRecord) -> Vec<String> {
        let mut ids = self
            .store
            .query(IssueQuery {
                name: Some(record.name.clone()),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .into_iter()
            .map(|generation| generation.record.operation_id)
            .collect::<Vec<_>>();
        ids.sort();
        ids
    }

    /// `cert remove NAME --history ARGS --json` through the parsed command.
    async fn remove_history(
        &self,
        record: &IssueRecord,
        args: &[&str],
    ) -> CliResult<CertificateReport> {
        let data_dir = self.settings.data_dir.display().to_string();
        let command = ["aster-acme", "cert", "remove", record.name.as_str()]
            .into_iter()
            .chain(["--history", "--json", "--data-dir", &data_dir])
            .chain(args.iter().copied());
        let crate::app::Command::Cert { command } =
            <crate::app::Args as clap::Parser>::parse_from(command).command
        else {
            panic!("expected certificate command");
        };
        crate::commands::cert::execute::execute(
            command,
            &crate::common::context::CommandContext::new(true),
        )
        .await
    }
}

pub(crate) fn ids(records: &[IssueRecord]) -> Vec<String> {
    let mut ids = records
        .iter()
        .map(|record| record.operation_id.clone())
        .collect::<Vec<_>>();
    ids.sort();
    ids
}

pub(crate) fn removed(entry: &CleanupEntry) -> (&str, Vec<String>) {
    let CleanupOutcome::Removed(ids) = &entry.outcome else {
        panic!("expected deleted versions");
    };
    let mut ids = ids.clone();
    ids.sort();
    (entry.name.as_ref().unwrap().as_str(), ids)
}

#[tokio::test]
async fn run_once_keeps_the_configured_number_of_versions_of_every_certificate() {
    for (setting, keep) in [
        ("", 5),
        ("keep_generations = 2", 2),
        ("keep_generations = 0", 7),
    ] {
        let fixture = LocalFixture::create().await;
        fixture.configure(setting);
        let web = fixture.versions("web", 7).await;
        let api = fixture.versions("api", 2).await;
        // Nothing issued yet: neither cleaned up nor an error.
        let pending = fixture.seed("pending", false).await;
        let report = fixture.daemon_cycle().await;
        let old = 7 - keep;
        if old == 0 {
            assert!(report.cleanup.is_empty(), "{setting}");
        } else {
            let [entry] = report.cleanup.as_slice() else {
                panic!("only web has old versions: {setting}");
            };
            assert_eq!(removed(entry), ("web", ids(&web[..old])));
        }
        assert_eq!(fixture.saved(&web[0]).await, ids(&web[old..]), "{setting}");
        assert_eq!(fixture.saved(&api[0]).await, ids(&api));
        assert_eq!(
            fixture.saved(&pending).await,
            ids(std::slice::from_ref(&pending))
        );
        assert_eq!(
            crate::commands::daemon::exit_status(&report),
            ExitStatus::Success
        );
        if setting.ends_with('0') {
            fixture.remove_history(&web[0], &["--yes"]).await.unwrap();
            assert_eq!(fixture.saved(&web[0]).await, ids(&web[6..]));
        }
    }
}

#[tokio::test]
async fn versions_something_still_needs_survive_manual_and_automatic_cleanup() {
    for reason in [
        "revocation_unconfirmed",
        "deployment",
        "unfinished_renewal",
        "dns_cleanup",
    ] {
        for manual in [Some([].as_slice()), Some(&["--keep", "2"]), None] {
            let fixture = LocalFixture::create().await;
            fixture.configure("keep_generations = 2");
            let (needed, newer) = needed_version(&fixture, reason).await;
            let mut expected = fixture.saved(&needed).await;
            expected.retain(|id| newer.iter().all(|version| version.operation_id != *id));
            let kept = if manual.is_some_and(<[_]>::is_empty) {
                1
            } else {
                2
            };
            expected.extend(ids(&newer[3 - kept..]));
            expected.sort();
            if let Some(args) = manual {
                let args = [args, &["--yes"]].concat();
                let report = fixture.remove_history(&needed, &args).await.unwrap();
                let json: serde_json::Value = serde_json::from_str(
                    &crate::commands::cert::render::render(&report, Format::plain(true)).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    json["retained"],
                    serde_json::json!([{"operation_id": needed.operation_id, "reason": reason}])
                );
            } else {
                let report = fixture.daemon_cycle().await;
                let entry = report.cleanup.first().unwrap();
                assert_eq!(removed(entry), ("web", ids(&newer[..1])));
            }
            assert_eq!(
                fixture.saved(&needed).await,
                expected,
                "{reason} {manual:?}"
            );
        }
    }
}

/// An old issued version that `reason` protects, with any unfinished request
/// that refers to it, and the three versions issued after it.
async fn needed_version(fixture: &LocalFixture, reason: &str) -> (IssueRecord, Vec<IssueRecord>) {
    let record = fixture
        .seed_with_validation("web", true, ValidationMethod::DnsProvider)
        .await;
    match reason {
        "deployment" => {
            let path = fixture.settings.data_dir.join("published");
            std::fs::create_dir(&path).unwrap();
            fixture
                .store
                .add_deployment(
                    &record.name,
                    aster_acme_cli_storage::issuance::DeploymentDefinition {
                        permissions:
                            aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
                        name: Some("files".into()),
                        target: aster_acme_cli_storage::issuance::DeploymentTarget::Directory {
                            path,
                        },
                        reload_command: Vec::new(),
                        timeout_seconds: 30,
                        max_retries: 0,
                    },
                )
                .await
                .unwrap();
            fixture
                .store
                .queue_deployment(&record.name, "files", &record.generation_name())
                .await
                .unwrap();
        }
        "unfinished_renewal" => {
            // Refused for now, so the later versions start instead of resuming it.
            let session = fixture
                .store
                .renew_now(&record.name, &fixture.account)
                .await
                .unwrap();
            let mut refused = session.generation().await.unwrap().record;
            refused.lifecycle = aster_acme::issuance::IssueLifecycle::CsrRejected {
                order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order")
                    .unwrap(),
                failure: RequestFailure {
                    status: 403,
                    problem: None,
                    retry_at: None,
                },
            };
            session.save(&refused).await.unwrap();
        }
        _ => {}
    }
    let newer = fixture.issue_more(&record, 3).await;
    if reason == "unfinished_renewal" {
        make_resumable(fixture).await;
    }
    if matches!(reason, "dns_cleanup" | "revocation_unconfirmed") {
        let mut saved = serde_json::to_value(&record).unwrap();
        if reason == "dns_cleanup" {
            saved["authorizations"] = serde_json::json!([{
                "url":"https://ca.example/auth/1",
                "resource":{"identifier":{"type":"dns","value":"example.com"},"status":"valid","challenges":[]},
                "challenge_url":null,
                "validation_requirement":{"method":"dns-01","name":"_acme-challenge.example.com","value":"expected"},
                "publication":{"state":"routed","id":"publication-1","plan":{"publication_id":"publication-1","challenge_name":"_acme-challenge.example.com.","cname_chain":["_acme-challenge.example.com."],"name":"_acme-challenge.example.com.","value":"expected","ttl_seconds":120}},
                "acknowledgement":"not_submitted"
            }]);
        }
        let mut saved: IssueRecord = serde_json::from_value(saved).unwrap();
        if reason == "revocation_unconfirmed" {
            saved.revocation = aster_acme_core::revocation::Revocation::Pending {
                binding: aster_acme::revocation::RevocationBinding {
                    reason: None,
                    certificate_sha256: "certificate".into(),
                    directory: saved.directory.clone(),
                    signer: aster_acme::revocation::RevocationSigner::CertificateKey {
                        key_thumbprint: "key".into(),
                    },
                },
                requested_at: time::OffsetDateTime::UNIX_EPOCH,
            };
        }
        let session = fixture
            .store
            .open(&record.name, &record.operation_id)
            .await
            .unwrap();
        session.save(&saved).await.unwrap();
    }
    (record, newer)
}

/// Take the refusal back from the one unfinished renewal.
async fn make_resumable(fixture: &LocalFixture) {
    let mut saved = fixture
        .store
        .query(IssueQuery {
            unfinished: Some(true),
            ..IssueQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(saved.len(), 1);
    let mut request = saved.remove(0).record;
    request.lifecycle = aster_acme::issuance::IssueLifecycle::Planned;
    let session = fixture
        .store
        .open(&request.name, &request.operation_id)
        .await
        .unwrap();
    session.save(&request).await.unwrap();
}

#[tokio::test]
async fn the_preview_lists_exactly_what_is_deleted_and_what_stays() {
    let fixture = LocalFixture::create().await;
    let (needed, newer) = needed_version(&fixture, "dns_cleanup").await;
    let before = fixture.saved(&needed).await;
    let preview = fixture
        .remove_history(&needed, &["--keep", "1"])
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(preview.contains("use --yes"), "{preview}");
    assert_eq!(fixture.saved(&needed).await, before);
    let listed = |label: &str| {
        let mut ids = preview
            .lines()
            .filter_map(|line| line.trim().strip_prefix(label))
            .map(|line| line.split(' ').next().unwrap().to_owned())
            .collect::<Vec<_>>();
        ids.sort();
        ids
    };
    assert_eq!(listed("Delete: "), ids(&newer[..2]));
    assert_eq!(listed("Retained: "), ids(std::slice::from_ref(&needed)));
    assert!(
        preview.contains("its DNS records are not cleaned up; run provider cleanup"),
        "{preview}"
    );
    let CertificateReport::Removed {
        ids: mut deleted, ..
    } = fixture
        .remove_history(&needed, &["--keep", "1", "--yes"])
        .await
        .unwrap()
    else {
        panic!("expected a removal report");
    };
    deleted.sort();
    assert_eq!(deleted, listed("Delete: "));
    let remaining = fixture.saved(&needed).await;
    assert_eq!(remaining.len() + deleted.len(), before.len());
    assert!(deleted.iter().all(|id| !remaining.contains(id)));
}

#[tokio::test]
async fn a_failed_cleanup_is_reported_and_changes_no_renewal_result_or_backoff() {
    let mut failures = Vec::new();
    for broken in [false, true] {
        let fixture = LocalFixture::create().await;
        fixture.configure("keep_generations = 1");
        let first = fixture
            .seed_with_validation("web", true, ValidationMethod::Webroot)
            .await;
        let current = fixture.issue_more(&first, 1).await.remove(0);
        fixture.make_due(&current).await;
        if broken {
            let key = fixture
                .settings
                .data_dir
                .join("certs/web")
                .join(first.generation_name())
                .join("private-key.pk8");
            std::fs::remove_file(&key).unwrap();
            std::fs::create_dir(&key).unwrap();
        }
        let report = fixture.daemon_cycle().await;
        let [entry] = report.cleanup.as_slice() else {
            panic!("the old version must be reported");
        };
        assert_eq!(
            matches!(entry.outcome, CleanupOutcome::Failed { .. }),
            broken,
            "broken: {broken}"
        );
        let human = crate::commands::daemon::render::render(&report, Format::plain(false)).unwrap();
        let json: serde_json::Value = serde_json::from_str(
            &crate::commands::daemon::render::render(&report, Format::plain(true)).unwrap(),
        )
        .unwrap();
        if broken {
            assert!(
                human.contains(
                    "web: cleanup of old certificate versions did not finish, 1 removed so far: "
                ),
                "{human}"
            );
            // The version is out of the certificate although its key is not deleted yet.
            assert_eq!(json["cleanup"][0]["status"], "failed");
            assert_eq!(
                json["cleanup"][0]["operation_ids"],
                serde_json::json!([first.operation_id])
            );
            assert!(json["cleanup"][0]["error"].is_string());
            // A permanent failure repeats every cycle, so it stays one line.
            let mut lines = human
                .lines()
                .skip_while(|line| !line.contains("web: cleanup"));
            assert!(
                lines
                    .next()
                    .unwrap()
                    .contains("the next history cleanup tries again")
            );
            assert_eq!(lines.next(), None, "{human}");
        } else {
            assert!(
                human.contains("web: deleted 1 old certificate version(s)"),
                "{human}"
            );
            assert_eq!(
                json["cleanup"],
                serde_json::json!([{"name": "web", "status": "removed", "operation_ids": [first.operation_id], "error": null}])
            );
        }
        let [
            RenewalEntry {
                result: RenewalResult::Failed { message, .. },
                ..
            },
        ] = report.renewals.entries.as_slice()
        else {
            panic!("the unreachable CA must fail the one renewal");
        };
        let retry = fixture
            .store
            .query(IssueQuery {
                in_use: Some(true),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .remove(0)
            .record
            .renewal_retry
            .unwrap();
        failures.push((
            message.clone(),
            retry.failures,
            crate::commands::daemon::exit_status(&report),
        ));
    }
    assert_eq!(failures[0].1, 1);
    assert_eq!(failures[0], failures[1]);
}

#[test]
fn only_certificates_with_a_new_version_count_as_renewed() {
    use crate::commands::cert::report::CertificateResult;
    use aster_acme::issuance::IssueOutcome;
    let record = crate::commands::cert::renewal::tests::batch::record;
    let completed = |name: &str| IssueOutcome::Completed {
        record: Box::new(record(name)),
        cleanup: Vec::new(),
    };
    let outcomes = [
        RenewalResult::Outcome(CertificateResult::Issuance(completed("issued"))),
        RenewalResult::Outcome(CertificateResult::Issued {
            outcome: completed("deployed"),
            deployments: Vec::new(),
            deployment_events: Vec::new(),
        }),
        RenewalResult::Outcome(CertificateResult::Issuance(IssueOutcome::ActionRequired {
            record: Box::new(record("waiting")),
            records: Vec::new(),
        })),
        RenewalResult::Outcome(CertificateResult::NotDue(Box::new(record("not-due")))),
        RenewalResult::Cancelled,
    ];
    let batch = RenewalBatch {
        entries: outcomes
            .into_iter()
            .map(|result| RenewalEntry {
                name: "certificate".into(),
                result,
            })
            .collect(),
        cancelled: false,
    };
    assert_eq!(
        batch
            .promoted()
            .iter()
            .map(aster_acme::issuance::CertificateName::as_str)
            .collect::<Vec<_>>(),
        ["issued", "deployed"]
    );
}
