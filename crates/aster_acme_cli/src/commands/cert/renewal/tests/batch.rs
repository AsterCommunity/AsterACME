//! Batch policy: per-item classification, cancellation, and the rendered report.
//! Loop behaviour runs real transactions; classification and rendering take
//! values, because no loopback CA is reachable through the CLI transport.

use crate::commands::cert::render;
use crate::commands::cert::renewal::tests::LocalFixture;
use crate::commands::cert::renewal::{BatchMode, BatchRun, attempt_outcome, classify, run_batch};
use crate::commands::cert::report::{
    CertificateResult, RenewalBatch, RenewalEntry, RenewalResult, RenewalSummary, SkipReason,
};
use aster_acme::challenge::ChallengeMaterial;
use aster_acme::issuance::{IssueOutcome, IssueRecord};
use aster_acme::storage::issuance::IssueStore as _;
use aster_acme::storage::query::IssueQuery;
use aster_acme_core::renewal::RenewalTiming;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub(super) fn record(name: &str) -> IssueRecord {
    serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":name,
        "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
        "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],
        "phase":"completed","new_order_intent_saved":true,"authorizations":[],"finalize_submitted":"submitted"
    }))
    .unwrap()
}

fn completed(name: &str) -> CertificateResult {
    CertificateResult::Issuance(IssueOutcome::Completed {
        record: Box::new(record(name)),
        cleanup: vec![],
    })
}

fn json(report: &RenewalBatch) -> serde_json::Value {
    serde_json::from_str(
        &render::batch::batch(
            report,
            crate::common::session::Format::plain(true),
            std::path::Path::new("/data"),
        )
        .unwrap(),
    )
    .unwrap()
}

fn human(report: &RenewalBatch) -> String {
    render::batch::batch(
        report,
        crate::common::session::Format::plain(false),
        std::path::Path::new("/data"),
    )
    .unwrap()
}

/// Never answers the TLS handshake, so a transaction stays in CA discovery
/// until it is cancelled or its own request budget ends.
async fn unresponsive_ca() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    (base, task)
}

#[test]
fn committed_results_survive_a_later_cancellation_and_only_failures_become_cancelled() {
    let token = CancellationToken::new();
    token.cancel();
    assert!(matches!(
        classify(Ok(completed("committed")), &token),
        RenewalResult::Outcome(CertificateResult::Issuance(IssueOutcome::Completed { .. }))
    ));
    assert!(matches!(
        classify(Err("transport failed".into()), &token),
        RenewalResult::Cancelled
    ));
}

#[test]
fn a_terminal_interrupt_cancels_the_rest_of_the_batch_and_other_errors_are_failures() {
    let token = CancellationToken::new();
    let RenewalResult::Failed { message, .. } = classify(Err("injected failure".into()), &token)
    else {
        panic!("an ordinary error is a failed item");
    };
    assert_eq!(message, "injected failure");
    assert!(!token.is_cancelled());
    assert!(matches!(
        classify(Err(Box::new(crate::common::terminal::Canceled)), &token),
        RenewalResult::Cancelled
    ));
    assert!(token.is_cancelled());
}

#[test]
fn mixed_batch_renders_every_status_without_treating_failure_or_action_as_success() {
    let manual = CertificateResult::Issuance(IssueOutcome::ActionRequired {
        record: Box::new(record("manual")),
        records: vec![ChallengeMaterial::Dns01(
            aster_acme::challenge::dns01::Dns01Record {
                record_name: aster_acme::identifier::DnsName::new("_acme-challenge.example.com")
                    .unwrap(),
                txt_value: "value".into(),
            },
        )],
    });
    let entry = |name: &str, result| RenewalEntry {
        name: name.into(),
        result,
    };
    let report = RenewalBatch {
        entries: vec![
            entry(
                "failed",
                RenewalResult::Failed {
                    message: "injected failure".into(),
                    hint: None,
                },
            ),
            entry("manual", RenewalResult::Outcome(manual)),
            entry(
                "not-due",
                RenewalResult::Outcome(CertificateResult::NotDue(Box::new(record("not-due")))),
            ),
            entry(
                "missing",
                RenewalResult::Skipped(SkipReason::NoInUseCertificate),
            ),
            entry("completed", RenewalResult::Outcome(completed("completed"))),
        ],
        cancelled: false,
    };
    assert_eq!(
        report.summary(),
        RenewalSummary {
            completed: 1,
            action_required: 1,
            not_due: 1,
            skipped: 1,
            failed: 1,
            cancelled: 0
        }
    );
    let json = json(&report);
    assert_eq!(json["status"], "partial_failure");
    assert_eq!(json["results"][0]["result"]["status"], "failed");
    assert_eq!(json["results"][1]["result"]["status"], "action_required");
    assert_eq!(json["results"][2]["result"]["status"], "not_due");
    assert_eq!(
        json["results"][3]["result"]["reason"],
        "no_in_use_certificate"
    );
    assert_eq!(json["results"][4]["result"]["status"], "completed");
    assert!(json["results"][1]["result"].get("artifacts").is_none());
    assert!(json["results"][4]["result"].get("resume").is_none());
    let text = human(&report);
    assert!(text.contains("action required"));
    assert!(text.starts_with("[ERROR] Batch renewal results:"));
    assert!(text.contains("\n\n[ERROR] Completed:"));
    assert!(text.contains("injected failure"));
    assert!(!text.contains("cancelled: 0"));
    let manual_only = RenewalBatch {
        entries: report.entries.into_iter().skip(1).take(1).collect(),
        cancelled: false,
    };
    let json = self::json(&manual_only);
    assert_eq!(json["status"], "action_required");
    assert_eq!(json["summary"]["completed"], 0);
}

#[tokio::test]
async fn cancellation_stops_in_flight_work_and_marks_remaining_items_unattempted() {
    let (ca, server) = unresponsive_ca().await;
    // A budget far longer than the test: only cancellation can end the
    // transaction in time, so ignoring the token fails the outer timeout.
    let fixture = LocalFixture::with_ca(&ca, 120).await;
    fixture.seed("a-blocked", true).await;
    fixture.seed("b-later", true).await;
    let token = CancellationToken::new();
    let host = fixture.host();
    let batch = BatchRun {
        mode: BatchMode::Manual(RenewalTiming::Now),
        cancellation: &token,
    };
    let mut records = fixture.store.query(IssueQuery::default()).await.unwrap();
    records.sort_by(|left, right| left.record.name.as_str().cmp(right.record.name.as_str()));
    let cancelled_at = std::sync::OnceLock::new();
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        cancelled_at.set(std::time::Instant::now()).unwrap();
        token.cancel();
    };
    let (report, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(run_batch(&host, batch, records), cancel)
    })
    .await
    .expect("cancellation must end the in-flight transaction");
    assert!(cancelled_at.get().unwrap().elapsed() < Duration::from_secs(5));
    server.abort();
    assert!(matches!(report.entries[0].result, RenewalResult::Cancelled));
    assert!(matches!(
        report.entries[1].result,
        RenewalResult::Skipped(SkipReason::BatchCancelled)
    ));
    assert_eq!(report.summary().cancelled, 1);
    assert_eq!(json(&report)["status"], "cancelled");
    let later = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(
        later
            .iter()
            .filter(|generation| generation.record.name.as_str() == "b-later")
            .count(),
        1,
        "an unattempted certificate gets no renewal generation"
    );
}

#[tokio::test]
async fn empty_inventory_and_pre_cancelled_batches_do_not_execute() {
    let fixture = LocalFixture::create().await;
    let token = CancellationToken::new();
    let host = fixture.host();
    let batch = BatchRun {
        mode: BatchMode::Manual(RenewalTiming::Now),
        cancellation: &token,
    };
    let empty = run_batch(&host, batch, vec![]).await;
    assert_eq!(empty.summary(), RenewalSummary::default());
    let text = human(&empty);
    assert_eq!(text, "[INFO] No managed certificates to check.");
    assert!(!text.contains("NAME"));
    fixture.seed("later", true).await;
    token.cancel();
    let records = fixture.store.query(IssueQuery::default()).await.unwrap();
    let report = run_batch(&host, batch, records).await;
    assert_eq!(report.summary().skipped, 1);
    let json = json(&report);
    assert_eq!(json["status"], "cancelled");
    assert_eq!(json["results"][0]["result"]["reason"], "batch_cancelled");
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1,
        "a cancelled batch creates no renewal generation"
    );
}

#[tokio::test]
async fn all_not_due_report_has_one_table_and_one_sentence_without_zero_counters() {
    let fixture = LocalFixture::create().await;
    fixture.seed("first", true).await;
    fixture.seed("second", true).await;
    let token = CancellationToken::new();
    let host = fixture.host();
    let batch = BatchRun {
        mode: BatchMode::Manual(RenewalTiming::Scheduled),
        cancellation: &token,
    };
    let records = fixture.store.query(IssueQuery::default()).await.unwrap();
    let report = run_batch(&host, batch, records).await;
    let text = human(&report);
    assert!(text.contains("2 certificates checked; none due for renewal."));
    assert_eq!(text.matches("Batch renewal results:").count(), 1);
    assert!(!text.contains("Completed: 0"));
    assert!(!text.contains("failed: 0"));
    let machine = json(&report);
    assert_eq!(machine["summary"]["not_due"], 2);
    assert_eq!(machine["summary"]["failed"], 0);
    assert_eq!(machine["results"].as_array().unwrap().len(), 2);
}

#[test]
fn only_the_top_level_error_decides_whether_a_renewal_failure_counts() {
    use aster_acme::issuance::{IssueError, LeaseKind};
    use aster_acme::renewal::admission::AttemptOutcome::{Counted, NotCounted};
    let lease: Box<dyn std::error::Error> =
        Box::new(IssueError::LeaseUnavailable(LeaseKind::Certificate));
    assert_eq!(attempt_outcome(lease.as_ref()), NotCounted);
    let interrupted: Box<dyn std::error::Error> = Box::new(crate::common::terminal::Canceled);
    assert_eq!(attempt_outcome(interrupted.as_ref()), NotCounted);
    let local: Box<dyn std::error::Error> = "local account is unreadable".into();
    assert_eq!(attempt_outcome(local.as_ref()), Counted);
}

// An account recreated under the same name fails renewal before the
// certificate is due; the announcement counts it the same way.
#[tokio::test]
async fn preview_and_run_both_fail_a_certificate_whose_account_was_recreated() {
    let fixture = LocalFixture::create().await;
    fixture.seed("web", true).await;
    let accounts = aster_acme_cli_storage::account::CliAccountStore::open(
        &fixture.settings.data_dir,
        "default",
    )
    .unwrap();
    let mut recreated = fixture.account.clone();
    recreated.lifecycle = aster_acme_core::account::AccountLifecycle::Active {
        url: aster_acme_protocol::url::AcmeUrl::new("https://127.0.0.1:1/account/2").unwrap(),
    };
    accounts.save(&recreated).await.unwrap();
    let records = fixture.store.query(IssueQuery::default()).await.unwrap();
    let host = fixture.host();
    let work =
        crate::commands::cert::renewal::preview(&host, RenewalTiming::Scheduled, &records).await;
    assert_eq!(
        work,
        crate::commands::cert::report::RenewalWork {
            scheduled: 0,
            not_due: 0,
            failed: 1,
            unreadable: vec![],
        }
    );
    let token = CancellationToken::new();
    let report = run_batch(
        &host,
        BatchRun {
            mode: BatchMode::Manual(RenewalTiming::Scheduled),
            cancellation: &token,
        },
        records,
    )
    .await;
    assert_eq!(report.summary().failed, 1);
    assert_eq!(json(&report)["status"], "partial_failure");
}
