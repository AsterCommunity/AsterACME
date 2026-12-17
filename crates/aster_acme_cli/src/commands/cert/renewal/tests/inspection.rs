//! `cert list` and `cert show` report `renewal_due` with the scheduler's meaning.
use crate::commands::cert::renewal::tests::LocalFixture;
use crate::commands::cert::report::{CertificateReport, RenewalResult};
use crate::commands::cert::test_support::RenewNow as _;
use crate::common::session::Format;

async fn inspect(fixture: &LocalFixture, args: &[&str], json: bool) -> CertificateReport {
    let mut words = vec!["aster-acme".to_owned(), "cert".into()];
    words.extend(args.iter().map(|arg| (*arg).to_owned()));
    words.extend([
        "--data-dir".into(),
        fixture.settings.data_dir.display().to_string(),
    ]);
    if json {
        words.push("--json".into());
    }
    let crate::app::Command::Cert { command } =
        <crate::app::Args as clap::Parser>::parse_from(words).command
    else {
        panic!("expected certificate command");
    };
    crate::commands::cert::execute::execute(command, &fixture.cli)
        .await
        .unwrap()
}

fn renewal_due(report: &CertificateReport) -> bool {
    let json: serde_json::Value = serde_json::from_str(
        &crate::commands::cert::render::render(report, Format::plain(true)).unwrap(),
    )
    .unwrap();
    json[0]["renewal_due"].as_bool().unwrap()
}

// The certificate is not due yet, but an unfinished renewal can be resumed,
// so the scheduler would pick it: list and show say the same.
#[tokio::test]
async fn list_and_show_report_a_resumable_renewal_as_due() {
    let fixture = LocalFixture::create().await;
    let current = fixture.seed("web", true).await;
    drop(
        fixture
            .store
            .renew_now(&current.name, &fixture.account)
            .await
            .unwrap(),
    );
    let list = inspect(&fixture, &["list"], true).await;
    assert!(renewal_due(&list));
    let show = inspect(&fixture, &["show", "web"], true).await;
    assert!(renewal_due(&show));
}

fn json(report: &CertificateReport) -> serde_json::Value {
    serde_json::from_str(
        &crate::commands::cert::render::render(report, Format::plain(true)).unwrap(),
    )
    .unwrap()
}

// Shown and due-ness come from one snapshot: only the in_use generation of a
// due certificate is due, never another generation shown from it.
#[tokio::test]
async fn show_reports_due_only_for_the_in_use_generation_of_its_snapshot() {
    let fixture = LocalFixture::create().await;
    let current = fixture.seed("web", true).await;
    let child = fixture
        .store
        .renew_now(&current.name, &fixture.account)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let shown = json(&inspect(&fixture, &["show", "web"], true).await);
    assert_eq!(shown[0]["operation_id"], current.operation_id);
    assert_eq!(shown[0]["in_use"], true);
    assert_eq!(shown[0]["renewal_due"], true);
    let other = json(
        &inspect(
            &fixture,
            &["show", "web", "--operation", &child.operation_id],
            true,
        )
        .await,
    );
    assert_eq!(other[0]["operation_id"], child.operation_id);
    assert_eq!(other[0]["in_use"], false);
    assert_eq!(other[0]["renewal_due"], false);
}

// A certificate whose history cannot be read is one row with its error; the
// other certificates are listed and the command succeeds.
#[tokio::test]
async fn list_shows_an_unreadable_certificate_as_an_error_row() {
    let fixture = LocalFixture::create().await;
    let broken = fixture.seed("broken", true).await;
    let healthy = fixture.seed("healthy", true).await;
    let child = fixture
        .store
        .renew_now(&broken.name, &fixture.account)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    std::fs::write(
        fixture
            .settings
            .data_dir
            .join("certs/broken")
            .join(child.generation_name())
            .join("operation.toml"),
        b"not a journal",
    )
    .unwrap();
    let rows = json(&inspect(&fixture, &["list"], true).await);
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["operation_id"], healthy.operation_id);
    assert_eq!(rows[1]["name"], "broken");
    assert!(
        rows[1]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("corrupt or inconsistent")
    );
    let text = crate::commands::cert::render::render(
        &inspect(&fixture, &["list"], false).await,
        Format::plain(false),
    )
    .unwrap();
    assert!(text.contains("healthy"));
    assert!(text.contains("broken: cannot be read:"));
}

// Neither a never-issued certificate with a corrupt journal nor one whose
// selected generation is gone stops `cert list` or `cert renew --all`: each is
// its own error, and the healthy certificate is still listed and checked.
#[tokio::test]
async fn unreadable_certificates_stop_neither_the_listing_nor_renew_all() {
    let fixture = LocalFixture::create().await;
    let corrupt = fixture.seed("corrupt", false).await;
    let healthy = fixture.seed("healthy", true).await;
    let missing = fixture.seed("missing", true).await;
    let child = fixture
        .store
        .renew_now(&missing.name, &fixture.account)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let certs = fixture.settings.data_dir.join("certs");
    std::fs::write(
        certs
            .join("corrupt")
            .join(corrupt.generation_name())
            .join("operation.toml"),
        b"not a journal",
    )
    .unwrap();
    std::fs::rename(
        certs.join("missing").join(missing.generation_name()),
        fixture.settings.data_dir.join("moved-away"),
    )
    .unwrap();
    // Messages show the path with the platform's separator.
    let selection = format!(
        "{} selects generation {}, which is missing",
        std::path::Path::new("certs")
            .join("missing")
            .join("cert.toml")
            .display(),
        missing.operation_id
    );

    let rows = json(&inspect(&fixture, &["list"], true).await);
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["operation_id"], healthy.operation_id);
    assert_eq!(rows[1]["name"], "corrupt");
    assert_eq!(rows[2]["name"], "missing");
    let message = rows[2]["error"]["message"].as_str().unwrap();
    assert!(message.contains(&selection), "{message}");

    // The history still shows the generations that remain.
    let history = json(&inspect(&fixture, &["list", "--history"], true).await);
    let history = history.as_array().unwrap();
    assert_eq!(history.len(), 4);
    assert!(
        history
            .iter()
            .any(|row| row["operation_id"] == child.operation_id && row["renewal_due"] == false)
    );

    let CertificateReport::Batch { report, .. } = fixture.renew_command(&["--all"]).await.unwrap()
    else {
        panic!("expected a batch report");
    };
    assert_eq!(report.summary().failed, 2);
    assert_eq!(report.summary().not_due, 1);
    let failed = report
        .entries
        .iter()
        .filter_map(|entry| match &entry.result {
            RenewalResult::Failed { message, hint } => {
                assert!(hint.is_some());
                Some((entry.name.as_str(), message.as_str()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(failed[0].0, "corrupt");
    assert_eq!(failed[1].0, "missing");
    assert!(failed[1].1.contains(&selection), "{}", failed[1].1);
}
