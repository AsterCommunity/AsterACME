//! `cert list` and `cert show` report `renewal_due` with the scheduler's meaning.
use crate::commands::cert::renewal::tests::LocalFixture;
use crate::commands::cert::report::CertificateReport;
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
    // The text table does not report due-ness and keeps its single read.
    let CertificateReport::List { saved, .. } = inspect(&fixture, &["list"], false).await else {
        panic!("expected list");
    };
    assert!(saved.is_empty());
}
