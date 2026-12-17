use crate::commands::cert::renewal::tests::{LocalFixture, cleanup::ids};
use crate::{
    commands::daemon::{
        RunOnceArgs,
        resident::{interval, run_loop},
    },
    common::{
        args::{HttpArgs, LocalArgs},
        context::{CliSettings, CommandContext},
        session::ExitStatus,
    },
};
use aster_acme_cli_storage::issuance::CliIssueStore;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn interval_uses_cli_then_config_then_sixty_second_default_and_checks_limits() {
    assert_eq!(interval(None, None).unwrap(), Duration::from_secs(60));
    assert_eq!(interval(None, Some(5)).unwrap(), Duration::from_secs(5));
    assert_eq!(interval(Some(1), Some(5)).unwrap(), Duration::from_secs(1));
    assert_eq!(
        interval(Some(86400), None).unwrap(),
        Duration::from_hours(24)
    );
    for invalid in [0, 86401] {
        assert!(interval(Some(invalid), None).is_err());
        assert!(interval(None, Some(invalid)).is_err());
    }
}

fn run_once_args(data_dir: &std::path::Path) -> RunOnceArgs {
    RunOnceArgs {
        local: LocalArgs {
            data_dir: Some(data_dir.into()),
            json: true,
        },
        http: HttpArgs::default(),
        operation_timeout: None,
        poll_interval: None,
        max_polls: None,
    }
}

// Real maintenance cycles over a real data directory: an unreadable
// certificate definition fails the first cycle, the operator repairs it during
// the wait, the second cycle succeeds, and cancellation during the next wait
// ends the loop. The paused clock orders the steps exactly: it advances only
// when every task is idle, and tokio's spawn_blocking (which backs tokio::fs)
// holds it still while a cycle's file work runs, so a slow cycle cannot be
// overtaken by the operator's virtual sleeps.
#[tokio::test(start_paused = true)]
async fn resident_loop_runs_serially_recovers_after_a_failed_cycle_and_stops_after_cancellation() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/web");
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::write(slot.join("cert.toml"), b"not a certificate definition").unwrap();
    let args = run_once_args(temp.path());
    let settings = CliSettings::load(Some(temp.path())).await.unwrap();
    let store = CliIssueStore::new(temp.path().into());
    let cli = CommandContext::new(true);
    let cancellation = CancellationToken::new();
    let operator = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        std::fs::remove_dir_all(&slot).unwrap();
        tokio::time::sleep(Duration::from_millis(1000)).await;
        cancellation.cancel();
    };
    let (statistics, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            run_loop(
                &args,
                &settings,
                &store,
                Duration::from_secs(1),
                &cli,
                &cancellation
            ),
            operator
        )
    })
    .await
    .expect("the resident loop must stop after cancellation");
    let statistics = statistics.unwrap();
    assert_eq!(statistics.cycles, 2);
    assert_eq!(statistics.failed_cycles, 1);
    cli.output.check_health().unwrap();
}

// The paused clock advances only while every task is idle, so the new versions
// appear during the wait between the first and the second cycle.
#[tokio::test(start_paused = true)]
async fn a_resident_daemon_cleans_up_every_certificate_at_its_start_then_only_what_is_unfinished() {
    let fixture = LocalFixture::create().await;
    fixture.configure("keep_generations = 1");
    let web = fixture.versions("web", 3).await;
    let broken = fixture.versions("broken", 2).await;
    let slot = fixture.settings.data_dir.join("certs/broken");
    let key = |parent: &std::path::Path| {
        parent
            .join(broken[0].generation_name())
            .join("private-key.pk8")
    };
    std::fs::remove_file(key(&slot)).unwrap();
    std::fs::create_dir(key(&slot)).unwrap();
    let settings = CliSettings::load(Some(&fixture.settings.data_dir))
        .await
        .unwrap();
    let cancellation = CancellationToken::new();
    let operator = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(fixture.saved(&web[0]).await, ids(&web[2..]));
        // Out of the certificate, but its files are still there.
        assert_eq!(fixture.saved(&broken[0]).await, ids(&broken[1..]));
        let left = slot.join(".removed");
        std::fs::remove_dir(key(&left)).unwrap();
        let newer = fixture.issue_more(&web[2], 1).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        cancellation.cancel();
        newer
    };
    let args = run_once_args(&settings.data_dir);
    let (cycles, newer) = tokio::join!(
        run_loop(
            &args,
            &settings,
            &fixture.store,
            Duration::from_secs(1),
            &fixture.cli,
            &cancellation,
        ),
        operator
    );
    assert_eq!(cycles.unwrap().cycles, 2);
    let expected = [&web[2..], &newer].concat();
    assert_eq!(fixture.saved(&web[0]).await, ids(&expected));
    assert!(!slot.join(".removed").exists());
}

#[tokio::test]
async fn cancelled_resident_loop_starts_no_cycle() {
    let temp = tempfile::tempdir().unwrap();
    let args = run_once_args(temp.path());
    let settings = CliSettings::load(Some(temp.path())).await.unwrap();
    let store = CliIssueStore::new(temp.path().into());
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let statistics = run_loop(
        &args,
        &settings,
        &store,
        Duration::from_secs(1),
        &CommandContext::new(true),
        &cancellation,
    )
    .await
    .unwrap();
    assert_eq!(statistics.cycles, 0);
}

#[test]
fn stopped_resident_process_is_a_successful_command_disposition() {
    use crate::dispatch::CommandReport;
    let report = CommandReport::DaemonStopped(crate::commands::daemon::DaemonStopped {
        cycles: 3,
        failed_cycles: 1,
        data_dir: ".".into(),
    });
    assert_eq!(report.exit_status(), ExitStatus::Success);
}
