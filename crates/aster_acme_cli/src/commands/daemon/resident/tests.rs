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
