//! Host adapter for finite and resident, noninteractive maintenance cycles.
use crate::commands::daemon::cleanup::{CleanupEntry, CleanupScope};
use crate::config::LimitOverrides;
use crate::{
    commands::cert::execute::RunInput,
    commands::cert::renewal::{BatchMode, BatchRun, Host, run_batch},
    common::{
        args::{HttpArgs, LocalArgs},
        context::{CliSettings, CommandContext, http_options},
        error::CliResult,
        output::MessageKind,
        session::{ExitStatus, OutputSession},
        signal::InterruptGuard,
    },
};
use aster_acme::maintenance::{self, Observer, Options, Outcome, Report};
use aster_acme::renewal::refresh::RefreshStatus;
use aster_acme_cli_storage::issuance::CliIssueStore;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub(crate) mod cleanup;
pub(crate) mod render;
mod resident;

const SCHEDULING_HELP: &str = "Resident scheduling:
  aster-acme daemon run --data-dir /absolute/path/to/state
  Default delay after each cycle: 60 seconds; --interval overrides config daemon_interval.
  Run in the foreground under your service manager; Ctrl-C or Unix SIGTERM stops gracefully.
  Resident --json emits JSON Lines; run-once --json emits one JSON document.

Scheduling (cron example, every 15 minutes):
  Run crontab -e and add:
  */15 * * * * /absolute/path/to/aster-acme daemon run-once --data-dir /absolute/path/to/state

Use absolute paths and the same --data-dir as issue/renew. Quote paths containing spaces.
Refreshes ARI advice, renews due webroot/standalone/tls_alpn/dns_persist/dns_provider certificates, retries due known deployment failures, and runs configured deployments. Then deletes issued certificate versions older than the newest config keep_generations (default 5, 0 disables). Manual validation is skipped. Uncertain ACME submissions and reloads are never replayed automatically. Commands do not install cron jobs or system services.";

#[derive(clap::Subcommand)]
#[command(after_help = SCHEDULING_HELP)]
pub(crate) enum DaemonCommand {
    /// Refresh ARI, renew eligible certificates, and retry due known deployment failures once.
    #[command(after_help = SCHEDULING_HELP)]
    RunOnce(RunOnceArgs),
    /// Run maintenance continuously in the foreground until interrupted.
    #[command(after_help = SCHEDULING_HELP)]
    Run {
        #[command(flatten)]
        options: RunOnceArgs,
        /// Delay after each completed cycle in seconds (1–86400); config `daemon_interval`, default 60.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
        interval: Option<u64>,
    },
}

#[derive(Clone, clap::Args)]
pub(crate) struct RunOnceArgs {
    #[command(flatten)]
    pub(crate) local: LocalArgs,
    #[command(flatten)]
    pub(crate) http: HttpArgs,
    /// Budget per certificate for each ARI or renewal step in seconds (1–86400); config `operation_timeout`, default 600.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
    pub(crate) operation_timeout: Option<u64>,
    /// Local CA order polling interval in seconds (1–300); config `poll_interval`, default 5. Retry-After takes precedence.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=300))]
    pub(crate) poll_interval: Option<u64>,
    /// Maximum CA order polls per certificate (1–1000); config `max_polls`, default 30.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub(crate) max_polls: Option<u32>,
}
impl RunOnceArgs {
    /// Renewals reuse the certificate transaction; the daemon never prompts.
    fn input(&self) -> RunInput {
        RunInput {
            http: self.http.clone(),
            limits: LimitOverrides {
                request_timeout: self.http.request_timeout,
                operation_timeout: self.operation_timeout,
                max_polls: self.max_polls,
                poll_interval: self.poll_interval,
            },
            json: self.local.json,
            yes: true,
        }
    }

    /// The ARI pass uses the same HTTP policy and validation as every command.
    fn options(&self, settings: &CliSettings) -> CliResult<Options> {
        Ok(Options {
            transport: http_options(&settings.config, &self.http, None)?,
            certificate_timeout: settings
                .config
                .limits(&self.input().limits)
                .operation_timeout,
        })
    }
}

pub(crate) struct DaemonReport {
    pub(crate) ari: Report,
    pub(crate) renewals: crate::commands::cert::report::RenewalBatch,
    pub(crate) deployment_retries: Vec<crate::commands::cert::report::DeploymentReport>,
    pub(crate) deployment_cancelled: bool,
    pub(crate) cleanup: Vec<CleanupEntry>,
    pub(crate) data_dir: std::path::PathBuf,
}

pub(crate) enum DaemonExecution {
    Cycle(DaemonReport),
    Stopped(DaemonStopped),
}

pub(crate) struct DaemonStopped {
    pub(crate) cycles: u64,
    pub(crate) failed_cycles: u64,
    pub(crate) data_dir: std::path::PathBuf,
}

pub(crate) async fn execute(
    command: DaemonCommand,
    cli: &CommandContext,
) -> CliResult<DaemonExecution> {
    match command {
        DaemonCommand::RunOnce(args) => Ok(DaemonExecution::Cycle(execute_once(args, cli).await?)),
        DaemonCommand::Run { options, interval } => Ok(DaemonExecution::Stopped(
            resident::run(options, interval, cli).await?,
        )),
    }
}

async fn execute_once(args: RunOnceArgs, cli: &CommandContext) -> CliResult<DaemonReport> {
    let settings = CliSettings::load(args.local.data_dir.as_deref()).await?;
    let store = CliIssueStore::new(settings.data_dir.clone());
    let cancellation = CancellationToken::new();
    let _signal = InterruptGuard::daemon(cancellation.clone());
    execute_cycle(
        &args,
        &settings,
        &store,
        cli,
        &cancellation,
        &CleanupScope::All,
    )
    .await
}

async fn execute_cycle(
    args: &RunOnceArgs,
    settings: &CliSettings,
    store: &CliIssueStore,
    cli: &CommandContext,
    cancellation: &CancellationToken,
    cleanup: &CleanupScope,
) -> CliResult<DaemonReport> {
    let options = args.options(settings)?;
    let renewal_run = args.input();
    let tasks = CliAutomaticTasks {
        settings: settings.clone(),
        store,
        run: &renewal_run,
        timeout: options.certificate_timeout,
        cli,
    };
    let cycle = Box::pin(maintenance::run_cycle(
        store,
        &cli.http,
        &options,
        cancellation,
        Some(&AriProgress(cli.output.clone())),
        &tasks,
    ))
    .await?;
    let renewals = match cycle.renewals {
        maintenance::Stage::Completed(report) => report,
        maintenance::Stage::NotRun => crate::commands::cert::report::RenewalBatch::cancelled(),
    };
    // Deployments have moved on to the new version by now, so the version they
    // replaced is no longer in use by them.
    let cleanup = cleanup::run(
        store,
        cleanup,
        renewals.promoted(),
        settings.config.keep_generations(),
        cancellation,
    )
    .await;
    Ok(DaemonReport {
        ari: cycle.ari,
        renewals,
        deployment_retries: match cycle.deployments {
            maintenance::Stage::Completed(reports) => reports,
            maintenance::Stage::NotRun => Vec::new(),
        },
        deployment_cancelled: cancellation.is_cancelled(),
        cleanup,
        data_dir: settings.data_dir.clone(),
    })
}

struct CliAutomaticTasks<'a> {
    settings: CliSettings,
    store: &'a CliIssueStore,
    run: &'a RunInput,
    timeout: Duration,
    cli: &'a CommandContext,
}

#[async_trait::async_trait(?Send)]
impl maintenance::AutomaticTasks for CliAutomaticTasks<'_> {
    type Renewals = crate::commands::cert::report::RenewalBatch;
    type Deployments = Vec<crate::commands::cert::report::DeploymentReport>;

    async fn renew(
        &self,
        candidates: Vec<aster_acme::issuance::Generation>,
        unreadable: Vec<aster_acme::maintenance::Unreadable>,
        cancellation: &CancellationToken,
    ) -> Self::Renewals {
        // Method eligibility is checked before the transaction, which still
        // revalidates under the certificate lease.
        let mut report = run_batch(
            &Host {
                settings: &self.settings,
                store: self.store,
                run: self.run,
                cli: self.cli,
            },
            BatchRun {
                mode: BatchMode::Automatic,
                cancellation,
            },
            candidates,
        )
        .await;
        report.extend_unreadable(unreadable);
        report
    }

    async fn deploy(
        &self,
        candidates: Vec<aster_acme::issuance::Generation>,
        unreadable: Vec<aster_acme::maintenance::Unreadable>,
        cancellation: &CancellationToken,
    ) -> Self::Deployments {
        crate::commands::cert::deployment::automatic::retry_due(
            self.store,
            self.timeout,
            cancellation,
            self.cli,
            candidates,
            unreadable,
        )
        .await
    }
}

pub(crate) fn exit_status(report: &DaemonReport) -> ExitStatus {
    if report.ari.cancelled || report.renewals.was_cancelled() || report.deployment_cancelled {
        ExitStatus::Cancelled
    } else if report.ari.entries.iter().any(|entry| {
        matches!(
            entry.outcome,
            Outcome::Failed(_)
                | Outcome::Unreadable { .. }
                | Outcome::Refresh(RefreshStatus::RetryScheduled)
        )
    }) || report.renewals.has_failures()
        || report
            .deployment_retries
            .iter()
            .any(crate::commands::cert::report::DeploymentReport::has_failures)
    {
        ExitStatus::Failed
    } else {
        ExitStatus::Success
    }
}

struct AriProgress(OutputSession);
impl Observer for AriProgress {
    fn started(&self, items: usize) {
        self.0.progress(
            MessageKind::Info,
            &format!("Refreshing ARI suggestions for {items} certificates"),
        );
    }

    fn observed(&self, _: &aster_acme::maintenance::Entry) {}
}

#[cfg(test)]
mod tests;
