//! Root command execution returns one typed report; the session alone writes the final document.
use crate::{
    app::{Args, Command},
    commands::{account, cert, daemon, provider},
    common::{
        context::CommandContext,
        error::CliResult,
        session::{ExitStatus, Format},
    },
};

pub(crate) enum CommandReport {
    // Account snapshots dominate the other command reports; box once at this boundary.
    Account(Box<account::report::AccountReport>),
    Certificate(cert::report::CertificateReport),
    Maintenance(daemon::DaemonReport),
    DaemonStopped(daemon::DaemonStopped),
    Provider(provider::report::ProviderReport),
    Version,
}
impl CommandReport {
    pub(crate) fn render(&self, format: Format) -> CliResult<String> {
        match self {
            Self::Account(report) => account::render::render(report, format),
            Self::Certificate(report) => cert::render::render(report, format),
            Self::Maintenance(report) => daemon::render::render(report, format),
            Self::DaemonStopped(report) => daemon::render::render_stopped(report, format),
            Self::Provider(report) => provider::render::render(report, format),
            Self::Version => crate::commands::build_info::render(format.json),
        }
    }
    pub(crate) fn exit_status(&self) -> ExitStatus {
        match self {
            Self::Provider(report) if report.is_cancelled() => ExitStatus::Cancelled,
            Self::Provider(report) if report.has_failures() => ExitStatus::Failed,
            Self::Account(report) if report.has_failures() => ExitStatus::Failed,
            Self::Account(_) | Self::DaemonStopped(_) | Self::Provider(_) | Self::Version => {
                ExitStatus::Success
            }
            Self::Certificate(report) => report.exit_status(),
            Self::Maintenance(report) => daemon::exit_status(report),
        }
    }

    pub(crate) fn finish(self, cli: &CommandContext) -> CliResult<ExitStatus> {
        if matches!(&self, Self::DaemonStopped(_)) {
            cli.output.check_health()?;
            return Ok(ExitStatus::Success);
        }
        let text = self.render(cli.output.format())?;
        cli.output
            .finish(&text, crate::common::session::FinalChannel::Result)?;
        Ok(self.exit_status())
    }
}

pub(crate) async fn execute(args: Args, cli: &CommandContext) -> CliResult<CommandReport> {
    match args.command {
        Command::Cert { command } => Ok(CommandReport::Certificate(
            cert::execute::execute(command, cli).await?,
        )),
        Command::Account { command } => Ok(CommandReport::Account(Box::new(
            account::execute::execute(command, cli).await?,
        ))),
        Command::Version { .. } => Ok(CommandReport::Version),
        Command::Provider { command } => Ok(CommandReport::Provider(
            provider::execute::execute(command, cli).await?,
        )),
        Command::Daemon { command } => match daemon::execute(command, cli).await? {
            daemon::DaemonExecution::Cycle(report) => Ok(CommandReport::Maintenance(report)),
            daemon::DaemonExecution::Stopped(report) => Ok(CommandReport::DaemonStopped(report)),
        },
    }
}

#[cfg(test)]
mod tests {
    use crate::dispatch::*;

    #[test]
    fn report_layout_keeps_large_owned_snapshots_out_of_every_command_frame() {
        use aster_acme::issuance::{IssueOutcome, IssueRecord};
        use aster_acme::transport::TransportError;
        use aster_acme_cli_storage::issuance::RenewalPreparation;
        use aster_acme_protocol::problem::Problem;
        use std::mem::size_of;
        println!(
            "AccountReport={} CertificateReport={} CommandReport={} DaemonReport={} ProviderReport={} ProfileView={} IssueRecord={} IssueOutcome={} Problem={} TransportError={} RenewalPreparation={}",
            size_of::<account::report::AccountReport>(),
            size_of::<cert::report::CertificateReport>(),
            size_of::<CommandReport>(),
            size_of::<daemon::DaemonReport>(),
            size_of::<provider::report::ProviderReport>(),
            size_of::<provider::report::ProfileView>(),
            size_of::<IssueRecord>(),
            size_of::<IssueOutcome>(),
            size_of::<Problem>(),
            size_of::<TransportError>(),
            size_of::<RenewalPreparation>()
        );
        assert!(size_of::<CommandReport>() < size_of::<account::report::AccountReport>() / 2);
        // Platform-independent form of the same intent: no inline variant may
        // outgrow the certificate and maintenance reports, and a provider
        // report keeps its profile snapshot behind a pointer. Path buffers are
        // wider on Windows, so a ratio against another snapshot alone can pass
        // on Unix and fail there.
        let inline = size_of::<cert::report::CertificateReport>()
            .max(size_of::<daemon::DaemonReport>())
            .max(size_of::<daemon::DaemonStopped>());
        assert!(size_of::<CommandReport>() <= inline + size_of::<usize>());
        assert!(
            size_of::<provider::report::ProviderReport>()
                < size_of::<provider::report::ProfileView>() / 2
        );
        assert!(size_of::<cert::report::CertificateReport>() < size_of::<IssueRecord>() / 2);
        assert!(size_of::<IssueOutcome>() < size_of::<IssueRecord>() / 2);
        assert!(size_of::<RenewalPreparation>() < size_of::<IssueRecord>() / 2);
        assert!(size_of::<TransportError>() < size_of::<Problem>());
    }
}
