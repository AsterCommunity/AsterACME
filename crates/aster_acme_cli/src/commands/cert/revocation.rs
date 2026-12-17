//! Explicit authority selection and confirmation around the shared library revocation transaction.

use crate::{
    commands::cert::{
        args::RevokeArgs, execute::inspection::selected_record, report::CertificateReport,
        selection::RequestSelection,
    },
    common::{
        context::{CliSettings, CommandContext},
        error::CliResult,
        terminal,
    },
};
use aster_acme::{
    issuance::{IssueError, IssueRecord},
    revocation::RevocationError,
    solver::{ExecutionContext, SolverError},
    storage::revocation::RevocationSession,
};
use aster_acme_cli_storage::issuance::CliIssueStore;
use aster_acme_core::revocation::RevocationState;
use std::{sync::Arc, time::Instant};
use tokio_util::sync::CancellationToken;

pub(super) async fn execute(
    args: RevokeArgs,
    cli: &CommandContext,
) -> CliResult<CertificateReport> {
    let settings = CliSettings::load(args.local.data_dir.as_deref()).await?;
    let store = CliIssueStore::new(settings.data_dir.clone());
    let selected = selected_record(&store, &args.target, cli, RequestSelection::Completed)
        .await?
        .record;
    // Preserve the existing local-only idempotent path, validating its exact leaf binding.
    if selected.revocation.state() == RevocationState::Confirmed {
        let session = store
            .open_revocation(&selected.name, &selected.operation_id)
            .await?;
        let record = session.certificate_record().await?;
        session
            .target()
            .await?
            .check_request(&record.revocation, args.reason)?;
        if record.revocation.state() != RevocationState::Confirmed {
            return Err("Revocation state changed during selection.".into());
        }
        return Ok(CertificateReport::Revoked(Box::new(record)));
    }
    let cancellation = CancellationToken::new();
    let _signal = crate::common::signal::InterruptGuard::new(cancellation.clone());
    let execution = ExecutionContext {
        cancellation: cancellation.clone(),
        deadline: aster_acme::solver::Deadline::At(
            Instant::now()
                + settings
                    .config
                    .limits(&crate::config::LimitOverrides {
                        operation_timeout: args.operation_timeout,
                        ..crate::config::LimitOverrides::default()
                    })
                    .operation_timeout,
        ),
    };
    let result = run(&store, &settings, &selected, &args, cli, &execution).await;
    if cancellation.is_cancelled() && result.is_err() {
        return Err(Box::new(terminal::Canceled));
    }
    result
}

async fn run(
    store: &CliIssueStore,
    settings: &CliSettings,
    selected: &IssueRecord,
    args: &RevokeArgs,
    cli: &CommandContext,
    execution: &ExecutionContext,
) -> CliResult<CertificateReport> {
    let prepared = match preparation::prepare(store, settings, selected, args, cli, execution)
        .await?
    {
        preparation::Prepared::Confirmed(record) => return Ok(CertificateReport::Revoked(record)),
        preparation::Prepared::Submit(prepared) => prepared,
    };
    let discovered = execution
        .run(
            cli.http
                .discover(prepared.directory.clone(), prepared.transport.clone()),
        )
        .await;
    let client = match discovered {
        Ok(client) => Arc::new(client?),
        Err(SolverError::Cancelled) => return Err(Box::new(terminal::Canceled)),
        Err(SolverError::DeadlineExceeded) => {
            return Err(IssueError::from(RevocationError::Interrupted).into());
        }
    };
    Ok(CertificateReport::Revoked(Box::new(
        prepared.submit(client, execution).await?,
    )))
}

mod preparation;

#[cfg(test)]
mod tests;
