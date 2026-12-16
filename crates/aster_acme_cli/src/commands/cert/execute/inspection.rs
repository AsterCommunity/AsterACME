//! Certificate inspection execution.
use crate::commands::cert::execute::options;
use crate::commands::cert::{render, selection};
use crate::common::args::{HttpArgs, LocalArgs};
use crate::{
    commands::account::args::AccountArgs,
    common::{
        context::{CliContext, CliSettings},
        error::CliResult,
    },
};
use aster_acme::issuance::service::IssueService;
use aster_acme::issuance::{CertificateName, IssueIdentity, IssueRecord};
use aster_acme::storage::account::{AccountKeyStore, AccountStore};
use aster_acme::storage::issuance::IssueStore;
use aster_acme::storage::query::{IssueQuery, IssueView};
use aster_acme_cli_storage::issuance::CliIssueStore;
use std::{sync::Arc, time::Duration};

pub(super) async fn show(
    target: crate::commands::cert::args::SavedTargetArgs,
    history: bool,
    verify: bool,
    operation_timeout: Option<u64>,
    http: HttpArgs,
    local: LocalArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::cert::report::CertificateReport> {
    let options = options(&local, &http, None);
    let settings = CliSettings::load(&options).await?;
    let store = CliIssueStore::new(settings.data_dir.clone());
    let mut generation = selected_record(
        &store,
        &target,
        cli,
        if history {
            selection::RequestSelection::Any
        } else {
            selection::RequestSelection::InUse
        },
    )
    .await?;
    if verify {
        let operation_timeout = operation_timeout
            .or(settings.config.operation_timeout)
            .unwrap_or(600);
        let context = settings
            .account(&AccountArgs {
                name: Some(generation.record.account_name.clone()),
                ..options
            })
            .await?;
        generation.record = inspect_remote(
            context,
            &http,
            operation_timeout,
            &generation.record,
            &store,
            cli,
        )
        .await?;
    }
    let view = if history || target.operation.is_some() {
        render::inspection::DetailView::Version
    } else {
        render::inspection::DetailView::InUse
    };
    Ok(crate::commands::cert::report::CertificateReport::Show {
        record: Box::new(generation),
        verified: verify,
        view,
    })
}

pub(in crate::commands::cert) async fn selected_record(
    store: &CliIssueStore,
    target: &crate::commands::cert::args::SavedTargetArgs,
    cli: &crate::common::context::CommandContext,
    mode: selection::RequestSelection,
) -> CliResult<aster_acme::issuance::Generation> {
    let query = IssueQuery {
        name: target
            .identity
            .name
            .as_deref()
            .or(target.identity.named_name.as_deref())
            .map(CertificateName::new)
            .transpose()?,
        operation_id: target.operation.clone(),
        unfinished: if matches!(mode, selection::RequestSelection::Completed) {
            Some(false)
        } else {
            None
        },
        view: if matches!(mode, selection::RequestSelection::InUse) && target.operation.is_none() {
            IssueView::CurrentOrUnfinished
        } else {
            IssueView::All
        },
        ..IssueQuery::default()
    };
    let records = store.query(query).await?;
    let name = selection::certificate_name(
        &records,
        target
            .identity
            .name
            .as_deref()
            .or(target.identity.named_name.as_deref()),
        target.operation.as_deref(),
        selection::CertificateLabel::Standard,
        &cli.output,
    )?;
    selection::choose(records, &name, target.operation.as_deref(), &cli.output)
}

pub(super) async fn inspect_remote(
    context: CliContext,
    http: &HttpArgs,
    operation_timeout: u64,
    record: &IssueRecord,
    store: &CliIssueStore,
    cli: &crate::common::context::CommandContext,
) -> CliResult<IssueRecord> {
    let cancellation = tokio_util::sync::CancellationToken::new();
    let _signal = crate::common::signal::InterruptGuard::new(cancellation.clone());
    let execution = aster_acme::solver::ExecutionContext {
        cancellation,
        deadline: std::time::Instant::now() + Duration::from_secs(operation_timeout),
    };
    let signer = context
        .store
        .signer(
            &context.directory,
            &context.name,
            aster_acme::storage::account::KeyAccess::Existing,
        )
        .await?;
    let thumbprint = signer.jwk()?.thumbprint()?;
    let _lease = context
        .store
        .lock_account(&context.directory, &thumbprint)
        .await?;
    let account = context
        .store
        .load(&context.directory, &thumbprint)
        .await?
        .ok_or("Account metadata missing.")?;
    let mut session = store.open(&record.name, &record.operation_id).await?;
    let transport = context.transport_options(&AccountArgs {
        user_agent: http.user_agent.clone(),
        request_timeout: http.request_timeout,
        ..AccountArgs::default()
    })?;
    execution
        .check()
        .map_err(aster_acme::issuance::IssueError::from)?;
    let client = tokio::select! {
        biased;
        () = execution.cancellation.cancelled() => return Err(aster_acme::issuance::IssueError::Cancelled.into()),
        result = tokio::time::timeout_at(execution.deadline.into(), cli.http.discover(context.directory, transport)) => {
            Arc::new(result.map_err(|_| aster_acme::issuance::IssueError::TimedOut)??)
        }
    };
    let identity = IssueIdentity { account, signer };
    Ok(IssueService::new(client, identity)?
        .inspect(session.as_mut(), &execution)
        .await?)
}
