//! Certificate inspection execution.
use crate::commands::cert::{render, selection};
use crate::common::args::{HttpArgs, LocalArgs};
use crate::common::{
    context::{CliContext, CliSettings},
    error::CliResult,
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
    let settings = CliSettings::load(local.data_dir.as_deref()).await?;
    let store = CliIssueStore::new(settings.data_dir.clone());
    let slot = settings.data_dir.join("certs");
    let selected = selected_record(
        &store,
        &target,
        cli,
        if history {
            selection::RequestSelection::Any
        } else {
            selection::RequestSelection::InUse
        },
    )
    .await?
    .record;
    if verify {
        let operation_timeout = settings
            .config
            .limits(&crate::config::LimitOverrides {
                operation_timeout,
                ..crate::config::LimitOverrides::default()
            })
            .operation_timeout;
        let context = settings
            .account(&crate::common::context::AccountSelection {
                name: Some(selected.account_name.clone()),
                ca_directory: None,
            })
            .await?;
        // Verification saves what it refreshes under the certificate lease,
        // so the snapshot read below already holds the CA's answers.
        inspect_remote(context, &http, operation_timeout, &selected, &store, cli).await?;
    }
    let view = if history || target.operation.is_some() {
        render::inspection::DetailView::Version
    } else {
        render::inspection::DetailView::InUse
    };
    // The shown generation and its due-ness come whole from one renewal
    // snapshot, so a promotion between the selection and this read cannot
    // mix two states.
    let snapshot = store.renewal_snapshot(&selected.name).await?;
    let generation = snapshot
        .generations()
        .iter()
        .find(|saved| saved.record.operation_id == selected.operation_id)
        .cloned()
        .ok_or_else(|| {
            aster_acme::issuance::IssueError::from(
                aster_acme::storage::issuance::CertStoreError::NotFound {
                    entry: aster_acme::storage::issuance::StoreEntry::Request(
                        selected.operation_id.clone(),
                    ),
                    path: slot.join(selected.name.as_str()),
                },
            )
        })?;
    let renewal_due = generation.in_use() && snapshot.due(time::OffsetDateTime::now_utc());
    Ok(crate::commands::cert::report::CertificateReport::Show {
        record: Box::new(crate::commands::cert::report::Inspected {
            generation,
            renewal_due,
        }),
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
    operation_timeout: Duration,
    record: &IssueRecord,
    store: &CliIssueStore,
    cli: &crate::common::context::CommandContext,
) -> CliResult<IssueRecord> {
    let cancellation = tokio_util::sync::CancellationToken::new();
    let _signal = crate::common::signal::InterruptGuard::new(cancellation.clone());
    let execution = aster_acme::solver::ExecutionContext {
        cancellation,
        deadline: aster_acme::solver::Deadline::At(std::time::Instant::now() + operation_timeout),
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
    let transport = context.transport_options(http)?;
    let client = Arc::new(
        execution
            .run(cli.http.discover(context.directory, transport))
            .await
            .map_err(aster_acme::issuance::IssueError::from)??,
    );
    let identity = IssueIdentity { account, signer };
    Ok(IssueService::new(client, identity)?
        .inspect(session.as_mut(), &execution)
        .await?)
}
