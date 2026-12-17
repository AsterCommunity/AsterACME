//! Certificate transaction execution.
use crate::commands::cert::execute::failure::report_issue_failure;
use crate::commands::cert::execute::foreground::Foreground;
use crate::commands::cert::execute::issuance::prepare_session;
use crate::commands::cert::execute::{IssueInput, RunMode, Start};
use crate::commands::cert::progress::Progress;
use crate::common::output::MessageKind;
use crate::common::{
    context::{AccountSelection, CliContext, CliSettings},
    error::CliResult,
};
use aster_acme::renewal::key_history::KeyHistory;
use aster_acme::storage::account::{AccountKeyStore, AccountStore};
use aster_acme::storage::issuance::IssueStore as _;
use aster_acme::storage::issuance::RenewalPreparation;
use aster_acme::{
    issuance::{IssueError, IssueIdentity, IssueOutcome, IssueRecord},
    solver::ExecutionContext,
};
use aster_acme_cli_storage::issuance::CliIssueStore;
use std::{sync::Arc, time::Instant};

pub(in crate::commands::cert) async fn transact(
    settings: CliSettings,
    account: AccountSelection,
    store: &CliIssueStore,
    start: Start,
    run: &crate::commands::cert::execute::RunInput,
    mode: RunMode,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::cert::report::CertificateResult> {
    let progress = Arc::new(Progress::new(cli.output.clone()));
    let data_dir = settings.data_dir.clone();
    let (context, signer, thumbprint) = account_key(&settings, &account).await?;
    let limits = context.config.limits(&run.limits);
    let cancellation = match &mode {
        RunMode::Single(token) | RunMode::Batch(token) => token.clone(),
    };
    let _signal = matches!(mode, RunMode::Single(_))
        .then(|| crate::common::signal::InterruptGuard::new(cancellation.clone()));
    let execution = ExecutionContext {
        cancellation,
        deadline: aster_acme::solver::Deadline::At(Instant::now() + limits.operation_timeout),
    };
    // Lock order is account, then certificate. Rotation/deactivation/removal cannot
    // change the account identity during challenge material derivation or signing.
    let _account_lease = context
        .store
        .lock_account(&context.directory, &thumbprint)
        .await
        .map_err(IssueError::from)?;
    let account = context
        .store
        .load(&context.directory, &thumbprint)
        .await?
        .ok_or("No registered account exists.")?;
    let _providers = aster_acme_cli_storage::provider::ProviderProfileStore::new(data_dir.clone())
        .lease()
        .await?;
    validate_new_provider_binding(&start, &data_dir).await?;
    let allow_chain_prompt = matches!(start, Start::Issue(_)) && matches!(mode, RunMode::Single(_));
    let (mut session, keys) = match start {
        Start::Issue(input) => (
            prepare_session(store, input, &account, &progress).await?,
            None,
        ),
        Start::Renew(start) => match store.renew(&start.name, &start.request, &account).await? {
            RenewalPreparation::Ready { session, keys } => (session, Some(keys)),
            RenewalPreparation::NotDue(record) => {
                return Ok(crate::commands::cert::report::CertificateResult::NotDue(
                    record,
                ));
            }
        },
    };
    let record = session.generation().await?.record;
    report_material(&context, &record, keys, &progress)?;
    let foreground = Foreground {
        context: &context,
        run,
        limits,
        mode,
        allow_chain_prompt,
        cli,
        progress: progress.clone(),
        execution: execution.clone(),
    };
    let outcome = match foreground
        .run(IssueIdentity { account, signer }, session.as_mut())
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return report_issue_failure(session.as_mut(), &record, &progress, &execution, error)
                .await;
        }
    };
    drop(session);
    Ok(attach_deployment_results(outcome, store, &execution, &progress.output).await)
}

/// The saved local account and its existing key, read without any lease or
/// network request. A renewal preview and the transaction resolve the
/// account the same way, so the preview fails exactly where the run would.
pub(in crate::commands::cert) async fn account_key(
    settings: &CliSettings,
    account: &AccountSelection,
) -> CliResult<(
    crate::common::context::CliContext,
    Arc<dyn aster_acme::crypto::JwsSigner>,
    String,
)> {
    let context = settings.clone().account(account).await?;
    let signer = context
        .store
        .signer(
            &context.directory,
            &context.name,
            aster_acme::storage::account::KeyAccess::Existing,
        )
        .await
        .map_err(IssueError::from)?;
    let thumbprint = signer.jwk()?.thumbprint()?;
    Ok((context, signer, thumbprint))
}

pub(in crate::commands::cert) async fn validate_new_provider_binding(
    start: &Start,
    data_dir: &std::path::Path,
) -> CliResult<()> {
    let Start::Issue(IssueInput::New { request, .. }) = start else {
        return Ok(());
    };
    let method =
        crate::commands::cert::validation::ValidationMethod::from_saved(&request.solver_id)?;
    if method == crate::commands::cert::validation::ValidationMethod::DnsProvider {
        crate::commands::cert::validation::provider::validate_provider_binding(
            &request.solver_config,
            data_dir,
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn attach_deployment_results(
    outcome: IssueOutcome,
    store: &CliIssueStore,
    execution: &ExecutionContext,
    output: &crate::common::session::OutputSession,
) -> crate::commands::cert::report::CertificateResult {
    let deployment_results = match &outcome {
        IssueOutcome::Completed { record, .. } => {
            let name = record.name.clone();
            let generation = record.generation_name();
            crate::commands::cert::deployment::automatic::after_issuance(
                store,
                &name,
                &generation,
                execution,
                output,
            )
            .await
        }
        IssueOutcome::ActionRequired { .. } => (Vec::new(), Vec::new()),
    };
    let (deployments, deployment_events) = deployment_results;
    if deployments.is_empty() && deployment_events.is_empty() {
        crate::commands::cert::report::CertificateResult::Issuance(outcome)
    } else {
        crate::commands::cert::report::CertificateResult::Issued {
            outcome,
            deployments,
            deployment_events,
        }
    }
}

pub(super) fn report_material(
    context: &CliContext,
    record: &IssueRecord,
    renewal: Option<KeyHistory>,
    progress: &Progress,
) -> CliResult<()> {
    if let Some(keys) = renewal {
        let change = if keys.previous == record.key_algorithm {
            String::new()
        } else {
            format!(" (previous: {})", keys.previous.as_str())
        };
        progress.output.progress(
            MessageKind::Info,
            &format!(
                "Renewing {} with {}{}",
                record.name.as_str(),
                record.key_algorithm.as_str(),
                change
            ),
        );
        if let Some(abandoned) = keys.abandoned {
            let name = record.name.as_str();
            let requested = abandoned.key_algorithm.as_str();
            progress.output.progress(
                MessageKind::Info,
                &format!(
                    "{name}: key change to {requested} was not completed ({}); renewing with {}. Run 'cert renew {name} -k {requested}' to retry.",
                    abandoned.reason,
                    record.key_algorithm.as_str(),
                ),
            );
        }
    }
    progress.output.progress(
        MessageKind::Info,
        &format!(
            "Using CA: {} (account {})",
            context.directory.as_str(),
            context.name
        ),
    );
    let root = context
        .config_path
        .parent()
        .ok_or("Missing data directory.")?;
    let generation = root
        .join("certs")
        .join(record.name.as_str())
        .join(record.generation_name());
    progress.output.progress(
        MessageKind::Info,
        &format!(
            "Certificate key: {}",
            generation.join("private-key.pk8").display()
        ),
    );
    Ok(())
}
