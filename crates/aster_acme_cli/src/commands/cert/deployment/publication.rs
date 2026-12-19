//! Deployment publication stage.

use crate::commands::cert::deployment::record_event;
use crate::commands::cert::deployment::reload_state::reload_with_retries;
use crate::commands::cert::{
    progress::Progress,
    report::{DeploymentExecution, DeploymentLogEvent},
};
use crate::common::{error::CliResult, output::MessageKind};
use aster_acme::solver::ExecutionContext;
use aster_acme::{
    deployment::{DeploymentIntent, DeploymentPhase, ReloadPlan},
    issuance::CertificateName,
};
use aster_acme_cli_storage::issuance::{CliIssueStore, DeploymentBinding};

pub(super) async fn run_target(
    store: &CliIssueStore,
    name: &CertificateName,
    definition: &DeploymentBinding,
    intent: DeploymentIntent<'_>,
    progress: Option<&Progress>,
    execution: &ExecutionContext,
    output: Option<&crate::common::session::OutputSession>,
) -> DeploymentExecution {
    let id = definition.id.as_str();
    match Box::pin(run_one_observed(
        store, name, id, definition, intent, progress, execution, output,
    ))
    .await
    {
        Ok(mut execution) => {
            if execution.attempted
                && execution.binding.checkpoint.phase != DeploymentPhase::Deployed
            {
                record_event(
                    &mut execution.events,
                    MessageKind::Error,
                    &format!(
                        "Deployment '{id}' did not complete: {}",
                        execution
                            .binding
                            .checkpoint
                            .last_error
                            .as_deref()
                            .unwrap_or("saved outcome requires inspection")
                    ),
                    progress,
                );
            }
            for event in &mut execution.events {
                event.deployment = Some(id.to_owned());
            }
            execution
        }
        Err(error) => {
            let cancelled = error.is::<crate::common::terminal::Canceled>();
            if cancelled {
                execution.cancellation.cancel();
            }
            let mut events = Vec::new();
            record_event(
                &mut events,
                MessageKind::Error,
                &format!("Deployment '{id}' failed before completion: {error}"),
                progress,
            );
            for event in &mut events {
                event.cancelled = cancelled;
                event.deployment = Some(id.to_owned());
            }
            DeploymentExecution {
                attempted: true,
                binding: definition.clone(),
                events,
            }
        }
    }
}

/// Run one target against a previously selected binding snapshot; automatic
/// admission compares that snapshot with the live binding under the lease.
#[expect(
    clippy::too_many_arguments,
    reason = "the executor threads the command context and output into one target run"
)]
pub(super) async fn run_one_observed(
    store: &CliIssueStore,
    name: &CertificateName,
    id: &str,
    observed: &DeploymentBinding,
    intent: DeploymentIntent<'_>,
    progress: Option<&Progress>,
    execution: &ExecutionContext,
    output: Option<&crate::common::session::OutputSession>,
) -> CliResult<DeploymentExecution> {
    if execution.check().is_err() && matches!(intent, DeploymentIntent::Explicit) {
        return Err(
            "deployment was cancelled or its execution deadline expired before startup".into(),
        );
    }
    let pkcs12_password = interactive_pkcs12_password(store, name, id, intent, output).await?;
    let mut session = store.open_deployment(name, id, pkcs12_password).await?;
    let mut events = Vec::new();
    if !session.admits(intent, observed, time::OffsetDateTime::now_utc()) {
        return Ok(DeploymentExecution {
            attempted: false,
            binding: session.definition().clone(),
            events: events.clone(),
        });
    }
    let current_generation = session.artifacts().generation.clone();
    if let DeploymentIntent::AfterIssuance { generation } = intent {
        session
            .apply(aster_acme::deployment::DeploymentEvent::Queued {
                generation: generation.to_owned(),
            })
            .await?;
    }
    if execution.check().is_err() {
        record_event(
            &mut events,
            MessageKind::Warning,
            &format!(
                "Deployment '{id}' for generation {current_generation} is queued for the next maintenance cycle"
            ),
            progress,
        );
        return Ok(DeploymentExecution {
            attempted: false,
            binding: session.definition().clone(),
            events,
        });
    }
    record_event(
        &mut events,
        MessageKind::Info,
        &format!("Started deployment '{id}' for generation {current_generation}"),
        progress,
    );
    prepare_publication(&mut session, &current_generation, execution).await?;
    Box::pin(publish_and_finish(
        &mut session,
        name,
        &mut events,
        progress,
        execution,
        aster_acme_cli_storage::issuance::DeploymentSession::publish,
    ))
    .await
}

/// Prompt for the PKCS#12 password when an explicit interactive run needs one:
/// the binding publishes a bundle but stores no password source. Automatic
/// paths (retry, daemon, JSON) never prompt and defer to the stored source.
async fn interactive_pkcs12_password(
    store: &CliIssueStore,
    name: &CertificateName,
    id: &str,
    intent: DeploymentIntent<'_>,
    output: Option<&crate::common::session::OutputSession>,
) -> CliResult<Option<zeroize::Zeroizing<String>>> {
    let Some(output) = output else {
        return Ok(None);
    };
    if !matches!(intent, DeploymentIntent::Explicit)
        || !crate::common::terminal::interactive(output.is_json())
    {
        return Ok(None);
    }
    let binding = store.deployment(name, id).await?;
    let aster_acme_cli_storage::issuance::DeploymentTarget::Files {
        pkcs12: Some(_),
        pkcs12_password_env: None,
        pkcs12_password_file: None,
        ..
    } = &binding.target
    else {
        return Ok(None);
    };
    let password = crate::common::terminal::password_prompt(
        &format!("PKCS#12 password for deployment '{id}':"),
        output,
    )?;
    Ok(Some(password))
}

pub(super) async fn prepare_publication(
    session: &mut aster_acme_cli_storage::issuance::DeploymentSession,
    generation: &str,
    execution: &ExecutionContext,
) -> CliResult<()> {
    // An explicit retry does not itself resolve the previous reload. The
    // transition keeps its durable barrier throughout publication, cancellation
    // and crashes.
    session
        .apply(aster_acme::deployment::DeploymentEvent::PublishStarted {
            generation: generation.to_owned(),
        })
        .await?;
    if execution.check().is_err() {
        session
            .apply(aster_acme::deployment::DeploymentEvent::NotStarted)
            .await?;
        return Err("deployment cancelled before file publication".into());
    }
    Ok(())
}

// Keep publication and its checkpoint in one awaited lifecycle. The injected
// operation lets tests suspend real publication without process-global hooks.
pub(super) async fn publish_and_finish(
    session: &mut aster_acme_cli_storage::issuance::DeploymentSession,
    name: &CertificateName,
    events: &mut Vec<DeploymentLogEvent>,
    progress: Option<&Progress>,
    execution: &ExecutionContext,
    publish: impl AsyncFnOnce(
        &aster_acme_cli_storage::issuance::DeploymentSession,
    ) -> Result<(), aster_acme::issuance::IssueError>,
) -> CliResult<DeploymentExecution> {
    if let Err(error) = publish(session).await {
        let checkpoint = session
            .apply(aster_acme::deployment::DeploymentEvent::PublishFailed {
                error: error.to_string(),
                at: time::OffsetDateTime::now_utc(),
            })
            .await?
            .clone();
        if checkpoint.phase == DeploymentPhase::PublishFailed {
            record_event(
                events,
                MessageKind::Info,
                &format!(
                    "Automatic deployment retry scheduled at {}",
                    crate::common::time::timestamp(checkpoint.backoff.retry_at)
                ),
                progress,
            );
        }
        record_event(
            events,
            MessageKind::Warning,
            &format!(
                "Deployment '{}' file publication failed: {error}",
                session.definition().id
            ),
            progress,
        );
        return Ok(DeploymentExecution {
            attempted: true,
            binding: session.definition().clone(),
            events: events.clone(),
        });
    }
    Box::pin(finish_publication(
        session, name, events, progress, execution,
    ))
    .await
}

pub(super) async fn finish_publication(
    session: &mut aster_acme_cli_storage::issuance::DeploymentSession,
    name: &CertificateName,
    events: &mut Vec<DeploymentLogEvent>,
    progress: Option<&Progress>,
    execution: &ExecutionContext,
) -> CliResult<DeploymentExecution> {
    let id = session.definition().id.clone();
    record_event(
        events,
        MessageKind::Info,
        &format!(
            "Deployment '{}' files published for generation {}",
            session.definition().id,
            session.artifacts().generation
        ),
        progress,
    );
    if let aster_acme_cli_storage::issuance::DeploymentTarget::Files { pkcs12, .. } =
        &session.definition().target
        && let Some(event) = events.last_mut()
    {
        event.pkcs12_path.clone_from(pkcs12);
    }
    if session.definition().reload_command.is_empty() {
        session
            .apply(aster_acme::deployment::DeploymentEvent::Published {
                reload: ReloadPlan::Absent,
            })
            .await?;
        record_event(
            events,
            MessageKind::Success,
            &format!("Deployment '{id}' completed (no reload command configured)"),
            progress,
        );
        return Ok(DeploymentExecution {
            attempted: true,
            binding: session.definition().clone(),
            events: events.clone(),
        });
    }
    // Successful publication is known independently of whether reload starts.
    // A prior unknown reload remains a barrier until a new definite result.
    session
        .apply(aster_acme::deployment::DeploymentEvent::Published {
            reload: ReloadPlan::Configured,
        })
        .await?;
    if execution.check().is_err() {
        if session.definition().checkpoint.phase.reload_uncertain() {
            return Err("previous reload outcome remains unconfirmed after cancellation; inspect the service before retry".into());
        }
        let error = "files were published, but reload was not started because the issuance was cancelled or its deadline expired";
        session
            .apply(aster_acme::deployment::DeploymentEvent::ReloadDeferred {
                error: error.into(),
                at: time::OffsetDateTime::now_utc(),
            })
            .await?;
        record_event(events, MessageKind::Error, error, progress);
        return Ok(DeploymentExecution {
            attempted: true,
            binding: session.definition().clone(),
            events: events.clone(),
        });
    }
    let binding = session.definition().clone();
    if let Err(error) = Box::pin(reload_with_retries(
        session, &binding, name, events, progress, execution,
    ))
    .await
    {
        record_event(events, MessageKind::Error, &error.to_string(), progress);
    }
    Ok(DeploymentExecution {
        attempted: true,
        binding: session.definition().clone(),
        events: events.clone(),
    })
}
