//! Local-only certificate removal: resolve a name, validate under lease, confirm and delete.
use crate::commands::cert::{args::SavedTargetArgs, selection};
use crate::common::{args::LocalArgs, context::CliSettings, error::CliResult, terminal};
use aster_acme::storage::issuance::IssueStore;
use aster_acme::storage::query::IssueQuery;
use aster_acme_cli_storage::issuance::{
    CliIssueStore,
    removal::{CertificateRemoval, RemovalScope, RetainedGeneration, RetainedReason},
};

/// Remove `scope`, or with `None` one request the operator selects by name
/// or `--operation`; it is resolved before the deletion lease is taken.
pub(super) async fn execute(
    target: SavedTargetArgs,
    scope: Option<RemovalScope>,
    yes: bool,
    local: LocalArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::cert::report::CertificateReport> {
    let settings = CliSettings::load(local.data_dir.as_deref()).await?;
    let store = CliIssueStore::new(settings.data_dir);
    let explicit = target
        .identity
        .name
        .as_deref()
        .or(target.identity.named_name.as_deref());
    let explicit_name = explicit
        .map(aster_acme::issuance::CertificateName::new)
        .transpose()?;
    let query = match &scope {
        Some(scope) => scope.preview_query(explicit_name),
        None => IssueQuery {
            name: explicit_name,
            operation_id: target.operation.clone(),
            ..IssueQuery::default()
        },
    };
    let records = store.query(query).await?;
    let name = selection::certificate_name(
        &records,
        explicit,
        target.operation.as_deref(),
        selection::CertificateLabel::Standard,
        &cli.output,
    )?;
    let scope = match scope {
        Some(scope) => scope,
        None => RemovalScope::Operation(
            selection::choose(records, &name, target.operation.as_deref(), &cli.output)?
                .record
                .operation_id,
        ),
    };
    let removal = store.prepare_removal(&name, scope.clone()).await?;
    let ids = removal
        .records()
        .iter()
        .map(|record| record.operation_id.clone())
        .collect::<Vec<_>>();
    let retained = removal.retained().to_vec();
    let in_use_removed = removal.removes_in_use();
    if !ids.is_empty() || matches!(scope, RemovalScope::All) {
        terminal::confirm_action(
            &confirmation_details(&removal),
            "Remove this local material?",
            yes,
            &cli.output,
        )?;
    }
    removal.remove().await?;
    Ok(crate::commands::cert::report::CertificateReport::Removed {
        name: name.as_str().into(),
        scope,
        ids,
        retained,
        in_use_removed,
    })
}

fn confirmation_details(removal: &CertificateRemoval) -> String {
    use crate::common::time::timestamp;
    let (heading, scope) = match removal.scope() {
        RemovalScope::Failed => (
            "Remove terminally failed certificate requests",
            "Only unissued, non-selected requests with terminal failure evidence will be deleted. Issued, resumable and uncertain requests are retained.",
        ),
        RemovalScope::Revoked => (
            "Remove locally confirmed revoked certificates",
            "Only versions with a saved CA revocation confirmation will be deleted. Unconfirmed requests are retained.",
        ),
        RemovalScope::Operation(_) => (
            "Remove local certificate request",
            "Only the selected request and its artifacts will be deleted.",
        ),
        RemovalScope::History { .. } => (
            "Remove historical certificate versions",
            "Only the issued versions listed above will be deleted. InUse and unfinished requests are retained.",
        ),
        RemovalScope::All => (
            "Remove all local certificate requests",
            "All requests, issued versions and private keys under this name will be deleted. If this is interrupted, run the same command again to finish.",
        ),
    };
    let mut lines = vec![
        heading.to_owned(),
        format!("  Name: {}", removal.name().as_str()),
        format!("  Requests: {}", removal.generations()),
        format!(
            "  Directory: {}",
            crate::common::output::safe(&removal.directory().display().to_string())
        ),
    ];
    if let RemovalScope::Operation(_) = removal.scope() {
        for record in removal.records() {
            lines.push(format!("  Request: {}", record.operation_id));
            lines.push(format!(
                "  Requested: {}",
                timestamp(Some(record.created_at))
            ));
            lines.push(format!(
                "  Identifiers: {}",
                record
                    .identifiers
                    .iter()
                    .map(aster_acme::identifier::Identifier::value)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    if let RemovalScope::History { keep } = removal.scope() {
        lines.push(format!("  Keep newest: {keep} (including in use)"));
        lines.extend(removal.records().iter().map(|record| {
            format!(
                "  Delete: {} (requested {})",
                record.operation_id,
                timestamp(Some(record.created_at))
            )
        }));
        lines.extend(
            removal
                .retained()
                .iter()
                .map(|version| format!("  {}", retained_line(version))),
        );
    }
    lines.extend([String::new(), scope.into()]);
    if removal.removes_in_use() {
        lines.push("In-use selection will be cleared; no old version will be selected automatically. Deployments using the in_use certificate paths will lose access to these files.".into());
    }
    lines.extend([
        "This does not revoke certificates at the CA or remove deployed copies or DNS records."
            .into(),
        "Without a backup, deleted private keys cannot be recovered.".into(),
        "Files not managed by AsterACME will be kept.".into(),
    ]);
    lines.join("\n")
}

/// Why an old version stays, with what releases it.
pub(super) fn retained_line(version: &RetainedGeneration) -> String {
    let reason = match version.reason {
        RetainedReason::RevocationUnconfirmed => "the CA has not confirmed its revocation",
        RetainedReason::Deployment => "a deployment still refers to it",
        RetainedReason::PreviousView => "the previous view still refers to it",
        RetainedReason::UnfinishedRenewal => "an unfinished request renews it",
        RetainedReason::DnsCleanup => "its DNS records are not cleaned up; run provider cleanup",
    };
    format!("Retained: {} ({reason})", version.operation_id)
}

#[cfg(test)]
mod tests;
