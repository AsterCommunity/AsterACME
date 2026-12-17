//! Lifecycle report presentation; no side effects.

use crate::commands::cert::render::details::renewal_lines;
use crate::common::error::CliResult;
use crate::common::output;
use crate::common::output::field;
use crate::common::session::Format;
use aster_acme::issuance::IssueRecord;
use aster_acme_core::revocation::RevocationState;
use serde::Serialize;

pub(in crate::commands::cert) fn removed(
    name: &str,
    scope: &aster_acme_cli_storage::issuance::removal::RemovalScope,
    ids: &[String],
    retained: &[aster_acme_cli_storage::issuance::removal::RetainedGeneration],
    in_use_removed: bool,
    format: Format,
) -> CliResult<String> {
    use aster_acme_cli_storage::issuance::removal::{RemovalScope, RetainedReason};
    #[derive(Serialize)]
    struct RetainedOutput<'a> {
        operation_id: &'a str,
        reason: &'static str,
    }
    #[derive(Serialize)]
    struct CertificateDeletionOutput<'a> {
        name: &'a str,
        scope: &'static str,
        operation_ids: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        retained: Option<Vec<RetainedOutput<'a>>>,
        removed_locally: bool,
        generations: usize,
        in_use_removed: bool,
        ca_request_performed: bool,
    }
    let scope_label = match scope {
        RemovalScope::Operation(_) => "request",
        RemovalScope::History { .. } => "history",
        RemovalScope::Revoked => "revoked",
        RemovalScope::All => "all",
        RemovalScope::Failed => "failed",
    };
    if format.json {
        return Ok(serde_json::to_string_pretty(&CertificateDeletionOutput {
            name,
            scope: scope_label,
            operation_ids: ids,
            retained: matches!(scope, RemovalScope::History { .. }).then(|| {
                retained
                    .iter()
                    .map(|version| RetainedOutput {
                        operation_id: &version.operation_id,
                        reason: match version.reason {
                            RetainedReason::RevocationUnconfirmed => "revocation_unconfirmed",
                            RetainedReason::Deployment => "deployment",
                            RetainedReason::UnfinishedRenewal => "unfinished_renewal",
                            RetainedReason::DnsCleanup => "dns_cleanup",
                        },
                    })
                    .collect()
            }),
            removed_locally: !ids.is_empty() || matches!(scope, RemovalScope::All),
            generations: ids.len(),
            in_use_removed,
            ca_request_performed: false,
        })?);
    }
    let color = format.color;
    let message = match scope {
        RemovalScope::Failed if ids.is_empty() => format!(
            "No terminally failed requests to remove for {}.",
            output::safe(name)
        ),
        RemovalScope::Failed => format!(
            "Removed {} terminally failed certificate request(s) for {}.",
            ids.len(),
            output::safe(name)
        ),
        RemovalScope::Operation(_) => format!(
            "Removed local certificate request for {}.",
            output::safe(name)
        ),
        RemovalScope::All => format!(
            "Removed all local certificate requests for {}.",
            output::safe(name)
        ),
        RemovalScope::History { .. } if ids.is_empty() => format!(
            "No historical issued versions to remove for {}.",
            output::safe(name)
        ),
        RemovalScope::History { .. } => format!(
            "Removed {} historical certificate version(s) for {}.",
            ids.len(),
            output::safe(name)
        ),
        RemovalScope::Revoked if ids.is_empty() => format!(
            "No confirmed revoked versions to remove for {}.",
            output::safe(name)
        ),
        RemovalScope::Revoked => format!(
            "Removed {} confirmed revoked certificate version(s) for {}.",
            ids.len(),
            output::safe(name)
        ),
    };
    let mut lines = vec![format!(
        "{} {message}",
        crate::common::output::MessageKind::Success.badge(color)
    )];
    lines.extend(
        retained
            .iter()
            .map(crate::commands::cert::removal::retained_line),
    );
    if in_use_removed {
        lines.push(field(
            "In use:",
            "cleared; no historical version selected",
            color,
        ));
    }
    Ok(lines.join("\n"))
}

pub(in crate::commands::cert) fn revoked(
    record: &IssueRecord,
    format: Format,
) -> CliResult<String> {
    #[derive(Serialize)]
    struct RevokedOutput<'a> {
        status: &'static str,
        operation: &'a IssueRecord,
    }
    match record.revocation.state() {
        RevocationState::Confirmed => {}
        RevocationState::NotRequested | RevocationState::Pending => {
            return Err(
                "Cannot report certificate revocation as successful without CA confirmation."
                    .into(),
            );
        }
    }
    if format.json {
        return Ok(serde_json::to_string_pretty(&RevokedOutput {
            status: "revoked",
            operation: record,
        })?);
    }
    let color = format.color;
    let mut lines = vec![format!(
        "{} Revoked certificate {}. Local files retained.",
        crate::common::output::MessageKind::Success.badge(color),
        output::safe(record.name.as_str())
    )];
    if let Some(binding) = record.revocation.binding() {
        let signer = &binding.signer;
        lines.push(field("Sign with:", signer.method().as_str(), color));
    }
    lines.extend(renewal_lines(
        record,
        aster_acme::issuance::Selection::InUse,
        time::OffsetDateTime::now_utc(),
        color,
    ));
    Ok(lines.join("\n"))
}
