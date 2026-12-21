//! Human and typed JSON presentation; never contains private keys or CSRs.

use crate::commands::cert::render::deployment::{deployment_removed, deployment_report};
use crate::commands::cert::render::inspection::show;
use crate::commands::cert::render::outcome::result;
use crate::commands::cert::render::{
    batch::batch,
    inspection::list,
    lifecycle::{removed, revoked},
};
use crate::common::error::CliResult;
use crate::common::output;
use crate::common::session::Format;
use aster_acme::issuance::IssueRecord;
use aster_acme_core::revocation::RevocationState;

pub(crate) mod deployment;

pub(crate) mod batch;
pub(crate) mod details;
pub(crate) mod inspection;
pub(crate) mod lifecycle;
pub(crate) mod maintenance;
pub(crate) mod materials;
pub(crate) mod outcome;

pub(crate) fn render(
    report: &crate::commands::cert::report::CertificateReport,
    format: Format,
) -> CliResult<String> {
    use crate::commands::cert::report::CertificateReport;
    match report {
        CertificateReport::Result {
            result: report,
            data_dir,
        } => result(report, format, data_dir),
        CertificateReport::Batch { report, data_dir } => batch(report, format, data_dir),
        CertificateReport::List(rows) => list(rows, format),
        CertificateReport::Show {
            record,
            verified,
            view,
        } => show(
            std::slice::from_ref(record.as_ref()),
            format,
            *verified,
            *view,
        ),
        CertificateReport::Revoked(record) => revoked(record, format),
        CertificateReport::Removed {
            name,
            scope,
            ids,
            retained,
            in_use_removed,
        } => removed(name, scope, ids, retained, *in_use_removed, format),
        CertificateReport::Deployment(report) => deployment_report(report, format),
        CertificateReport::DeploymentDetails { name, binding } => {
            deployment::details(name, binding, format)
        }
        CertificateReport::DeploymentUpdated { name, binding } => {
            if format.json {
                return deployment::details(name, binding, format);
            }
            Ok(format!(
                "{} Deployment '{}' updated. Run cert deploy run {} -n {} to publish it.",
                output::MessageKind::Done.badge(format.color),
                output::safe(&binding.id),
                output::safe(name),
                output::safe(&binding.id)
            ))
        }
        CertificateReport::DeploymentRemoved { name, id } => deployment_removed(name, id, format),
    }
}

/// Shared request status for tables and generation selectors; revocation is explicit.
pub(super) fn request_status(
    record: &IssueRecord,
    selection: aster_acme::issuance::Selection,
    now: time::OffsetDateTime,
) -> &'static str {
    match record.revocation.state() {
        RevocationState::Confirmed => "revoked",
        RevocationState::Pending => "revocation pending",
        RevocationState::NotRequested => {
            use aster_acme::issuance::{
                IssueLifecycle as L, IssueStatus, TerminalReason, Uncertainty,
            };
            match record.status(now) {
                IssueStatus::Completed
                    if selection == aster_acme::issuance::Selection::Historical =>
                {
                    "completed (historical)"
                }
                IssueStatus::Completed => "completed",
                IssueStatus::Terminal(reason) => match reason {
                    TerminalReason::CreationRefused(_) => "creation rejected",
                    TerminalReason::CreationDeferred(_) => "creation deferred",
                    TerminalReason::CsrRejected(_) => "failed (CSR rejected)",
                    TerminalReason::AuthorizationFailed => "authorization failed",
                    TerminalReason::OrderInvalid => "order invalid",
                    TerminalReason::Expired => "expired locally",
                },
                IssueStatus::Uncertain(Uncertainty::OutcomeUnknown(_)) => "creation unconfirmed",
                IssueStatus::Uncertain(Uncertainty::LocationMissing) => "creating order",
                IssueStatus::Active => match record.lifecycle {
                    L::Planned | L::OrderIntentSaved | L::CreationFailed { .. } => "creating order",
                    L::Authorizing { .. } => "authorizing domains",
                    L::AwaitingOrderReady { .. } => "waiting for order readiness",
                    L::FinalizeDeferred { .. } => "finalization deferred",
                    L::FinalizeSubmitted { .. } | L::CsrRejected { .. } => "submitting CSR",
                    L::AwaitingCertificate { .. } => "waiting for certificate",
                    L::Downloading { .. } | L::Promoting { .. } => "saving certificate",
                    L::Completed { .. } => "completed",
                },
            }
        }
    }
}

/// Compact SAN summary shared by the table and generation selector; full details stay in show.
pub(super) fn domain_summary(record: &IssueRecord) -> String {
    if record.identifiers.is_empty() {
        return output::safe(record.name.as_str());
    }
    let mut domains = record
        .identifiers
        .iter()
        .take(3)
        .map(aster_acme::identifier::Identifier::value)
        .collect::<Vec<_>>();
    let remaining = record.identifiers.len().saturating_sub(domains.len());
    if remaining > 0 {
        domains.push(format!("+{remaining}"));
    }
    output::safe(&domains.join(", "))
}

#[cfg(test)]
pub(crate) mod tests;
