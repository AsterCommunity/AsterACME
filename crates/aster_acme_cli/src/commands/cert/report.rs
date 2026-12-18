//! Certificate command outcomes, independent of terminal rendering and batch traversal.

use aster_acme::issuance::{Generation, IssueOutcome, IssueRecord};
use serde::Serialize;

pub(crate) enum CertificateReport {
    Result {
        result: CertificateResult,
        data_dir: std::path::PathBuf,
    },
    Batch {
        report: RenewalBatch,
        data_dir: std::path::PathBuf,
    },
    List(Listing),
    Show {
        record: Box<Inspected>,
        verified: bool,
        view: crate::commands::cert::render::inspection::DetailView,
    },
    Revoked(Box<IssueRecord>),
    Removed {
        name: String,
        scope: aster_acme_cli_storage::issuance::removal::RemovalScope,
        ids: Vec<String>,
        /// Old versions a history removal left in place.
        retained: Vec<aster_acme_cli_storage::issuance::removal::RetainedGeneration>,
        in_use_removed: bool,
    },
    Deployment(DeploymentReport),
    DeploymentDetails {
        name: String,
        binding: Box<aster_acme_cli_storage::issuance::DeploymentBinding>,
    },
    DeploymentUpdated {
        name: String,
        binding: Box<aster_acme_cli_storage::issuance::DeploymentBinding>,
    },
    DeploymentRemoved {
        name: String,
        id: String,
    },
}

pub(crate) struct DeploymentReport {
    pub(crate) name: String,
    pub(crate) entries: Vec<aster_acme_cli_storage::issuance::DeploymentBinding>,
    pub(crate) events: Vec<DeploymentLogEvent>,
    pub(crate) attempted: bool,
}

impl DeploymentReport {
    pub(crate) fn has_failures(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| !entry.checkpoint.is_deployed())
            || self
                .events
                .iter()
                .any(|event| event.kind == crate::common::output::MessageKind::Error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DeploymentLogEvent {
    /// Present only after the PKCS#12 destination was published successfully.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pkcs12_path: Option<std::path::PathBuf>,
    /// This event records an explicit terminal cancellation.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) cancelled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) deployment: Option<String>,
    #[serde(rename = "level")]
    pub(super) kind: crate::common::output::MessageKind,
    pub(super) message: String,
    #[serde(with = "time::serde::rfc3339")]
    pub(super) at: time::OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DeploymentExecution {
    /// False when live state changed and automatic admission skipped execution.
    pub(super) attempted: bool,
    pub(super) binding: aster_acme_cli_storage::issuance::DeploymentBinding,
    pub(super) events: Vec<DeploymentLogEvent>,
}

impl CertificateReport {
    pub(crate) fn exit_status(&self) -> crate::common::session::ExitStatus {
        use crate::common::session::ExitStatus;
        match self {
            Self::Batch { report, .. } => match report.disposition() {
                BatchDisposition::Cancelled => ExitStatus::Cancelled,
                BatchDisposition::PartialFailure => ExitStatus::Failed,
                BatchDisposition::Completed | BatchDisposition::ActionRequired => {
                    ExitStatus::Success
                }
            },
            Self::Deployment(report) if report.events.iter().any(|event| event.cancelled) => {
                ExitStatus::Cancelled
            }
            Self::Deployment(report)
                if report.attempted
                    && (report
                        .events
                        .iter()
                        .any(|event| event.kind == crate::common::output::MessageKind::Error)
                        || report
                            .entries
                            .iter()
                            .any(|entry| !entry.checkpoint.is_deployed())) =>
            {
                ExitStatus::Failed
            }
            Self::Result {
                result:
                    CertificateResult::Issued {
                        deployments,
                        deployment_events,
                        ..
                    },
                ..
            } if deployment_events
                .iter()
                .any(|event| event.kind == crate::common::output::MessageKind::Error)
                || deployments
                    .iter()
                    .any(|entry| !entry.checkpoint.is_deployed()) =>
            {
                ExitStatus::Failed
            }
            Self::Result { .. }
            | Self::Deployment(_)
            | Self::DeploymentDetails { .. }
            | Self::DeploymentUpdated { .. }
            | Self::DeploymentRemoved { .. }
            | Self::List { .. }
            | Self::Show { .. }
            | Self::Revoked(_)
            | Self::Removed { .. } => ExitStatus::Success,
        }
    }
}

/// Shared single-certificate result; scheduling without work is a successful outcome.
pub(crate) enum CertificateResult {
    Issuance(IssueOutcome),
    Issued {
        outcome: IssueOutcome,
        deployments: Vec<aster_acme_cli_storage::issuance::DeploymentBinding>,
        deployment_events: Vec<DeploymentLogEvent>,
    },
    NotDue(Box<IssueRecord>),
}

/// One deterministic inventory entry in a batch, including unattempted entries after cancellation.
pub(super) struct RenewalEntry {
    pub(super) name: String,
    pub(super) result: RenewalResult,
}

pub(super) enum RenewalResult {
    Outcome(CertificateResult),
    Skipped(SkipReason),
    Failed {
        message: String,
        hint: Option<String>,
    },
    Cancelled,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SkipReason {
    NoInUseCertificate,
    BatchCancelled,
    ManualValidation,
}

impl SkipReason {
    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::NoInUseCertificate => "no in-use certificate; complete an initial issuance first",
            Self::BatchCancelled => "not attempted after batch cancellation",
            Self::ManualValidation => {
                "saved validation method requires user action; automatic renewal skipped"
            }
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(super) struct RenewalSummary {
    pub(super) completed: usize,
    pub(super) action_required: usize,
    pub(super) not_due: usize,
    pub(super) skipped: usize,
    pub(super) failed: usize,
    pub(super) cancelled: usize,
}

/// One generation as inspection shows it, with whether the scheduler renews
/// it now, both from the certificate's one renewal snapshot.
#[derive(Debug, Clone)]
pub(crate) struct Inspected {
    pub(crate) generation: Generation,
    pub(crate) renewal_due: bool,
}

/// What `cert list` shows: the listed generations, then one row per
/// certificate whose renewal snapshot cannot be read. One unreadable
/// certificate never fails the list.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    pub(crate) generations: Vec<Inspected>,
    pub(crate) unreadable: Vec<Unreadable>,
}

/// A certificate whose saved state cannot be read, with the typed storage
/// error's message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Unreadable {
    #[serde(skip)]
    pub(crate) name: String,
    pub(crate) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hint: Option<String>,
}

impl Unreadable {
    pub(crate) fn new(name: &str, error: &(dyn std::error::Error + 'static)) -> Self {
        let (message, hint) = crate::common::error::diagnostic(error);
        Self {
            name: name.into(),
            message,
            hint,
        }
    }
}

/// Snapshot counts for one concise progress announcement, from the same
/// checks the run repeats under its certificate lease.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct RenewalWork {
    pub(super) scheduled: usize,
    pub(super) not_due: usize,
    /// Certificates whose renewal fails before any CA request.
    pub(super) failed: usize,
    /// Certificates whose saved state cannot be read; the run reports each.
    pub(super) unreadable: Vec<Unreadable>,
}

impl RenewalWork {
    pub(super) fn announcement(&self) -> String {
        let mut parts = vec![
            format!("Renewing {} certificates", self.scheduled),
            format!("{} not due", self.not_due),
        ];
        if self.failed > 0 {
            parts.push(format!("{} cannot be renewed", self.failed));
        }
        parts.extend(self.unreadable.iter().map(|unreadable| {
            format!(
                "{} cannot be read: {}",
                crate::common::output::safe(&unreadable.name),
                unreadable.message
            )
        }));
        let see = if self.failed > 0 || !self.unreadable.is_empty() {
            " (see results)"
        } else {
            ""
        };
        format!("{}{see}.", parts.join("; "))
    }
}

/// Shared JSON status and process disposition; renderers never infer another outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum BatchDisposition {
    Completed,
    ActionRequired,
    PartialFailure,
    Cancelled,
}

pub(crate) struct RenewalBatch {
    pub(super) entries: Vec<RenewalEntry>,
    pub(super) cancelled: bool,
}

impl RenewalBatch {
    pub(crate) fn cancelled() -> Self {
        Self {
            entries: Vec::new(),
            cancelled: true,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn was_cancelled(&self) -> bool {
        self.cancelled
            || self.entries.iter().any(|entry| {
                matches!(
                    entry.result,
                    RenewalResult::Cancelled | RenewalResult::Skipped(SkipReason::BatchCancelled)
                )
            })
    }

    /// Certificates that got a new version in this batch.
    pub(crate) fn promoted(&self) -> Vec<aster_acme::issuance::CertificateName> {
        self.entries
            .iter()
            .filter_map(|entry| match &entry.result {
                RenewalResult::Outcome(
                    CertificateResult::Issuance(IssueOutcome::Completed { record, .. })
                    | CertificateResult::Issued {
                        outcome: IssueOutcome::Completed { record, .. },
                        ..
                    },
                ) => Some(record.name.clone()),
                RenewalResult::Outcome(
                    CertificateResult::Issuance(IssueOutcome::ActionRequired { .. })
                    | CertificateResult::Issued {
                        outcome: IssueOutcome::ActionRequired { .. },
                        ..
                    }
                    | CertificateResult::NotDue(_),
                )
                | RenewalResult::Skipped(_)
                | RenewalResult::Failed { .. }
                | RenewalResult::Cancelled => None,
            })
            .collect()
    }

    /// Report certificates the storage layer could not read as failed items.
    pub(crate) fn extend_unreadable(
        &mut self,
        unreadable: Vec<aster_acme::maintenance::Unreadable>,
    ) {
        self.entries.extend(unreadable.into_iter().map(|failed| {
            let (message, hint) = crate::common::error::diagnostic(&failed.error);
            RenewalEntry {
                name: failed.name.as_str().into(),
                result: RenewalResult::Failed { message, hint },
            }
        }));
    }

    pub(super) fn disposition(&self) -> BatchDisposition {
        let summary = self.summary();
        match (
            self.was_cancelled(),
            summary.failed,
            summary.action_required,
        ) {
            (true, _, _) => BatchDisposition::Cancelled,
            (false, 1.., _) => BatchDisposition::PartialFailure,
            (false, 0, 1..) => BatchDisposition::ActionRequired,
            (false, 0, 0) => BatchDisposition::Completed,
        }
    }

    pub(crate) fn has_failures(&self) -> bool {
        self.summary().failed > 0
    }

    pub(super) fn summary(&self) -> RenewalSummary {
        let mut summary = RenewalSummary::default();
        for entry in &self.entries {
            match &entry.result {
                RenewalResult::Outcome(CertificateResult::Issued {
                    outcome: IssueOutcome::Completed { .. },
                    deployments,
                    deployment_events,
                }) if deployment_events
                    .iter()
                    .any(|event| event.kind == crate::common::output::MessageKind::Error)
                    || deployments
                        .iter()
                        .any(|entry| !entry.checkpoint.is_deployed()) =>
                {
                    summary.failed += 1;
                }
                RenewalResult::Outcome(
                    CertificateResult::Issuance(IssueOutcome::Completed { .. })
                    | CertificateResult::Issued {
                        outcome: IssueOutcome::Completed { .. },
                        ..
                    },
                ) => summary.completed += 1,
                RenewalResult::Outcome(
                    CertificateResult::Issuance(IssueOutcome::ActionRequired { .. })
                    | CertificateResult::Issued {
                        outcome: IssueOutcome::ActionRequired { .. },
                        ..
                    },
                ) => summary.action_required += 1,
                RenewalResult::Outcome(CertificateResult::NotDue(_)) => summary.not_due += 1,
                RenewalResult::Skipped(_) => summary.skipped += 1,
                RenewalResult::Failed { .. } => summary.failed += 1,
                RenewalResult::Cancelled => summary.cancelled += 1,
            }
        }
        summary
    }
}

#[cfg(test)]
pub(crate) mod tests;
