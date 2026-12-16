//! Single and batch renewal orchestration. Transactions return data; rendering happens once.

use crate::commands::cert::{
    args::{RenewArgs, RunArgs},
    execute::{RunMode, Start, transaction::transact},
    report::{
        CertificateResult, RenewalBatch, RenewalEntry, RenewalResult, RenewalWork, SkipReason,
    },
    selection,
};
use crate::common::{
    context::CliSettings,
    error::{CliResult, diagnostic},
};
use aster_acme::issuance::{Generation, IssueError, IssueRecord, Selection};
use aster_acme::renewal::admission::{AttemptOutcome, RenewalRequest};
use aster_acme::storage::issuance::IssueStore;
use aster_acme::storage::query::{IssueQuery, IssueView};
use aster_acme_cli_storage::issuance::CliIssueStore;
use aster_acme_core::renewal::RenewalTiming;
use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

pub(super) async fn execute(
    args: RenewArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::cert::report::CertificateReport> {
    let options = crate::commands::cert::execute::options(&args.run.local, &args.run.http, None);
    let settings = CliSettings::load(&options).await?;
    let store = CliIssueStore::new(settings.data_dir.clone());
    match (
        args.all,
        args.target
            .name
            .as_deref()
            .or(args.target.named_name.as_deref()),
    ) {
        (true, _) => {
            let records = store
                .query(IssueQuery {
                    view: IssueView::Managed,
                    ..IssueQuery::default()
                })
                .await?;
            let work = RenewalWork::from_records(
                &records,
                timing(args.now),
                time::OffsetDateTime::now_utc(),
            );
            if work.scheduled > 0 {
                cli.output.progress(
                    crate::common::output::MessageKind::Info,
                    &format!(
                        "Renewing {} certificates; {} not due.",
                        work.scheduled, work.not_due
                    ),
                );
            }
            let cancellation = CancellationToken::new();
            let _signal = crate::common::signal::InterruptGuard::new(cancellation.clone());
            let executor = Transaction {
                settings: &settings,
                store: &store,
                run: &args.run,
                timing: timing(args.now),
                automatic: false,
                key_algorithm: None,
                cancellation: Some(&cancellation),
                cli,
            };
            let report = run_batch(records, &executor, &cancellation).await;
            Ok(crate::commands::cert::report::CertificateReport::Batch {
                report,
                data_dir: settings.data_dir,
            })
        }
        (false, explicit) => {
            let records = store
                .query(IssueQuery {
                    name: explicit
                        .map(aster_acme::issuance::CertificateName::new)
                        .transpose()?,
                    in_use: Some(true),
                    ..IssueQuery::default()
                })
                .await?;
            let name = selection::certificate_name(
                &records,
                args.target
                    .name
                    .as_deref()
                    .or(args.target.named_name.as_deref()),
                None,
                selection::CertificateLabel::Standard,
                &cli.output,
            )?;
            let selected = records.iter().find(|generation| generation.record.name == name).ok_or(
                "No in-use certificate is selected. Complete an initial issuance before renewing.",
            )?;
            let executor = Transaction {
                settings: &settings,
                store: &store,
                run: &args.run,
                timing: timing(args.now),
                automatic: false,
                key_algorithm: args.key_algorithm,
                cancellation: None,
                cli,
            };
            let result = executor.run(&selected.record).await?;
            Ok(crate::commands::cert::report::CertificateReport::Result {
                result,
                data_dir: settings.data_dir,
            })
        }
    }
}

/// Run unattended renewals for daemon-owned candidates. Method eligibility is
/// checked before the existing transaction, which still revalidates under lease.
pub(crate) async fn execute_automatic(
    settings: CliSettings,
    store: &CliIssueStore,
    run: &RunArgs,
    cli: &crate::common::context::CommandContext,
    cancellation: &CancellationToken,
    candidates: Vec<Generation>,
) -> RenewalBatch {
    let executor = Transaction {
        settings: &settings,
        store,
        run,
        timing: RenewalTiming::Scheduled,
        automatic: true,
        key_algorithm: None,
        cancellation: Some(cancellation),
        cli,
    };
    run_batch(candidates, &executor, cancellation).await
}

#[async_trait(?Send)]
trait RenewalExecutor {
    async fn run(&self, record: &IssueRecord) -> CliResult<CertificateResult>;
    fn skip_reason(&self, _record: &IssueRecord) -> Option<SkipReason> {
        None
    }
}

pub(crate) struct Transaction<'a> {
    settings: &'a CliSettings,
    store: &'a CliIssueStore,
    run: &'a RunArgs,
    timing: RenewalTiming,
    automatic: bool,
    key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
    cancellation: Option<&'a CancellationToken>,
    cli: &'a crate::common::context::CommandContext,
}

#[async_trait(?Send)]
impl RenewalExecutor for Transaction<'_> {
    async fn run(&self, record: &IssueRecord) -> CliResult<CertificateResult> {
        let options = crate::commands::cert::execute::options(
            &self.run.local,
            &self.run.http,
            Some(record.account_name.clone()),
        );
        let cancellation = self.cancellation.cloned().unwrap_or_default();
        let mode = match self.cancellation {
            Some(_) => RunMode::Batch(cancellation.clone()),
            None => RunMode::Single(cancellation.clone()),
        };
        let result = transact(
            self.settings.clone(),
            options,
            self.store,
            Start::Renew(crate::commands::cert::execute::RenewStart {
                name: record.name.clone(),
                request: RenewalRequest {
                    expected_in_use: record.operation_id.clone(),
                    timing: self.timing,
                    key_algorithm: self.key_algorithm,
                },
            }),
            self.run,
            mode,
            self.cli,
        )
        .await;
        if let Err(error) = &result
            && !cancellation.is_cancelled()
            && attempt_outcome(error.as_ref()) == AttemptOutcome::Counted
        {
            // The generation path already checkpoints protocol failures while
            // holding its lease. This compare-and-update covers preparation errors
            // and becomes a no-op if another worker has since changed that state.
            match self.store.record_renewal_preparation_failure(
                record, self.timing, time::OffsetDateTime::now_utc(),
            ).await {
                Ok(Some(retry)) => crate::commands::cert::execute::failure::report_renewal_retry(
                    &crate::commands::cert::progress::Progress::new(self.cli.output.clone()), record, &retry,
                ),
                Ok(None) => {},
                Err(checkpoint_error) => self.cli.output.progress(
                    crate::common::output::MessageKind::Warning,
                    &format!("Renewal failure retained for {} but retry checkpoint could not be saved: {checkpoint_error}", record.name),
                ),
            }
        }
        result
    }

    fn skip_reason(&self, record: &IssueRecord) -> Option<SkipReason> {
        if !self.automatic {
            return None;
        }
        match crate::commands::cert::validation::ValidationMethod::from_record(record) {
            Ok(method) if method.automatic() => None,
            Ok(_) | Err(_) => Some(SkipReason::ManualValidation),
        }
    }
}

// Input is an inventory snapshot of stable managed identities, not all historical
// orders. The transaction rechecks in_use under lease before creating any material.
async fn run_batch(
    generations: Vec<Generation>,
    executor: &dyn RenewalExecutor,
    cancellation: &CancellationToken,
) -> RenewalBatch {
    let mut entries = Vec::with_capacity(generations.len());
    for generation in generations {
        let record = generation.record;
        let result = if cancellation.is_cancelled() {
            RenewalResult::Skipped(SkipReason::BatchCancelled)
        } else if generation.selection == Selection::Historical {
            RenewalResult::Skipped(SkipReason::NoInUseCertificate)
        } else if let Some(reason) = executor.skip_reason(&record) {
            RenewalResult::Skipped(reason)
        } else {
            // Executor owns cancellation through durable issuance completion and
            // deployment reporting. Do not drop committed work at this outer boundary.
            match executor.run(&record).await {
                Ok(outcome) => RenewalResult::Outcome(outcome),
                Err(_) if cancellation.is_cancelled() => RenewalResult::Cancelled,
                Err(error) if error.is::<crate::common::terminal::Canceled>() => {
                    cancellation.cancel();
                    RenewalResult::Cancelled
                }
                Err(error) => {
                    let (message, hint) = diagnostic(error.as_ref());
                    RenewalResult::Failed { message, hint }
                }
            }
        };
        entries.push(RenewalEntry {
            name: record.name.as_str().into(),
            result,
        });
    }
    RenewalBatch {
        entries,
        cancelled: cancellation.is_cancelled(),
    }
}

const fn timing(now: bool) -> RenewalTiming {
    if now {
        RenewalTiming::Now
    } else {
        RenewalTiming::Scheduled
    }
}

/// The library decides which failures count toward backoff. The terminal's
/// own interrupt is a cancellation; any other host failure (missing local
/// account, unreadable configuration) is a counted local failure.
fn attempt_outcome(mut error: &(dyn std::error::Error + 'static)) -> AttemptOutcome {
    loop {
        if let Some(issue) = error.downcast_ref::<IssueError>() {
            return issue.attempt_outcome();
        }
        if error.is::<crate::common::terminal::Canceled>() {
            return IssueError::Cancelled.attempt_outcome();
        }
        match error.source() {
            Some(source) => error = source,
            None => return AttemptOutcome::Counted,
        }
    }
}

#[cfg(test)]
mod tests;
