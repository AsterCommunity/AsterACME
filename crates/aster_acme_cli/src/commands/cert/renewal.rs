//! Single and batch renewal orchestration. Transactions return data; rendering happens once.

use crate::commands::cert::{
    args::RenewArgs,
    execute::{RunInput, RunMode, Start, transaction::transact},
    report::{
        CertificateResult, RenewalBatch, RenewalEntry, RenewalResult, RenewalWork, SkipReason,
        Unreadable,
    },
    selection,
};
use crate::common::{
    context::{AccountSelection, CliSettings},
    error::{CliResult, diagnostic},
};
use aster_acme::issuance::{Generation, IssueError, IssueRecord, Selection};
use aster_acme::renewal::admission::{AttemptOutcome, RenewalRequest};
use aster_acme::storage::issuance::IssueStore;
use aster_acme::storage::query::{IssueQuery, IssueView};
use aster_acme_cli_storage::issuance::CliIssueStore;
use aster_acme_core::renewal::RenewalTiming;
use tokio_util::sync::CancellationToken;

pub(super) async fn execute(
    args: RenewArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::cert::report::CertificateReport> {
    let settings = CliSettings::load(args.run.local.data_dir.as_deref()).await?;
    let run = args.run.input();
    let store = CliIssueStore::new(settings.data_dir.clone());
    match (
        args.all,
        args.target
            .name
            .as_deref()
            .or(args.target.named_name.as_deref()),
    ) {
        (true, _) => {
            let (records, unreadable) = managed(&store).await?;
            let host = Host {
                settings: &settings,
                store: &store,
                run: &run,
                cli,
            };
            let mut work = preview(&host, timing(args.now), &records).await;
            work.unreadable.extend(unreadable.iter().cloned());
            if work.scheduled > 0 || work.failed > 0 || !work.unreadable.is_empty() {
                cli.output.progress(
                    crate::common::output::MessageKind::Info,
                    &work.announcement(),
                );
            }
            let cancellation = CancellationToken::new();
            let _signal = crate::common::signal::InterruptGuard::new(cancellation.clone());
            let mut report = run_batch(
                &host,
                BatchRun {
                    mode: BatchMode::Manual(timing(args.now)),
                    cancellation: &cancellation,
                },
                records,
            )
            .await;
            report
                .entries
                .extend(unreadable.into_iter().map(|failed| RenewalEntry {
                    name: failed.name,
                    result: RenewalResult::Failed {
                        message: failed.message,
                        hint: failed.hint,
                    },
                }));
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
            let transaction = Transaction {
                host: &Host {
                    settings: &settings,
                    store: &store,
                    run: &run,
                    cli,
                },
                renewal: RenewalRun::Single {
                    timing: timing(args.now),
                    key_algorithm: args.key_algorithm,
                },
            };
            let result = transaction.run(&selected.record).await?;
            Ok(crate::commands::cert::report::CertificateReport::Result {
                result,
                data_dir: settings.data_dir,
            })
        }
    }
}

/// The version `cert renew --all` considers for each certificate, read one
/// certificate at a time: one that cannot be read becomes a failed entry and
/// does not stop the others.
async fn managed(store: &CliIssueStore) -> CliResult<(Vec<Generation>, Vec<Unreadable>)> {
    let mut records = Vec::new();
    let mut unreadable = Vec::new();
    for name in store.certificate_names().await? {
        let query = IssueQuery {
            name: Some(name.clone()),
            view: IssueView::Managed,
            ..IssueQuery::default()
        };
        match store.query(query).await {
            Ok(found) => records.extend(found),
            Err(error) => unreadable.push(Unreadable::new(name.as_str(), &error)),
        }
    }
    Ok((records, unreadable))
}

/// What every renewal transaction of one command shares.
pub(crate) struct Host<'a> {
    pub(crate) settings: &'a CliSettings,
    pub(crate) store: &'a CliIssueStore,
    pub(crate) run: &'a RunInput,
    pub(crate) cli: &'a crate::common::context::CommandContext,
}

/// The ways a renewal runs; each carries exactly what it may use.
pub(crate) enum RenewalRun<'a> {
    /// `cert renew NAME`: in the foreground with its own interrupt handling,
    /// optionally changing the key algorithm.
    Single {
        timing: RenewalTiming,
        key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
    },
    /// One certificate of a batch; the batch owns the only cancellation.
    Batch(BatchRun<'a>),
}

/// A batch run: `cert renew --all` or the daemon, with one cancellation.
#[derive(Clone, Copy)]
pub(crate) struct BatchRun<'a> {
    pub(crate) mode: BatchMode,
    pub(crate) cancellation: &'a CancellationToken,
}

/// Who started a batch.
#[derive(Clone, Copy)]
pub(crate) enum BatchMode {
    /// `cert renew --all`, at the saved time or now.
    Manual(RenewalTiming),
    /// The daemon: scheduled renewals of automatic validation methods only.
    Automatic,
}

impl RenewalRun<'_> {
    fn prepare(&self, operation_id: &str) -> (RunMode, RenewalRequest) {
        let (mode, timing, key_algorithm) = match self {
            Self::Single {
                timing,
                key_algorithm,
            } => (
                RunMode::Single(CancellationToken::new()),
                *timing,
                *key_algorithm,
            ),
            Self::Batch(batch) => {
                let timing = match batch.mode {
                    BatchMode::Manual(timing) => timing,
                    BatchMode::Automatic => RenewalTiming::Scheduled,
                };
                (RunMode::Batch(batch.cancellation.clone()), timing, None)
            }
        };
        (
            mode,
            RenewalRequest {
                expected_in_use: operation_id.to_owned(),
                timing,
                key_algorithm,
            },
        )
    }
}

/// One renewal transaction.
pub(crate) struct Transaction<'a> {
    pub(crate) host: &'a Host<'a>,
    pub(crate) renewal: RenewalRun<'a>,
}

impl Transaction<'_> {
    async fn run(&self, record: &IssueRecord) -> CliResult<CertificateResult> {
        let (mode, request) = self.renewal.prepare(&record.operation_id);
        let host = self.host;
        let cancellation = match &mode {
            RunMode::Single(token) | RunMode::Batch(token) => token.clone(),
        };
        let result = transact(
            host.settings.clone(),
            AccountSelection {
                name: Some(record.account_name.clone()),
                ca_directory: None,
            },
            host.store,
            Start::Renew(crate::commands::cert::execute::RenewStart {
                name: record.name.clone(),
                request: request.clone(),
            }),
            host.run,
            mode,
            host.cli,
        )
        .await;
        if let Err(error) = &result
            && !cancellation.is_cancelled()
            && attempt_outcome(error.as_ref()) == AttemptOutcome::Counted
        {
            // The generation path already checkpoints protocol failures while
            // holding its lease. This compare-and-update covers preparation errors
            // and becomes a no-op if another worker has since changed that state.
            match host.store.record_renewal_preparation_failure(
                record, &request, time::OffsetDateTime::now_utc(),
            ).await {
                Ok(Some(retry)) => crate::commands::cert::execute::failure::report_renewal_retry(
                    &crate::commands::cert::progress::Progress::new(host.cli.output.clone()), record, &retry,
                ),
                Ok(None) => {},
                Err(checkpoint_error) => host.cli.output.progress(
                    crate::common::output::MessageKind::Warning,
                    &format!("Renewal failure retained for {} but retry checkpoint could not be saved: {checkpoint_error}", record.name),
                ),
            }
        }
        result
    }

    fn skip_reason(&self, record: &IssueRecord) -> Option<SkipReason> {
        if !matches!(
            self.renewal,
            RenewalRun::Batch(BatchRun {
                mode: BatchMode::Automatic,
                ..
            })
        ) {
            return None;
        }
        match crate::commands::cert::validation::record_method(record) {
            Ok(method) if crate::commands::cert::validation::automatic(method) => None,
            Ok(_) | Err(_) => Some(SkipReason::ManualValidation),
        }
    }
}

// Input is an inventory snapshot of stable managed identities, not all historical
// orders. The transaction rechecks in_use under lease before creating any material.
pub(crate) async fn run_batch(
    host: &Host<'_>,
    batch: BatchRun<'_>,
    generations: Vec<Generation>,
) -> RenewalBatch {
    let cancellation = batch.cancellation;
    let transaction = Transaction {
        host,
        renewal: RenewalRun::Batch(batch),
    };
    let mut entries = Vec::with_capacity(generations.len());
    for generation in generations {
        let record = generation.record;
        let result = if cancellation.is_cancelled() {
            RenewalResult::Skipped(SkipReason::BatchCancelled)
        } else if generation.selection == Selection::Historical {
            RenewalResult::Skipped(SkipReason::NoInUseCertificate)
        } else if let Some(reason) = transaction.skip_reason(&record) {
            RenewalResult::Skipped(reason)
        } else {
            // The transaction owns cancellation through durable issuance completion
            // and deployment reporting. Do not drop committed work at this boundary.
            classify(transaction.run(&record).await, cancellation)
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

/// A committed result stays a result even when cancellation arrived after it;
/// only a failed transaction becomes `Cancelled`. A terminal interrupt inside
/// one transaction stops the rest of the batch.
fn classify(
    result: CliResult<CertificateResult>,
    cancellation: &CancellationToken,
) -> RenewalResult {
    match result {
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
/// account, unreadable configuration) is a counted local failure. Renewal
/// errors reach here unwrapped, so only the top-level error is inspected.
fn attempt_outcome(error: &(dyn std::error::Error + 'static)) -> AttemptOutcome {
    if let Some(issue) = error.downcast_ref::<IssueError>() {
        issue.attempt_outcome()
    } else if error.is::<crate::common::terminal::Canceled>() {
        IssueError::Cancelled.attempt_outcome()
    } else {
        AttemptOutcome::Counted
    }
}

/// What `cert renew --all` will do, with the same checks as the run: the
/// local account is resolved like the transaction does, and each
/// certificate's renewal snapshot answers what `renew` decides, without a
/// lease or any write. A certificate whose snapshot cannot be read is named
/// with its error; the run reports it again.
async fn preview(
    host: &Host<'_>,
    timing: RenewalTiming,
    generations: &[Generation],
) -> RenewalWork {
    use aster_acme_cli_storage::issuance::RenewalPreview;
    let mut work = RenewalWork::default();
    let mut accounts = std::collections::HashMap::new();
    for generation in generations.iter().filter(|generation| generation.in_use()) {
        let record = &generation.record;
        if !accounts.contains_key(&record.account_name) {
            let account = preview_account(host.settings, &record.account_name).await;
            accounts.insert(record.account_name.clone(), account);
        }
        let Some(Some(account)) = accounts.get(&record.account_name) else {
            work.failed += 1;
            continue;
        };
        let snapshot = match host.store.renewal_snapshot(&record.name).await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::warn!(certificate = record.name.as_str(), %error, "cannot read the certificate's renewal state");
                work.unreadable
                    .push(Unreadable::new(record.name.as_str(), &error));
                continue;
            }
        };
        let request = RenewalRequest {
            expected_in_use: record.operation_id.clone(),
            timing,
            key_algorithm: None,
        };
        match snapshot.preview(&request, account, time::OffsetDateTime::now_utc()) {
            Ok(RenewalPreview::Due) => work.scheduled += 1,
            Ok(RenewalPreview::NotDue) => work.not_due += 1,
            Err(_) => work.failed += 1,
        }
    }
    work
}

/// The account a renewal of this certificate would sign with, or `None` when
/// the run would fail before reaching storage.
async fn preview_account(
    settings: &CliSettings,
    account_name: &str,
) -> Option<aster_acme::account::AccountRecord> {
    use aster_acme::storage::account::AccountStore as _;
    let (context, _, thumbprint) = crate::commands::cert::execute::transaction::account_key(
        settings,
        &AccountSelection {
            name: Some(account_name.to_owned()),
            ca_directory: None,
        },
    )
    .await
    .ok()?;
    context
        .store
        .load(&context.directory, &thumbprint)
        .await
        .ok()
        .flatten()
}

#[cfg(test)]
pub(crate) mod tests;
