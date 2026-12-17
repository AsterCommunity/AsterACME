//! One finite maintenance cycle for external schedulers and future daemon loops.
use crate::{
    issuance::{CertificateName, Generation, IssueError},
    renewal::refresh::{RefreshCycle, RefreshStatus},
    solver::ExecutionContext,
    storage::{
        issuance::IssueStore,
        query::{IssueQuery, IssueView},
    },
    transport::{HttpPool, TransportOptions},
};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// Maintenance stage that selects or observes certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageKind {
    /// ARI refresh.
    Ari,
    /// Automatic renewal.
    Renewal,
    /// Deployment retry.
    Deployment,
}

/// A certificate whose saved state could not be read while selecting a stage's work.
/// The typed storage error is kept with the name and stage so the host can report it.
#[derive(Debug)]
pub struct Unreadable {
    /// Managed certificate name.
    pub name: CertificateName,
    /// Stage that could not read the certificate.
    pub stage: StageKind,
    /// Typed storage error, for example a corrupt configuration or missing `in_use` generation.
    pub error: IssueError,
}

/// Host-owned certificate operations invoked after the library selects stable candidates.
/// Implementations perform protocol-specific issuance and host-specific deployment effects;
/// storage sessions remain responsible for lease acquisition and under-lease revalidation.
#[async_trait::async_trait(?Send)]
pub trait AutomaticTasks {
    /// Result type rendered by the embedding host for one renewal batch.
    type Renewals;
    /// Result type rendered by the embedding host for deployment retries.
    type Deployments;

    /// Renew the supplied due snapshot. Per-certificate eligibility may depend on host solvers.
    /// Certificates in `unreadable` were skipped by storage and must be reported as failures.
    async fn renew(
        &self,
        candidates: Vec<Generation>,
        unreadable: Vec<Unreadable>,
        cancellation: &CancellationToken,
    ) -> Self::Renewals;

    /// Retry deployments for certificates with configured deployment bindings.
    /// Certificates in `unreadable` were skipped by storage and must be reported as failures.
    async fn deploy(
        &self,
        candidates: Vec<Generation>,
        unreadable: Vec<Unreadable>,
        cancellation: &CancellationToken,
    ) -> Self::Deployments;
}

/// A maintenance stage skipped because an earlier stage was cancelled.
#[derive(Debug)]
pub enum Stage<T> {
    /// Stage was not started.
    NotRun,
    /// Stage completed and produced the host's report.
    Completed(T),
}

/// Ordered ARI, renewal and deployment results for one external-scheduler invocation.
pub struct CycleReport<R, D> {
    /// ARI refresh outcomes.
    pub ari: Report,
    /// Automatic renewal outcomes.
    pub renewals: Stage<R>,
    /// Known deployment retry outcomes.
    pub deployments: Stage<D>,
}

/// Read matching generations one certificate at a time so one unreadable
/// certificate becomes a typed result and never hides the others.
struct Selection {
    generations: Vec<Generation>,
    unreadable: Vec<Unreadable>,
}

async fn select(
    store: &dyn IssueStore,
    query: IssueQuery,
    stage: StageKind,
) -> Result<Selection, IssueError> {
    let mut selection = Selection {
        generations: Vec::new(),
        unreadable: Vec::new(),
    };
    for name in store.certificate_names().await? {
        let scoped = IssueQuery {
            name: Some(name.clone()),
            ..query.clone()
        };
        match store.query(scoped).await {
            Ok(generations) => selection.generations.extend(generations),
            Err(error) => {
                tracing::warn!(
                    certificate = name.as_str(),
                    ?stage,
                    %error,
                    "cannot read the certificate's saved state; skipping it in this stage"
                );
                selection.unreadable.push(Unreadable { name, stage, error });
            }
        }
    }
    Ok(selection)
}

/// Run ARI refresh, due automatic renewals, then retries for configured deployments.
/// Candidate inventories are queried by the library between stages, so a successful
/// renewal is visible to the deployment stage. Host callbacks execute effects only.
/// Unreadable certificates are skipped in each stage and reported with their typed error.
/// # Errors
/// Returns invalid settings or catalog enumeration failures; per-item results remain in reports.
pub async fn run_cycle<T: AutomaticTasks>(
    store: &dyn IssueStore,
    pool: &HttpPool,
    options: &Options,
    cancellation: &CancellationToken,
    observer: Option<&dyn Observer>,
    tasks: &T,
) -> Result<CycleReport<T::Renewals, T::Deployments>, IssueError> {
    let ari = run_once(store, pool, options, cancellation, observer).await?;
    if cancellation.is_cancelled() {
        return Ok(CycleReport {
            ari,
            renewals: Stage::NotRun,
            deployments: Stage::NotRun,
        });
    }

    let mut renewals = select(
        store,
        IssueQuery {
            in_use: Some(true),
            renewal_due_at: Some(time::OffsetDateTime::now_utc()),
            ..IssueQuery::default()
        },
        StageKind::Renewal,
    )
    .await?;
    renewals
        .generations
        .sort_by(|left, right| left.record.name.as_str().cmp(right.record.name.as_str()));
    let renewal_results = tasks
        .renew(renewals.generations, renewals.unreadable, cancellation)
        .await;
    if cancellation.is_cancelled() {
        return Ok(CycleReport {
            ari,
            renewals: Stage::Completed(renewal_results),
            deployments: Stage::NotRun,
        });
    }

    let mut deployments = select(
        store,
        IssueQuery {
            view: IssueView::Managed,
            in_use: Some(true),
            ..IssueQuery::default()
        },
        StageKind::Deployment,
    )
    .await?;
    deployments
        .generations
        .retain(|generation| generation.deployments > 0);
    deployments
        .generations
        .sort_by(|left, right| left.record.name.as_str().cmp(right.record.name.as_str()));
    let deployment_results = tasks
        .deploy(
            deployments.generations,
            deployments.unreadable,
            cancellation,
        )
        .await;
    Ok(CycleReport {
        ari,
        renewals: Stage::Completed(renewal_results),
        deployments: Stage::Completed(deployment_results),
    })
}

/// Execution settings independent of the external scheduler's invocation frequency.
#[derive(Clone)]
pub struct Options {
    /// Per-request timeout and HTTP identity. ARI is unsigned, no account key is loaded.
    pub transport: TransportOptions,
    /// One budget per selected certificate, including discovery and retries.
    pub certificate_timeout: Duration,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            transport: TransportOptions::default(),
            certificate_timeout: Duration::from_secs(600),
        }
    }
}

/// Outcome of one due inventory item; negative observations are never hidden as success.
#[derive(Debug)]
pub enum Outcome {
    /// The refresh ran under the certificate lease.
    Refresh(RefreshStatus),
    /// Storage/discovery or per-certificate execution failed; continue other certificates.
    Failed(IssueError),
    /// The certificate's saved state could not be read before this stage started.
    Unreadable {
        /// Stage that failed to read the certificate.
        stage: StageKind,
        /// Typed storage error; the certificate was skipped.
        error: IssueError,
    },
    /// User cancellation stopped work; any persisted refresh intent is retained.
    Cancelled,
    /// Cancellation stopped the cycle before opening this item.
    NotStarted,
}

/// Per-certificate result without private material or account signing data.
#[derive(Debug)]
pub struct Entry {
    /// Stable certificate management name.
    pub name: CertificateName,
    /// Exact generation this observation selected; absent when the certificate could not be read.
    pub operation_id: Option<String>,
    /// Result classification for this invocation.
    pub outcome: Outcome,
    /// Selected renewal time; absent when the latest durable state could not be read.
    pub renew_at: Option<time::OffsetDateTime>,
    /// Persisted next ARI query time, independent of `renew_at`.
    pub next_check_at: Option<time::OffsetDateTime>,
}

/// One finite cycle report; already completed entries survive cancellation.
#[derive(Debug, Default)]
pub struct Report {
    /// Results in deterministic storage order.
    pub entries: Vec<Entry>,
    /// True only for caller cancellation, not an individual certificate timeout.
    pub cancelled: bool,
}

/// Nonblocking product-owned progress sink, used by CLI or embedded hosts.
pub trait Observer: Send + Sync {
    /// Called only when the snapshot contains work, before the first item starts.
    fn started(&self, _items: usize) {}
    /// Called after this entry is complete; final rendering remains caller-owned.
    fn observed(&self, entry: &Entry);
}

// Refresh due ARI suggestions once. Safe to invoke from cron or another runtime.
// A query snapshot is revalidated under the same lease used by issue/renew/revoke.
// Only ARI GETs and directory discovery occur; private account keys are unnecessary.
// Each certificate has its own budget; cancellation stops subsequent work while
// awaiting started storage IO.
async fn run_once(
    store: &dyn IssueStore,
    pool: &HttpPool,
    options: &Options,
    cancellation: &CancellationToken,
    observer: Option<&dyn Observer>,
) -> Result<Report, IssueError> {
    options.transport.validate()?;
    if options.certificate_timeout.is_zero()
        || Instant::now()
            .checked_add(options.certificate_timeout)
            .is_none()
    {
        return Err(IssueError::InvalidInput(
            "invalid maintenance certificate timeout",
        ));
    }
    let selection = select(
        store,
        IssueQuery {
            in_use: Some(true),
            ari_due_at: Some(time::OffsetDateTime::now_utc()),
            ..IssueQuery::default()
        },
        StageKind::Ari,
    )
    .await?;
    let mut generations = selection.generations;
    generations.sort_by(|left, right| {
        left.record
            .name
            .as_str()
            .cmp(right.record.name.as_str())
            .then(left.record.operation_id.cmp(&right.record.operation_id))
    });
    let mut unreadable = selection.unreadable;
    unreadable.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
    let total = generations.len() + unreadable.len();
    if let Some(observer) = observer
        && total != 0
        && !cancellation.is_cancelled()
    {
        observer.started(total);
    }
    let mut report = Report {
        cancelled: cancellation.is_cancelled(),
        ..Report::default()
    };
    let mut refresh = RefreshCycle::new(pool, options.transport.clone());
    let mut generations = generations.into_iter().peekable();
    let mut unreadable = unreadable.into_iter().peekable();
    loop {
        let next_unreadable = match (generations.peek(), unreadable.peek()) {
            (Some(generation), Some(failed)) => {
                failed.name.as_str() < generation.record.name.as_str()
            }
            (None, Some(_)) => true,
            _ => false,
        };
        let (entry, cancelled) = if next_unreadable {
            let Some(failed) = unreadable.next() else {
                break;
            };
            (
                Entry {
                    name: failed.name,
                    operation_id: None,
                    outcome: Outcome::Unreadable {
                        stage: failed.stage,
                        error: failed.error,
                    },
                    renew_at: None,
                    next_check_at: None,
                },
                false,
            )
        } else if let Some(generation) = generations.next() {
            refresh_entry(store, &generation, &mut refresh, options, cancellation).await
        } else {
            break;
        };
        report.cancelled |= cancelled;
        if let Some(observer) = observer {
            observer.observed(&entry);
        }
        report.entries.push(entry);
    }
    report.cancelled |= cancellation.is_cancelled();
    Ok(report)
}

async fn refresh_entry(
    store: &dyn IssueStore,
    generation: &Generation,
    refresh: &mut RefreshCycle<'_>,
    options: &Options,
    cancellation: &CancellationToken,
) -> (Entry, bool) {
    let record = &generation.record;
    let mut entry = Entry {
        name: record.name.clone(),
        operation_id: Some(record.operation_id.clone()),
        outcome: Outcome::NotStarted,
        renew_at: record.renewal.as_ref().map(|p| p.renew_at),
        next_check_at: record.renewal.as_ref().and_then(|p| p.next_check_at),
    };
    if cancellation.is_cancelled() {
        return (entry, true);
    }
    let context = ExecutionContext {
        cancellation: cancellation.clone(),
        deadline: crate::solver::Deadline::At(Instant::now() + options.certificate_timeout),
    };
    let cancelled = match refresh_one(store, record, refresh, &context).await {
        Ok((outcome, saved)) => {
            entry.outcome = outcome;
            entry.renew_at = saved.renewal.as_ref().map(|p| p.renew_at);
            entry.next_check_at = saved.renewal.as_ref().and_then(|p| p.next_check_at);
            matches!(entry.outcome, Outcome::Cancelled)
        }
        Err(IssueError::Cancelled) if cancellation.is_cancelled() => {
            entry.outcome = Outcome::Cancelled;
            true
        }
        Err(error) => {
            if matches!(error, IssueError::MaintenanceReadback { .. }) {
                entry.renew_at = None;
                entry.next_check_at = None;
            }
            entry.outcome = Outcome::Failed(error);
            false
        }
    };
    (entry, cancelled)
}

async fn refresh_one(
    store: &dyn IssueStore,
    snapshot: &crate::issuance::IssueRecord,
    refresh: &mut RefreshCycle<'_>,
    execution: &ExecutionContext,
) -> Result<(Outcome, crate::issuance::IssueRecord), IssueError> {
    // Do not drop a pending storage future at cancellation: it may own blocking
    // IO. Store lock acquisition is independently bounded; recheck immediately after.
    let session = store
        .observe(&snapshot.name, &snapshot.operation_id)
        .await?;
    let error = match refresh.refresh(session.as_ref(), execution).await {
        Ok(result) => return Ok((Outcome::Refresh(result.status), result.generation.record)),
        Err(error) => error,
    };
    // The refresh may have saved retry intent before cancellation. Read durable
    // state while still holding the lease, including on a network/deadline error.
    let saved = match session.generation().await {
        Ok(saved) => saved.record,
        Err(readback) => {
            return Err(IssueError::MaintenanceReadback {
                operation: Box::new(error),
                readback: Box::new(readback),
            });
        }
    };
    let outcome = match error {
        IssueError::Cancelled if execution.cancellation.is_cancelled() => Outcome::Cancelled,
        error => Outcome::Failed(error),
    };
    Ok((outcome, saved))
}

#[cfg(test)]
mod tests;
