//! Renewal-owned directory discovery and ARI refresh: the one way a saved
//! renewal plan learns the CA's suggestion, for maintenance cycles and right
//! after issuance alike.
use crate::{
    issuance::{Generation, IssueError},
    renewal::{RenewalPlan, refresh_due},
    solver::ExecutionContext,
    storage::issuance::ObservationSession,
    transport::{AcmeClient, HttpPool, RetryAfter, TransportError, TransportOptions, retry_after},
};
use aster_acme_core::renewal::refresh::{Effect, Event, State, next};
use aster_acme_protocol::renewal::{RenewalInfo, information_url};
use std::{collections::HashMap, sync::Arc, time::Duration};
use time::OffsetDateTime;

/// Successful refresh disposition, distinct from transport/storage errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshStatus {
    /// Applied valid advice and server retry guidance.
    Refreshed,
    /// Retained a plan with the conservative retry schedule.
    RetryScheduled,
    /// The discovered directory does not advertise ARI; the next check is
    /// deferred like a failed query.
    Unavailable,
    /// No longer eligible or due under the caller's lease.
    Skipped,
}

/// Result and durable state, avoiding redundant reads after successful refreshes.
pub struct RefreshResult {
    /// Observation made by this invocation.
    pub status: RefreshStatus,
    /// Latest saved generation, or the unchanged one when no write was needed.
    pub generation: Generation,
}

/// Invocation-owned directory cache and refresh policy, reusable by any scheduler.
/// No global state, timer or account identity is needed for unsigned ARI GETs.
pub struct RefreshCycle<'a> {
    pool: &'a HttpPool,
    options: TransportOptions,
    clients: HashMap<String, Arc<AcmeClient>>,
}

impl<'a> RefreshCycle<'a> {
    /// Share the host's HTTP pool and cache successful discoveries for this cycle.
    #[must_use]
    pub fn new(pool: &'a HttpPool, options: TransportOptions) -> Self {
        Self {
            pool,
            options,
            clients: HashMap::new(),
        }
    }

    /// Recheck eligibility, discover the CA as needed, and refresh its ARI plan.
    /// The caller must retain the certificate lease throughout this call.
    /// Discovery failures/unavailability defer the next check without claiming
    /// an ARI GET occurred. Existing plans and actual query times are retained.
    ///
    /// # Errors
    /// Returns discovery, cancellation/deadline or persistence failures. A retry
    /// intent may already be durable; reread the session before reporting errors.
    pub async fn refresh(
        &mut self,
        session: &dyn ObservationSession,
        execution: &ExecutionContext,
    ) -> Result<RefreshResult, IssueError> {
        execution.check().map_err(IssueError::from)?;
        let mut generation = session.generation().await?;
        if !refresh_due(&generation, OffsetDateTime::now_utc()) {
            return Ok(RefreshResult {
                status: RefreshStatus::Skipped,
                generation,
            });
        }
        let key = generation.record.directory.as_str().to_owned();
        let client = if let Some(client) = self.clients.get(&key) {
            client.clone()
        } else {
            let result = execution
                .run(
                    self.pool
                        .discover(generation.record.directory.clone(), self.options.clone()),
                )
                .await
                .map_err(IssueError::from)
                .and_then(|result| result.map_err(IssueError::from));
            let client = match result {
                Ok(client) => Arc::new(client),
                Err(error) => {
                    let hint = match &error {
                        IssueError::Transport(error) => error
                            .retry_after()
                            .map(|hint| next_check(hint, OffsetDateTime::now_utc())),
                        _ => None,
                    };
                    execute(
                        session,
                        &mut generation.record,
                        execution,
                        None,
                        Event::DiscoveryFailed(hint),
                        OffsetDateTime::now_utc,
                    )
                    .await?;
                    return Err(error);
                }
            };
            self.clients.insert(key, client.clone());
            client
        };
        refresh_discovered(
            &client,
            session,
            generation,
            execution,
            OffsetDateTime::now_utc,
        )
        .await
    }
}

/// Refresh with an already discovered CA. `RefreshCycle::refresh` and the
/// plan written right after issuance both end here, so a CA without ARI
/// defers the next check the same way on either path.
pub(crate) async fn refresh_discovered(
    client: &AcmeClient,
    session: &dyn ObservationSession,
    mut generation: Generation,
    execution: &ExecutionContext,
    clock: impl Fn() -> OffsetDateTime,
) -> Result<RefreshResult, IssueError> {
    if generation.record.directory != *client.directory_url() {
        return Err(IssueError::InvalidInput("renewal directory mismatch"));
    }
    // Discovery may consume enough time to cross certificate expiry. The
    // lease prevents competing writers, but cannot freeze wall-clock time.
    if !refresh_due(&generation, clock()) {
        return Ok(RefreshResult {
            status: RefreshStatus::Skipped,
            generation,
        });
    }
    let Some(endpoint) = client.directory().renewal_info.as_ref() else {
        let status = execute(
            session,
            &mut generation.record,
            execution,
            None,
            Event::Unavailable,
            clock,
        )
        .await?;
        return Ok(RefreshResult { status, generation });
    };
    execution.check().map_err(IssueError::from)?;
    let id = generation
        .record
        .renewal
        .as_ref()
        .and_then(|plan| plan.certificate_id.as_deref())
        .ok_or(IssueError::InvalidInput(
            "missing ARI certificate identifier",
        ))?;
    let url = information_url(endpoint, id).map_err(TransportError::from)?;
    let status = execute(
        session,
        &mut generation.record,
        execution,
        Some((client, &url)),
        Event::Begin,
        clock,
    )
    .await?;
    Ok(RefreshResult { status, generation })
}

async fn execute(
    session: &dyn ObservationSession,
    record: &mut crate::issuance::IssueRecord,
    execution: &ExecutionContext,
    query: Option<(&AcmeClient, &aster_acme_protocol::url::AcmeUrl)>,
    mut event: Event<RenewalPlan>,
    clock: impl Fn() -> OffsetDateTime,
) -> Result<RefreshStatus, IssueError> {
    let mut state = State::Due;
    let initial = record
        .renewal
        .as_ref()
        .ok_or(IssueError::InvalidInput("missing renewal plan"))?;
    let prior = (
        initial.last_checked_at,
        initial.next_check_at,
        initial.last_query_failed,
    );
    let status = loop {
        let now = clock();
        let plan = record
            .renewal
            .as_mut()
            .ok_or(IssueError::InvalidInput("missing renewal plan"))?;
        let expires = plan.not_after;
        if matches!(event, Event::Begin) && now >= expires {
            event = Event::Expired;
        }
        let (advanced, effect) =
            next(state, event).map_err(|_| IssueError::InvalidInput("invalid ARI transition"))?;
        state = advanced;
        match effect {
            Effect::RestoreUnsent => {
                // Restore only the fields changed by SaveIntent. A failed restore
                // must reach the caller, which reads back the durable checkpoint.
                (
                    plan.last_checked_at,
                    plan.next_check_at,
                    plan.last_query_failed,
                ) = prior;
                session.save(record).await?;
                break RefreshStatus::Skipped;
            }
            Effect::SkipExpired => break RefreshStatus::Skipped,
            Effect::Unavailable | Effect::DiscoveryFailed(_) => {
                let fallback = now.saturating_add(time::Duration::hours(6));
                let status = if let Effect::DiscoveryFailed(hint) = effect {
                    plan.next_check_at = Some(hint.map_or(fallback, |at| at.max(fallback)));
                    plan.last_query_failed = true;
                    RefreshStatus::RetryScheduled
                } else {
                    plan.next_check_at = Some(fallback);
                    plan.last_query_failed = false;
                    RefreshStatus::Unavailable
                };
                session.save(record).await?;
                break status;
            }
            Effect::SaveIntent => {
                plan.last_checked_at = Some(now);
                plan.next_check_at = Some(now.saturating_add(time::Duration::hours(6)));
                plan.last_query_failed = true;
                session.save(record).await?;
            }
            Effect::RetryIn(seconds) => {
                execution
                    .run(tokio::time::sleep(Duration::from_secs(seconds.into())))
                    .await?;
            }
            Effect::Retain(hint) => {
                if hint > plan.next_check_at {
                    plan.next_check_at = hint;
                    session.save(record).await?;
                }
                break RefreshStatus::RetryScheduled;
            }
            Effect::Apply(mut updated, hint) => {
                if let Some(at) = hint {
                    updated.next_check_at = Some(at);
                    updated.last_query_failed = false;
                }
                if *plan != updated {
                    *plan = updated;
                    session.save(record).await?;
                }
                break if hint.is_some() {
                    RefreshStatus::Refreshed
                } else {
                    RefreshStatus::RetryScheduled
                };
            }
        }
        // Both the intent write and a retry wait can cross notAfter. The
        // saved next_check_at applies to a future invocation, not this one.
        if clock() >= expires {
            event = Event::Expired;
            continue;
        }
        execution.check().map_err(IssueError::from)?;
        let (client, url) = query.ok_or(IssueError::InvalidInput("missing ARI endpoint"))?;
        let result = execution.run(client.get(url)).await?;
        let plan = record
            .renewal
            .as_mut()
            .ok_or(IssueError::InvalidInput("missing renewal plan"))?;
        event = observe(plan, result, clock());
    };
    Ok(status)
}

fn observe(
    plan: &RenewalPlan,
    result: Result<crate::transport::AcmeResponse, TransportError>,
    now: OffsetDateTime,
) -> Event<RenewalPlan> {
    match result {
        Ok(response) => {
            let hint = retry_after(&response.headers).map(|hint| next_check(&hint, now));
            let mut updated = plan.clone();
            if let Ok(info) = serde_json::from_slice::<RenewalInfo>(&response.body)
                && updated.apply(info).is_ok()
            {
                Event::Advice(updated, hint)
            } else {
                Event::Failed(hint)
            }
        }
        Err(error) => match error.retry_after() {
            Some(hint) => Event::Failed(Some(next_check(hint, now))),
            None if temporary(&error) => Event::Transient,
            None => Event::Failed(None),
        },
    }
}

fn temporary(error: &TransportError) -> bool {
    match error {
        TransportError::Network(failure) => {
            failure.kind == crate::transport::NetworkFailureKind::Timeout
        }
        TransportError::Problem { status, .. } | TransportError::HttpStatus { status, .. } => {
            (500..600).contains(status)
        }
        _ => false,
    }
}

// RFC 9773 section 4.3.2 permits reasonable limits; clamp to one minute .. one day.
pub(crate) fn next_check(retry: &RetryAfter, now: OffsetDateTime) -> OffsetDateTime {
    retry.deadline(now).clamp(
        now.saturating_add(time::Duration::minutes(1)),
        now.saturating_add(time::Duration::days(1)),
    )
}
