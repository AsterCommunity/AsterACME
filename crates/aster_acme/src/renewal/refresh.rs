//! Renewal-owned directory discovery and ARI refresh: the one way a saved
//! renewal plan learns the CA's suggestion, for maintenance cycles and right
//! after issuance alike.
use crate::{
    issuance::{Generation, IssueError},
    renewal::{RefreshAttempt, refresh_due},
    solver::ExecutionContext,
    storage::issuance::ObservationSession,
    transport::{AcmeClient, HttpPool, RetryAfter, TransportError, TransportOptions, retry_after},
};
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
            let result = tokio::select! {
                biased;
                () = execution.cancellation.cancelled() => Err(IssueError::Cancelled),
                result = tokio::time::timeout_at(execution.deadline.into(), self.pool.discover(generation.record.directory.clone(), self.options.clone())) => match result {
                    Ok(result) => result.map_err(IssueError::from),
                    Err(_) => Err(IssueError::TimedOut),
                },
            };
            let client = match result {
                Ok(client) => Arc::new(client),
                Err(error) => {
                    defer(
                        session,
                        &mut generation,
                        RefreshAttempt::Discovery { failed: true },
                    )
                    .await?;
                    return Err(error);
                }
            };
            self.clients.insert(key, client.clone());
            client
        };
        refresh_discovered(&client, session, generation, execution).await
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
) -> Result<RefreshResult, IssueError> {
    if generation.record.directory != *client.directory_url() {
        return Err(IssueError::InvalidInput("renewal directory mismatch"));
    }
    // Discovery may consume enough time to cross certificate expiry. The
    // lease prevents competing writers, but cannot freeze wall-clock time.
    if !refresh_due(&generation, OffsetDateTime::now_utc()) {
        return Ok(RefreshResult {
            status: RefreshStatus::Skipped,
            generation,
        });
    }
    let Some(endpoint) = client.directory().renewal_info.as_ref() else {
        defer(
            session,
            &mut generation,
            RefreshAttempt::Discovery { failed: false },
        )
        .await?;
        return Ok(RefreshResult {
            status: RefreshStatus::Unavailable,
            generation,
        });
    };
    execution.check().map_err(IssueError::from)?;
    let record = &mut generation.record;
    let plan = record
        .renewal
        .as_mut()
        .ok_or(IssueError::InvalidInput("missing renewal plan"))?;
    let id = plan
        .certificate_id
        .as_deref()
        .ok_or(IssueError::InvalidInput(
            "missing ARI certificate identifier",
        ))?;
    let url = information_url(endpoint, id).map_err(TransportError::from)?;
    // Persist the retry deadline before I/O so cancellation/restart cannot create
    // a request storm. A successful query replaces it with the server's hint.
    plan.defer(OffsetDateTime::now_utc(), RefreshAttempt::Query);
    session.save(record).await?;
    let response = query(client, &url, execution).await;
    let plan = record
        .renewal
        .as_mut()
        .ok_or(IssueError::InvalidInput("missing renewal plan"))?;
    match response {
        Ok(response) => {
            let info = serde_json::from_slice::<RenewalInfo>(&response.body);
            let before = plan.clone();
            if let Ok(info) = info
                && plan.apply(info).is_ok()
            {
                // Missing/invalid Retry-After does not erase a valid CA window.
                // Keep the six-hour long-term-error query schedule in that case.
                if let Some(retry) = retry_after(&response.headers) {
                    plan.next_check_at = Some(next_check(&retry, OffsetDateTime::now_utc()));
                    plan.last_query_failed = false;
                }
                // A valid response is the only new durable information.
                // Failures already have their retry intent saved before GET.
                if *plan != before {
                    session.save(record).await?;
                }
            }
        }
        Err(error @ (IssueError::Cancelled | IssueError::TimedOut)) => return Err(error),
        Err(_) => {}
    }
    let status = if record
        .renewal
        .as_ref()
        .is_some_and(|plan| plan.last_query_failed)
    {
        RefreshStatus::RetryScheduled
    } else {
        RefreshStatus::Refreshed
    };
    Ok(RefreshResult { status, generation })
}

async fn defer(
    session: &dyn ObservationSession,
    generation: &mut Generation,
    attempt: RefreshAttempt,
) -> Result<(), IssueError> {
    if let Some(plan) = &mut generation.record.renewal {
        plan.defer(OffsetDateTime::now_utc(), attempt);
    }
    session.save(&generation.record).await
}

async fn query(
    client: &AcmeClient,
    url: &aster_acme_protocol::url::AcmeUrl,
    execution: &ExecutionContext,
) -> Result<crate::transport::AcmeResponse, IssueError> {
    for attempt in 0..3u32 {
        let response = tokio::select! {
            () = execution.cancellation.cancelled() => return Err(IssueError::Cancelled),
            result = tokio::time::timeout_at(execution.deadline.into(), client.get(url)) => result.map_err(|_| IssueError::TimedOut)?,
        };
        match response {
            Ok(response) => return Ok(response),
            Err(error) if attempt < 2 && temporary(&error) => {
                tokio::select! {
                    () = execution.cancellation.cancelled() => return Err(IssueError::Cancelled),
                    () = tokio::time::sleep_until(execution.deadline.into()) => return Err(IssueError::TimedOut),
                    () = tokio::time::sleep(Duration::from_secs(1 << attempt)) => {}
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(IssueError::InvalidInput("ARI retry budget exhausted"))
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
    let seconds = match retry {
        RetryAfter::Delay(delay) => delay.as_secs().clamp(60, 86400),
        RetryAfter::At(at) => at
            .duration_since(std::time::SystemTime::from(now))
            .map_or(60, |delay| delay.as_secs().clamp(60, 86400)),
    };
    now + time::Duration::seconds(i64::try_from(seconds).unwrap_or(86400))
}
