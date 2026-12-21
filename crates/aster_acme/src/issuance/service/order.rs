//! Issuance order stage.

use crate::issuance::RequestFailure;
use crate::issuance::ViolationKind;
use crate::issuance::progress::IssueEvent;
use crate::issuance::service::response::require_status;
use crate::issuance::service::{
    IssueService,
    response::{parse_order, schedule, schedule_retry},
};
use crate::issuance::{IssueError, IssueExecution, IssueRecord};
use crate::storage::issuance::IssueSession;
use crate::transport::{NotSent, SubmissionOutcome, TransportError};
use aster_acme_core::issuance::{
    self, IssuanceEffect, IssuanceEvent as Event, IssuanceMachine, IssuanceRefusal,
};
use aster_acme_protocol::url::AcmeUrl;
use aster_acme_protocol::{
    order::{FinalizeRequest, NewOrderRequest, WireIdentifier},
    problem::ProblemKind,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

type Machine = IssuanceMachine<AcmeUrl, RequestFailure>;

fn begin(
    record: &IssueRecord,
    event: Event<AcmeUrl, RequestFailure>,
) -> Result<Machine, IssueError> {
    let (machine, IssuanceEffect::Submit) =
        issuance::next(Machine::Settled(record.lifecycle.clone()), event)?
    else {
        return Err(IssuanceRefusal::Unexpected.into());
    };
    Ok(machine)
}

// Only the transport's intent callback writes an in-flight checkpoint. A failed
// write may have landed, so IntentFailed must persist the previous checkpoint.
pub(super) async fn advance(
    session: &dyn IssueSession,
    record: &mut IssueRecord,
    machine: Machine,
    event: Event<AcmeUrl, RequestFailure>,
) -> Result<(), IssueError> {
    let (Machine::Settled(state), effect) = issuance::next(machine, event)? else {
        return Err(IssuanceRefusal::Unexpected.into());
    };
    record.lifecycle = state;
    match effect {
        IssuanceEffect::Nothing => Ok(()),
        IssuanceEffect::Persist => session.save(record).await,
        IssuanceEffect::Promote | IssuanceEffect::Submit => Err(IssuanceRefusal::Unexpected.into()),
    }
}

impl IssueService {
    pub(super) async fn create(
        &self,
        session: &dyn IssueSession,
        record: &mut IssueRecord,
        execution: &IssueExecution,
    ) -> Result<(), IssueError> {
        let machine = begin(record, Event::SubmitOrder)?;
        let endpoint =
            self.client
                .directory()
                .new_order
                .as_ref()
                .ok_or(IssueError::ProtocolViolation(
                    ViolationKind::Directory,
                    "CA directory omitted newOrder",
                ))?;
        let identifiers = record
            .identifiers
            .iter()
            .map(WireIdentifier::from)
            .collect::<Vec<_>>();
        record.submitted_replaces = match self.client.directory().renewal_info.as_ref() {
            Some(_) => record
                .renewal_of
                .as_ref()
                .and_then(|previous| previous.certificate_id.clone()),
            None => None,
        };
        let body = serde_json::to_vec(&NewOrderRequest {
            identifiers: &identifiers,
            replaces: record.submitted_replaces.as_deref(),
            profile: record.profile.as_deref(),
        })
        .map_err(TransportError::Json)?;
        let outcome = execution
            .context
            .run(self.submit(endpoint, &body, || async {
                record.lifecycle = machine.persisted();
                session.save(record).await?;
                tracing::debug!("newOrder intent persisted; about to send request");
                self.observe(&IssueEvent::CreatingOrder {
                    method: record.challenge,
                    solver_id: record.solver_id.clone(),
                });
                Ok(())
            }))
            .await??;
        let response = match outcome {
            SubmissionOutcome::Accepted(response) => Ok(response),
            SubmissionOutcome::NotSent(NotSent::Preparation(error)) => {
                Err((Event::Unsent, error.into()))
            }
            SubmissionOutcome::NotSent(NotSent::Intent(error)) => Err((Event::IntentFailed, error)),
            SubmissionOutcome::Rejected(error)
            | SubmissionOutcome::Deferred(error)
            | SubmissionOutcome::Unknown(error) => {
                let error = IssueError::Transport(error);
                Err((
                    RequestFailure::from_error(&error)
                        .map_or(Event::Unknown, Event::CreationFailed),
                    error,
                ))
            }
        };
        let response = match response {
            Ok(response) => response,
            Err((event, error)) => {
                advance(session, record, machine, event).await?;
                return Err(error);
            }
        };
        let location = require_status(
            &response,
            reqwest::StatusCode::CREATED,
            ViolationKind::Order,
        )
        .and_then(|()| self.client.location(&response).map_err(IssueError::from));
        let location = match location {
            Ok(url) => url,
            Err(error) => {
                advance(session, record, machine, Event::Unknown).await?;
                return Err(error);
            }
        };
        // The Location is recoverable even when the response body is malformed.
        advance(
            session,
            record,
            machine,
            Event::OrderLocated(location.clone()),
        )
        .await?;
        self.observe(&IssueEvent::OrderCreated { url: location });
        record.order = Some(parse_order(&response, record)?);
        schedule(record, &response, execution.poll_interval);
        session.save(record).await
    }

    pub(super) async fn finalize(
        &self,
        session: &dyn IssueSession,
        record: &mut IssueRecord,
        execution: &IssueExecution,
    ) -> Result<(), IssueError> {
        let machine = begin(record, Event::SubmitFinalize)?;
        let url = record
            .order
            .as_ref()
            .ok_or(IssueError::InvalidInput("missing order"))?
            .finalize
            .clone();
        let csr = URL_SAFE_NO_PAD.encode(session.csr().await?);
        let body =
            serde_json::to_vec(&FinalizeRequest { csr: &csr }).map_err(TransportError::Json)?;
        if record.expired(time::OffsetDateTime::now_utc()) {
            return Err(IssueError::Expired);
        }
        let outcome = execution
            .context
            .run(self.submit(&url, &body, || async {
                record.lifecycle = machine.persisted();
                session.save(record).await?;
                self.observe(&IssueEvent::Finalizing);
                Ok(())
            }))
            .await??;
        let (event, result) = match outcome {
            SubmissionOutcome::Accepted(response) => {
                match require_status(
                    &response,
                    reqwest::StatusCode::OK,
                    ViolationKind::Finalization,
                )
                .and_then(|()| parse_order(&response, record))
                {
                    Ok(order) => {
                        record.order = Some(order);
                        schedule(record, &response, execution.poll_interval);
                        (Event::FinalizeAccepted, Ok(()))
                    }
                    Err(error) => (Event::Unknown, Err(error)),
                }
            }
            SubmissionOutcome::NotSent(NotSent::Preparation(error)) => {
                (Event::Unsent, Err(error.into()))
            }
            SubmissionOutcome::NotSent(NotSent::Intent(error)) => (Event::IntentFailed, Err(error)),
            SubmissionOutcome::Unknown(error) => (Event::Unknown, Err(error.into())),
            SubmissionOutcome::Deferred(error) => {
                schedule_retry(record, error.retry_after(), execution.poll_interval);
                (Event::Deferred, Err(error.into()))
            }
            SubmissionOutcome::Rejected(error) => match error.problem().map(|p| &p.kind) {
                Some(ProblemKind::BadCsr) => {
                    let error = IssueError::Transport(error);
                    (
                        RequestFailure::from_error(&error)
                            .map_or(Event::Unknown, Event::CsrRejected),
                        Err(error),
                    )
                }
                // RFC 8555 §7.4: only orderNotReady continues in the current invocation.
                Some(kind) => {
                    schedule_retry(record, error.retry_after(), execution.poll_interval);
                    let result = if matches!(kind, ProblemKind::OrderNotReady) {
                        Ok(())
                    } else {
                        Err(error.into())
                    };
                    (Event::FinalizeRefused, result)
                }
                None => (Event::Unknown, Err(error.into())),
            },
        };
        advance(session, record, machine, event).await?;
        result
    }
}
