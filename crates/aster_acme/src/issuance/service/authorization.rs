//! Issuance authorization stage.

use crate::challenge::ChallengeMaterial;
use crate::issuance::ViolationKind;
use crate::issuance::progress::IssueEvent;
use crate::issuance::publication::{checkpoint, outstanding_publications};
use crate::issuance::service::response::require_status;
use crate::issuance::service::{
    IssueService,
    response::{schedule, schedule_retry},
};
use crate::issuance::{AuthorizationRecord, IssueError, IssueExecution, IssueRecord};
use crate::solver::{ChallengeSolver, ReadyOutcome};
use crate::storage::issuance::IssueSession;
use crate::{
    challenge::PublicationAccountProof,
    identifier::authorization_identifier,
    transport::{NotSent, SubmissionOutcome, TransportError},
};
use aster_acme_core::{
    machine::{ChallengeAction, challenge_action},
    protocol::AuthorizationStatus,
    workflow::{IssuancePhase, SubmissionState},
};
use aster_acme_protocol::{
    account::AccountObject,
    order::{AcknowledgeRequest, AuthorizationObject, ChallengeObject},
    url::AcmeUrl,
};
use std::time::Duration;

impl IssueService {
    pub(super) async fn authorization(
        &self,
        record: &mut IssueRecord,
        url: &AcmeUrl,
    ) -> Result<(), IssueError> {
        let response = self.post(url, b"").await?;
        require_status(
            &response,
            reqwest::StatusCode::OK,
            ViolationKind::Authorization,
        )?;
        let resource: AuthorizationObject =
            serde_json::from_slice(&response.body).map_err(|_| {
                IssueError::ProtocolViolation(
                    ViolationKind::Authorization,
                    "malformed authorization",
                )
            })?;
        if crate::transport::retry_after(&response.headers).is_some() {
            schedule(record, &response, Duration::ZERO);
        }
        let identifier = authorization_identifier(resource.identifier.clone(), resource.wildcard)?;
        if !record.identifiers.contains(&identifier)
            || resource.challenges.len() > 32
            || matches!(resource.status, AuthorizationStatus::Valid) && resource.expires.is_none()
        {
            return Err(IssueError::ProtocolViolation(
                ViolationKind::Authorization,
                "authorization does not match the order or omitted expiry",
            ));
        }
        self.observe(&IssueEvent::AuthorizationObserved {
            identifier: identifier.value(),
            status: resource.status.clone(),
        });
        match record
            .authorizations
            .iter_mut()
            .find(|auth| auth.url == *url)
        {
            Some(saved) => {
                let previous = authorization_identifier(
                    saved.resource.identifier.clone(),
                    saved.resource.wildcard,
                )?;
                if previous != identifier {
                    return Err(IssueError::ProtocolViolation(
                        ViolationKind::Authorization,
                        "authorization identifier changed",
                    ));
                }
                saved.resource = resource;
            }
            None => record.authorizations.push(AuthorizationRecord {
                url: url.clone(),
                resource,
                challenge_url: None,
                validation_requirement: None,
                publication_id: None,
                publication_receipt: None,
                publication_plan: None,
                publication_retry_at: None,
                cleanup_pending: false,
                acknowledgement: SubmissionState::NotSubmitted,
            }),
        }
        Ok(())
    }

    pub(super) async fn authorize(
        &self,
        session: &dyn IssueSession,
        record: &mut IssueRecord,
        solver: &dyn ChallengeSolver,
        execution: &IssueExecution,
    ) -> Result<Option<Vec<ChallengeMaterial>>, IssueError> {
        record.phase = IssuancePhase::Authorizing;
        let urls = record
            .order
            .as_ref()
            .ok_or(IssueError::InvalidInput("missing order"))?
            .authorizations
            .clone();
        if urls.is_empty() {
            return Err(IssueError::ProtocolViolation(
                ViolationKind::Order,
                "pending order omitted authorizations",
            ));
        }
        for url in urls {
            if record.authorizations.iter().any(|auth| {
                auth.url == url
                    && matches!(auth.resource.status, AuthorizationStatus::Valid)
                    && auth
                        .resource
                        .expires
                        .is_some_and(|at| at > time::OffsetDateTime::now_utc())
            }) {
                continue;
            }
            execution
                .context
                .run(self.authorization(record, &url))
                .await??;
        }
        // Retain expiry/failure observations even when preparation cannot continue.
        session.save(record).await?;
        if let Some(error) = record.authorization_failure() {
            self.cleanup_publication(session, record, solver, execution)
                .await;
            return Err(error);
        }
        let outstanding = crate::issuance::authorization::prepare(
            record,
            &self.client.directory().meta,
            time::OffsetDateTime::now_utc(),
        )?;
        session.save(record).await?;
        if !outstanding.is_empty() {
            match record.challenge.publication_account_proof() {
                PublicationAccountProof::ActiveAccount => {
                    execution
                        .context
                        .run(self.verify_account_control(record))
                        .await??;
                }
                PublicationAccountProof::NotRequired => {}
            }
            self.observe(&IssueEvent::PublicationRequired {
                method: record.challenge,
                count: outstanding.len(),
            });
            crate::issuance::publication::prepare(session, record, solver, &execution.context)
                .await?;
            let publications = outstanding_publications(record, &outstanding)?;
            let report = solver.ready(&publications, &execution.context).await?;
            if checkpoint(record, solver, &report.receipts, report.retry_at)? {
                session.save(record).await?;
            }
            match report.outcome {
                ReadyOutcome::Ready => {}
                ReadyOutcome::ActionRequired => return Ok(Some(outstanding)),
                ReadyOutcome::Failed(error) => return Err(error),
            }
            let publications = outstanding_publications(record, &outstanding)?;
            if solver.dns_publication().is_some()
                && publications
                    .iter()
                    .any(|publication| publication.receipt.is_none())
            {
                return Err(IssueError::SolverContract(
                    "publication did not return all required receipts",
                ));
            }
            solver.wait_ready(&publications, &execution.context).await?;
            self.observe(&IssueEvent::PublicationReady {
                method: record.challenge,
            });
        }
        self.acknowledge(session, record, execution).await?;
        if let Some(error) = record.authorization_failure() {
            self.cleanup_publication(session, record, solver, execution)
                .await;
            return Err(error);
        }
        Ok(None)
    }

    // Draft-02 section 4.5: prove the exact digest account URL is controlled by
    // the active signer before giving publication instructions to a DNS operator.
    // Transport already disables redirects; POST-as-GET is an empty byte string.
    pub(super) async fn verify_account_control(
        &self,
        record: &IssueRecord,
    ) -> Result<(), IssueError> {
        let response = self.post(&record.account_url, b"").await?;
        require_status(
            &response,
            reqwest::StatusCode::OK,
            ViolationKind::AccountControlProof,
        )?;
        let account: AccountObject = serde_json::from_slice(&response.body).map_err(|_| {
            IssueError::ProtocolViolation(
                ViolationKind::AccountControlProof,
                "malformed publication account control proof",
            )
        })?;
        if !matches!(
            account.status,
            aster_acme_core::protocol::AccountStatus::Valid
        ) {
            return Err(IssueError::InvalidInput(
                "publication account control proof requires a valid account",
            ));
        }
        Ok(())
    }

    // The notification boundary owns intent, expiry recheck and response identity validation.
    pub(super) async fn acknowledge(
        &self,
        session: &dyn IssueSession,
        record: &mut IssueRecord,
        execution: &IssueExecution,
    ) -> Result<(), IssueError> {
        for index in 0..record.authorizations.len() {
            execution.context.check()?;
            let auth = &record.authorizations[index];
            if !matches!(auth.resource.status, AuthorizationStatus::Pending) {
                continue;
            }
            let url = auth
                .challenge_url
                .clone()
                .ok_or(IssueError::InvalidInput("missing selected challenge"))?;
            let challenge = auth
                .resource
                .challenges
                .iter()
                .find(|challenge| challenge.url == url)
                .ok_or(IssueError::InvalidInput("missing challenge"))?;
            match challenge_action(&challenge.status, auth.acknowledgement)? {
                ChallengeAction::PrepareAndAcknowledge => {
                    let expected = challenge.clone();
                    // Manual publication may have waited past the CA's expiry.
                    let now = time::OffsetDateTime::now_utc();
                    if record.expired(now)
                        || record.authorizations[index]
                            .resource
                            .expires
                            .is_some_and(|at| at <= now)
                    {
                        return Err(IssueError::Expired);
                    }
                    let payload =
                        serde_json::to_vec(&AcknowledgeRequest {}).map_err(TransportError::Json)?;
                    let outcome = execution
                        .context
                        .run(self.submit(&url, &payload, || async {
                            record.authorizations[index].acknowledgement =
                                SubmissionState::Submitted;
                            session.save(record).await
                        }))
                        .await??;
                    let response = match outcome {
                        SubmissionOutcome::Accepted(response) => response,
                        SubmissionOutcome::NotSent(NotSent::Preparation(error)) => {
                            return Err(error.into());
                        }
                        SubmissionOutcome::NotSent(NotSent::Intent(error)) => {
                            record.authorizations[index].acknowledgement =
                                SubmissionState::NotSubmitted;
                            session.save(record).await?;
                            return Err(error);
                        }
                        SubmissionOutcome::Unknown(error) => return Err(error.into()),
                        // RFC 8555 §6.6 and RFC 9110 §10.2.3: a refused response
                        // still carries a server wait deadline, which also applies
                        // before querying the remote resource. Only an explicit
                        // rejection permits another acknowledgement.
                        SubmissionOutcome::Rejected(error) => {
                            record.authorizations[index].acknowledgement =
                                SubmissionState::NotSubmitted;
                            schedule_retry(record, error.retry_after(), execution.poll_interval);
                            session.save(record).await?;
                            return Err(error.into());
                        }
                        SubmissionOutcome::Deferred(error) => {
                            schedule_retry(record, error.retry_after(), execution.poll_interval);
                            session.save(record).await?;
                            return Err(error.into());
                        }
                    };
                    require_status(&response, reqwest::StatusCode::OK, ViolationKind::Challenge)?;
                    let observed: ChallengeObject = serde_json::from_slice(&response.body)
                        .map_err(|_| {
                            IssueError::ProtocolViolation(
                                ViolationKind::Challenge,
                                "malformed challenge acknowledgement response",
                            )
                        })?;
                    if !record.challenge.matches_response(&expected, &observed) {
                        return Err(IssueError::ProtocolViolation(
                            ViolationKind::Challenge,
                            "challenge acknowledgement identity changed",
                        ));
                    }
                    let selected = record.authorizations[index]
                        .resource
                        .challenges
                        .iter_mut()
                        .find(|challenge| challenge.url == url)
                        .ok_or(IssueError::InvalidInput("missing selected challenge"))?;
                    *selected = observed;
                    let identifier = authorization_identifier(
                        record.authorizations[index].resource.identifier.clone(),
                        record.authorizations[index].resource.wildcard,
                    )?;
                    self.observe(&IssueEvent::ValidationSubmitted {
                        identifier: identifier.value(),
                    });
                    schedule(record, &response, execution.poll_interval);
                    session.save(record).await?;
                }
                ChallengeAction::PollChallenge | ChallengeAction::RefreshAuthorization => {}
            }
        }
        Ok(())
    }
}
