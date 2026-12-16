//! [RFC 8555 §7.6](https://datatracker.ietf.org/doc/html/rfc8555#section-7.6) revocation with account or certificate-key authorization.
//!
//! [`RevocationService::revoke`] is the executor of the pure
//! [`aster_acme_core::revocation::next`] state machine.
use crate::revocation::authority::RevocationAuthority;
use crate::{
    issuance::IssueError,
    solver::ExecutionContext,
    storage::revocation::RevocationSession,
    transport::{AcmeClient, NotSent, SubmissionOutcome, TransportError, json_payload},
};
use aster_acme_core::revocation::{
    ReasonMatch, Revocation, RevocationAction, RevocationEffect, RevocationEvent,
    RevocationMachine, RevocationRefusal, RevocationState, next, revocation_action,
};
use aster_acme_protocol::{
    problem::ProblemKind,
    revocation::{RevocationReason, RevocationRequest},
    url::AcmeUrl,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::sync::Arc;
use x509_parser::prelude::FromDer as _;

pub mod authority;

/// Revocation failure, built where each case is detected.
#[derive(Debug, thiserror::Error)]
pub enum RevocationError {
    /// The certificate exceeds the 1 MiB input limit.
    #[error("revocation certificate exceeds size limit")]
    CertificateTooLarge,
    /// The certificate is not one structurally valid DER certificate.
    #[error("invalid revocation certificate DER")]
    InvalidCertificate,
    /// Bytes follow the DER certificate.
    #[error("trailing revocation certificate DER")]
    TrailingCertificateData,
    /// The CA directory differs from the one bound to the target.
    #[error("revocation CA directory changed")]
    DirectoryChanged,
    /// The CA directory has no revokeCert endpoint.
    #[error("CA does not advertise certificate revocation")]
    EndpointUnavailable,
    /// The saved request names another certificate or CA directory.
    #[error("revocation checkpoint does not match the certificate or CA directory")]
    CheckpointMismatch,
    /// The issuing account has no account URL to use as kid.
    #[error("revocation account has no kid")]
    AccountWithoutUrl,
    /// The account is inactive or is not the certificate's issuing account.
    #[error("revocation requires the matching active issuing account")]
    AccountMismatch,
    /// The certificate-key signer does not match the certificate's public key.
    #[error("revocation signing key does not match the certificate")]
    KeyMismatch,
    /// The state machine refused the request.
    #[error(transparent)]
    Transition(#[from] RevocationRefusal),
    /// Cancellation or deadline; the saved state tells whether a request may have been sent.
    #[error(
        "revocation interrupted; inspect its saved state before explicitly retrying the same certificate and reason"
    )]
    Interrupted,
    /// A request may have taken effect; an explicit retry keeps certificate and reason.
    #[error("certificate revocation outcome is unconfirmed: {0}")]
    Uncertain(#[source] TransportError),
}

/// Caller selection; never inferred from missing account files or a rejected request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevocationSigningMethod {
    /// Authorize with an account kid.
    #[default]
    Account,
    /// Authorize with the certificate public JWK.
    CertificateKey,
}

impl RevocationSigningMethod {
    /// Explicit choices shared by embedders and CLI parsers.
    pub const ALL: [Self; 2] = [Self::Account, Self::CertificateKey];
    /// Stable selection and diagnostic name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::CertificateKey => "certificate-key",
        }
    }
}

/// Known issuer binding; absent for an externally supplied certificate target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationIssuer {
    /// Stable account identity, independent of key rollover.
    pub account_id: String,
    /// Exact kid bound to the original issuer.
    pub account_url: AcmeUrl,
}

/// One exact certificate; no CSR, certificate private key or account is required here.
#[derive(Clone)]
pub struct RevocationTarget {
    /// CA directory supplied by the caller, never guessed from a certificate URL.
    pub directory: AcmeUrl,
    /// One complete DER certificate, not PEM or a chain.
    pub certificate_der: Vec<u8>,
    /// Optional known issuing account restriction for managed certificates.
    pub issuer: Option<RevocationIssuer>,
}

impl RevocationTarget {
    /// Validate structural DER and bind the exact bytes without applying expiry/trust policy.
    /// # Errors
    /// Rejects missing, oversized, malformed or trailing certificate bytes.
    pub fn fingerprint(&self) -> Result<String, IssueError> {
        if self.certificate_der.len() > 1024 * 1024 {
            return Err(RevocationError::CertificateTooLarge.into());
        }
        let (rest, _) = x509_parser::certificate::X509Certificate::from_der(&self.certificate_der)
            .map_err(|_| RevocationError::InvalidCertificate)?;
        if !rest.is_empty() {
            return Err(RevocationError::TrailingCertificateData.into());
        }
        Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(&self.certificate_der)))
    }
}

/// Public authority observed for the most recent attempt; never contains a private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "kebab-case")]
pub enum RevocationSigner {
    /// Account identity may survive account-key rollover.
    Account {
        /// Stable local account identity.
        account_id: String,
        /// Exact authenticated account URI.
        account_url: AcmeUrl,
        /// Public key used for this specific attempt, including after rollover.
        key_thumbprint: String,
    },
    /// Public fingerprint of the key matching the certificate.
    CertificateKey {
        /// [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638) public JWK thumbprint.
        key_thumbprint: String,
    },
}

impl RevocationSigner {
    /// Actual authorization mode recorded at the submission boundary.
    #[must_use]
    pub const fn method(&self) -> RevocationSigningMethod {
        match self {
            Self::Account { .. } => RevocationSigningMethod::Account,
            Self::CertificateKey { .. } => RevocationSigningMethod::CertificateKey,
        }
    }
}

/// One submission's binding: the exact target, CA, authority and reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationBinding {
    /// Exact optional reason retained across explicit retries.
    #[serde(default)]
    pub reason: Option<RevocationReason>,
    /// Exact target retained across uncertain attempts.
    pub certificate_sha256: String,
    /// Exact CA directory pinned to the request.
    pub directory: AcmeUrl,
    /// Actual authority of the most recent attempt; changing it does not erase prior uncertainty.
    pub signer: RevocationSigner,
}

/// Revocation intent and confirmed observation, independent of issuance/renewal state.
/// Pending is an uncertain remote outcome, not successful revocation.
pub type RevocationRecord = Revocation<RevocationBinding>;

impl RevocationTarget {
    /// Bind a requested operation to its target and preserve an uncertain request's reason.
    /// Confirmed results retain their original reason regardless of a repeated CLI option.
    /// # Errors
    /// Rejects target drift and changed pending reasons.
    pub fn check_request(
        &self,
        saved: &RevocationRecord,
        reason: Option<RevocationReason>,
    ) -> Result<(String, Option<RevocationReason>), IssueError> {
        let fingerprint = self.check_saved(saved)?;
        let saved_reason = saved.binding().and_then(|binding| binding.reason);
        let requested = reason.or(saved_reason);
        match revocation_action(saved.state(), reason_match(saved, requested)) {
            RevocationAction::ReasonConflict => {
                Err(RevocationError::from(RevocationRefusal::ReasonConflict).into())
            }
            RevocationAction::AlreadyConfirmed => Ok((fingerprint, saved_reason)),
            RevocationAction::Submit => Ok((fingerprint, requested)),
        }
    }

    /// Validate the exact target of a saved request, including confirmed local results.
    /// # Errors
    /// Rejects invalid certificates and a saved request for another certificate or CA.
    pub fn check_saved(&self, saved: &RevocationRecord) -> Result<String, IssueError> {
        let fingerprint = self.fingerprint()?;
        if saved.binding().is_some_and(|binding| {
            binding.certificate_sha256 != fingerprint || binding.directory != self.directory
        }) {
            return Err(RevocationError::CheckpointMismatch.into());
        }
        Ok(fingerprint)
    }
}

fn reason_match(saved: &RevocationRecord, requested: Option<RevocationReason>) -> ReasonMatch {
    if saved.binding().and_then(|binding| binding.reason) == requested {
        ReasonMatch::Same
    } else {
        ReasonMatch::Different
    }
}

/// One submission path; authority selection cannot introduce an account prerequisite.
pub struct RevocationService {
    client: Arc<AcmeClient>,
    authority: RevocationAuthority,
}

impl RevocationService {
    /// Bind the discovered CA and explicit authority. The caller owns the execution lease.
    #[must_use]
    pub fn new(client: Arc<AcmeClient>, authority: RevocationAuthority) -> Self {
        Self { client, authority }
    }

    /// Revoke the session's immutable certificate. Explicit retries retain its DER and reason.
    /// # Errors
    /// Rejects identity drift, malformed/mismatched keys, checkpoint failures and CA errors.
    /// Cancellation or an unknown response retains pending intent; only badNonce is retried.
    pub async fn revoke(
        &self,
        session: &mut dyn RevocationSession,
        reason: Option<RevocationReason>,
        execution: &ExecutionContext,
    ) -> Result<RevocationRecord, IssueError> {
        execution
            .check()
            .map_err(|_| RevocationError::Interrupted)?;
        let target = session.target().await?;
        if target.directory != *self.client.directory_url() {
            return Err(RevocationError::DirectoryChanged.into());
        }
        let saved = session.revocation().await?;
        let (certificate_sha256, reason) = target.check_request(&saved, reason)?;
        if saved.state() == RevocationState::Confirmed {
            // Needs no authority: a confirmed result is final.
            return Ok(saved);
        }
        let authority = self.authority.authorize(&target)?;
        let endpoint = self
            .client
            .directory()
            .revoke_cert
            .as_ref()
            .ok_or(RevocationError::EndpointUnavailable)?;
        let payload = json_payload(&RevocationRequest {
            certificate: URL_SAFE_NO_PAD.encode(&target.certificate_der),
            reason,
        })?;
        let event = RevocationEvent::Requested {
            reason: reason_match(&saved, reason),
            binding: RevocationBinding {
                reason,
                certificate_sha256,
                directory: target.directory.clone(),
                signer: authority.observation,
            },
            at: time::OffsetDateTime::now_utc(),
        };
        let (machine, effect) =
            next(RevocationMachine::Settled(saved), event).map_err(RevocationError::from)?;
        if effect != RevocationEffect::Submit {
            return Err(RevocationError::from(RevocationRefusal::Unexpected).into());
        }
        let intent = machine.persisted();
        let session: &dyn RevocationSession = session;
        let outcome = bounded(
            execution,
            self.client.submit(
                endpoint,
                authority.signer,
                authority.kid,
                &payload,
                || async {
                    session.save_revocation(&intent).await?;
                    execution
                        .check()
                        .map_err(|_| IssueError::from(RevocationError::Interrupted))
                },
            ),
        )
        .await?;
        let (event, failure) = classify(outcome);
        let (machine, effect) = next(machine, event).map_err(RevocationError::from)?;
        let record = machine.persisted();
        match effect {
            RevocationEffect::Persist => session.save_revocation(&record).await?,
            RevocationEffect::Nothing => {}
            RevocationEffect::Submit => {
                return Err(RevocationError::from(RevocationRefusal::Unexpected).into());
            }
        }
        match failure {
            None => Ok(record),
            Some(Failure::Local(_)) if execution.check().is_err() => {
                Err(RevocationError::Interrupted.into())
            }
            Some(Failure::Local(error)) => Err(error),
            // Only a refusal of the sole request is final; earlier uncertainty survives.
            Some(Failure::Remote(error)) if record.state() == RevocationState::NotRequested => {
                Err(error.into())
            }
            Some(Failure::Remote(error)) => Err(RevocationError::Uncertain(error).into()),
        }
    }
}

/// Why an attempt did not confirm revocation.
enum Failure {
    /// Nothing was sent.
    Local(IssueError),
    /// The CA's response or a failure after sending.
    Remote(TransportError),
}

/// Map one classified submission to the machine's event. Only HTTP 200 or an
/// alreadyRevoked problem confirms revocation ([RFC 8555 §7.6](https://datatracker.ietf.org/doc/html/rfc8555#section-7.6)).
fn classify(
    outcome: SubmissionOutcome<IssueError>,
) -> (RevocationEvent<RevocationBinding>, Option<Failure>) {
    let now = time::OffsetDateTime::now_utc;
    match outcome {
        SubmissionOutcome::NotSent(NotSent::Preparation(error)) => {
            (RevocationEvent::Unsent, Some(Failure::Local(error.into())))
        }
        SubmissionOutcome::NotSent(NotSent::Intent(error)) => {
            (RevocationEvent::IntentFailed, Some(Failure::Local(error)))
        }
        SubmissionOutcome::Accepted(response) if response.status == reqwest::StatusCode::OK => {
            (RevocationEvent::Confirmed { at: now() }, None)
        }
        SubmissionOutcome::Accepted(response) => (
            RevocationEvent::Unknown,
            Some(Failure::Remote(TransportError::HttpStatus {
                status: response.status.as_u16(),
                retry_after: crate::transport::retry_after(&response.headers),
            })),
        ),
        SubmissionOutcome::Rejected(error)
            if matches!(error, TransportError::Problem { status: 400, .. })
                && error.is_problem(&ProblemKind::AlreadyRevoked) =>
        {
            (RevocationEvent::AlreadyRevoked { at: now() }, None)
        }
        SubmissionOutcome::Rejected(error) => {
            (RevocationEvent::Rejected, Some(Failure::Remote(error)))
        }
        SubmissionOutcome::Deferred(error) | SubmissionOutcome::Unknown(error) => {
            (RevocationEvent::Unknown, Some(Failure::Remote(error)))
        }
    }
}

/// A cancelled or timed-out submission is dropped mid-flight; its saved intent,
/// if written, keeps the request pending.
async fn bounded<T>(
    execution: &ExecutionContext,
    future: impl std::future::Future<Output = T>,
) -> Result<T, IssueError> {
    execution
        .check()
        .map_err(|_| RevocationError::Interrupted)?;
    tokio::select! {
        biased;
        () = execution.cancellation.cancelled() => Err(RevocationError::Interrupted.into()),
        result = tokio::time::timeout_at(execution.deadline.into(), future) => {
            result.map_err(|_| RevocationError::Interrupted.into())
        }
    }
}

#[cfg(test)]
mod tests;
