//! Issuance validation contracts.
use aster_acme_core::workflow::SubmissionState;
use aster_acme_protocol::{order::AuthorizationObject, url::AcmeUrl};
use serde::{Deserialize, Serialize};

/// Saved authorization observation and local publication receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationRecord {
    /// Exact discovered authorization URL.
    pub url: AcmeUrl,
    /// Most recent authoritative resource.
    pub resource: AuthorizationObject,
    /// Chosen challenge, kept stable across resume.
    pub challenge_url: Option<AcmeUrl>,
    /// Persisted public material; publication must not change on recovery.
    pub validation_requirement: Option<crate::challenge::ChallengeMaterial>,
    /// The publication's durable route and ownership evidence.
    pub publication: aster_acme_core::publication::PublicationState<
        aster_acme_dns::PublicationId,
        aster_acme_dns::DnsRecord,
        aster_acme_dns::PublicationReceipt,
    >,
    /// Provider retry lower bound, preserved through process restart.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub publication_retry_at: Option<time::OffsetDateTime>,
    /// Persisted before acknowledging the CA.
    pub acknowledgement: SubmissionState,
}

impl AuthorizationRecord {
    pub(super) fn apply(
        &mut self,
        event: aster_acme_core::publication::PublicationEvent<
            aster_acme_dns::PublicationId,
            aster_acme_dns::DnsRecord,
            aster_acme_dns::PublicationReceipt,
        >,
    ) -> Result<aster_acme_core::publication::PublicationEffect, crate::issuance::IssueError> {
        use crate::issuance::IssueError;
        use aster_acme_core::publication::{PublicationRefusal, next};
        let (state, effect) = next(self.publication.clone(), event).map_err(|error| {
            IssueError::SolverContract(match error {
                PublicationRefusal::PlanChanged => "DNS plan changed saved publication identity",
                PublicationRefusal::ReceiptChanged | PublicationRefusal::ReceiptWithoutPlan => {
                    "publication solver changed a saved provider receipt"
                }
                PublicationRefusal::Unexpected => {
                    "publication event does not apply to the current state"
                }
            })
        })?;
        self.publication = state;
        Ok(effect)
    }
}
