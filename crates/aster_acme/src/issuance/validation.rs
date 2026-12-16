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
    /// Stable idempotency identity saved before invoking a publication solver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_id: Option<aster_acme_dns::PublicationId>,
    /// Exact provider receipt; never contains credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_receipt: Option<aster_acme_dns::PublicationReceipt>,
    /// Exact DNS route saved before any provider mutation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_plan: Option<aster_acme_dns::DnsRecord>,
    /// Provider retry lower bound, preserved through process restart.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub publication_retry_at: Option<time::OffsetDateTime>,
    /// Whether publication cleanup is still pending after CA validation ends.
    pub cleanup_pending: bool,
    /// Persisted before acknowledging the CA.
    pub acknowledgement: SubmissionState,
}
