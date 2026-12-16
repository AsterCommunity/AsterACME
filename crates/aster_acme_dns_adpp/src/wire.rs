//! Versioned ADPP JSON types; custom context is always redacted in Debug.
use aster_acme_dns::{
    ProviderContext, ProviderError, ProviderErrorCode, RecordOwnership, SideEffect,
};
use serde::{Deserialize, Serialize};

aster_forge_macros::str_enum! {
    /// Selected operation for one child invocation.
    pub enum Action {
        /// Publish or reconcile requested records.
        Present => "present",
        /// Remove records represented by saved receipts.
        Cleanup => "cleanup",
    }
}

aster_forge_macros::str_enum! {
    /// DNS record type; ADPP v1 permits TXT only.
    pub enum RecordType {
        /// A TXT record.
        Txt => "TXT",
    }
}

aster_forge_macros::str_enum! {
    /// Per-record result state; `error` carries a [`WireError`].
    pub enum RecordStatus {
        /// `present` published or found the record.
        Present => "present",
        /// `cleanup` removed the owned record.
        Removed => "removed",
        /// `cleanup` kept a record this publication does not own.
        Retained => "retained",
        /// `cleanup` found the owned record already gone.
        AlreadyAbsent => "already_absent",
        /// The record failed; see `error`.
        Error => "error",
    }
}

/// ADPP request document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Protocol identifier.
    pub protocol: String,
    /// Wire protocol version.
    pub version: u32,
    /// Per-invocation correlation ID.
    pub request_id: String,
    /// Requested action.
    pub action: Action,
    /// Provider profile and custom values.
    pub context: ProviderContext,
    /// Batched DNS record operations.
    pub records: Vec<RequestRecord>,
}

/// Request record form for both present and cleanup actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRecord {
    /// Stable idempotency identity.
    pub publication_id: aster_acme_dns::PublicationId,
    /// Exact DNS record data for present, and ownership verification for cleanup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<RecordData>,
    /// Saved provider record ID for cleanup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
    /// Saved ownership result for cleanup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<RecordOwnership>,
}

/// Exact TXT record passed over the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordData {
    /// DNS type.
    #[serde(rename = "type")]
    pub record_type: RecordType,
    /// Absolute publication owner with trailing dot.
    pub name: String,
    /// Logical TXT value without presentation quotes.
    pub value: String,
    /// Requested TTL (1..=2147483647); absent asks for the DNS service's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
}

/// ADPP response document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    /// Optional provider name for diagnostics, never interpreted as protocol identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
    /// Optional provider implementation version, independent of wire version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_version: Option<String>,
    /// Protocol identifier.
    pub protocol: String,
    /// Wire protocol version.
    pub version: u32,
    /// Request correlation ID, copied exactly.
    pub request_id: String,
    /// Completed action, copied exactly.
    pub action: Action,
    /// One result per processed publication ID.
    pub results: Vec<RecordResult>,
    /// Request-level error; must be absent when record results are present.
    #[serde(deserialize_with = "required_error")]
    pub error: Option<WireError>,
}

/// One record result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordResult {
    /// Stable publication ID from the request.
    pub publication_id: aster_acme_dns::PublicationId,
    /// Action result state.
    pub status: RecordStatus,
    /// Provider record identity for a successful present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
    /// Ownership for a successful present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<RecordOwnership>,
    /// Per-record provider failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireError>,
}

/// Wire error document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireError {
    /// Stable ADPP v1 provider error code.
    pub code: ProviderErrorCode,
    /// Short sanitized message.
    pub message: String,
    /// Whether the remote mutation may have happened.
    pub side_effect: SideEffect,
    /// Bounded retry hint for rate limits only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Optional provider-specific diagnostic code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_code: Option<String>,
}

impl From<WireError> for ProviderError {
    fn from(error: WireError) -> Self {
        let mut converted = Self::new(error.code, error.message, error.side_effect);
        converted.retry_after_seconds = error.retry_after_seconds;
        converted.provider_code = error.provider_code;
        converted
    }
}

fn required_error<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<WireError>, D::Error> {
    Option::<WireError>::deserialize(deserializer)
}
