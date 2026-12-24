//! DNS publication records, provider contracts and policy-owned failures.
//!
//! # Wiring a DNS-01 issuance
//!
//! 1. Build a [`backend::ProviderRegistry`], either from the backends linked into
//!    the binary ([`backend::ProviderRegistry::linked`]) or explicitly with
//!    [`backend::ProviderRegistry::new`] for injected third-party implementations.
//! 2. Validate configuration once with
//!    [`backend::ProviderRegistry::bind`]; the returned [`backend::Binding`] is
//!    part of the certificate definition and must be persisted with it — later
//!    runs verify against it.
//! 3. At issuance time, build the provider with
//!    [`backend::ProviderRegistry::provider`], passing the saved binding as
//!    `expected`: a configuration that no longer binds to the same remote scope
//!    fails with [`backend::BindingError::Changed`] instead of silently writing to
//!    another zone or account. The host timeout stays within 1..=300 seconds.
//! 4. Expose the provider through the issuing crate's DNS solver side
//!    (`DnsPublication` in `aster_acme`), and carry the same stable solver
//!    identity in `IssueRequest::solver_id` on every run: a saved request only
//!    resumes for a run reporting the same solver ID, solver configuration,
//!    challenge, key algorithm and account bindings. `solver_config` is persisted
//!    with the request and interpreted only by the caller — keep credentials out
//!    of it; they flow through the provider host's credential reader instead.
//! 5. `linked()` sees only backends actually linked into this binary; a backend
//!    whose feature flag is off fails closed as unavailable rather than falling
//!    back silently.
//!
//! External executables integrate through the `aster-acme-dns-adpp` adapter
//! instead of implementing [`DnsProvider`] directly.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::unreachable,
        clippy::expect_used,
        clippy::panic,
        clippy::unimplemented,
        clippy::todo
    )
)]

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, future::Future, num::NonZeroU32, time::Instant};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

pub mod backend;
pub mod operation;
pub mod propagation;
pub mod routing;

/// Named `AsterACME` provider profile and its provider-specific custom context.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderContext {
    /// Stable profile ID selected by the certificate definition.
    pub provider_instance_id: String,
    /// Provider profile schema version, independent of ADPP wire version.
    pub provider_profile_version: u32,
    /// Sensitive provider-owned values; callers must redact the whole map.
    #[serde(default)]
    pub provider_custom: BTreeMap<String, serde_json::Value>,
}

impl std::fmt::Debug for ProviderContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderContext")
            .field("provider_instance_id", &self.provider_instance_id)
            .field("provider_profile_version", &self.provider_profile_version)
            .field("provider_custom", &"<redacted>")
            .finish()
    }
}

/// TTL requested for a published record.
///
/// Persisted as whole seconds, where `0` specifies no TTL: the provider uses the DNS
/// service's documented default, or, when the DNS service documents none, a documented
/// value that every plan of that service accepts. Saved plans keep their integer shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "u32", into = "u32")]
pub enum RequestedTtl {
    /// Specify no TTL; the provider uses the DNS service's default.
    ServiceDefault,
    /// Request this TTL; providers may clamp it to the DNS service's accepted range.
    Seconds(NonZeroU32),
}

impl RequestedTtl {
    /// Requested seconds, or `None` for the DNS service's default.
    #[must_use]
    pub const fn seconds(self) -> Option<u32> {
        match self {
            Self::ServiceDefault => None,
            Self::Seconds(seconds) => Some(seconds.get()),
        }
    }
}

impl From<u32> for RequestedTtl {
    fn from(seconds: u32) -> Self {
        NonZeroU32::new(seconds).map_or(Self::ServiceDefault, Self::Seconds)
    }
}

impl From<RequestedTtl> for u32 {
    fn from(ttl: RequestedTtl) -> Self {
        ttl.seconds().unwrap_or(0)
    }
}

/// Stable idempotency identity of one DNS publication, persisted before any
/// provider runs. [RFC 0001](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md)
/// fixes the format: 1..=128 ASCII letters, digits, `-` and `_`. It is checked once,
/// here; a provider that embeds it in a vendor field checks only that field's length.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicationId(String);

/// A string that is not a valid [`PublicationId`]; never echoes the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("publication ID must be 1 to 128 ASCII letters, digits, '-' or '_'")]
pub struct InvalidPublicationId;

impl PublicationId {
    /// Longest accepted ID in bytes.
    pub const MAX_LEN: usize = 128;

    /// The ID as written on the wire and in journals.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PublicationId {
    type Error = InvalidPublicationId;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty()
            || value.len() > Self::MAX_LEN
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(InvalidPublicationId);
        }
        Ok(Self(value))
    }
}

impl std::str::FromStr for PublicationId {
    type Err = InvalidPublicationId;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_from(value.to_owned())
    }
}

impl From<PublicationId> for String {
    fn from(id: PublicationId) -> Self {
        id.0
    }
}

impl std::fmt::Display for PublicationId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Exact DNS-01 record requested by one ACME authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecord {
    /// Stable idempotency identity persisted before provider invocation.
    pub publication_id: PublicationId,
    /// Original `_acme-challenge` owner.
    pub challenge_name: String,
    /// Resolved CNAME owner chain; empty when the target was explicitly configured.
    pub cname_chain: Vec<String>,
    /// Final TXT owner where the provider writes the value.
    pub name: String,
    /// Logical TXT value without presentation quotes.
    pub value: String,
    /// Requested TTL, frozen with the plan; providers may apply documented limits.
    pub ttl_seconds: RequestedTtl,
}

/// Ownership classification for a published exact value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordOwnership {
    /// This publication created the exact DNS value.
    Created,
    /// The exact value existed before the publication.
    Preexisting,
}

/// Durable provider receipt for one publication: only the facts the DNS service reported.
///
/// The route (owner name and CNAME chain) is frozen in the [`DnsRecord`] plan before any
/// write, so the receipt does not repeat it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationReceipt {
    /// Stable provider-side exact-record identity.
    pub record_id: String,
    /// TTL read back from the vendor API, when the backend reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_ttl_seconds: Option<u32>,
    /// Whether cleanup may remove the record.
    pub ownership: RecordOwnership,
}

/// One completed cleanup result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStatus {
    /// The owned record was removed.
    Removed,
    /// The existing value was not owned and was retained.
    Retained,
    /// The owned record was already absent.
    AlreadyAbsent,
}

/// One cleanup operation; the publication identity is `record.publication_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupRequest {
    /// Saved exact-record receipt.
    pub receipt: PublicationReceipt,
    /// Original record tuple to verify exact ownership.
    pub record: DnsRecord,
}

/// One completed cleanup result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupResult {
    /// Publication ID from the request.
    pub publication_id: PublicationId,
    /// Exact cleanup outcome or one-record provider failure.
    pub result: Result<CleanupStatus, ProviderError>,
}

/// Cancellation and deadline shared by one provider invocation.
#[derive(Debug, Clone)]
pub struct ProviderExecution {
    /// Cooperative cancellation.
    pub cancellation: CancellationToken,
    /// Absolute monotonic deadline.
    pub deadline: Instant,
}

/// The invocation was cancelled or its deadline passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("DNS provider execution interrupted")]
pub struct Interrupted;

impl ProviderExecution {
    /// Whether cancellation was requested or the deadline has passed.
    #[must_use]
    pub fn expired(&self) -> bool {
        self.cancellation.is_cancelled() || Instant::now() >= self.deadline
    }

    /// Sleep until `until`; cancellation or the deadline ends the wait first.
    /// # Errors
    /// Returns [`Interrupted`] when cancellation or the deadline comes first.
    pub async fn sleep_until(&self, until: Instant) -> Result<(), Interrupted> {
        self.run(tokio::time::sleep_until(until.into())).await
    }

    /// Drive `future` until it completes, cancellation is requested or the deadline passes.
    /// Cancellation is checked first, so an already cancelled invocation never polls it.
    /// # Errors
    /// Returns [`Interrupted`] when cancellation or the deadline comes first.
    pub async fn run<T>(&self, future: impl Future<Output = T>) -> Result<T, Interrupted> {
        tokio::select! {
            biased;
            () = self.cancellation.cancelled() => Err(Interrupted),
            result = tokio::time::timeout_at(self.deadline.into(), future) => result.map_err(|_| Interrupted),
        }
    }
}

/// One publication result, including partial-batch errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentResult {
    /// Publication ID from the request.
    pub publication_id: PublicationId,
    /// Exact provider receipt or one-record provider failure.
    pub result: Result<PublicationReceipt, ProviderError>,
}

/// Whether a provider error may have changed remote DNS state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffect {
    /// The provider proves no DNS mutation occurred.
    None,
    /// The caller cannot prove whether DNS changed.
    Unknown,
}

/// Stable provider failure code from ADPP v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderErrorCode {
    /// Request schema or field value is invalid.
    InvalidRequest,
    /// Provider does not support the requested protocol version.
    UnsupportedVersion,
    /// Provider does not support the requested action.
    UnsupportedAction,
    /// Requested profile is not configured by the external provider.
    ProviderNotConfigured,
    /// Provider could not load required credentials.
    CredentialsUnavailable,
    /// DNS service rejected the credential.
    AuthenticationFailed,
    /// Credential lacks permission for the DNS mutation.
    AuthorizationDenied,
    /// No authoritative DNS zone matched the record.
    ZoneNotFound,
    /// More than one DNS zone matched ambiguously.
    ZoneAmbiguous,
    /// Existing DNS data conflicts with the requested value.
    RecordConflict,
    /// DNS service throttled the operation.
    RateLimited,
    /// Provider dependency is unavailable.
    ProviderUnavailable,
    /// Provider operation timed out.
    ProviderTimeout,
    /// Cleanup ownership could not be proved.
    RecordNotOwned,
    /// Provider failure without a more specific stable code.
    InternalError,
}

impl std::fmt::Display for ProviderErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidRequest => "invalid_request",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnsupportedAction => "unsupported_action",
            Self::ProviderNotConfigured => "provider_not_configured",
            Self::CredentialsUnavailable => "credentials_unavailable",
            Self::AuthenticationFailed => "authentication_failed",
            Self::AuthorizationDenied => "authorization_denied",
            Self::ZoneNotFound => "zone_not_found",
            Self::ZoneAmbiguous => "zone_ambiguous",
            Self::RecordConflict => "record_conflict",
            Self::RateLimited => "rate_limited",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::ProviderTimeout => "provider_timeout",
            Self::RecordNotOwned => "record_not_owned",
            Self::InternalError => "internal_error",
        })
    }
}

/// Structured provider failure. Messages are diagnostic and must be sanitized.
///
/// The diagnostic context (owner, API operation, HTTP status, provider code, request ID) lives in
/// typed fields and is rendered once by `Display`; nothing parses the message. `Display`
/// renders only identifier-shaped context; the message is the provider's own sanitized text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderError {
    /// Stable protocol code.
    pub code: ProviderErrorCode,
    /// Short diagnostic without credentials or raw provider bodies.
    pub message: String,
    /// Side-effect classification for this exact operation.
    pub side_effect: SideEffect,
    /// Retry delay, valid only for rate limits and within 1..=86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Optional stable provider-specific diagnostic code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_code: Option<String>,
    /// HTTP status of the provider API response that produced this failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Safe provider API operation (action name or method and path), set by the host runner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_operation: Option<String>,
    /// Safe provider request ID for support correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// DNS owner of the publication that failed. The host runner fills it on every
    /// per-publication failure; an owner an external provider set itself is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

impl ProviderError {
    /// Failure with no retry hint and no diagnostic context.
    #[must_use]
    pub fn new(
        code: ProviderErrorCode,
        message: impl Into<String>,
        side_effect: SideEffect,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            side_effect,
            retry_after_seconds: None,
            provider_code: None,
            http_status: None,
            api_operation: None,
            request_id: None,
            owner: None,
        }
    }
}

impl std::fmt::Display for ProviderError {
    fn fmt<'a>(&'a self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)?;
        // Context fields come from providers, including external ones: render only
        // identifier-shaped values, so a context field never adds free text.
        let text = |value: Option<&'a str>| value.filter(|value| safe_context(value, MAX_CONTEXT));
        let context = [
            self.owner
                .as_deref()
                .filter(|owner| safe_context(owner, MAX_OWNER))
                .map(|value| ("owner: ", Context::Text(value))),
            text(self.api_operation.as_deref())
                .map(|value| ("API request: ", Context::Text(value))),
            self.http_status
                .map(|value| ("HTTP ", Context::Status(value))),
            text(self.provider_code.as_deref())
                .map(|value| ("provider code: ", Context::Text(value))),
            text(self.request_id.as_deref()).map(|value| ("request ID: ", Context::Text(value))),
        ];
        let mut separator = " (";
        for (label, value) in context.into_iter().flatten() {
            f.write_str(separator)?;
            f.write_str(label)?;
            match value {
                Context::Text(text) => f.write_str(text)?,
                Context::Status(status) => write!(f, "{status}")?,
            }
            separator = "; ";
        }
        if separator == "; " {
            f.write_str(")")?;
        }
        Ok(())
    }
}

impl std::error::Error for ProviderError {}

/// Longest action name, `METHOD /path`, error code or request ID that is rendered.
const MAX_CONTEXT: usize = 160;
/// Longest rendered owner: a 253-byte DNS name plus its root dot.
const MAX_OWNER: usize = 254;

/// A context value: 1..=`max` bytes of `[A-Za-z0-9._-/{} ]` with no leading or trailing
/// space.
fn safe_context(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && !value.starts_with(' ')
        && !value.ends_with(' ')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/{} ".contains(&byte))
}

enum Context<'a> {
    Text(&'a str),
    Status(u16),
}

/// DNS provider operation surface shared by external and built-in adapters.
///
/// Both methods take at most [`MAX_PUBLICATIONS`](crate::operation::MAX_PUBLICATIONS)
/// records (1..=100) with distinct publication IDs; the host rejects other batches
/// before invoking the provider.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Publish or reconcile exact TXT values idempotently.
    async fn present(
        &self,
        context: &ProviderContext,
        records: &[DnsRecord],
        execution: &ProviderExecution,
    ) -> Result<Vec<PresentResult>, ProviderFailure>;

    /// Remove only exact records represented by saved receipts.
    async fn cleanup(
        &self,
        context: &ProviderContext,
        records: &[CleanupRequest],
        execution: &ProviderExecution,
    ) -> Result<Vec<CleanupResult>, ProviderFailure>;
}

/// Local process/ADPP failures are distinct from a DNS provider's wire error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HostErrorCode {
    /// Executable could not be started.
    #[error("process_spawn_failed")]
    ProcessSpawnFailed,
    /// Owned process invocation was cancelled.
    #[error("process_cancelled")]
    ProcessCancelled,
    /// Owned process deadline elapsed.
    #[error("process_timeout")]
    ProcessTimeout,
    /// Immediate child could not be observed.
    #[error("process_wait_failed")]
    ProcessWaitFailed,
    /// Child input pipe could not accept the full request.
    #[error("process_input_failed")]
    ProcessInputFailed,
    /// Child exited unsuccessfully.
    #[error("process_exit_nonzero")]
    ProcessExitNonzero,
    /// Output did not form one JSON response.
    #[error("response_invalid_json")]
    ResponseInvalidJson,
    /// Output did not match the correlated ADPP contract.
    #[error("response_invalid")]
    ResponseInvalid,
    /// Output exceeded the allowed bound.
    #[error("response_too_large")]
    ResponseTooLarge,
    /// Locally supplied request was invalid.
    #[error("request_invalid")]
    RequestInvalid,
}

/// A whole invocation failed before per-record results could be trusted.
#[derive(Debug, Error)]
pub enum ProviderFailure {
    /// Provider rejected the request before starting record operations.
    #[error(transparent)]
    Provider(#[from] ProviderError),
    /// Host process or ADPP validation failure; no provider code is invented.
    #[error("{code} (DNS side effect: {side_effect:?})")]
    Host {
        /// Stable local diagnostic.
        code: HostErrorCode,
        /// No side effect is claimed only when the child was not started.
        side_effect: SideEffect,
    },
}

#[cfg(test)]
mod tests;
