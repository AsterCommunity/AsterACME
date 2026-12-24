//! `AsterACME` DNS Provider Protocol (ADPP) v1 wire contract and process adapter.
//!
//! Forge owns process containment, bounded pipes, cancellation, and cleanup.
//! This crate validates ADPP framing and maps failures into host errors and
//! side-effect uncertainty. Incomplete cleanup is always a wait failure, even
//! when the direct child produced a valid response and exited successfully.
//!
//! # Response contract
//!
//! A response with a top-level `error` is a request-level refusal: accepted when
//! its correlation fields match the request, `results` is empty, the error is
//! well-formed, and its `side_effect` is `None` — the provider rejected the whole
//! request without touching records. Otherwise the results must cover exactly the
//! requested publication IDs — no missing and no duplicate entries — and each
//! result matches its action:
//!
//! - `Present` action with `Present` status: a non-empty `record_id` of at most
//!   [`MAX_RECORD_ID_BYTES`] bytes without control characters, plus ownership
//!   information, and no error.
//! - `Cleanup` action with `Removed`, `Retained` or `AlreadyAbsent` status: no
//!   `record_id`, no ownership, no error.
//! - `Error` status under either action: a valid `error`, and no `record_id` or
//!   ownership.
//!
//! Malformed responses surface as `InternalError` with `SideEffect::Unknown`,
//! because the host cannot tell what an executable that answers them did to the
//! zone. A well-formed request-level error is not a violation — it is the
//! supported way to refuse an entire request.
//!
//! # Request contract
//!
//! Requests handed to the executable always satisfy: protocol and version match
//! this crate's constants; `request_id` and `provider_instance_id` are non-empty,
//! at most 128 bytes, and restricted to ASCII alphanumerics, `-` and `_`; 1..=100
//! records with distinct publication IDs; TXT values are non-empty and at most
//! 255 bytes; TTL is absent or 1..=2147483647 seconds; owner names are absolute
//! (trailing dot). `Present` records carry no `record_id` or ownership;
//! `Cleanup` records carry both.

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

use aster_acme_dns::{
    CleanupRequest, CleanupResult, CleanupStatus, DnsProvider, DnsRecord, HostErrorCode,
    PresentResult, ProviderContext, ProviderError, ProviderErrorCode, ProviderExecution,
    ProviderFailure, PublicationId, PublicationReceipt, SideEffect, operation::MAX_PUBLICATIONS,
};
use async_trait::async_trait;
mod backend;
pub mod wire;
use crate::wire::{
    Action, RecordData, RecordResult, RecordStatus, RecordType, Request, RequestRecord, Response,
};
use std::{ffi::OsString, path::PathBuf, time::Duration};

/// ADPP v1 protocol identifier.
pub const PROTOCOL_ID: &str = "com.astercosm.acme.adpp";
/// Current ADPP major version.
pub const PROTOCOL_VERSION: u32 = 1;
/// Maximum serialized request or response size (RFC 0001, "Invocation and framing").
pub const MAX_JSON_BYTES: usize = 1024 * 1024;
/// Maximum provider record ID length in UTF-8 bytes (RFC 0001, "Invocation and framing").
/// The 100-record request bound is [`MAX_PUBLICATIONS`].
pub const MAX_RECORD_ID_BYTES: usize = 1024;

/// Configured external ADPP executable.
#[derive(Debug, Clone)]
pub struct Executable {
    /// Absolute executable path.
    pub program: PathBuf,
    /// Exact argument vector.
    pub args: Vec<OsString>,
    /// Invocation deadline.
    pub timeout: Duration,
}

/// External process adapter for ADPP v1.
#[derive(Debug, Clone)]
pub struct AdppProvider {
    executable: Executable,
}

impl AdppProvider {
    /// Construct an external provider adapter.
    #[must_use]
    pub const fn new(executable: Executable) -> Self {
        Self { executable }
    }

    async fn invoke(
        &self,
        request: Request,
        execution: &ProviderExecution,
    ) -> Result<Response, ProviderFailure> {
        validate_request(&request)?;
        if !self.executable.program.is_absolute()
            || self.executable.timeout.is_zero()
            || self.executable.timeout > Duration::from_secs(300)
        {
            return Err(host(HostErrorCode::RequestInvalid, false));
        }
        let mut input =
            serde_json::to_vec(&request).map_err(|_| host(HostErrorCode::RequestInvalid, false))?;
        input.push(b'\n');
        if input.len() > MAX_JSON_BYTES {
            return Err(host(HostErrorCode::RequestInvalid, false));
        }
        let mut process = aster_forge_process::ProcessSpec::new(
            self.executable.program.clone(),
            self.executable.timeout,
        );
        process.args = self.executable.args.clone();
        process.stdin = Some(input);
        process.stdout_limit = MAX_JSON_BYTES;
        process.stderr_limit = 64 * 1024;
        process.clear_environment = true;
        process.timeout = process.timeout.min(
            execution
                .deadline
                .saturating_duration_since(std::time::Instant::now()),
        );
        let outcome = aster_forge_process::run(process, &execution.cancellation, |_, _| {}).await;
        let started = outcome.started;
        check_process_status(&outcome)?;
        if outcome.stdin_error.is_some() {
            return Err(host(HostErrorCode::ProcessInputFailed, started));
        }
        if outcome.stdout.truncated {
            return Err(host(HostErrorCode::ResponseTooLarge, started));
        }
        if outcome.stdout.read_error.is_some() || !outcome.stdout.bytes.ends_with(b"\n") {
            return Err(host(HostErrorCode::ResponseInvalid, started));
        }
        let mut response: Response =
            serde_json::from_slice(&outcome.stdout.bytes).map_err(|error| {
                host(
                    if error.is_data() {
                        HostErrorCode::ResponseInvalid
                    } else {
                        HostErrorCode::ResponseInvalidJson
                    },
                    started,
                )
            })?;
        validate_response(&request, &response)
            .map_err(|_| host(HostErrorCode::ResponseInvalid, started))?;
        sanitize_response(&mut response, &request.context);
        if let Some(error) = response.error.take() {
            return Err(ProviderFailure::Provider(error.into()));
        }

        Ok(response)
    }
}

/// Map infrastructure outcomes before trusting protocol bytes. Cleanup failure
/// takes precedence even when the direct child succeeded or was cancelled;
/// a started process always leaves its DNS side effects uncertain on failure.
fn check_process_status(
    outcome: &aster_forge_process::ProcessOutcome,
) -> Result<(), ProviderFailure> {
    use aster_forge_process::ProcessFailure;

    if outcome.cleanup_error.is_some() {
        return Err(host(HostErrorCode::ProcessWaitFailed, outcome.started));
    }
    let status = outcome.status.as_ref().map_err(|failure| {
        let code = match failure {
            ProcessFailure::Spawn(_) => HostErrorCode::ProcessSpawnFailed,
            ProcessFailure::CancelledBeforeStart | ProcessFailure::Cancelled => {
                HostErrorCode::ProcessCancelled
            }
            ProcessFailure::TimedOut => HostErrorCode::ProcessTimeout,
            ProcessFailure::Wait(_) => HostErrorCode::ProcessWaitFailed,
        };
        host(code, outcome.started)
    })?;
    if !status.success() {
        return Err(host(HostErrorCode::ProcessExitNonzero, outcome.started));
    }
    Ok(())
}

#[async_trait]
impl DnsProvider for AdppProvider {
    async fn present(
        &self,
        context: &ProviderContext,
        records: &[DnsRecord],
        execution: &ProviderExecution,
    ) -> Result<Vec<PresentResult>, ProviderFailure> {
        let request =
            request(Action::Present, context, records, &[]).map_err(ProviderFailure::from)?;
        let response = self.invoke(request, execution).await?;
        Ok(results(response, |result| match result.status {
            RecordStatus::Present => Some(PublicationReceipt {
                record_id: result.record_id.clone()?,
                effective_ttl_seconds: None,
                ownership: result.ownership?,
            }),
            _ => None,
        })
        .into_iter()
        .map(|(publication_id, result)| PresentResult {
            publication_id,
            result,
        })
        .collect())
    }

    async fn cleanup(
        &self,
        context: &ProviderContext,
        records: &[CleanupRequest],
        execution: &ProviderExecution,
    ) -> Result<Vec<CleanupResult>, ProviderFailure> {
        let request =
            request(Action::Cleanup, context, &[], records).map_err(ProviderFailure::from)?;
        let response = self.invoke(request, execution).await?;
        Ok(results(response, |result| match result.status {
            RecordStatus::Removed => Some(CleanupStatus::Removed),
            RecordStatus::Retained => Some(CleanupStatus::Retained),
            RecordStatus::AlreadyAbsent => Some(CleanupStatus::AlreadyAbsent),
            RecordStatus::Present | RecordStatus::Error => None,
        })
        .into_iter()
        .map(|(publication_id, result)| CleanupResult {
            publication_id,
            result,
        })
        .collect())
    }
}

/// Map validated record results; `success` reads the action's own success states.
/// [`validate_response`] already proved every result has the shape its status needs.
fn results<T>(
    response: Response,
    success: fn(&RecordResult) -> Option<T>,
) -> Vec<(PublicationId, Result<T, ProviderError>)> {
    response
        .results
        .into_iter()
        .map(|result| {
            let value = match result.error {
                Some(error) => Err(error.into()),
                None => success(&result).ok_or_else(|| {
                    ProviderError::new(
                        ProviderErrorCode::InternalError,
                        "DNS provider returned an invalid record result",
                        SideEffect::Unknown,
                    )
                }),
            };
            (result.publication_id, value)
        })
        .collect()
}

fn request(
    action: Action,
    context: &ProviderContext,
    records: &[DnsRecord],
    cleanup: &[CleanupRequest],
) -> Result<Request, ProviderError> {
    let request_records = match action {
        Action::Present => records
            .iter()
            .map(|record| RequestRecord {
                publication_id: record.publication_id.clone(),
                record: Some(RecordData {
                    record_type: RecordType::Txt,
                    name: record.name.clone(),
                    value: record.value.clone(),
                    ttl_seconds: record.ttl_seconds.seconds(),
                }),
                record_id: None,
                ownership: None,
            })
            .collect(),
        Action::Cleanup => cleanup
            .iter()
            .map(|entry| RequestRecord {
                publication_id: entry.record.publication_id.clone(),
                record: Some(RecordData {
                    record_type: RecordType::Txt,
                    name: entry.record.name.clone(),
                    value: entry.record.value.clone(),
                    ttl_seconds: entry.record.ttl_seconds.seconds(),
                }),
                record_id: Some(entry.receipt.record_id.clone()),
                ownership: Some(entry.receipt.ownership),
            })
            .collect(),
    };
    let request = Request {
        protocol: PROTOCOL_ID.into(),
        version: PROTOCOL_VERSION,
        request_id: request_id()?,
        action,
        context: context.clone(),
        records: request_records,
    };
    if request.records.is_empty() || request.records.len() > MAX_PUBLICATIONS {
        return Err(ProviderError::new(
            ProviderErrorCode::InvalidRequest,
            "ADPP request has an invalid record count",
            SideEffect::None,
        ));
    }
    Ok(request)
}

fn validate_response(request: &Request, response: &Response) -> Result<(), ProviderError> {
    if response.protocol != PROTOCOL_ID
        || response.version != PROTOCOL_VERSION
        || response.request_id != request.request_id
        || response.action != request.action
        || (response.error.is_some() && !response.results.is_empty())
    {
        return Err(ProviderError::new(
            ProviderErrorCode::InternalError,
            "DNS provider response does not match its request",
            SideEffect::Unknown,
        ));
    }
    if let Some(error) = &response.error {
        if error.side_effect != SideEffect::None || !valid_error(error) {
            return Err(ProviderError::new(
                ProviderErrorCode::InternalError,
                "invalid request-level error",
                SideEffect::Unknown,
            ));
        }
        return Ok(());
    }
    let expected = request
        .records
        .iter()
        .map(|record| record.publication_id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let actual = response
        .results
        .iter()
        .map(|result| result.publication_id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    if actual.len() != response.results.len() || actual != expected {
        return Err(ProviderError::new(
            ProviderErrorCode::InternalError,
            "DNS provider response has missing or duplicate publication IDs",
            SideEffect::Unknown,
        ));
    }
    for result in &response.results {
        if result
            .error
            .as_ref()
            .is_some_and(|error| !valid_error(error))
        {
            return Err(ProviderError::new(
                ProviderErrorCode::InternalError,
                "invalid provider error fields",
                SideEffect::Unknown,
            ));
        }
        match (request.action, result.status, &result.error) {
            (Action::Present, RecordStatus::Present, None)
                if result.record_id.as_ref().is_some_and(|id| {
                    !id.is_empty()
                        && id.len() <= MAX_RECORD_ID_BYTES
                        && !id.chars().any(char::is_control)
                }) && result.ownership.is_some() => {}
            (Action::Present | Action::Cleanup, RecordStatus::Error, Some(_))
            | (
                Action::Cleanup,
                RecordStatus::Removed | RecordStatus::Retained | RecordStatus::AlreadyAbsent,
                None,
            ) if result.record_id.is_none() && result.ownership.is_none() => {}
            _ => {
                return Err(ProviderError::new(
                    ProviderErrorCode::InternalError,
                    "DNS provider returned an invalid record result",
                    SideEffect::Unknown,
                ));
            }
        }
    }
    Ok(())
}

fn request_id() -> Result<String, ProviderError> {
    let mut bytes = [0_u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| {
        ProviderError::new(
            ProviderErrorCode::InternalError,
            "cannot create ADPP request ID",
            SideEffect::None,
        )
    })?;
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        bytes,
    ))
}

fn host(code: HostErrorCode, started: bool) -> ProviderFailure {
    ProviderFailure::Host {
        code,
        side_effect: if started {
            SideEffect::Unknown
        } else {
            SideEffect::None
        },
    }
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
fn validate_request(request: &Request) -> Result<(), ProviderFailure> {
    let invalid = || host(HostErrorCode::RequestInvalid, false);
    if request.protocol != PROTOCOL_ID
        || request.version != PROTOCOL_VERSION
        || !valid_id(&request.request_id)
        || !valid_id(&request.context.provider_instance_id)
        || request.context.provider_profile_version != 1
        || request.records.is_empty()
        || request.records.len() > MAX_PUBLICATIONS
    {
        return Err(invalid());
    }
    let mut ids = std::collections::BTreeSet::new();
    for record in &request.records {
        if !ids.insert(&record.publication_id) {
            return Err(invalid());
        }
        let data = record.record.as_ref().ok_or_else(invalid)?;
        // TXT value, TTL and owner bounds: RFC 0001, "Invocation and framing".
        if data.value.is_empty()
            || data.value.len() > 255
            || data
                .ttl_seconds
                .is_some_and(|ttl| ttl == 0 || ttl > 2_147_483_647)
        {
            return Err(invalid());
        }
        if !data.name.ends_with('.') || aster_acme_dns::routing::absolute_name(&data.name).is_err()
        {
            return Err(invalid());
        }
        match request.action {
            Action::Present if record.record_id.is_none() && record.ownership.is_none() => {}
            Action::Cleanup
                if record.record_id.as_ref().is_some_and(|id| {
                    !id.is_empty()
                        && id.len() <= MAX_RECORD_ID_BYTES
                        && !id.chars().any(char::is_control)
                }) && record.ownership.is_some() => {}
            _ => return Err(invalid()),
        }
    }
    Ok(())
}
fn valid_error(error: &wire::WireError) -> bool {
    error.message.len() <= 2048
        && error.retry_after_seconds.is_none_or(|delay| {
            error.code == ProviderErrorCode::RateLimited && (1..=86400).contains(&delay)
        })
        && error.provider_code.as_ref().is_none_or(|code| {
            !code.is_empty()
                && code.len() <= 128
                && code.bytes().all(|byte| byte.is_ascii_graphic())
        })
}
fn sanitize_response(response: &mut Response, context: &ProviderContext) {
    fn leaves(value: &serde_json::Value, values: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for value in map.values() {
                    leaves(value, values);
                }
            }
            serde_json::Value::Array(array) => {
                for value in array {
                    leaves(value, values);
                }
            }
            serde_json::Value::String(value) if !value.is_empty() => values.push(value.clone()),
            serde_json::Value::Number(_) | serde_json::Value::Bool(_) => {
                values.push(value.to_string());
            }
            _ => {}
        }
    }
    let mut secrets = Vec::new();
    for value in context.provider_custom.values() {
        leaves(value, &mut secrets);
    }
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    for error in response.error.iter_mut().chain(
        response
            .results
            .iter_mut()
            .filter_map(|item| item.error.as_mut()),
    ) {
        for secret in &secrets {
            error.message = error.message.replace(secret, "<redacted>");
        }
        // Provider-specific codes are diagnostic text, never used for decisions.
        if error
            .provider_code
            .as_ref()
            .is_some_and(|code| secrets.iter().any(|secret| code.contains(secret)))
        {
            error.provider_code = None;
        }
    }
}

#[cfg(test)]
mod tests;
