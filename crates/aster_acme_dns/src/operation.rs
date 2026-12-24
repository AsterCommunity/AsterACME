//! Provider-owned state machines; the runner executes effects without vendor branches.
use crate::{
    CleanupRequest, CleanupResult, CleanupStatus, DnsProvider, DnsRecord, PresentResult,
    ProviderContext, ProviderError, ProviderErrorCode, ProviderExecution, ProviderFailure,
    PublicationReceipt, SideEffect,
    backend::{BackendImplementation, configuration_error},
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Instant};

pub mod dispatch;

/// Host-side publication batch bound, independent of external wire versions.
pub const MAX_PUBLICATIONS: usize = 100;

/// HTTP verbs supported by DNS provider effects, independent of vendor features.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// `GET` token.
    Get,
    /// `POST` token.
    Post,
    /// `PUT` token.
    Put,
    /// `DELETE` token.
    Delete,
}

impl HttpMethod {
    /// Exact HTTP token used by transports and request signers.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

/// Whether a request can change remote DNS state. Some DNS APIs read over POST, so the
/// verb does not answer this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// Observes remote state only.
    Read,
    /// May change remote DNS state.
    Mutation,
}

impl RequestKind {
    /// What a failed exchange of this kind proves about remote DNS state.
    #[must_use]
    pub const fn side_effect_if_failed(self) -> SideEffect {
        match self {
            Self::Read => SideEffect::None,
            Self::Mutation => SideEffect::Unknown,
        }
    }
}

/// Fully prepared request. Headers/body may contain credentials; deliberately no Debug.
pub struct HttpRequest {
    /// Optional provider-owned API operation name; the host validates it before display.
    pub operation: Option<String>,
    /// Request verb as understood by the provider API.
    pub method: HttpMethod,
    /// Fully qualified request URL, potentially containing credential query parameters.
    pub url: String,
    /// Request headers; may carry auth credentials and are never logged by the host.
    pub headers: Vec<(String, String)>,
    /// Raw request body; may carry credentials and is never logged by the host.
    pub body: Vec<u8>,
    /// Whether the request can change remote DNS state.
    pub kind: RequestKind,
}

/// Bounded raw response, interpreted exclusively by the provider.
pub struct HttpResponse {
    /// HTTP status code as returned by the provider API.
    pub status: u16,
    /// Raw response headers; interpreted exclusively by the provider.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Raw response body; interpreted exclusively by the provider.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Transport evidence, without a URL, credential or raw provider response.
#[derive(Debug, Clone, Copy)]
pub struct HttpFailure {
    /// Transport failure classification from the shared provider error taxonomy.
    pub code: ProviderErrorCode,
    /// Whether a mutation request may or may not have reached the provider API.
    pub side_effect: SideEffect,
}

/// Versioned, provider-owned, non-sensitive durable observations and mutation intentions.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryState {
    /// Provider-owned schema version; must be nonzero so empty checkpoints stay invalid.
    pub version: u32,
    /// Opaque provider JSON payload, bounded by the host and never interpreted by it.
    /// The host rejects a payload that serializes to more than 32 KiB.
    pub data: serde_json::Value,
}

impl std::fmt::Debug for RecoveryState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryState")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Desired outcome, independent of the provider's record or `RRset` mutation API.
#[derive(Clone)]
pub enum ProviderAction {
    /// Publish the DNS validation records described by the request.
    Present(DnsRecord),
    /// Remove the records published under the referenced publication identity.
    Cleanup(CleanupRequest),
}

/// Events include failures so the provider can reconcile rather than blindly replay.
pub enum ProviderEvent {
    /// Begin a fresh operation or resume from the last durable checkpoint.
    Start,
    /// Outcome of an `Http` effect; failures carry side-effect evidence for reconciliation.
    Http(Result<HttpResponse, HttpFailure>),
    /// The host durably committed the requested `Checkpoint` state.
    CheckpointSaved,
    /// Contents of a `ReadSecret` credential file; never logged by the host.
    Secret(String),
    /// The instant requested by `WaitUntil` has been reached.
    Timer,
}

/// Terminal state of one provider operation.
pub enum ProviderOutcome {
    /// The publication finished; carries the provider-owned receipt.
    Presented(PublicationReceipt),
    /// The cleanup finished; carries the resulting record status.
    Cleaned(CleanupStatus),
}

/// Single effect the host must execute before the operation can advance again.
pub enum ProviderEffect {
    /// Perform one provider API request under the execution bounds.
    Http(HttpRequest),
    /// Persist a recovery checkpoint; the host confirms with `CheckpointSaved`.
    Checkpoint(RecoveryState),
    /// Read one private credential file through the host policy.
    ReadSecret(std::path::PathBuf),
    /// Suspend until the given instant or cancellation, whichever comes first.
    WaitUntil(Instant),
    /// Terminal outcome; the host stops driving the operation.
    Complete(ProviderOutcome),
}

/// Failure of one provider state-machine step.
#[derive(Debug)]
pub enum OperationError {
    /// A failure the DNS service's answer proves, carrying that answer's side-effect
    /// evidence; the host runner keeps it unchanged.
    Provider(ProviderError),
    /// A failure the provider produced locally, without the DNS service. The host runner
    /// reports side effect `unknown` once the publication may already have written DNS,
    /// `none` otherwise.
    Local(LocalFailure),
    /// The implementation broke its own invariant (an impossible event or saved state).
    /// The host runner reports it as [`ProviderErrorCode::InternalError`] whose side effect
    /// says whether this publication may already have written DNS.
    Invariant(&'static str),
}

/// A failure a provider produces without the DNS service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalFailure {
    /// Configuration found unusable while running; reported as `invalid_request`.
    Configuration(&'static str),
    /// The host's runtime cannot provide what a request needs, such as its random source;
    /// reported as `internal_error`.
    Runtime(&'static str),
}

impl LocalFailure {
    fn error(self, risk: SideEffect) -> ProviderError {
        let (code, message) = match self {
            Self::Configuration(message) => (ProviderErrorCode::InvalidRequest, message),
            Self::Runtime(message) => (ProviderErrorCode::InternalError, message),
        };
        ProviderError::new(code, message, risk)
    }
}

impl From<ProviderError> for OperationError {
    fn from(error: ProviderError) -> Self {
        Self::Provider(error)
    }
}

/// Invocation-local state machine, reconstructed from durable observations on restart.
///
/// Implementations own the provider API protocol; the host drives effects and owns
/// persistence, cancellation, and timeout boundaries.
///
/// # Host-enforced bounds
///
/// - An `Http` mutation effect is dispatched only after a checkpoint has been durably
///   acknowledged — `Checkpoint` followed by `CheckpointSaved`. A mutation attempted
///   earlier is refused as an invariant and reported with
///   [`ProviderErrorCode::InternalError`], which reads as a host invariant violation
///   rather than a provider failure; sequence checkpoints before mutations.
/// - An operation is interrupted after 1024 effects without reaching `Complete`, and
///   an expired invocation drains at most 8 in-flight effects; long provider
///   protocols must reach `Complete` within those bounds or page their work across
///   checkpoints.
/// - A `Checkpoint` effect's `data` must serialize to at most 32 KiB with a non-zero
///   `version`; anything larger or unversioned is rejected as an invariant before it
///   is persisted.
pub trait ProviderOperation: Send {
    /// # Errors
    /// Rejects invalid events and reports provider failures with side-effect evidence.
    fn advance(&mut self, event: ProviderEvent) -> Result<ProviderEffect, OperationError>;
}

/// Creates provider operations for one native backend implementation.
pub trait OperationFactory: Send + Sync {
    /// # Errors
    /// Rejects unsupported recovery versions or conflicting publication identities.
    ///
    /// A saved checkpoint means an earlier invocation may already have written DNS:
    /// the returned operation must reconcile from that state instead of blindly
    /// replaying mutations. The host starts such an operation with
    /// `SideEffect::Unknown` risk and expects effects that acknowledge the saved
    /// state before mutating again.
    fn start(
        &self,
        action: ProviderAction,
        saved: Option<RecoveryState>,
    ) -> Result<Box<dyn ProviderOperation>, OperationError>;
}

/// Transport boundary between the host and provider APIs; requests may carry credentials.
///
/// Implementations should enforce the same request bounds as the shipped executor:
/// body at most 1 MiB, URL at most 8192 bytes, total header bytes at most 64 KiB,
/// and a canonical `https:` URL without credentials or fragment. These are format
/// and resource limits, not destination authorization — a compliant request can
/// still carry credentials to any HTTPS host — so destination trust comes from the
/// configured backend, not from these bounds.
#[async_trait]
pub trait HttpExecutor: Send + Sync {
    /// Perform one provider API request within the execution deadline.
    ///
    /// Failures report side-effect evidence instead of raw responses so credential
    /// material never crosses back into provider-owned code.
    ///
    /// # Errors
    /// Returns transport failures classified from the shared provider error taxonomy.
    async fn execute(
        &self,
        request: HttpRequest,
        execution: &ProviderExecution,
    ) -> Result<HttpResponse, HttpFailure>;
}

/// Host-owned private credential-file policy, independent of the HTTP transport.
#[async_trait]
pub trait CredentialReader: Send + Sync {
    /// Read an explicitly selected private credential file, bounded and without logging it.
    async fn read(
        &self,
        path: &std::path::Path,
        execution: &ProviderExecution,
    ) -> Result<String, ProviderError>;
}

/// Session holds the host's mutation lease through all effects and persistence workers.
#[async_trait]
pub trait PublicationSession: Send + Sync {
    /// Last durably committed checkpoint, or `None` before the first save.
    fn state(&self) -> Option<RecoveryState>;
    /// Save a recovery checkpoint and return only after the update is durably committed.
    ///
    /// `Ok(())` is the confirmation boundary after which the runner may execute the next
    /// provider effect. Enqueuing a background write or updating memory is insufficient.
    /// Implementations should use the strongest persistence guarantee available on the
    /// host platform; this contract does not promise power-loss durability beyond the
    /// guarantees provided by that platform and its filesystem.
    async fn save(&mut self, state: RecoveryState) -> Result<(), ProviderError>;
}

/// Opens durable mutation leases bound to backend, binding, and record identity.
#[async_trait]
pub trait PublicationStore: Send + Sync {
    /// Persist and validate backend/scope/record identity before returning the lease.
    async fn open(
        &self,
        backend: &str,
        binding: &str,
        record: &DnsRecord,
        execution: &ProviderExecution,
    ) -> Result<Box<dyn PublicationSession>, ProviderError>;
}

/// Host-provided services and bounds for one registered provider.
#[derive(Clone)]
pub struct ProviderHost {
    /// Wall-clock cap applied on top of every caller-supplied execution deadline.
    pub timeout: std::time::Duration,
    /// HTTP transport used for all provider API requests.
    pub http: Arc<dyn HttpExecutor>,
    /// Private credential-file access; `None` rejects `ReadSecret` effects.
    pub credentials: Option<Arc<dyn CredentialReader>>,
    /// Durable publication lease store backing mutation checkpoints.
    pub publications: Arc<dyn PublicationStore>,
}

pub(crate) struct RegisteredProvider {
    backend: String,
    binding: String,
    implementation: BackendImplementation,
    host: ProviderHost,
}

impl RegisteredProvider {
    pub(crate) fn new(
        backend: String,
        binding: String,
        implementation: BackendImplementation,
        host: ProviderHost,
    ) -> Self {
        Self {
            backend,
            binding,
            implementation,
            host,
        }
    }

    async fn native<T>(
        &self,
        factory: &dyn OperationFactory,
        action: ProviderAction,
        execution: &ProviderExecution,
        outcome: fn(ProviderOutcome) -> Option<T>,
    ) -> Result<T, ProviderError> {
        // Runs before the session opens: nothing can have been written by this invocation.
        check(execution, SideEffect::None)?;
        let record = match &action {
            ProviderAction::Present(record) => record,
            ProviderAction::Cleanup(request) => &request.record,
        };
        let mut session = self
            .host
            .publications
            .open(&self.backend, &self.binding, record, execution)
            .await?;
        let saved = session.state();
        // A saved checkpoint means an earlier invocation may already have written DNS.
        let mut dispatch = dispatch::State::Unarmed(if saved.is_some() {
            SideEffect::Unknown
        } else {
            SideEffect::None
        });
        let mut operation = factory
            .start(action, saved)
            .map_err(|error| step_error(error, dispatch.risk()))?;
        let mut event = ProviderEvent::Start;
        let mut draining = 0;
        let mut request_context = None;
        // Bounds even a buggy provider that emits effects without making progress.
        for _ in 0..1024 {
            // Preserve an already observed response and its durable result on
            // cancellation, but never start more I/O. Bound even a buggy drain.
            if execution.expired() {
                draining += 1;
                if draining > 8 {
                    return Err(interrupted(dispatch.risk()));
                }
            }
            let effect = advance_with_context(operation.as_mut(), event, &mut request_context)
                .map_err(|error| step_error(error, dispatch.risk()))?;
            match effect {
                ProviderEffect::Http(request) => {
                    request_context = Some(request_diagnostic(&request));
                    event = self.exchange(request, execution, &mut dispatch).await?;
                }
                ProviderEffect::Checkpoint(state) => {
                    if state.version == 0
                        || serde_json::to_vec(&state.data).map_or(true, |bytes| bytes.len() > 32768)
                    {
                        return Err(invariant(
                            "invalid DNS recovery checkpoint",
                            dispatch.risk(),
                        ));
                    }
                    session
                        .save(state)
                        .await
                        .map_err(|error| with_mutation(error, dispatch.risk()))?;
                    (dispatch, _) = dispatch::next(dispatch, dispatch::Event::Saved);
                    event = ProviderEvent::CheckpointSaved;
                }
                ProviderEffect::ReadSecret(path) => {
                    check(execution, dispatch.risk())?;
                    let reader = self
                        .host
                        .credentials
                        .as_ref()
                        .ok_or_else(|| missing_credentials(dispatch.risk()))?;
                    event = ProviderEvent::Secret(
                        reader
                            .read(&path, execution)
                            .await
                            .map_err(|error| with_mutation(error, dispatch.risk()))?,
                    );
                }
                ProviderEffect::WaitUntil(until) => {
                    check(execution, dispatch.risk())?;
                    execution
                        .sleep_until(until)
                        .await
                        .map_err(|_| interrupted(dispatch.risk()))?;
                    event = ProviderEvent::Timer;
                }
                ProviderEffect::Complete(completed) => {
                    return outcome(completed).ok_or_else(|| {
                        invariant(
                            "DNS provider returned the wrong operation outcome",
                            dispatch.risk(),
                        )
                    });
                }
            }
        }
        Err(interrupted(dispatch.risk()))
    }

    /// Send one request within the execution bounds; an expired invocation sends nothing.
    async fn exchange(
        &self,
        request: HttpRequest,
        execution: &ProviderExecution,
        state: &mut dispatch::State,
    ) -> Result<ProviderEvent, ProviderError> {
        let kind = request.kind;
        let observed = if execution.expired() {
            dispatch::Event::Expired(kind)
        } else {
            dispatch::Event::Send(kind)
        };
        let (advanced, effect) = dispatch::next(*state, observed);
        *state = advanced;
        let timeout = |side_effect| HttpFailure {
            code: ProviderErrorCode::ProviderTimeout,
            side_effect,
        };
        let response = match effect {
            dispatch::Effect::Dispatch => execution
                .run(self.host.http.execute(request, execution))
                .await
                .unwrap_or(Err(timeout(kind.side_effect_if_failed()))),
            dispatch::Effect::Interrupted => Err(timeout(SideEffect::None)),
            dispatch::Effect::Refuse | dispatch::Effect::Acknowledge => {
                return Err(invariant(
                    "DNS mutation requires a durably acknowledged checkpoint",
                    state.risk(),
                ));
            }
        };
        Ok(ProviderEvent::Http(response))
    }

    async fn bind_external(
        &self,
        records: impl Iterator<Item = &DnsRecord>,
        execution: &ProviderExecution,
    ) -> Result<(), ProviderFailure> {
        for record in records {
            check(execution, SideEffect::None)?;
            // ADPP executables own their DNS-level concurrency; this session binds
            // durable identity only and is released before invoking the process.
            self.host
                .publications
                .open(&self.backend, &self.binding, record, execution)
                .await?;
        }
        Ok(())
    }
}

fn advance_with_context(
    operation: &mut dyn ProviderOperation,
    event: ProviderEvent,
    request_context: &mut Option<String>,
) -> Result<ProviderEffect, OperationError> {
    let response_status = match &event {
        ProviderEvent::Http(Ok(response)) => Some(response.status),
        _ => None,
    };
    match operation.advance(event) {
        Ok(effect) => {
            if !matches!(effect, ProviderEffect::Checkpoint(_)) {
                *request_context = None;
            }
            Ok(effect)
        }
        Err(OperationError::Provider(mut error)) => {
            // The runner only fills context the provider left empty; it never rewrites.
            if let Some(context) = request_context.take() {
                error.api_operation.get_or_insert(context);
                if let Some(status) = response_status {
                    error.http_status.get_or_insert(status);
                }
            }
            Err(OperationError::Provider(error))
        }
        Err(invariant) => Err(invariant),
    }
}

fn step_error(error: OperationError, risk: SideEffect) -> ProviderError {
    match error {
        OperationError::Provider(error) => error,
        OperationError::Local(failure) => failure.error(risk),
        OperationError::Invariant(message) => invariant(message, risk),
    }
}

/// An implementation broke its own invariant (an impossible event or an inconsistent
/// state after a write); `side_effect` says whether a write may already have happened.
fn invariant(message: &'static str, side_effect: SideEffect) -> ProviderError {
    ProviderError::new(ProviderErrorCode::InternalError, message, side_effect)
}

/// Name the publication's DNS owner on a failure that does not name one yet.
fn with_owner(error: &mut ProviderError, owner: &str) {
    error.owner.get_or_insert_with(|| owner.to_owned());
}

/// Name the owner on an external provider's failure for `publication`, keeping an owner
/// the provider set itself; the batch was validated, so the record is among `records`.
fn locate<'r, T>(
    result: &mut Result<T, ProviderError>,
    publication: &crate::PublicationId,
    mut records: impl Iterator<Item = &'r DnsRecord>,
) {
    let owner = records.find(|record| record.publication_id == *publication);
    if let (Err(error), Some(record)) = (result.as_mut(), owner) {
        with_owner(error, &record.name);
    }
}

/// A host failure after DNS may have been written cannot claim that nothing changed.
fn with_mutation(mut error: ProviderError, risk: SideEffect) -> ProviderError {
    if risk == SideEffect::Unknown {
        error.side_effect = SideEffect::Unknown;
    }
    error
}

fn request_diagnostic(request: &HttpRequest) -> String {
    if let Some(action) = request
        .operation
        .as_ref()
        .filter(|action| safe_action(action))
    {
        return action.clone();
    }
    let path = request
        .url
        .split_once("://")
        .and_then(|(_, remainder)| remainder.find('/').map(|index| &remainder[index..]))
        .and_then(|path| path.split(['?', '#']).next())
        .filter(|path| {
            path.len() <= 128
                && path
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/-_.{}".contains(&byte))
        });
    // Without a renderable path the method alone still passes the Display filter.
    path.map_or_else(
        || request.method.as_str().to_owned(),
        |path| format!("{} {path}", request.method.as_str()),
    )
}

fn safe_action(action: &str) -> bool {
    (1..=64).contains(&action.len())
        && action
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[async_trait]
impl DnsProvider for RegisteredProvider {
    async fn present(
        &self,
        context: &ProviderContext,
        records: &[DnsRecord],
        execution: &ProviderExecution,
    ) -> Result<Vec<PresentResult>, ProviderFailure> {
        validate_batch(records.iter())?;
        let bounded = ProviderExecution {
            cancellation: execution.cancellation.clone(),
            deadline: execution.deadline.min(Instant::now() + self.host.timeout),
        };
        let execution = &bounded;
        match &self.implementation {
            BackendImplementation::External(provider) => {
                self.bind_external(records.iter(), execution).await?;
                let mut results = provider.present(context, records, execution).await?;
                for item in &mut results {
                    locate(&mut item.result, &item.publication_id, records.iter());
                }
                Ok(results)
            }
            BackendImplementation::Native(factory) => {
                let mut results = Vec::new();
                for record in records {
                    let result = self
                        .native(
                            factory.as_ref(),
                            ProviderAction::Present(record.clone()),
                            execution,
                            |outcome| match outcome {
                                ProviderOutcome::Presented(receipt) => Some(receipt),
                                ProviderOutcome::Cleaned(_) => None,
                            },
                        )
                        .await
                        .map_err(|mut error| {
                            with_owner(&mut error, &record.name);
                            error
                        });
                    results.push(PresentResult {
                        publication_id: record.publication_id.clone(),
                        result,
                    });
                }
                Ok(results)
            }
        }
    }

    async fn cleanup(
        &self,
        context: &ProviderContext,
        records: &[CleanupRequest],
        execution: &ProviderExecution,
    ) -> Result<Vec<CleanupResult>, ProviderFailure> {
        validate_batch(records.iter().map(|request| &request.record))?;
        let bounded = ProviderExecution {
            cancellation: execution.cancellation.clone(),
            deadline: execution.deadline.min(Instant::now() + self.host.timeout),
        };
        let execution = &bounded;
        match &self.implementation {
            BackendImplementation::External(provider) => {
                self.bind_external(records.iter().map(|request| &request.record), execution)
                    .await?;
                let mut results = provider.cleanup(context, records, execution).await?;
                for item in &mut results {
                    let planned = records.iter().map(|request| &request.record);
                    locate(&mut item.result, &item.publication_id, planned);
                }
                Ok(results)
            }
            BackendImplementation::Native(factory) => {
                let mut results = Vec::new();
                for request in records {
                    let result = self
                        .native(
                            factory.as_ref(),
                            ProviderAction::Cleanup(request.clone()),
                            execution,
                            |outcome| match outcome {
                                ProviderOutcome::Cleaned(status) => Some(status),
                                ProviderOutcome::Presented(_) => None,
                            },
                        )
                        .await
                        .map_err(|mut error| {
                            with_owner(&mut error, &request.record.name);
                            error
                        });
                    results.push(CleanupResult {
                        publication_id: request.record.publication_id.clone(),
                        result,
                    });
                }
                Ok(results)
            }
        }
    }
}

fn validate_batch<'a>(
    records: impl ExactSizeIterator<Item = &'a DnsRecord>,
) -> Result<(), ProviderError> {
    if records.len() == 0 || records.len() > MAX_PUBLICATIONS {
        return Err(configuration_error(
            "DNS batch must contain 1..=100 publications",
        ));
    }
    let mut ids = std::collections::BTreeSet::new();
    for record in records {
        if !ids.insert(&record.publication_id) {
            return Err(configuration_error("duplicate DNS publication identity"));
        }
    }
    Ok(())
}

fn missing_credentials(risk: SideEffect) -> ProviderError {
    ProviderError::new(
        ProviderErrorCode::CredentialsUnavailable,
        "host does not provide private credential-file access",
        risk,
    )
}

fn interrupted(risk: SideEffect) -> ProviderError {
    ProviderError::new(
        ProviderErrorCode::ProviderTimeout,
        "DNS provider execution interrupted",
        risk,
    )
}

fn check(execution: &ProviderExecution, risk: SideEffect) -> Result<(), ProviderError> {
    if execution.expired() {
        Err(interrupted(risk))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
