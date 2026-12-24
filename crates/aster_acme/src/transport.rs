//! [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) HTTPS discovery, bounded responses, nonce consumption and signed POSTs.

use std::{
    collections::VecDeque,
    time::{Duration, SystemTime},
};

use reqwest::{
    Method, StatusCode,
    header::{HeaderMap, LOCATION, RETRY_AFTER},
};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::crypto::{CryptoError, JwsSigner, sign_request};

use aster_acme_protocol::{
    directory::Directory,
    jws::RequestIdentity,
    problem::{Problem, ProblemKind},
    url::AcmeUrl,
};

#[cfg(feature = "precheck-http")]
mod http_precheck;

const MAX_BODY_BYTES: usize = 1024 * 1024;
const NONCE_POOL_CAPACITY: usize = 64;

/// What one HTTP response to a mutation proves, shared by live responses and
/// saved evidence such as `RequestFailure`. One table keeps every operation's
/// "rejected / retry later / unknown" decision identical.
///
/// Only an ACME problem document proves that the CA itself refused the request:
/// a bare 4xx may come from a proxy or load balancer. [RFC 9110 §15.5.9](https://datatracker.ietf.org/doc/html/rfc9110#section-15.5.9) 408 and
/// [RFC 6585 §4](https://datatracker.ietf.org/doc/html/rfc6585#section-4) 429 ask for a later attempt, so they are deferred, never final.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseClass {
    /// Any 2xx; the endpoint still checks its exact expected status.
    Accepted,
    /// The CA explicitly refused this request; a later explicit attempt may start over.
    Rejected,
    /// The CA asked for a later attempt (408/429).
    Deferred,
    /// The response does not establish whether the CA applied the request.
    Unknown,
}

impl ResponseClass {
    /// The single classification table; see the type documentation.
    pub(crate) fn of(status: u16, problem: Option<&Problem>) -> Self {
        match (status, problem) {
            (200..=299, _) => Self::Accepted,
            (408 | 429, _) => Self::Deferred,
            (400..=499, Some(_)) => Self::Rejected,
            _ => Self::Unknown,
        }
    }
}

/// The local side of a submission that never reached the CA.
#[derive(Debug)]
pub(crate) enum NotSent<E> {
    /// Nonce, signing or HTTP preparation failed before `persist_intent` ran.
    Preparation(TransportError),
    /// `persist_intent` returned this error; its write may or may not have landed.
    Intent(E),
}

/// Classified result of one mutating POST. Every endpoint matches only this.
#[derive(Debug)]
#[must_use]
pub(crate) enum SubmissionOutcome<E> {
    /// No request left this process.
    NotSent(NotSent<E>),
    /// A 2xx response.
    Accepted(AcmeResponse),
    /// [`ResponseClass::Rejected`]; carries the problem, or the badNonce
    /// rejection whose replacement request could not be prepared.
    Rejected(TransportError),
    /// [`ResponseClass::Deferred`].
    Deferred(TransportError),
    /// [`ResponseClass::Unknown`], or a transport failure after sending.
    Unknown(TransportError),
}

impl<E> SubmissionOutcome<E> {
    fn response(error: TransportError) -> Self {
        let Some(response) = error.response_evidence() else {
            return Self::Unknown(error);
        };
        match ResponseClass::of(response.status, response.problem) {
            // `response_error` is only built for non-success responses.
            ResponseClass::Accepted | ResponseClass::Unknown => Self::Unknown(error),
            ResponseClass::Rejected => Self::Rejected(error),
            ResponseClass::Deferred => Self::Deferred(error),
        }
    }
}

/// Retry information returned to callers, never an instruction for unbounded retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryAfter {
    /// Delay in seconds from the response.
    Delay(Duration),
    /// Absolute HTTP-date.
    At(SystemTime),
}

impl RetryAfter {
    // An unrepresentable wait is still a lower bound, never permission to retry now.
    pub(crate) fn deadline(&self, now: time::OffsetDateTime) -> time::OffsetDateTime {
        match self {
            Self::Delay(delay) => {
                now.saturating_add(time::Duration::try_from(*delay).unwrap_or(time::Duration::MAX))
            }
            Self::At(at) => (*at).into(),
        }
    }
}

/// Network failure below HTTP, classified where the HTTP client reported it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{kind}: {detail}")]
pub struct NetworkFailure {
    /// What kind of failure the HTTP client reported.
    pub kind: NetworkFailureKind,
    /// Sanitized client description without the request URL.
    pub detail: String,
}

/// Category of a [`NetworkFailure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkFailureKind {
    /// The connect or total request deadline elapsed; a mutation may have arrived.
    Timeout,
    /// No connection (DNS, TCP or TLS) was established.
    Connect,
    /// Any other failure while sending or reading the request.
    Other,
}

impl std::fmt::Display for NetworkFailureKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Timeout => "timed out",
            Self::Connect => "connection failed",
            Self::Other => "request failed",
        })
    }
}

impl TransportError {
    /// Classify an HTTP client failure at the transport boundary. The detail
    /// keeps the whole cause chain (DNS, TLS, socket) without the request URL.
    pub(crate) fn network(error: reqwest::Error) -> Self {
        use std::error::Error as _;
        let kind = if error.is_timeout() {
            NetworkFailureKind::Timeout
        } else if error.is_connect() {
            NetworkFailureKind::Connect
        } else {
            NetworkFailureKind::Other
        };
        let error = error.without_url();
        let mut detail = error.to_string();
        let mut source = error.source();
        while let Some(cause) = source {
            detail.push_str(": ");
            detail.push_str(&cause.to_string());
            source = cause.source();
        }
        Self::Network(NetworkFailure { kind, detail })
    }
}

/// Transport or protocol failure. Raw bodies and signed requests are not included.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Resource URL is not safe for ACME transport.
    #[error("invalid ACME URL: require HTTPS without credentials or fragments")]
    InvalidUrl(#[from] aster_acme_protocol::url::InvalidAcmeUrl),
    /// Plaintext loopback requests need explicit test configuration.
    #[error("loopback HTTP requires explicit test-only opt-in")]
    InsecureTransport,
    /// Invalid request policy.
    #[error("timeout must be nonzero and badNonce retries must not exceed 5")]
    InvalidOptions,
    /// Invalid custom HTTP User-Agent.
    #[error("invalid User-Agent; use 1 to 512 printable characters")]
    InvalidUserAgent,
    /// The HTTP client refused its configuration; no request was sent.
    #[error("the ACME HTTP client could not be configured; no request was sent")]
    ClientConfiguration,
    /// Underlying network failure; mutations may already have happened remotely.
    #[error("ACME network request failed: {0}")]
    Network(NetworkFailure),
    /// Bounded response exceeded its allowed size.
    #[error("ACME response exceeds the 1 MiB limit")]
    BodyTooLarge,
    /// Response was not the expected JSON shape.
    #[error("invalid ACME JSON response: {0}")]
    Json(#[from] serde_json::Error),
    /// No valid replay nonce was available.
    #[error("ACME response did not provide a valid Replay-Nonce")]
    MissingNonce,
    /// A badNonce response rejected the previous POST, but preparing its retry
    /// failed before another POST was sent. Retains both pieces of evidence.
    #[error(
        "the CA rejected the request with badNonce; a replacement request could not be prepared"
    )]
    RetryPreparation {
        /// The definitive rejection of the preceding request.
        rejection: Box<TransportError>,
        /// The failure acquiring a replacement nonce, signing, or preparing HTTP.
        #[source]
        source: Box<TransportError>,
    },
    /// Account resource location is required for durable identity.
    #[error("ACME account response is missing a valid Location URL")]
    MissingLocation,
    /// An ACME error response, preserving problem and rate-limit metadata.
    #[error("ACME HTTP {status}: {problem:?}; retry-after: {retry_after:?}")]
    Problem {
        /// HTTP status independent of any problem JSON status field.
        status: u16,
        /// Structured problem including unknown extensions.
        // Keep nested account/issuance errors small without discarding problem details.
        problem: Box<Problem>,
        /// Parsed retry information.
        retry_after: Option<RetryAfter>,
    },
    /// Non-problem HTTP response or unexpected success status.
    #[error("unexpected ACME HTTP status {status}; retry-after: {retry_after:?}")]
    HttpStatus {
        /// HTTP status.
        status: u16,
        /// Parsed retry information.
        retry_after: Option<RetryAfter>,
    },
    /// Cryptographic request construction failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Evidence from the last POST that reached the CA, independent of local retry errors.
pub(crate) struct ResponseEvidence<'a> {
    pub(crate) status: u16,
    pub(crate) problem: Option<&'a Problem>,
    pub(crate) retry_after: Option<&'a RetryAfter>,
}

impl TransportError {
    pub(crate) fn response_evidence(&self) -> Option<ResponseEvidence<'_>> {
        match self {
            Self::Problem {
                status,
                problem,
                retry_after,
            } => Some(ResponseEvidence {
                status: *status,
                problem: Some(problem),
                retry_after: retry_after.as_ref(),
            }),
            Self::HttpStatus {
                status,
                retry_after,
            } => Some(ResponseEvidence {
                status: *status,
                problem: None,
                retry_after: retry_after.as_ref(),
            }),
            // No replacement POST was sent. The source is diagnostic only.
            Self::RetryPreparation { rejection, .. } => rejection.response_evidence(),
            _ => None,
        }
    }

    /// The response's scheduling hint, if this error came from an HTTP response.
    pub(crate) fn retry_after(&self) -> Option<&RetryAfter> {
        self.response_evidence()
            .and_then(|response| response.retry_after)
    }

    /// Match the CA problem, including the rejection retained by `RetryPreparation`.
    #[must_use]
    pub fn is_problem(&self, kind: &ProblemKind) -> bool {
        self.response_evidence()
            .and_then(|response| response.problem)
            .is_some_and(|problem| &problem.kind == kind)
    }
}

/// Explicit request budget and local-testing policy.
#[derive(Debug, Clone)]
pub struct TransportOptions {
    /// Entire request timeout, including response body reading.
    pub request_timeout: Duration,
    /// Retries only for protocol badNonce responses, with fresh signatures.
    pub bad_nonce_retries: u8,
    /// Permit numeric loopback HTTP (plain-HTTP mock CA testing only).
    /// [`AcmeUrl`] already rejects plaintext URLs for every other host, so this
    /// flag never widens plaintext beyond loopback IP literals.
    pub allow_loopback_http: bool,
    /// Optional [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) product token/comment string. Defaults to this crate's name/version.
    pub user_agent: Option<String>,
}

impl TransportOptions {
    /// Validate explicit transport settings before storing intent or performing I/O.
    ///
    /// # Errors
    /// Rejects zero deadlines, excessive nonce retries and invalid User-Agent headers.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.request_timeout.is_zero() || self.bad_nonce_retries > 5 {
            return Err(TransportError::InvalidOptions);
        }
        if let Some(user_agent) = &self.user_agent {
            crate::http_client::validate_user_agent(user_agent)?;
        }
        Ok(())
    }
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(30),
            bad_nonce_retries: 2,
            allow_loopback_http: false,
            user_agent: None,
        }
    }
}

/// Reusable verified-TLS connection pool, injectable by CLI commands or embedded
/// applications. Cloning this handle shares the lazily constructed Forge/reqwest
/// pool; it does not construct another HTTP client. Account identity, nonce state
/// and request policy remain per ACME client.
///
/// Production pools use the platform trust roots exclusively. The only way to add
/// server trust roots is the test-scoped `testing_with_trusted_certificates`
/// constructor behind the `test-support` feature, which production builds
/// never enable.
#[derive(Clone, Default)]
pub struct HttpPool {
    /// Additional server trust roots applied when this pool builds its HTTP client.
    /// Empty for every production construction path.
    roots: std::sync::Arc<[reqwest::Certificate]>,
    client: std::sync::Arc<tokio::sync::OnceCell<aster_forge_http::HttpClient>>,
}

impl HttpPool {
    async fn client(&self) -> Result<&aster_forge_http::HttpClient, TransportError> {
        self.client
            .get_or_try_init(|| async { crate::http_client::build(self.roots.as_ref()) })
            .await
    }

    /// Builds a pool that additionally trusts the given server certificates, for
    /// local ACME-server integration tests such as
    /// [Pebble](https://github.com/letsencrypt/pebble).
    ///
    /// Certificate and hostname verification stays fully enabled: the roots extend
    /// the trust anchor set, and there is no API to disable validation or to send
    /// plain HTTP where the transport policy forbids it. The constructor exists only
    /// under the `test-support` feature; production code must keep
    /// [`HttpPool::default`] with its platform roots.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn testing_with_trusted_certificates(
        roots: impl IntoIterator<Item = reqwest::Certificate>,
    ) -> Self {
        Self {
            roots: std::sync::Arc::from(roots.into_iter().collect::<Vec<_>>()),
            client: std::sync::Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    /// Discover a CA using verified TLS, without redirects or automatic mutation retries.
    ///
    /// # Errors
    /// Reports unsafe endpoints, HTTP/JSON failures or an oversized directory.
    pub async fn discover(
        &self,
        directory_url: AcmeUrl,
        options: TransportOptions,
    ) -> Result<AcmeClient, TransportError> {
        options.validate()?;
        check_transport(&directory_url, &options)?;
        let http = self.client().await?;
        let started = std::time::Instant::now();
        tracing::debug!(request_kind = "directory", "ACME request started");
        let sent = request(http, Method::GET, &directory_url, &options)
            .send()
            .await;
        if let Err(error) = &sent {
            tracing::debug!(
                request_kind = "directory",
                timeout = error.is_timeout(),
                connect_error = error.is_connect(),
                elapsed_ms = started.elapsed().as_millis(),
                "ACME transport failed"
            );
        }
        let response = read_response(sent.map_err(TransportError::network)?).await?;
        tracing::debug!(
            request_kind = "directory",
            status = response.status.as_u16(),
            elapsed_ms = started.elapsed().as_millis(),
            "ACME response received"
        );
        if response.status != StatusCode::OK {
            return Err(response_error(&response));
        }
        let directory: Directory = serde_json::from_slice(&response.body)?;
        check_transport(&directory.new_nonce, &options)?;
        check_transport(&directory.new_account, &options)?;
        for endpoint in [
            directory.new_order.as_ref(),
            directory.renewal_info.as_ref(),
            directory.revoke_cert.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            check_transport(endpoint, &options)?;
        }
        if let Some(endpoint) = &directory.key_change {
            check_transport(endpoint, &options)?;
        }
        let client = AcmeClient {
            http_pool: self.clone(),
            directory_url,
            directory,
            options,
            nonces: Mutex::new(VecDeque::new()),
        };
        client.remember_nonce(nonce(&response.headers)).await;
        Ok(client)
    }
}

/// Account-oriented ACME transport with a concurrency-safe bounded nonce pool.
pub struct AcmeClient {
    http_pool: HttpPool,
    directory_url: AcmeUrl,
    pub(crate) directory: Directory,
    options: TransportOptions,
    nonces: Mutex<VecDeque<String>>,
}

#[derive(Debug)]
pub(crate) struct AcmeResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl AcmeClient {
    /// Discovered directory and its current metadata.
    #[must_use]
    pub fn directory(&self) -> &Directory {
        &self.directory
    }
    /// Exact configured directory URL, also used to scope local account storage.
    #[must_use]
    pub fn directory_url(&self) -> &AcmeUrl {
        &self.directory_url
    }

    /// Unauthenticated bounded GET for [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773); no JWS or replay nonce is required.
    pub(crate) async fn get(&self, url: &AcmeUrl) -> Result<AcmeResponse, TransportError> {
        check_transport(url, &self.options)?;
        let response = read_response(
            request(
                self.http_pool.client().await?,
                Method::GET,
                url,
                &self.options,
            )
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(TransportError::network)?,
        )
        .await?;
        if response.status != StatusCode::OK {
            return Err(response_error(&response));
        }
        Ok(response)
    }

    async fn remember_nonce(&self, nonce: Option<String>) {
        if let Some(nonce) = nonce {
            let mut pool = self.nonces.lock().await;
            if pool.len() < NONCE_POOL_CAPACITY && !pool.contains(&nonce) {
                pool.push_back(nonce);
            }
        }
    }

    async fn take_nonce(&self) -> Result<String, TransportError> {
        if let Some(nonce) = self.nonces.lock().await.pop_front() {
            return Ok(nonce);
        }
        let response = request(
            self.http_pool.client().await?,
            Method::HEAD,
            &self.directory.new_nonce,
            &self.options,
        )
        .send()
        .await
        .map_err(TransportError::network)?;
        let status = response.status();
        if status != StatusCode::OK && status != StatusCode::NO_CONTENT {
            return Err(response_error(&read_response(response).await?));
        }
        nonce(response.headers()).ok_or(TransportError::MissingNonce)
    }

    /// Signed POST whose outcome needs no submission bookkeeping: POST-as-GET
    /// reads and the idempotent newAccount lookup. Every other non-2xx result is
    /// returned as its transport error.
    pub(crate) async fn signed(
        &self,
        url: &AcmeUrl,
        signer: &dyn JwsSigner,
        kid: Option<&AcmeUrl>,
        payload: &[u8],
    ) -> Result<AcmeResponse, TransportError> {
        match self
            .submit(url, signer, kid, payload, || {
                std::future::ready(Ok::<(), std::convert::Infallible>(()))
            })
            .await
        {
            SubmissionOutcome::Accepted(response) => Ok(response),
            SubmissionOutcome::NotSent(NotSent::Preparation(error))
            | SubmissionOutcome::Rejected(error)
            | SubmissionOutcome::Deferred(error)
            | SubmissionOutcome::Unknown(error) => Err(error),
            SubmissionOutcome::NotSent(NotSent::Intent(never)) => match never {},
        }
    }

    /// The one mutating POST. `persist_intent` runs once, after the request is
    /// signed and prepared and immediately before the first send, so a
    /// preparation failure never leaves durable intent behind. A badNonce
    /// rejection is retried with the response's nonce and the same payload.
    pub(crate) async fn submit<E, F, Fut>(
        &self,
        url: &AcmeUrl,
        signer: &dyn JwsSigner,
        kid: Option<&AcmeUrl>,
        payload: &[u8],
        persist_intent: F,
    ) -> SubmissionOutcome<E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), E>> + Send,
    {
        let not_sent = |error| SubmissionOutcome::NotSent(NotSent::Preparation(error));
        if let Err(error) = check_transport(url, &self.options) {
            return not_sent(error);
        }
        let jwk = match signer.jwk() {
            Ok(jwk) => jwk,
            Err(error) => return not_sent(error.into()),
        };
        let mut current_nonce = match self.take_nonce().await {
            Ok(nonce) => nonce,
            Err(error) => return not_sent(error),
        };
        let mut persist_intent = Some(persist_intent);
        let mut retry_rejection: Option<TransportError> = None;
        for attempt in 0..=self.options.bad_nonce_retries {
            let identity = match kid {
                Some(kid) => RequestIdentity::Kid { kid: kid.as_str() },
                None => RequestIdentity::Jwk { jwk: &jwk },
            };
            // After a badNonce rejection the only sent request was refused, so a
            // failed replacement keeps that rejection as the outcome.
            let preparation_failed =
                |source: TransportError, retry_rejection: Option<TransportError>| {
                    match retry_rejection {
                        Some(rejection) => {
                            SubmissionOutcome::Rejected(TransportError::RetryPreparation {
                                rejection: Box::new(rejection),
                                source: Box::new(source),
                            })
                        }
                        None => not_sent(source),
                    }
                };
            let jws = match sign_request(signer, identity, &current_nonce, url.as_str(), payload) {
                Ok(jws) => jws,
                Err(error) => return preparation_failed(error.into(), retry_rejection),
            };
            let started = std::time::Instant::now();
            tracing::debug!(
                request_kind = "signed_post",
                nonce_retry = attempt,
                "ACME request started"
            );
            let http = match self.http_pool.client().await {
                Ok(http) => http,
                Err(error) => return preparation_failed(error, retry_rejection),
            };
            let prepared = request(http, Method::POST, url, &self.options)
                .header("Content-Type", "application/jose+json")
                .json(&jws);
            if let Some(persist_intent) = persist_intent.take()
                && let Err(error) = persist_intent().await
            {
                return SubmissionOutcome::NotSent(NotSent::Intent(error));
            }
            let response = match send(prepared, attempt, started).await {
                Ok(response) => response,
                Err(error) => return SubmissionOutcome::Unknown(error),
            };
            let fresh = nonce(&response.headers);
            if response.status.is_success() {
                // RFC 8555 section 6.5.1: ignore invalid Replay-Nonce values.
                // Preserve a successful mutation response (especially its Location);
                // the next signed request can acquire a fresh nonce with HEAD.
                self.remember_nonce(fresh).await;
                return SubmissionOutcome::Accepted(response);
            }
            let error = response_error(&response);
            let outcome = SubmissionOutcome::response(error);
            match outcome {
                SubmissionOutcome::Rejected(error)
                    if error.is_problem(&ProblemKind::BadNonce)
                        && attempt < self.options.bad_nonce_retries =>
                {
                    // RFC 8555 §6.5: retry MUST consume this response's nonce, not a pooled nonce.
                    match fresh {
                        Some(nonce) => {
                            current_nonce = nonce;
                            retry_rejection = Some(error);
                        }
                        None => {
                            return SubmissionOutcome::Rejected(TransportError::RetryPreparation {
                                rejection: Box::new(error),
                                source: Box::new(TransportError::MissingNonce),
                            });
                        }
                    }
                }
                outcome => {
                    self.remember_nonce(fresh).await;
                    return outcome;
                }
            }
        }
        // The inclusive retry loop always returns on its final attempt.
        not_sent(TransportError::MissingNonce)
    }
}

/// Send one prepared signed POST; any failure here happens after sending.
async fn send(
    prepared: aster_forge_http::HttpRequestBuilder,
    attempt: u8,
    started: std::time::Instant,
) -> Result<AcmeResponse, TransportError> {
    let sent = prepared.send().await;
    if let Err(error) = &sent {
        tracing::debug!(
            request_kind = "signed_post",
            nonce_retry = attempt,
            timeout = error.is_timeout(),
            connect_error = error.is_connect(),
            elapsed_ms = started.elapsed().as_millis(),
            "ACME transport failed"
        );
    }
    let response = read_response(sent.map_err(TransportError::network)?).await?;
    tracing::debug!(
        request_kind = "signed_post",
        nonce_retry = attempt,
        status = response.status.as_u16(),
        has_location = response.headers.contains_key(LOCATION), retry_after = ?retry_after(&response.headers),
        elapsed_ms = started.elapsed().as_millis(),
        "ACME response received"
    );
    Ok(response)
}

impl AcmeClient {
    /// The created resource's `Location` (account or order), held to the same
    /// transport policy as every other ACME URL.
    pub(crate) fn location(&self, response: &AcmeResponse) -> Result<AcmeUrl, TransportError> {
        let value = response
            .headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(TransportError::MissingLocation)?;
        let url = AcmeUrl::new(value).map_err(|_| TransportError::MissingLocation)?;
        check_transport(&url, &self.options)?;
        Ok(url)
    }
}

// User-Agent and total request budget are per invocation/account. Applying them
// on the request prevents a shared pool from inheriting the previous account's policy.
fn request(
    http: &aster_forge_http::HttpClient,
    method: Method,
    url: &AcmeUrl,
    options: &TransportOptions,
) -> aster_forge_http::HttpRequestBuilder {
    http.request(method, url.as_str())
        .header(
            reqwest::header::USER_AGENT,
            options
                .user_agent
                .as_deref()
                .unwrap_or(concat!("AsterACME/", env!("CARGO_PKG_VERSION"))),
        )
        .timeout(options.request_timeout)
}

fn check_transport(url: &AcmeUrl, options: &TransportOptions) -> Result<(), TransportError> {
    // AcmeUrl admits plaintext only for numeric loopback literals; this option
    // decides whether those test-only URLs may be used.
    if url
        .as_str()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http:"))
        && !options.allow_loopback_http
    {
        return Err(TransportError::InsecureTransport);
    }
    Ok(())
}

fn nonce(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all("Replay-Nonce").iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some()
        || value.is_empty()
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return None;
    }
    Some(value.to_owned())
}

async fn read_response(mut response: reqwest::Response) -> Result<AcmeResponse, TransportError> {
    if response.content_length().is_some_and(|length| {
        aster_forge_utils::numbers::u64_to_usize(length, "ACME response length")
            .map_or(true, |length| length > MAX_BODY_BYTES)
    }) {
        return Err(TransportError::BodyTooLarge);
    }
    let status = response.status();
    let headers = response.headers().clone();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(TransportError::network)? {
        if chunk.len() > MAX_BODY_BYTES - body.len() {
            return Err(TransportError::BodyTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(AcmeResponse {
        status,
        headers,
        body,
    })
}

fn response_error(response: &AcmeResponse) -> TransportError {
    let retry_after = retry_after(&response.headers);
    match serde_json::from_slice::<Problem>(&response.body) {
        Ok(problem) if response.status.is_client_error() || response.status.is_server_error() => {
            TransportError::Problem {
                status: response.status.as_u16(),
                problem: Box::new(problem),
                retry_after,
            }
        }
        _ => TransportError::HttpStatus {
            status: response.status.as_u16(),
            retry_after,
        },
    }
}

/// Encode public payloads for account requests.
/// Parse the CA scheduling hint once for both errors and successful resource responses.
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<RetryAfter> {
    headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .parse::<u64>()
                .map(|seconds| RetryAfter::Delay(Duration::from_secs(seconds)))
                .ok()
                .or_else(|| httpdate::parse_http_date(value).ok().map(RetryAfter::At))
        })
}

#[cfg(test)]
pub(crate) mod tests;
