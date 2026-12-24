//! In-memory account, issuance, revocation and challenge adapters for the Pebble scenarios.
//!
//! Everything here is volatile and single-threaded by design: protocol state
//! and retry decisions stay inside `aster_acme`, so the scenarios exercise the
//! full service stack without durable-recovery semantics.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::watch,
    task::JoinHandle,
};

pub mod issuance;
pub mod revocation;

use aster_acme::{
    account::AccountRecord,
    challenge::{ChallengeKind, ChallengeMaterial},
    crypto::{JwsSigner, key::SoftwareSigningKey, key_algorithm::KeyAlgorithm},
    identifier::Identifier,
    issuance::{IssueError, PublicationError},
    solver::{
        ChallengePublication, ChallengeSolver, CleanupOutcome, ExecutionContext, PublicationReport,
        ReadyOutcome,
    },
    storage::account::{
        AccountKeyStore, AccountLease, AccountRotation, AccountRotationStore, AccountStore,
        AccountStoreError, KeyAccess,
    },
};
use aster_acme_core::account::KeyRotationPhase;
use aster_acme_protocol::url::AcmeUrl;
use async_trait::async_trait;

/// One volatile account: a generated key and at most one stored record.
#[derive(Default)]
pub struct AccountState {
    inner: Arc<AccountInner>,
}

#[derive(Default)]
struct AccountInner {
    signer: Mutex<Option<Arc<SoftwareSigningKey>>>,
    record: Mutex<Option<AccountRecord>>,
    staged: Mutex<Option<Arc<SoftwareSigningKey>>>,
}

fn store_error(message: &'static str) -> AccountStoreError {
    AccountStoreError {
        message: message.to_owned(),
        kind: aster_acme::storage::account::AccountStoreErrorKind::Other,
    }
}

#[async_trait]
impl AccountStore for AccountState {
    async fn lock_account(
        &self,
        _directory: &AcmeUrl,
        _thumbprint: &str,
    ) -> Result<Arc<dyn AccountLease>, AccountStoreError> {
        // One account operation per scenario; real adapters serialize contenders.
        Ok(Arc::new(()))
    }

    async fn load(
        &self,
        directory: &AcmeUrl,
        thumbprint: &str,
    ) -> Result<Option<AccountRecord>, AccountStoreError> {
        let record = self
            .inner
            .record
            .lock()
            .map_err(|_| store_error("account state unavailable"))?;
        Ok(record
            .as_ref()
            .filter(|record| {
                record.directory_url == *directory && record.key_thumbprint == thumbprint
            })
            .cloned())
    }

    async fn save(
        &self,
        record: &AccountRecord,
        _lease: &Arc<dyn AccountLease>,
    ) -> Result<(), AccountStoreError> {
        let signer = self
            .inner
            .signer
            .lock()
            .map_err(|_| store_error("account key unavailable"))?;
        let signer = signer
            .as_ref()
            .ok_or_else(|| store_error("account key is missing"))?;
        let thumbprint = signer
            .jwk()
            .and_then(|jwk| jwk.thumbprint())
            .map_err(|_| store_error("account key identity is unavailable"))?;
        if record.key_thumbprint != thumbprint || record.key_algorithm != signer.algorithm() {
            return Err(store_error("account record does not match its key"));
        }
        *self
            .inner
            .record
            .lock()
            .map_err(|_| store_error("account state unavailable"))? = Some(record.clone());
        Ok(())
    }
}

#[async_trait]
impl AccountKeyStore for AccountState {
    async fn signer(
        &self,
        directory: &AcmeUrl,
        _name: &str,
        access: KeyAccess,
    ) -> Result<Arc<dyn JwsSigner>, AccountStoreError> {
        let mut signer_slot = self
            .inner
            .signer
            .lock()
            .map_err(|_| store_error("account key unavailable"))?;
        if signer_slot.is_none() {
            let KeyAccess::Create(algorithm) = access else {
                return Err(store_error("account key does not exist"));
            };
            let signer = Arc::new(
                SoftwareSigningKey::generate(algorithm.unwrap_or_default())
                    .map_err(|_| store_error("account key generation failed"))?,
            );
            let thumbprint = signer
                .jwk()
                .and_then(|jwk| jwk.thumbprint())
                .map_err(|_| store_error("account key identity is unavailable"))?;
            *self
                .inner
                .record
                .lock()
                .map_err(|_| store_error("account state unavailable"))? = Some(
                AccountRecord::pending(directory.clone(), signer.algorithm(), thumbprint),
            );
            *signer_slot = Some(signer);
        }
        Ok(signer_slot
            .as_ref()
            .ok_or_else(|| store_error("account key is missing"))?
            .clone())
    }
}

struct MemoryRotation {
    state: Arc<AccountInner>,
    record: AccountRecord,
    old: Arc<SoftwareSigningKey>,
}

#[async_trait]
impl AccountRotationStore for AccountState {
    async fn rotation(
        &self,
        directory: &AcmeUrl,
    ) -> Result<Box<dyn AccountRotation>, AccountStoreError> {
        let record = self
            .inner
            .record
            .lock()
            .map_err(|_| store_error("account state unavailable"))?
            .clone()
            .ok_or_else(|| store_error("account record is missing"))?;
        if record.directory_url != *directory {
            return Err(store_error("account directory changed"));
        }
        let old = self
            .inner
            .signer
            .lock()
            .map_err(|_| store_error("account key unavailable"))?
            .clone()
            .ok_or_else(|| store_error("account key is missing"))?;
        let thumbprint = old
            .jwk()
            .and_then(|jwk| jwk.thumbprint())
            .map_err(|_| store_error("account key identity is unavailable"))?;
        if thumbprint != record.key_thumbprint {
            return Err(store_error("account key does not match its record"));
        }
        Ok(Box::new(MemoryRotation {
            state: self.inner.clone(),
            record,
            old,
        }))
    }
}

#[async_trait]
impl AccountRotation for MemoryRotation {
    fn record(&self) -> AccountRecord {
        self.record.clone()
    }

    fn old_signer(&self) -> Arc<dyn JwsSigner> {
        self.old.clone()
    }

    async fn stage(
        &self,
        algorithm: Option<KeyAlgorithm>,
    ) -> Result<Arc<dyn JwsSigner>, AccountStoreError> {
        let mut staged = self
            .state
            .staged
            .lock()
            .map_err(|_| store_error("staged key unavailable"))?;
        if let Some(key) = staged.as_ref() {
            if algorithm.is_some_and(|choice| choice != key.algorithm()) {
                return Err(store_error(
                    "requested algorithm differs from the staged rotation key",
                ));
            }
            return Ok(key.clone());
        }
        let key = Arc::new(
            SoftwareSigningKey::generate(algorithm.unwrap_or(self.old.algorithm()))
                .map_err(|_| store_error("cannot generate rotation key"))?,
        );
        *staged = Some(key.clone());
        Ok(key)
    }

    async fn save(&self, record: &AccountRecord) -> Result<(), AccountStoreError> {
        if record.directory_url != self.record.directory_url
            || record.account_id != self.record.account_id
            || record.key_thumbprint != self.record.key_thumbprint
        {
            return Err(store_error("rotation record changed account identity"));
        }
        *self
            .state
            .record
            .lock()
            .map_err(|_| store_error("account state unavailable"))? = Some(record.clone());
        Ok(())
    }

    async fn commit(&self, record: &AccountRecord) -> Result<(), AccountStoreError> {
        let rotation = record
            .lifecycle
            .rotation()
            .filter(|rotation| rotation.phase == KeyRotationPhase::Confirmed)
            .ok_or_else(|| store_error("key rotation is not confirmed"))?;
        let staged = self
            .state
            .staged
            .lock()
            .map_err(|_| store_error("staged key unavailable"))?
            .clone()
            .ok_or_else(|| store_error("staged rotation key is missing"))?;
        let thumbprint = staged
            .jwk()
            .and_then(|jwk| jwk.thumbprint())
            .map_err(|_| store_error("staged key identity is unavailable"))?;
        if thumbprint != rotation.new_thumbprint {
            return Err(store_error("staged key does not match rotation journal"));
        }
        let committed = record
            .clone()
            .committed_rotation(staged.algorithm())
            .map_err(|_| store_error("key rotation is not confirmed"))?;
        *self
            .state
            .signer
            .lock()
            .map_err(|_| store_error("account key unavailable"))? = Some(staged);
        *self
            .state
            .record
            .lock()
            .map_err(|_| store_error("account state unavailable"))? = Some(committed);
        *self
            .state
            .staged
            .lock()
            .map_err(|_| store_error("staged key unavailable"))? = None;
        Ok(())
    }
}

/// Loads or generates the scenario account key for a directory.
pub async fn account_signer(state: &AccountState, directory: &AcmeUrl) -> Arc<dyn JwsSigner> {
    AccountKeyStore::signer(
        state,
        directory,
        "pebble-e2e",
        KeyAccess::Create(Some(KeyAlgorithm::default())),
    )
    .await
    .expect("scenario account key")
}

/// Builds the single DNS identifier every scenario issues for.
pub fn scenario_identifier() -> Identifier {
    Identifier::new(crate::harness::SCENARIO_DOMAIN).expect("scenario identifier")
}

/// Gate that releases a gated HTTP-01 validation once the client has
/// observed its pending authorization.
#[derive(Clone)]
pub struct PendingSignal {
    sender: watch::Sender<usize>,
}

impl PendingSignal {
    /// Start with no observed pending authorization.
    #[must_use]
    pub fn new() -> Self {
        let (sender, _receiver) = watch::channel(0);
        Self { sender }
    }

    /// Record one pending authorization observation.
    pub fn mark(&self) {
        self.sender.send_modify(|count| *count += 1);
    }

    /// Wait for at least `target` observations, bounded by `timeout`.
    pub async fn wait_at_least(&self, target: usize, timeout: Duration) -> bool {
        let mut receiver = self.sender.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if *receiver.borrow_and_update() >= target {
                return true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if tokio::time::timeout(remaining, receiver.changed())
                .await
                .is_err()
            {
                return false;
            }
        }
    }
}

impl Default for PendingSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// HTTP-01 solver that delays Pebble's validation response until the client
/// has observed the pending authorization carrying `Retry-After`, with a
/// bounded wait so a stalled observation fails instead of hanging.
pub struct GatedHttp01Solver {
    key_authorization: Arc<Mutex<Option<String>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl GatedHttp01Solver {
    /// Start accepting Pebble's validation requests on `listener`; each
    /// response waits for the second pending observation (the pre-ack lookup
    /// is first, the post-ack processing observation scheduling Retry-After is
    /// second) or `timeout`.
    pub fn start(
        listener: tokio::net::TcpListener,
        signal: PendingSignal,
        timeout: Duration,
    ) -> Self {
        let key_authorization: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let served = key_authorization.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let served = served.clone();
                let signal = signal.clone();
                tokio::spawn(async move {
                    let mut request = [0_u8; 2048];
                    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut request))
                        .await;
                    if !signal.wait_at_least(2, timeout).await {
                        return;
                    }
                    let body = served
                        .lock()
                        .ok()
                        .and_then(|value| value.clone())
                        .unwrap_or_default();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            key_authorization,
            task: Mutex::new(Some(task)),
        }
    }

    /// Stop accepting validation requests.
    pub fn stop(&self) {
        if let Ok(mut task) = self.task.lock()
            && let Some(task) = task.take()
        {
            task.abort();
        }
    }
}

#[async_trait]
impl ChallengeSolver for GatedHttp01Solver {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Http01
    }

    async fn ready(
        &self,
        publications: &[ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        for publication in publications {
            let ChallengeMaterial::Http01(response) = &publication.requirement else {
                return Err(PublicationError::Material {
                    target: publication.requirement.target(),
                    detail: "gated scenario solver received non-HTTP-01 material",
                }
                .into());
            };
            *self
                .key_authorization
                .lock()
                .map_err(|_| IssueError::InvalidInput("gated scenario solver unavailable"))? =
                Some(response.key_authorization.as_str().to_owned());
        }
        Ok(PublicationReport::new(ReadyOutcome::Ready))
    }

    async fn cleanup(
        &self,
        publications: &[ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<CleanupOutcome, IssueError> {
        Ok(CleanupOutcome {
            completed: publications
                .iter()
                .map(|publication| publication.publication_id.clone())
                .collect(),
            failure: None,
            retry_at: None,
        })
    }
}

/// Publication-less HTTP-01 solver: Pebble's VA accepts every challenge, so
/// the scenario only proves the publication protocol round trip.
pub struct AcceptingSolver;

#[async_trait]
impl ChallengeSolver for AcceptingSolver {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Http01
    }

    async fn ready(
        &self,
        publications: &[ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        for publication in publications {
            let ChallengeMaterial::Http01(_) = &publication.requirement else {
                return Err(PublicationError::Material {
                    target: publication.requirement.target(),
                    detail: "scenario solver received non-HTTP-01 material",
                }
                .into());
            };
        }
        Ok(PublicationReport::new(ReadyOutcome::Ready))
    }

    async fn cleanup(
        &self,
        publications: &[ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<CleanupOutcome, IssueError> {
        Ok(CleanupOutcome {
            completed: publications
                .iter()
                .map(|publication| publication.publication_id.clone())
                .collect(),
            failure: None,
            retry_at: None,
        })
    }
}
