//! End-to-end embedded issuance: the library services, an in-memory store, and an
//! embedder-owned HTTP-01 solver in one runnable binary.
//!
//! The chain mirrors what an embedding application owns: discover the CA
//! directory, register or reuse an account through `AccountService`, inject a
//! `ChallengeSolver`, create an issuance via `IssueStore`, and
//! read the promoted artifacts. Protocol state and retries stay inside
//! `aster_acme`; this file shows a minimal volatile adapter, not durable recovery.
//!
//! Defaults are deliberately safe for a first run: Let's Encrypt **staging**
//! and a temporary data directory that is removed on exit. `--directory`
//! accepts another ACME CA; plain `http://` loopback URLs are allowed through
//! the transport options for non-TLS test CAs. TLS-only test CAs such as
//! Pebble additionally require trusting their test root: enable the
//! `test-support` feature and construct the pool with
//! `HttpPool::testing_with_trusted_certificates` (see `tests/pebble`), or
//! import the test root into the platform trust store. An embedding application must
//! replace the in-memory stores with durable, concurrency-safe adapters for
//! restart recovery.
//!
//! ```sh
//! cargo run -p aster_acme --example embedded_issuance -- \
//!     --domain example.com --webroot /srv/www \
//!     --contact admin@example.com
//! ```
//!
//! The web server serving `--webroot` must expose
//! `<webroot>/.well-known/acme-challenge/` on public port 80. The solver below
//! is a teaching implementation: it writes plain files and only ever removes
//! files it published unchanged. The CLI ships the production webroot solver
//! with hard-link ownership checks; embedders needing those guarantees should
//! adapt it rather than this example.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use aster_acme::{
    account::{AccountRecord, AccountService, RegistrationOptions},
    challenge::{ChallengeKind, ChallengeMaterial},
    crypto::{JwsSigner, key::SoftwareSigningKey, key_algorithm::KeyAlgorithm},
    identifier::Identifier,
    issuance::{
        CertificateName, Generation, IssueError, IssueExecution, IssueIdentity, IssueOutcome,
        IssueRecord, IssueRequest, PublicationError, RenewalRetryState, Selection, certificate,
        progress::{IssueEvent, IssueObserver},
        workflow::{Workflow, WorkflowObserver},
    },
    renewal::{RenewalPlan, admission::RenewalRequest},
    solver::{
        ChallengePublication, ChallengeSolver, CleanupOutcome, ExecutionContext, PublicationReport,
        ReadyOutcome,
    },
    storage::{
        account::{AccountKeyStore, AccountLease, AccountStore, AccountStoreError, KeyAccess},
        issuance::{IssueSession, IssueStore, ObservationSession, RenewalPreparation},
        query::IssueQuery,
    },
    transport::{HttpPool, TransportOptions},
};

use aster_acme_protocol::{directory::Directory, url::AcmeUrl};
use async_trait::async_trait;
use clap::Parser;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const LETSENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";
const DEFAULT_CERTIFICATE_NAME: &str = "embedded-example";
const ACCOUNT_NAME: &str = "embedded";
const TOTAL_BUDGET: Duration = Duration::from_mins(15);
const MAX_POLLS: u32 = 30;
const POLL_INTERVAL: Duration = Duration::from_secs(5);
static NEXT_OPERATION_ID: AtomicU64 = AtomicU64::new(1);

/// Volatile account adapter for this one-flow example; it has no durable state or leases.
#[derive(Default)]
struct EmbeddedAccountStore {
    signer: Mutex<Option<Arc<SoftwareSigningKey>>>,
    record: Mutex<Option<AccountRecord>>,
}

fn account_store_error(message: &'static str) -> AccountStoreError {
    AccountStoreError {
        message: message.to_owned(),
        kind: aster_acme::storage::account::AccountStoreErrorKind::Other,
    }
}

#[async_trait]
impl AccountStore for EmbeddedAccountStore {
    async fn lock_account(
        &self,
        _directory: &AcmeUrl,
        _thumbprint: &str,
    ) -> Result<Arc<dyn AccountLease>, AccountStoreError> {
        // The example runs one account operation; real adapters must serialize contenders.
        Ok(Arc::new(()))
    }

    async fn load(
        &self,
        directory: &AcmeUrl,
        thumbprint: &str,
    ) -> Result<Option<AccountRecord>, AccountStoreError> {
        // Never expose an account record under a different CA or key identity.
        let record = self
            .record
            .lock()
            .map_err(|_| account_store_error("account state unavailable"))?;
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
        // A record update may refresh CA observations, but it cannot replace the key identity.
        let signer = self
            .signer
            .lock()
            .map_err(|_| account_store_error("account key unavailable"))?;
        let signer = signer
            .as_ref()
            .ok_or_else(|| account_store_error("account key is missing"))?;
        let thumbprint = signer
            .jwk()
            .and_then(|jwk| jwk.thumbprint())
            .map_err(|_| account_store_error("account key identity is unavailable"))?;
        if record.key_thumbprint != thumbprint || record.key_algorithm != signer.algorithm() {
            return Err(account_store_error("account record does not match its key"));
        }
        let mut saved = self
            .record
            .lock()
            .map_err(|_| account_store_error("account state unavailable"))?;
        if saved.as_ref().is_none_or(|saved| {
            saved.directory_url != record.directory_url || saved.account_id != record.account_id
        }) {
            return Err(account_store_error(
                "account directory or stable identity changed",
            ));
        }
        *saved = Some(record.clone());
        Ok(())
    }
}

#[async_trait]
impl AccountKeyStore for EmbeddedAccountStore {
    async fn signer(
        &self,
        directory: &AcmeUrl,
        name: &str,
        access: KeyAccess,
    ) -> Result<Arc<dyn JwsSigner>, AccountStoreError> {
        // This adapter intentionally models one named account only.
        if name != ACCOUNT_NAME {
            return Err(account_store_error(
                "this example owns only its embedded account",
            ));
        }
        let mut signer_slot = self
            .signer
            .lock()
            .map_err(|_| account_store_error("account key unavailable"))?;
        if signer_slot.is_none() {
            let KeyAccess::Create(algorithm) = access else {
                return Err(account_store_error("account key does not exist"));
            };
            let signer = Arc::new(
                SoftwareSigningKey::generate(algorithm.unwrap_or_default())
                    .map_err(|_| account_store_error("account key generation failed"))?,
            );
            let thumbprint = signer
                .jwk()
                .and_then(|jwk| jwk.thumbprint())
                .map_err(|_| account_store_error("account key identity is unavailable"))?;
            let record = AccountRecord::pending(directory.clone(), signer.algorithm(), thumbprint);
            *self
                .record
                .lock()
                .map_err(|_| account_store_error("account state unavailable"))? = Some(record);
            *signer_slot = Some(signer);
        }
        let signer = signer_slot
            .as_ref()
            .ok_or_else(|| account_store_error("account key is missing"))?;
        if let KeyAccess::Create(Some(algorithm)) = access
            && algorithm != signer.algorithm()
        {
            return Err(account_store_error(
                "requested algorithm differs from the saved account key",
            ));
        }
        let record = self
            .record
            .lock()
            .map_err(|_| account_store_error("account state unavailable"))?;
        if record
            .as_ref()
            .is_none_or(|record| record.directory_url != *directory)
        {
            return Err(account_store_error(
                "account key belongs to a different directory",
            ));
        }
        Ok(signer.clone())
    }
}

struct EmbeddedGeneration {
    record: IssueRecord,
    key: Zeroizing<Vec<u8>>,
    csr: Vec<u8>,
}

/// In-memory issuance state with validated output files; unsuitable for restart or concurrent execution.
struct EmbeddedIssueStore {
    generations: Arc<Mutex<Vec<EmbeddedGeneration>>>,
    artifact_root: PathBuf,
}

impl EmbeddedIssueStore {
    fn new(artifact_root: PathBuf) -> Self {
        Self {
            generations: Arc::new(Mutex::new(Vec::new())),
            artifact_root,
        }
    }
}

struct EmbeddedIssueSession {
    generations: Arc<Mutex<Vec<EmbeddedGeneration>>>,
    artifact_root: PathBuf,
    name: CertificateName,
    operation_id: String,
}

impl EmbeddedIssueSession {
    // Resolve every operation by both managed name and operation ID so stale sessions
    // cannot mutate a later request that happens to reuse the same certificate name.
    fn with_generation<T>(
        &self,
        f: impl FnOnce(&mut EmbeddedGeneration) -> Result<T, IssueError>,
    ) -> Result<T, IssueError> {
        let mut generations = self
            .generations
            .lock()
            .map_err(|_| IssueError::InvalidInput("example issuance state unavailable"))?;
        let generation = generations
            .iter_mut()
            .find(|generation| {
                generation.record.name == self.name
                    && generation.record.operation_id == self.operation_id
            })
            .ok_or(IssueError::InvalidInput(
                "example issuance generation not found",
            ))?;
        f(generation)
    }
}

// These fields define the immutable request and signer binding for a generation;
// workflow checkpoints may advance, but the request material may not be rewritten.
fn same_generation_identity(saved: &IssueRecord, candidate: &IssueRecord) -> bool {
    saved.name == candidate.name
        && saved.operation_id == candidate.operation_id
        && saved.created_at == candidate.created_at
        && saved.account_name == candidate.account_name
        && saved.account_id == candidate.account_id
        && saved.directory == candidate.directory
        && saved.account_url == candidate.account_url
        && saved.account_thumbprint == candidate.account_thumbprint
        && saved.challenge == candidate.challenge
        && saved.solver_id == candidate.solver_id
        && saved.solver_config == candidate.solver_config
        && saved.key_algorithm == candidate.key_algorithm
        && saved.profile == candidate.profile
        && saved.identifiers == candidate.identifiers
}

/// One generation per name: once completed it is the selected certificate.
fn embedded_generation(record: IssueRecord) -> Generation {
    let selection = if record.unfinished() {
        Selection::Historical
    } else {
        Selection::InUse
    };
    Generation {
        record,
        selection,
        deployments: 0,
    }
}

#[async_trait]
impl ObservationSession for EmbeddedIssueSession {
    async fn generation(&self) -> Result<Generation, IssueError> {
        self.with_generation(|generation| Ok(embedded_generation(generation.record.clone())))
    }

    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError> {
        self.with_generation(|generation| {
            if !same_generation_identity(&generation.record, record) {
                return Err(IssueError::InvalidInput(
                    "example issuance identity or definition changed",
                ));
            }
            generation.record = record.clone();
            Ok(())
        })
    }
}

#[async_trait]
impl IssueSession for EmbeddedIssueSession {
    async fn certificate_key(&self) -> Result<Vec<u8>, IssueError> {
        self.with_generation(|generation| Ok(generation.key.to_vec()))
    }

    async fn csr(&self) -> Result<Vec<u8>, IssueError> {
        self.with_generation(|generation| Ok(generation.csr.clone()))
    }

    async fn complete(
        &self,
        record: &IssueRecord,
        chain: &[u8],
    ) -> Result<IssueRecord, IssueError> {
        self.with_generation(|generation| {
            // Only the downloading checkpoint may promote the exact generation and fixed CSR key.
            if !same_generation_identity(&generation.record, record)
                || !matches!(
                    generation.record.lifecycle,
                    aster_acme::issuance::IssueLifecycle::Downloading { .. }
                )
                || !matches!(
                    record.lifecycle,
                    aster_acme::issuance::IssueLifecycle::Promoting { .. }
                )
                || generation.record.lifecycle.order_url() != record.lifecycle.order_url()
            {
                return Err(IssueError::InvalidInput(
                    "example issuance cannot promote this generation",
                ));
            }
            certificate::validate(chain, &generation.key, &record.identifiers)
                .map_err(|error| IssueError::InvalidInput(error.0))?;
            let renewal = RenewalPlan::from_certificate(chain)?;
            let artifacts = certificate::artifacts(chain, &generation.key)
                .map_err(|error| IssueError::InvalidInput(error.0))?;
            let output = self
                .artifact_root
                .join("certs")
                .join(self.name.as_str())
                .join("in_use");
            let staging = output.with_extension(format!("tmp-{}", self.operation_id));
            // Build the complete artifact set off to the side; expose it only after every write succeeds.
            std::fs::create_dir_all(&staging).map_err(|_| {
                IssueError::InvalidInput("cannot create example artifact directory")
            })?;
            let fullchain = format!("{}{}", artifacts.certificate, artifacts.ca_chain);
            for (file, contents) in [
                ("fullchain.pem", fullchain.as_str()),
                ("cert.pem", artifacts.certificate.as_str()),
                ("ca.pem", artifacts.ca_chain.as_str()),
                ("private-key.pem", artifacts.private_key.as_str()),
            ] {
                if std::fs::write(staging.join(file), contents).is_err() {
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(account_store_error("cannot write example artifacts").into());
                }
            }
            if output.exists() {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(IssueError::InvalidInput(
                    "example in_use artifacts already exist",
                ));
            }
            if std::fs::rename(&staging, &output).is_err() {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(account_store_error("cannot expose example artifacts").into());
            }
            let mut completed = record.clone();
            completed.renewal = Some(renewal);
            completed.committed()?;
            completed.committed()?;
            generation.record = completed.clone();
            Ok(completed)
        })
    }

    async fn record_renewal_failure(
        &self,
        _failure: aster_acme::renewal::admission::RenewalFailure,
    ) -> Result<RenewalRetryState, IssueError> {
        Err(IssueError::InvalidInput(
            "renewal is outside this example store's scope",
        ))
    }
}

/// Why renewal is stubbed here, and how a durable embedder composes the store
/// verbs instead. This volatile store exists so a first run has somewhere to
/// land; a durable adapter does not keep its own order state — it decides from
/// the saved records:
///
/// 1. Query the managed view (`IssueQuery` with `IssueView::Managed`) for
///    the certificate name. No record: `create` the first issuance.
/// 2. A record that is `unfinished()` and `resume_candidate()` is reopened
///    with `open(name, operation_id)`. A `Planned` record (crashed before the
///    order was created) starts its order on reopen, and an in-flight order
///    keeps its authorizations and the CA's rate-limit budget — re-creating
///    burns both, so `create` is never a fallback for a resumable record.
/// 3. Unfinished but not a resume candidate: `check_recovery(now)` surfaces
///    the saved CA diagnostic, and `renew` replaces the request. Renewal runs
///    admission against the live snapshot before key generation or any remote
///    side effect, so an unfinished predecessor only unlocks a due renewal.
/// 4. `failed_unresumable(now)` is the affirmative-failure test for cleanup,
///    deliberately stricter than the resume test: never clean up a generation
///    merely because it is not resumable.
/// 5. Saved failures carry `status` and `retry_at` (the CA's Retry-After or
///    local backoff). While `retry_at` lies in the future the refusal is real
///    evidence, not a crash to retry through. HTTP 429 is the CA saying that
///    retrying makes it worse: surface it or wait; never immediately
///    re-create.
/// 6. `create` reporting `NameAlreadyExists` means a record for that name
///    already exists: query it and decide by its state (steps 2–4) instead of
///    falling back blindly.
///
/// Fail-fast versus wait-and-retry around `retry_at` is embedder policy: a
/// service holding a cached certificate can fail fast and keep serving, while
/// a resident daemon can afford to wait. The library deliberately does not
/// make that choice; the shipped CLI daemon composes exactly this in its
/// certificate execute path.
#[async_trait]
impl IssueStore for EmbeddedIssueStore {
    async fn create(
        &self,
        request: &IssueRequest,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        request.validate()?;
        // Key and CSR are generated once per operation and retained with its journal.
        let material = certificate::generate(&request.identifiers, request.key_algorithm)?;
        let sequence = NEXT_OPERATION_ID.fetch_add(1, Ordering::Relaxed);
        let operation_id = format!(
            "{}-{sequence}",
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let record = IssueRecord::initial(
            request.clone(),
            account,
            operation_id.clone(),
            None,
            time::OffsetDateTime::now_utc(),
        )?;
        let mut generations = self
            .generations
            .lock()
            .map_err(|_| IssueError::InvalidInput("example issuance state unavailable"))?;
        if generations
            .iter()
            .any(|generation| generation.record.name == request.name)
        {
            return Err(IssueError::NameAlreadyExists(request.name.clone()));
        }
        generations.push(EmbeddedGeneration {
            record,
            key: material.key,
            csr: material.csr,
        });
        drop(generations);
        Ok(Box::new(EmbeddedIssueSession {
            generations: self.generations.clone(),
            artifact_root: self.artifact_root.clone(),
            name: request.name.clone(),
            operation_id,
        }))
    }

    async fn renew(
        &self,
        _name: &CertificateName,
        _request: &RenewalRequest,
        _account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        Err(IssueError::InvalidInput(
            "renewal is outside this example store's scope",
        ))
    }

    async fn open(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        Ok(self.session(name, operation_id)?)
    }

    async fn observe(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn ObservationSession>, IssueError> {
        Ok(self.session(name, operation_id)?)
    }

    async fn certificate_names(&self) -> Result<Vec<CertificateName>, IssueError> {
        let generations = self
            .generations
            .lock()
            .map_err(|_| IssueError::InvalidInput("example issuance state unavailable"))?;
        let mut names = generations
            .iter()
            .map(|generation| generation.record.name.clone())
            .collect::<Vec<_>>();
        names.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        names.dedup();
        Ok(names)
    }

    async fn query(&self, query: IssueQuery) -> Result<Vec<Generation>, IssueError> {
        let generations = self
            .generations
            .lock()
            .map_err(|_| IssueError::InvalidInput("example issuance state unavailable"))?;
        // Unrelated records are ignored by admission: it only follows renewal_of.
        let records = generations
            .iter()
            .map(|generation| generation.record.clone())
            .collect::<Vec<_>>();
        query
            .view
            .project(
                generations
                    .iter()
                    .map(|generation| embedded_generation(generation.record.clone()))
                    .collect(),
            )
            .map(|generations| {
                generations
                    .into_iter()
                    .filter(|generation| query.matches(generation, &records))
                    .collect()
            })
    }
}

impl EmbeddedIssueStore {
    fn session(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<EmbeddedIssueSession>, IssueError> {
        let generations = self
            .generations
            .lock()
            .map_err(|_| IssueError::InvalidInput("example issuance state unavailable"))?;
        if !generations.iter().any(|generation| {
            generation.record.name == *name && generation.record.operation_id == operation_id
        }) {
            return Err(IssueError::InvalidInput(
                "example issuance generation not found",
            ));
        }
        Ok(Box::new(EmbeddedIssueSession {
            generations: self.generations.clone(),
            artifact_root: self.artifact_root.clone(),
            name: name.clone(),
            operation_id: operation_id.to_owned(),
        }))
    }
}

/// Arguments accepted by the example binary.
#[derive(Debug, Parser)]
struct Args {
    /// DNS name or bare IP literal ([RFC 8738](https://datatracker.ietf.org/doc/html/rfc8738)) to issue; wildcards are rejected
    /// because HTTP-01 cannot validate them.
    #[arg(short, long)]
    domain: String,
    /// Webroot of an already running HTTP server; challenge files are written below it.
    #[arg(short, long)]
    webroot: PathBuf,
    /// Optional contact mailbox, for example admin@example.com (mailto: is also accepted).
    #[arg(short, long)]
    contact: Vec<String>,
    /// CA directory URL; staging by default, override for another ACME CA.
    #[arg(long, default_value = LETSENCRYPT_STAGING_DIRECTORY)]
    directory: String,
    /// Managed certificate name for this run.
    #[arg(short, long, default_value = DEFAULT_CERTIFICATE_NAME)]
    name: String,
}

/// Embedder-owned HTTP-01 publication. ACME derives the material; this type
/// owns files, ownership and cleanup. Locks never span an await point.
struct EmbeddedWebroot {
    root: PathBuf,
    published: Mutex<Vec<(PathBuf, String)>>,
}

impl EmbeddedWebroot {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            published: Mutex::new(Vec::new()),
        }
    }

    fn target(&self, requirement: &ChallengeMaterial) -> Option<(PathBuf, String)> {
        // Accept only the library-derived HTTP-01 path; other challenge material is out of scope.
        let ChallengeMaterial::Http01(response) = requirement else {
            return None;
        };
        Some((
            self.root
                .join(".well-known")
                .join("acme-challenge")
                .join(response.token.as_str()),
            response.key_authorization.as_str().to_owned(),
        ))
    }
}

#[async_trait]
impl ChallengeSolver for EmbeddedWebroot {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Http01
    }

    async fn ready(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        // Track only files this solver wrote so cleanup never claims unrelated paths.
        let mut newly = Vec::new();
        for publication in publications {
            execution.check().map_err(IssueError::from)?;
            let Some((target, content)) = self.target(&publication.requirement) else {
                return Err(PublicationError::Material {
                    target: publication.requirement.target(),
                    detail: "webroot solver received non-HTTP-01 material",
                }
                .into());
            };
            let directory = target.parent().ok_or_else(|| PublicationError::Webroot {
                path: target.clone(),
                detail: "has no parent directory".into(),
            })?;
            tokio::fs::create_dir_all(directory)
                .await
                .map_err(|error| PublicationError::Webroot {
                    path: directory.to_path_buf(),
                    detail: error.to_string(),
                })?;
            tokio::fs::write(&target, content.as_bytes())
                .await
                .map_err(|error| PublicationError::Webroot {
                    path: target.clone(),
                    detail: error.to_string(),
                })?;
            println!("published challenge file: {}", target.display());
            newly.push((target, content));
        }
        self.published
            .lock()
            .map(|mut published| published.extend(newly))
            .map_err(|_| IssueError::Cancelled)?;
        Ok(PublicationReport::new(ReadyOutcome::Ready))
    }

    async fn cleanup(
        &self,
        publications: &[ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<CleanupOutcome, IssueError> {
        let mut completed = Vec::new();
        for publication in publications {
            let Some((target, content)) = self.target(&publication.requirement) else {
                continue;
            };
            // Claim and drop ownership under one short lock; IO happens without it.
            let claimed = {
                let mut published = self.published.lock().map_err(|_| IssueError::Cancelled)?;
                published
                    .iter()
                    .position(|(path, saved)| path == &target && saved == &content)
                    .map(|index| published.remove(index))
            };
            if claimed.is_none() {
                continue;
            }
            match tokio::fs::read(&target).await {
                Ok(bytes) if bytes == content.as_bytes() => {
                    if let Err(error) = tokio::fs::remove_file(&target).await {
                        return Err(PublicationError::Webroot {
                            path: target.clone(),
                            detail: error.to_string(),
                        }
                        .into());
                    }
                    println!("removed owned challenge file: {}", target.display());
                }
                Ok(_) => println!("retained changed challenge file: {}", target.display()),
                Err(_) => {}
            }
            completed.push(publication.publication_id.clone());
        }
        Ok(CleanupOutcome {
            completed,
            failure: None,
            retry_at: None,
        })
    }
}

/// Prints typed protocol events; an embedding application renders its own UI here.
struct ProgressPrinter;

impl IssueObserver for ProgressPrinter {
    fn observe(&self, event: &IssueEvent) {
        let message = match event {
            IssueEvent::CreatingOrder { method, .. } => {
                format!("creating {} order", method.as_str().to_ascii_uppercase())
            }
            IssueEvent::OrderCreated { .. } => "order created".to_owned(),
            IssueEvent::OrderObserved { status } => format!("order status: {status:?}"),
            IssueEvent::AuthorizationObserved { identifier, status } => {
                format!("authorization {identifier}: {status:?}")
            }
            IssueEvent::PublicationRequired { count, .. } => {
                format!("{count} publication(s) required")
            }
            IssueEvent::PublicationReady { method } => {
                format!("{} publication ready", method.as_str().to_ascii_uppercase())
            }
            IssueEvent::CleanupPending => "cleanup pending".to_owned(),
            IssueEvent::ValidationSubmitted { identifier } => {
                format!("validation submitted for {identifier}")
            }
            IssueEvent::Polling { attempt, limit } => {
                format!("polling ({attempt}/{limit})")
            }
            IssueEvent::Waiting { delay, .. } => {
                format!("waiting {delay:?}")
            }
            IssueEvent::Finalizing => "finalizing".to_owned(),
            IssueEvent::ChainCandidatesObserved { available } => {
                format!("{} candidate chain(s)", available.len())
            }
            IssueEvent::ChainSelectionUnavailable {
                requested,
                using,
                reason,
            } => match reason {
                aster_acme::issuance::ChainFallbackReason::Ambiguous => {
                    format!("chain {requested} is ambiguous; using CA default {using}")
                }
                aster_acme::issuance::ChainFallbackReason::Unavailable => {
                    format!("chain {requested} unavailable; using CA default {using}")
                }
            },
            IssueEvent::ChainSelected { chain } => format!("chain: {chain}"),
            IssueEvent::Downloading => "downloading certificate".to_owned(),
            IssueEvent::CertificateSaved { name } => {
                format!("certificate saved: {}", name.as_str())
            }
        };
        println!("{message}");
    }
}

impl WorkflowObserver for ProgressPrinter {
    fn discovering(&self) {
        println!("discovering CA directory");
    }

    fn discovered(&self, directory: &Directory, _record: &IssueRecord) {
        let terms = directory.meta.terms_of_service.as_ref().map_or_else(
            || "none advertised".to_owned(),
            |terms| display_terms(terms),
        );
        println!("directory ready; terms: {terms}");
    }
}

fn normalize_contact(contact: &str) -> String {
    if contact.starts_with("mailto:") {
        contact.to_owned()
    } else {
        format!("mailto:{contact}")
    }
}

/// CA-controlled term identifiers are untrusted terminal text. Escape control
/// and bidirectional-format characters at this display boundary only; the
/// directory value and the recorded acceptance stay verbatim. Embedders should
/// apply the same policy wherever server text reaches a terminal.
fn display_terms(value: &str) -> String {
    value
        .chars()
        .flat_map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
            {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

fn artifact_paths(data_dir: &Path, name: &CertificateName) -> PathBuf {
    data_dir.join("certs").join(name.as_str()).join("in_use")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(run(args))
}

/// Discover the CA, then register once or reuse the persisted identity. The
/// example accepts the advertised terms itself; a product must collect real
/// user consent before this call.
async fn ensure_registered_account(
    pool: &HttpPool,
    directory: &AcmeUrl,
    transport: TransportOptions,
    store: &Arc<EmbeddedAccountStore>,
    signer: &Arc<dyn JwsSigner>,
    contacts: Vec<String>,
) -> Result<AccountRecord, Box<dyn std::error::Error>> {
    // The service owns registration/recovery protocol decisions; this adapter owns only state.
    let client = Arc::new(pool.discover(directory.clone(), transport).await?);
    let service = AccountService::new(client, store.clone());
    let account = service
        .register_or_recover(
            signer.as_ref(),
            RegistrationOptions {
                contacts,
                terms_accepted: true,
                ..RegistrationOptions::default()
            },
        )
        .await?;
    println!(
        "account {} at {}",
        if account.recovery == aster_acme::account::Recovery::Recovered {
            "reused"
        } else {
            "registered"
        },
        account.account_url.as_str()
    );
    let thumbprint = signer.jwk()?.thumbprint()?;
    store
        .load(directory, &thumbprint)
        .await?
        .ok_or_else(|| "registered account record is missing".into())
}

/// Load or create the account signing key, then register once or reuse the
/// persisted identity.
async fn ensure_account(
    directory: &AcmeUrl,
    transport: TransportOptions,
    account_store: &Arc<EmbeddedAccountStore>,
    contacts: Vec<String>,
) -> Result<(AccountRecord, Arc<dyn JwsSigner>, HttpPool), Box<dyn std::error::Error>> {
    // Account signing key: load the persisted one or generate and store a new key.
    let signer = AccountKeyStore::signer(
        account_store.as_ref(),
        directory,
        ACCOUNT_NAME,
        KeyAccess::Create(Some(KeyAlgorithm::default())),
    )
    .await?;
    let pool = HttpPool::default();
    let account = ensure_registered_account(
        &pool,
        directory,
        transport,
        account_store,
        &signer,
        contacts,
    )
    .await?;
    Ok((account, signer, pool))
}

/// Reuse an unfinished request in this process, otherwise create one.
async fn open_or_create(
    store: &EmbeddedIssueStore,
    request: &IssueRequest,
    account_record: &AccountRecord,
    name: &CertificateName,
) -> Result<Box<dyn IssueSession>, Box<dyn std::error::Error>> {
    // Resume the existing operation instead of creating a second order for the same name.
    let saved = store
        .query(IssueQuery {
            unfinished: Some(true),
            name: Some(name.clone()),
            ..IssueQuery::default()
        })
        .await?;
    match saved.into_iter().next() {
        Some(saved) => {
            let saved = saved.record;
            println!("resuming saved request {}", saved.operation_id);
            Ok(store.open(&saved.name, &saved.operation_id).await?)
        }
        None => Ok(store.create(request, account_record).await?),
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let directory = AcmeUrl::new(&args.directory)?;
    let identifier = Identifier::new(&args.domain)?;
    if identifier.is_wildcard() {
        return Err("HTTP-01 cannot validate wildcard identifiers".into());
    }
    let name = CertificateName::new(&args.name)?;
    let contacts = args
        .contact
        .iter()
        .map(|contact| normalize_contact(contact))
        .collect::<Vec<_>>();

    // The whole managed state lives here and disappears with the process; an
    // embedding application supplies durable adapters instead.
    let data_dir = TempDir::new()?;
    let account_store = Arc::new(EmbeddedAccountStore::default());
    let issue_store = EmbeddedIssueStore::new(data_dir.path().to_path_buf());
    let transport = TransportOptions {
        allow_loopback_http: directory.as_str().starts_with("http://"),
        ..TransportOptions::default()
    };
    let (account_record, signer, pool) =
        ensure_account(&directory, transport.clone(), &account_store, contacts).await?;

    let request = IssueRequest {
        chain_selection: None,
        challenge: ChallengeKind::Http01,
        solver_id: "embedded-webroot".to_owned(),
        solver_config: serde_json::json!({ "root": args.webroot.display().to_string() }),
        name: name.clone(),
        identifiers: vec![identifier],
        profile: None,
        key_algorithm: KeyAlgorithm::EcdsaP384,
        account_name: ACCOUNT_NAME.to_owned(),
    };
    request.validate()?;
    let mut session = open_or_create(&issue_store, &request, &account_record, &name).await?;

    let solver = EmbeddedWebroot::new(args.webroot.clone());
    let workflow =
        Workflow::new(pool, directory, transport)?.with_observer(Arc::new(ProgressPrinter));
    let execution = IssueExecution {
        max_polls: MAX_POLLS,
        context: ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(Instant::now() + TOTAL_BUDGET),
        },
        poll_interval: POLL_INTERVAL,
    };
    // ActionRequired is a normal result, not a failure: publish the returned
    // material, then resume by re-running the same session. The embedded webroot
    // solver always reports Ready, so this loop exists to demonstrate the contract
    // for solvers that hand material to an external process.
    let completed = loop {
        match workflow
            .run(
                IssueIdentity {
                    account: account_record.clone(),
                    signer: Arc::clone(&signer),
                },
                session.as_mut(),
                &solver,
                &execution,
                None,
            )
            .await?
        {
            IssueOutcome::Completed { record, cleanup } => break (record, cleanup),
            IssueOutcome::ActionRequired { record, records } => {
                for requirement in &records {
                    println!("pending validation material: {requirement:?}");
                }
                println!(
                    "serve the material above; resume re-runs this session (operation {})",
                    record.operation_id
                );
                // A real embedder waits for its own readiness signal instead of a
                // terminal prompt; the blocking read is fine for a teaching binary.
                print!("press Enter to resume once the material is served: ");
                std::io::Write::flush(&mut std::io::stdout())?;
                let mut served = String::new();
                std::io::stdin().read_line(&mut served)?;
            }
        }
    };

    let (record, cleanup) = completed;
    let generation = artifact_paths(data_dir.path(), &record.name);
    println!("issued certificate {}", record.name.as_str());
    println!("artifacts: {}", generation.display());
    for file in ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"] {
        println!("  {}", generation.join(file).display());
    }
    for requirement in &cleanup {
        println!("retain manual validation material: {requirement:?}");
    }
    println!(
        "note: this run used a temporary data directory; the files above are removed on exit"
    );
    Ok(())
}

#[cfg(test)]
#[path = "embedded_issuance/tests.rs"]
mod tests;
