//! In-memory account, issuance and challenge adapters for the Pebble scenarios.
//!
//! Everything here is volatile and single-threaded by design: protocol state
//! and retry decisions stay inside `aster_acme`, so the scenarios exercise the
//! full service stack without durable-recovery semantics.

use std::sync::{Arc, Mutex};

use aster_acme::{
    account::AccountRecord,
    challenge::{ChallengeKind, ChallengeMaterial},
    crypto::{JwsSigner, key::SoftwareSigningKey, key_algorithm::KeyAlgorithm},
    identifier::Identifier,
    issuance::{
        CertificateName, Generation, IssueError, IssueRecord, IssueRequest, PublicationError,
        RenewalRetryState, Selection, certificate,
    },
    solver::{
        ChallengePublication, ChallengeSolver, CleanupOutcome, ExecutionContext, PublicationReport,
        ReadyOutcome,
    },
    storage::{
        account::{AccountKeyStore, AccountLease, AccountStore, AccountStoreError, KeyAccess},
        issuance::{IssueSession, IssueStore, ObservationSession, RenewalPreparation},
        query::IssueQuery,
    },
};
use aster_acme_protocol::url::AcmeUrl;
use async_trait::async_trait;
use zeroize::Zeroizing;

/// One volatile account: a generated key and at most one stored record.
#[derive(Default)]
pub struct AccountState {
    signer: Mutex<Option<Arc<SoftwareSigningKey>>>,
    record: Mutex<Option<AccountRecord>>,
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

/// One issued generation with its fixed key, CSR and, once complete, chain.
#[derive(Default)]
pub struct IssuedGenerations {
    pub generations: Mutex<Vec<GenerationState>>,
    pub chain: Mutex<Vec<u8>>,
}

pub struct GenerationState {
    pub record: IssueRecord,
    pub key: Zeroizing<Vec<u8>>,
    pub csr: Vec<u8>,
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

/// The volatile issue store behind every scenario.
pub struct IssueStoreState {
    state: Arc<IssuedGenerations>,
}

impl IssueStoreState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(IssuedGenerations::default()),
        }
    }

    /// The stored certificate chain of the completed generation.
    #[must_use]
    pub fn chain(&self) -> Vec<u8> {
        self.state.chain.lock().expect("issue chain lock").clone()
    }
}

impl Default for IssueStoreState {
    fn default() -> Self {
        Self::new()
    }
}

fn issue_error(message: &'static str) -> IssueError {
    IssueError::InvalidInput(message)
}

struct IssueStoreSession {
    state: Arc<IssuedGenerations>,
    name: CertificateName,
    operation_id: String,
}

impl IssueStoreSession {
    fn with_generation<T>(
        &self,
        apply: impl FnOnce(&mut GenerationState) -> Result<T, IssueError>,
    ) -> Result<T, IssueError> {
        let mut generations = self
            .state
            .generations
            .lock()
            .map_err(|_| issue_error("issue state unavailable"))?;
        let generation = generations
            .iter_mut()
            .find(|generation| {
                generation.record.name == self.name
                    && generation.record.operation_id == self.operation_id
            })
            .ok_or_else(|| issue_error("issue generation not found"))?;
        apply(generation)
    }

    fn snapshot(record: IssueRecord) -> Generation {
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
}

#[async_trait]
impl ObservationSession for IssueStoreSession {
    async fn generation(&self) -> Result<Generation, IssueError> {
        self.with_generation(|generation| Ok(Self::snapshot(generation.record.clone())))
    }

    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError> {
        self.with_generation(|generation| {
            generation.record = record.clone();
            Ok(())
        })
    }
}

#[async_trait]
impl IssueSession for IssueStoreSession {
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
            certificate::validate(chain, &generation.key, &record.identifiers)
                .map_err(|error| IssueError::InvalidInput(error.0))?;
            let renewal = aster_acme::renewal::RenewalPlan::from_certificate(chain)?;
            let mut completed = record.clone();
            completed.renewal = Some(renewal);
            completed.committed()?;
            generation.record = completed.clone();
            *self
                .state
                .chain
                .lock()
                .map_err(|_| issue_error("chain store unavailable"))? = chain.to_vec();
            Ok(completed)
        })
    }

    async fn record_renewal_failure(
        &self,
        _failure: aster_acme::renewal::admission::RenewalFailure,
    ) -> Result<RenewalRetryState, IssueError> {
        Err(issue_error(
            "renewal failure recording is out of scenario scope",
        ))
    }
}

#[async_trait]
impl IssueStore for IssueStoreState {
    async fn create(
        &self,
        request: &IssueRequest,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        request.validate()?;
        let material = certificate::generate(&request.identifiers, request.key_algorithm)?;
        let operation_id = format!(
            "pebble-e2e-{}",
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
            .state
            .generations
            .lock()
            .map_err(|_| issue_error("issue state unavailable"))?;
        if generations
            .iter()
            .any(|generation| generation.record.name == request.name)
        {
            return Err(IssueError::NameAlreadyExists(request.name.clone()));
        }
        generations.push(GenerationState {
            record,
            key: material.key,
            csr: material.csr,
        });
        drop(generations);
        Ok(Box::new(IssueStoreSession {
            state: self.state.clone(),
            name: request.name.clone(),
            operation_id,
        }))
    }

    async fn renew(
        &self,
        _name: &CertificateName,
        _request: &aster_acme::renewal::admission::RenewalRequest,
        _account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        Err(issue_error("renewal is out of scenario scope"))
    }

    async fn open(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        self.session(name, operation_id)
            .map(|session| Box::new(session) as Box<dyn IssueSession>)
    }

    async fn observe(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn ObservationSession>, IssueError> {
        self.session(name, operation_id)
            .map(|session| Box::new(session) as Box<dyn ObservationSession>)
    }

    async fn certificate_names(&self) -> Result<Vec<CertificateName>, IssueError> {
        let generations = self
            .state
            .generations
            .lock()
            .map_err(|_| issue_error("issue state unavailable"))?;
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
            .state
            .generations
            .lock()
            .map_err(|_| issue_error("issue state unavailable"))?;
        let records = generations
            .iter()
            .map(|generation| generation.record.clone())
            .collect::<Vec<_>>();
        Ok(query
            .view
            .project(
                generations
                    .iter()
                    .map(|generation| Generation {
                        record: generation.record.clone(),
                        selection: if generation.record.unfinished() {
                            Selection::Historical
                        } else {
                            Selection::InUse
                        },
                        deployments: 0,
                    })
                    .collect(),
            )?
            .into_iter()
            .filter(|generation| query.matches(generation, &records))
            .collect())
    }
}

impl IssueStoreState {
    fn session(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<IssueStoreSession, IssueError> {
        let generations = self
            .state
            .generations
            .lock()
            .map_err(|_| issue_error("issue state unavailable"))?;
        if !generations.iter().any(|generation| {
            generation.record.name == *name && generation.record.operation_id == operation_id
        }) {
            return Err(issue_error("issue generation not found"));
        }
        Ok(IssueStoreSession {
            state: self.state.clone(),
            name: name.clone(),
            operation_id: operation_id.to_owned(),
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
