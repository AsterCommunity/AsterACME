//! Volatile multi-generation issue store for renewal and retry scenarios.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use aster_acme::{
    account::AccountRecord,
    issuance::{
        CertificateName, Generation, IssueError, IssueRecord, IssueRequest, RenewalPredecessor,
        RenewalRetryState, Selection, certificate,
    },
    renewal::{
        RenewalPlan,
        admission::{self, AdmissionError, RenewalAdmission, RenewalFailure, RenewalRequest},
        identifier_from_certificate,
        key_history::KeyHistory,
    },
    storage::{
        issuance::{
            CertStoreError, IssueSession, IssueStore, ObservationSession, RenewalPreparation,
            StaleState, StoreFile,
        },
        query::IssueQuery,
    },
};
use async_trait::async_trait;
use zeroize::Zeroizing;

/// One issued generation with its fixed key, CSR and, once complete, chain.
#[derive(Default)]
pub struct IssuedGenerations {
    generations: Mutex<Vec<GenerationState>>,
    in_use: Mutex<BTreeMap<String, String>>,
    saves: Mutex<Vec<(time::OffsetDateTime, IssueRecord)>>,
}

pub struct GenerationState {
    pub record: IssueRecord,
    pub key: Zeroizing<Vec<u8>>,
    pub csr: Vec<u8>,
    pub chain: Option<Vec<u8>>,
}

static NEXT_OPERATION_ID: AtomicU64 = AtomicU64::new(1);

fn next_operation_id() -> String {
    let sequence = NEXT_OPERATION_ID.fetch_add(1, Ordering::Relaxed);
    format!(
        "pebble-e2e-{}-{sequence}",
        time::OffsetDateTime::now_utc().unix_timestamp_nanos()
    )
}

/// The volatile issue store behind every scenario.
pub struct IssueStoreState {
    state: Arc<IssuedGenerations>,
}

fn selection_for(in_use: &BTreeMap<String, String>, record: &IssueRecord) -> Selection {
    if in_use.get(record.name.as_str()) == Some(&record.operation_id) {
        Selection::InUse
    } else {
        Selection::Historical
    }
}

impl IssueStoreState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(IssuedGenerations::default()),
        }
    }

    /// The stored certificate chain of the selected generation.
    #[must_use]
    pub fn chain(&self) -> Vec<u8> {
        let generations = self.state.generations.lock().expect("issue state lock");
        let in_use = self.state.in_use.lock().expect("issue selection lock");
        generations
            .iter()
            .find(|generation| {
                in_use.get(generation.record.name.as_str()) == Some(&generation.record.operation_id)
            })
            .and_then(|generation| generation.chain.clone())
            .or_else(|| {
                generations
                    .iter()
                    .rev()
                    .find_map(|generation| generation.chain.clone())
            })
            .unwrap_or_default()
    }

    /// Stored chain of one exact generation.
    #[must_use]
    pub fn chain_of(&self, operation_id: &str) -> Option<Vec<u8>> {
        self.state
            .generations
            .lock()
            .expect("issue state lock")
            .iter()
            .find(|generation| generation.record.operation_id == operation_id)
            .and_then(|generation| generation.chain.clone())
    }

    /// Fixed certificate private key of one exact generation.
    #[must_use]
    pub fn key_of(&self, operation_id: &str) -> Option<Vec<u8>> {
        self.state
            .generations
            .lock()
            .expect("issue state lock")
            .iter()
            .find(|generation| generation.record.operation_id == operation_id)
            .map(|generation| generation.key.to_vec())
    }

    /// Latest journal of one exact generation.
    #[must_use]
    pub fn record_of(&self, name: &CertificateName, operation_id: &str) -> Option<IssueRecord> {
        self.state
            .generations
            .lock()
            .expect("issue state lock")
            .iter()
            .find(|generation| {
                generation.record.name == *name && generation.record.operation_id == operation_id
            })
            .map(|generation| generation.record.clone())
    }

    /// Operation ID currently selected as `in_use` for a certificate name.
    #[must_use]
    pub fn in_use_operation(&self, name: &CertificateName) -> Option<String> {
        self.state
            .in_use
            .lock()
            .expect("issue selection lock")
            .get(name.as_str())
            .cloned()
    }

    /// Saved checkpoints of one generation, in write order, with local save time.
    #[must_use]
    pub fn snapshots(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Vec<(time::OffsetDateTime, IssueRecord)> {
        self.state
            .saves
            .lock()
            .expect("issue save history lock")
            .iter()
            .filter(|(_, record)| record.name == *name && record.operation_id == operation_id)
            .cloned()
            .collect()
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

fn stale(state: StaleState) -> IssueError {
    CertStoreError::Stale {
        state,
        path: PathBuf::from("memory:cert.toml"),
    }
    .into()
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

    fn snapshot(&self) -> Result<Generation, IssueError> {
        let generations = self
            .state
            .generations
            .lock()
            .map_err(|_| issue_error("issue state unavailable"))?;
        let in_use = self
            .state
            .in_use
            .lock()
            .map_err(|_| issue_error("issue selection unavailable"))?;
        let generation = generations
            .iter()
            .find(|generation| {
                generation.record.name == self.name
                    && generation.record.operation_id == self.operation_id
            })
            .ok_or_else(|| issue_error("issue generation not found"))?;
        Ok(Generation {
            record: generation.record.clone(),
            selection: selection_for(&in_use, &generation.record),
            deployments: 0,
        })
    }
}

#[async_trait]
impl ObservationSession for IssueStoreSession {
    async fn generation(&self) -> Result<Generation, IssueError> {
        self.snapshot()
    }

    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError> {
        if record.name != self.name || record.operation_id != self.operation_id {
            return Err(issue_error("issue generation identity changed"));
        }
        let mut histories = self
            .state
            .saves
            .lock()
            .map_err(|_| issue_error("issue history unavailable"))?;
        histories.push((time::OffsetDateTime::now_utc(), record.clone()));
        drop(histories);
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
        let mut completed = record.clone();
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
        certificate::validate(chain, &generation.key, &completed.identifiers)
            .map_err(|error| IssueError::InvalidInput(error.0))?;
        if completed.renewal.is_none() {
            completed.renewal = Some(RenewalPlan::from_certificate(chain)?);
        }
        completed.committed()?;
        generation.record = completed.clone();
        generation.chain = Some(chain.to_vec());
        let name = completed.name.as_str().to_owned();
        let operation_id = completed.operation_id.clone();
        let mut in_use = self
            .state
            .in_use
            .lock()
            .map_err(|_| issue_error("issue selection unavailable"))?;
        match &completed.renewal_of {
            None => {
                if in_use
                    .get(&name)
                    .is_some_and(|selected| selected != &operation_id)
                {
                    return Err(stale(StaleState::InUse));
                }
                in_use.insert(name, operation_id);
            }
            Some(predecessor) => match in_use.get(&name) {
                Some(selected) if selected == &predecessor.operation_id => {
                    in_use.insert(name, operation_id);
                }
                Some(selected) if selected == &operation_id => {}
                _ => return Err(stale(StaleState::RenewalPredecessor)),
            },
        }
        Ok(completed)
    }

    async fn record_renewal_failure(
        &self,
        failure: RenewalFailure,
    ) -> Result<RenewalRetryState, IssueError> {
        let mut generations = self
            .state
            .generations
            .lock()
            .map_err(|_| issue_error("issue state unavailable"))?;
        let predecessor_operation = generations
            .iter()
            .find(|generation| {
                generation.record.name == self.name
                    && generation.record.operation_id == self.operation_id
            })
            .and_then(|generation| generation.record.renewal_of.as_ref())
            .map(|predecessor| predecessor.operation_id.clone())
            .ok_or_else(|| issue_error("failed operation is not a renewal"))?;
        let in_use = self
            .state
            .in_use
            .lock()
            .map_err(|_| issue_error("issue selection unavailable"))?;
        if in_use.get(self.name.as_str()) != Some(&predecessor_operation) {
            return Err(stale(StaleState::RenewalPredecessor));
        }
        drop(in_use);
        let predecessor = generations
            .iter_mut()
            .find(|generation| {
                generation.record.name == self.name
                    && generation.record.operation_id == predecessor_operation
            })
            .ok_or_else(|| stale(StaleState::RenewalPredecessor))?;
        let next = RenewalRetryState::next(predecessor.record.renewal_retry.as_ref(), failure);
        predecessor.record.renewal_retry = Some(next.clone());
        Ok(next)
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
        let operation_id = next_operation_id();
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
            chain: None,
        });
        drop(generations);
        Ok(Box::new(IssueStoreSession {
            state: self.state.clone(),
            name: request.name.clone(),
            operation_id,
        }))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the in-memory adapter mirrors admission, predecessor binding and material allocation"
    )]
    async fn renew(
        &self,
        name: &CertificateName,
        request: &RenewalRequest,
        account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        let (current_record, current_chain, records) = {
            let generations = self
                .state
                .generations
                .lock()
                .map_err(|_| issue_error("issue state unavailable"))?;
            let in_use = self
                .state
                .in_use
                .lock()
                .map_err(|_| issue_error("issue selection unavailable"))?;
            let current_operation = in_use
                .get(name.as_str())
                .ok_or_else(|| IssueError::from(AdmissionError::NotInUse))?;
            if current_operation != &request.expected_in_use {
                return Err(stale(StaleState::InUse));
            }
            let current = generations
                .iter()
                .find(|generation| {
                    generation.record.name == *name
                        && generation.record.operation_id == *current_operation
                })
                .ok_or_else(|| stale(StaleState::InUse))?;
            let records = generations
                .iter()
                .filter(|generation| generation.record.name == *name)
                .map(|generation| generation.record.clone())
                .collect::<Vec<_>>();
            (current.record.clone(), current.chain.clone(), records)
        };
        if !account.is_usable() {
            return Err(CertStoreError::InactiveAccount {
                account: current_record.account_name.clone(),
            }
            .into());
        }
        if account.account_id != current_record.account_id
            || account.directory_url != current_record.directory
            || account.lifecycle.url() != Some(&current_record.account_url)
        {
            return Err(CertStoreError::Corrupt {
                file: StoreFile::Configuration,
                path: PathBuf::from("memory:cert.toml"),
                detail: "the certificate definition does not match the selected account",
            }
            .into());
        }
        let current = Generation {
            record: current_record.clone(),
            selection: Selection::InUse,
            deployments: 0,
        };
        let now = time::OffsetDateTime::now_utc();
        let admission = admission::evaluate(
            &current,
            &records,
            request.timing,
            request.key_algorithm,
            now,
        )?;
        match admission {
            RenewalAdmission::NotDue => Ok(RenewalPreparation::NotDue(Box::new(current_record))),
            RenewalAdmission::Resume(child) => {
                let child = child.clone();
                let keys = KeyHistory::new(&current_record, &records, child.key_algorithm, now);
                Ok(RenewalPreparation::Ready {
                    session: Box::new(IssueStoreSession {
                        state: self.state.clone(),
                        name: name.clone(),
                        operation_id: child.operation_id,
                    }),
                    keys,
                })
            }
            RenewalAdmission::Start => {
                let algorithm = request
                    .key_algorithm
                    .unwrap_or(current_record.key_algorithm);
                let definition = IssueRequest {
                    challenge: current_record.challenge,
                    solver_id: current_record.solver_id.clone(),
                    solver_config: current_record.solver_config.clone(),
                    name: name.clone(),
                    identifiers: current_record.identifiers.clone(),
                    key_algorithm: algorithm,
                    profile: current_record.profile.clone(),
                    chain_selection: current_record.chain_selection.clone(),
                    account_name: current_record.account_name.clone(),
                };
                definition.validate()?;
                let material = certificate::generate(&definition.identifiers, algorithm)?;
                let chain =
                    current_chain.ok_or_else(|| issue_error("in_use certificate chain missing"))?;
                let renewal_of = RenewalPredecessor {
                    operation_id: current_record.operation_id.clone(),
                    certificate_id: identifier_from_certificate(&chain)?,
                    retained_validation: current_record.retained_validation_requirements(),
                };
                let operation_id = next_operation_id();
                let record = IssueRecord::initial(
                    definition,
                    account,
                    operation_id.clone(),
                    Some(renewal_of),
                    now,
                )?;
                let keys = KeyHistory::new(&current_record, &records, algorithm, now);
                self.state
                    .generations
                    .lock()
                    .map_err(|_| issue_error("issue state unavailable"))?
                    .push(GenerationState {
                        record,
                        key: material.key,
                        csr: material.csr,
                        chain: None,
                    });
                Ok(RenewalPreparation::Ready {
                    session: Box::new(IssueStoreSession {
                        state: self.state.clone(),
                        name: name.clone(),
                        operation_id,
                    }),
                    keys,
                })
            }
        }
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
        let in_use = self
            .state
            .in_use
            .lock()
            .map_err(|_| issue_error("issue selection unavailable"))?;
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
                        selection: selection_for(&in_use, &generation.record),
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
