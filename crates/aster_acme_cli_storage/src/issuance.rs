//! Private issuance generations, fixed key/CSR, and atomic `in_use`-generation selection.
use crate::{
    state_file::{FileError, atomic_write, read_private},
    toml_file::{self, FileLease, LockError, LockMode},
};
use aster_acme::issuance::LeaseKind;
use aster_acme::storage::issuance::{
    CertStoreError, StaleState, StoreEntry, StoreFile, StoreLimit,
};
use aster_acme::storage::issuance::{IssueSession, IssueStore};
use aster_acme::storage::query::IssueQuery;
use aster_acme::{
    account::AccountRecord,
    issuance::{CertificateName, IssueError, IssueRecord, IssueRequest, certificate},
};
use aster_acme_core::workflow::{IssuancePhase, SubmissionState};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

mod deployment;
mod generation;
mod publication;
mod query;
mod retry;
pub mod revocation;
mod session;
use crate::issuance::generation::Initialization;
pub use deployment::{
    DeploymentArtifacts, DeploymentBinding, DeploymentDefinition, DeploymentPatch,
    DeploymentPermissions, DeploymentSession, DeploymentTarget,
    validate_id as validate_deployment_id,
};
pub mod removal;

const MAX_JOURNAL: usize = 1024 * 1024;
const JOURNAL_VERSION: u32 = 1;

/// Solver classification recorded with saved challenge publications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderSolverId {
    /// Current built-in DNS provider solver (`dns_provider`).
    Current,
    /// Any other or unrecognized saved solver ID.
    Other,
}

impl ProviderSolverId {
    /// Classify a persisted solver ID; unknown values stay readable instead of failing.
    #[must_use]
    pub fn from_saved_id(id: &str) -> Self {
        match id {
            "dns_provider" => Self::Current,
            _ => Self::Other,
        }
    }
}

/// Local certificate catalog. Names and operation IDs are validated before joining paths.
#[derive(Clone)]
pub struct CliIssueStore {
    root: PathBuf,
}

impl CliIssueStore {
    /// Open a catalog without writing files; execution creates private directories under lease.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn slot(&self, name: &CertificateName) -> PathBuf {
        self.root.join("certs").join(name.as_str())
    }

    async fn lease(&self, name: &CertificateName) -> Result<Arc<FileLease>, IssueError> {
        let path = toml_file::object_lock(
            &self.root,
            toml_file::ObjectKind::Certificate,
            name.as_str(),
        )
        .map_err(file_error(StoreFile::Lock))?;
        let slot = self.slot(name);
        let lease = tokio::task::spawn_blocking(move || {
            let lease =
                toml_file::lock(&path, LockMode::Exclusive).map_err(|error| match error {
                    LockError::Busy => IssueError::LeaseUnavailable(LeaseKind::Certificate),
                    LockError::Io => io_error(StoreFile::Lock, "cannot lock the certificate"),
                })?;
            if slot.join("cert.toml").is_file() {
                removal::ensure_idle(&slot)?;
                publication::recover_selection(&slot)?;
            }
            Ok::<_, IssueError>(lease)
        })
        .await
        .map_err(|_| IssueError::from(CertStoreError::Worker))??;
        Ok(Arc::new(lease))
    }
}

#[derive(Serialize, Deserialize)]
struct Journal<T = IssueRecord> {
    version: u32,
    operation: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    order_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorizations_json: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct CertificateConfig {
    version: u32,
    cert: CertificateSelection,
}
#[derive(Serialize, Deserialize)]
struct CertificateSelection {
    name: CertificateName,
    identifiers: Vec<aster_acme::identifier::Identifier>,
    key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preferred_chain: Option<aster_acme::issuance::ChainName>,
    account_name: String,
    account_id: String,
    directory: aster_acme_protocol::url::AcmeUrl,
    challenge: aster_acme::challenge::ChallengeKind,
    solver_config: serde_json::Value,
    solver_id: String,
    in_use: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deployments: Vec<deployment::DeploymentBinding>,
}

impl CertificateSelection {
    /// Check a generation against the managed definition. `key_algorithm` is
    /// the default for new generations (the first request's choice, then the
    /// last promoted generation's), so it is deliberately not part of this
    /// identity: an unfinished generation from an explicit algorithm change
    /// keeps its own choice until it is promoted.
    fn matches_record(&self, record: &IssueRecord) -> bool {
        self.name == record.name
            && self.identifiers == record.identifiers
            && self.profile == record.profile
            && self.account_name == record.account_name
            && self.account_id == record.account_id
            && self.directory == record.directory
            && self.challenge == record.challenge
            && self.solver_id == record.solver_id
            && self.solver_config == record.solver_config
    }
}

#[derive(Clone)]
struct Session {
    slot: PathBuf,
    generation: PathBuf,
    lease: Arc<FileLease>,
    initial: IssueRecord,
    io: Arc<tokio::sync::Mutex<()>>,
}

impl Session {
    fn new(
        slot: PathBuf,
        generation: PathBuf,
        lease: Arc<FileLease>,
        initial: IssueRecord,
    ) -> Self {
        Self {
            slot,
            generation,
            lease,
            initial,
            io: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn verify_identity(&self, record: &IssueRecord) -> Result<(), IssueError> {
        if record.operation_id != self.initial.operation_id
            || record.name != self.initial.name
            || record.account_name != self.initial.account_name
            || record.account_id != self.initial.account_id
            || record.created_at != self.initial.created_at
            || record.directory != self.initial.directory
            || record.account_url != self.initial.account_url
            || record.account_thumbprint != self.initial.account_thumbprint
            || record.challenge != self.initial.challenge
            || record.solver_config != self.initial.solver_config
            || record.solver_id != self.initial.solver_id
            || record.renewal_of != self.initial.renewal_of
            || record.identifiers != self.initial.identifiers
            || record.profile != self.initial.profile
            || record.key_algorithm != self.initial.key_algorithm
        {
            return Err(corrupt(
                StoreFile::Journal,
                "the saved issuance identity changed",
            ));
        }
        Ok(())
    }
}

fn corrupt(file: StoreFile, detail: &'static str) -> IssueError {
    CertStoreError::Corrupt { file, detail }.into()
}

fn io_error(file: StoreFile, detail: &'static str) -> IssueError {
    CertStoreError::Io { file, detail }.into()
}

/// Name the managed file in a typed [`FileError`].
fn file_error(file: StoreFile) -> impl Fn(FileError) -> IssueError {
    move |error| {
        match error {
            FileError::NotFound => CertStoreError::Missing { file },
            FileError::TooLarge => CertStoreError::Corrupt {
                file,
                detail: "exceeds its size limit",
            },
            FileError::Unsafe => CertStoreError::Unsafe { file },
            FileError::Io => CertStoreError::Io {
                file,
                detail: "cannot be read or written",
            },
        }
        .into()
    }
}

fn new_operation_id() -> Result<String, IssueError> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut random = [0_u8; 32];
    aws_lc_rs::rand::fill(&mut random).map_err(|_| aster_acme::crypto::CryptoError::Randomness)?;
    Ok(URL_SAFE_NO_PAD.encode(random))
}

/// IDs are opaque 32-byte base64url random values generated locally, never CA paths.
#[must_use]
pub fn valid_operation_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

// Only our marker names establish ownership; sibling files/directories are unrelated.
// symlink_metadata observes a broken managed symlink too, so readers reject it explicitly.
fn managed_file_present(path: &Path) -> Result<bool, IssueError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(io_error(
            StoreFile::Generation,
            "cannot inspect a managed file",
        )),
    }
}

fn read_journal(path: &Path) -> Result<IssueRecord, IssueError> {
    let bytes = read_private(path, MAX_JOURNAL).map_err(file_error(StoreFile::Journal))?;
    let mut stored: Journal = toml::from_str(
        std::str::from_utf8(&bytes).map_err(|_| corrupt(StoreFile::Journal, "not UTF-8"))?,
    )
    .map_err(|_| corrupt(StoreFile::Journal, "cannot be parsed"))?;
    if let Some(encoded) = stored.order_json {
        stored.operation.order = Some(
            serde_json::from_str(&encoded)
                .map_err(|_| corrupt(StoreFile::Journal, "the order snapshot cannot be parsed"))?,
        );
    }
    if let Some(encoded) = stored.authorizations_json {
        let snapshot: serde_json::Value = serde_json::from_str(&encoded).map_err(|_| {
            corrupt(
                StoreFile::Journal,
                "the authorization snapshot cannot be parsed",
            )
        })?;
        if has_null_plan_ttl(&snapshot) {
            return Err(IssueError::from(CertStoreError::NullPublicationTtl));
        }
        stored.operation.authorizations = serde_json::from_value(snapshot).map_err(|_| {
            corrupt(
                StoreFile::Journal,
                "the authorization snapshot cannot be parsed",
            )
        })?;
    }
    if stored.version != JOURNAL_VERSION
        || !valid_operation_id(&stored.operation.operation_id)
        || stored.operation.identifiers.is_empty()
        || stored.operation.identifiers.len() > 100
        || stored.operation.authorizations.len() > 100
    {
        return Err(corrupt(
            StoreFile::Journal,
            "unsupported version or invalid identity",
        ));
    }
    Ok(stored.operation)
}

// A requested TTL is an integer where 0 is the DNS service default; a null plan TTL was
// never written by a release, so name the field instead of reporting generic corruption.
fn has_null_plan_ttl(authorizations: &serde_json::Value) -> bool {
    authorizations.as_array().is_some_and(|authorizations| {
        authorizations.iter().any(|authorization| {
            authorization
                .get("publication_plan")
                .and_then(|plan| plan.get("ttl_seconds"))
                .is_some_and(serde_json::Value::is_null)
        })
    })
}

fn write_journal(path: &Path, record: &IssueRecord) -> Result<(), IssueError> {
    let mut operation = record.clone();
    let order_json = operation
        .order
        .take()
        .map(|order| {
            serde_json::to_string(&order)
                .map_err(|_| io_error(StoreFile::Journal, "cannot encode the order snapshot"))
        })
        .transpose()?;
    let authorizations_json = if operation.authorizations.is_empty() {
        None
    } else {
        Some(
            serde_json::to_string(&std::mem::take(&mut operation.authorizations)).map_err(
                |_| {
                    io_error(
                        StoreFile::Journal,
                        "cannot encode the authorization snapshot",
                    )
                },
            )?,
        )
    };
    let text = toml::to_string_pretty(&Journal {
        version: JOURNAL_VERSION,
        operation: &operation,
        order_json,
        authorizations_json,
    })
    .map_err(|_| io_error(StoreFile::Journal, "cannot encode the journal"))?;
    toml_file::write_text(
        path,
        &format!("# Managed by aster-acme. DO NOT EDIT this file.\n{text}"),
        1024 * 1024,
    )
    .map_err(|_| io_error(StoreFile::Journal, "cannot persist the journal"))
}

fn selection(slot: &Path) -> Result<CertificateConfig, IssueError> {
    let bytes = read_private(&slot.join("cert.toml"), 64 * 1024)
        .map_err(file_error(StoreFile::Configuration))?;
    let config: CertificateConfig = toml::from_str(
        std::str::from_utf8(&bytes)
            .map_err(|_| corrupt(StoreFile::Configuration, "the configuration is invalid"))?,
    )
    .map_err(|_| corrupt(StoreFile::Configuration, "cannot be parsed"))?;
    if config.version != 1
        || config
            .cert
            .in_use
            .as_deref()
            .is_some_and(|id| !valid_operation_id(id))
    {
        return Err(corrupt(StoreFile::Configuration, "unsupported version"));
    }
    Ok(config)
}

fn write_selection(slot: &Path, config: &CertificateConfig) -> Result<(), IssueError> {
    let text = toml::to_string_pretty(config)
        .map_err(|_| io_error(StoreFile::Configuration, "cannot encode the configuration"))?;
    toml_file::write_text(
        &slot.join("cert.toml"),
        &format!("# Managed by aster-acme. DO NOT EDIT this file.\n{text}"),
        64 * 1024,
    )
    .map_err(|_| {
        io_error(
            StoreFile::Configuration,
            "cannot persist the in_use selection",
        )
    })
}

fn check_material(generation: &Path, record: &IssueRecord) -> Result<(), IssueError> {
    let key = zeroize::Zeroizing::new(
        read_private(&generation.join("private-key.pk8"), 64 * 1024)
            .map_err(file_error(StoreFile::CertificateKey))?,
    );
    record.key_algorithm.validate_key(&key)?;
    let csr = read_private(&generation.join("request.der"), 64 * 1024)
        .map_err(file_error(StoreFile::Csr))?;
    // Hash manifest binds the exact immutable key and CSR bytes across restart.
    let manifest = read_private(&generation.join("material.sha256"), 256).map_err(|_| {
        IssueError::from(CertStoreError::Missing {
            file: StoreFile::Manifest,
        })
    })?;
    if manifest != material_digest(&key, &csr).as_bytes() || record.identifiers.is_empty() {
        return Err(IssueError::from(CertStoreError::Stale(
            StaleState::GenerationMaterial,
        )));
    }
    Ok(())
}

fn material_digest(key: &[u8], csr: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest as _, Sha256};
    let mut digest = Sha256::new();
    digest.update(key);
    digest.update(csr);
    URL_SAFE_NO_PAD.encode(digest.finalize())
}

fn read_generations(slot: &Path, name: &CertificateName) -> Result<Vec<IssueRecord>, IssueError> {
    crate::state_file::ensure_directory(slot).map_err(file_error(StoreFile::Catalog))?;
    let mut records = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (index, entry) in fs::read_dir(slot)
        .map_err(|_| io_error(StoreFile::Generation, "cannot enumerate saved requests"))?
        .enumerate()
    {
        if index >= 4096 {
            return Err(IssueError::from(CertStoreError::Limit(StoreLimit::Scan)));
        }
        let entry =
            entry.map_err(|_| corrupt(StoreFile::Generation, "a generation entry is invalid"))?;
        if !entry
            .file_type()
            .map_err(|_| io_error(StoreFile::Generation, "cannot inspect the entry type"))?
            .is_dir()
        {
            continue;
        }
        let journal = entry.path().join("operation.toml");
        if !managed_file_present(&journal)? {
            continue;
        }
        let record = read_journal(&journal)?;
        if record.name != *name
            || entry.file_name().to_str() != Some(record.generation_name().as_str())
        {
            return Err(corrupt(
                StoreFile::Journal,
                "the generation does not match the certificate definition",
            ));
        }
        if !seen.insert(record.operation_id.clone()) {
            return Err(corrupt(
                StoreFile::Generation,
                "two generations share one operation ID",
            ));
        }
        records.push(record);
    }
    Ok(records)
}

/// A renewal check can legitimately finish without a new generation.
pub enum RenewalPreparation {
    /// Existing `in_use` is not due; no request/key artifacts were created.
    NotDue(Box<IssueRecord>),
    /// New or recovered generation with its exclusive lease.
    Ready(Box<dyn IssueSession>),
}

impl CliIssueStore {
    /// Prepare or resume a renewal under its certificate lease, applying the `in_use`
    /// version and due-time checks before creating keys or any remote side effects.
    ///
    /// `key_algorithm` is an explicit algorithm for the new generation; `None` keeps
    /// the managed definition's. An algorithm that differs from `in_use` is an early
    /// request like `immediate`. The definition adopts the new algorithm only when
    /// that generation is promoted to `in_use`; until then (and if the CA rejects
    /// it) later renewals keep the definition's algorithm, while an unfinished
    /// generation always resumes with its own recorded algorithm.
    ///
    /// # Errors
    /// Returns `RenewalPreparation::NotDue` without artifact writes; rejects stale
    /// `in_use`, the admission barriers (uncertain revocation, CA Retry-After,
    /// uncertain prior result) and an unfinished renewal generated with another
    /// algorithm than the one explicitly requested.
    pub async fn prepare_renewal(
        &self,
        name: &CertificateName,
        expected_in_use: &str,
        immediate: bool,
        key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
        account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        self.initialize(
            Initialization::Scheduled {
                name: name.clone(),
                expected_in_use: expected_in_use.into(),
                immediate,
                key_algorithm,
            },
            account,
        )
        .await
    }
}

#[async_trait]
impl IssueStore for CliIssueStore {
    async fn create(
        &self,
        request: &IssueRequest,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        match self
            .initialize(Initialization::New(request.clone()), account)
            .await?
        {
            RenewalPreparation::Ready(session) => Ok(session),
            RenewalPreparation::NotDue(_) => Err(corrupt(
                StoreFile::Journal,
                "a new request returned renewal timing",
            )),
        }
    }

    async fn renew(
        &self,
        name: &CertificateName,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        match self
            .initialize(Initialization::Renewal(name.clone()), account)
            .await?
        {
            RenewalPreparation::Ready(session) => Ok(session),
            RenewalPreparation::NotDue(_) => Err(corrupt(
                StoreFile::Journal,
                "an unconditional renewal returned renewal timing",
            )),
        }
    }

    async fn open(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        Ok(Box::new(
            self.open_session(name, operation_id, OpenMode::Execution)
                .await?,
        ))
    }

    async fn open_observation(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        Ok(Box::new(
            self.open_session(name, operation_id, OpenMode::Observation)
                .await?,
        ))
    }

    async fn query(&self, query: IssueQuery) -> Result<Vec<IssueRecord>, IssueError> {
        let root = self.root.join("certs");
        tokio::task::spawn_blocking(move || query::read(&root, &query))
            .await
            .map_err(|_| IssueError::from(CertStoreError::Worker))?
    }
}

#[derive(Clone, Copy)]
enum OpenMode {
    Execution,
    Observation,
}
impl CliIssueStore {
    async fn open_session(
        &self,
        name: &CertificateName,
        operation_id: &str,
        mode: OpenMode,
    ) -> Result<Session, IssueError> {
        if !valid_operation_id(operation_id) {
            return Err(corrupt(StoreFile::Journal, "the operation ID is invalid"));
        }
        let lease = self.lease(name).await?;
        let slot = self.slot(name);
        let name = name.clone();
        let operation_id = operation_id.to_owned();
        tokio::task::spawn_blocking(move || {
            if matches!(mode, OpenMode::Execution) {
                // A crash after changing the visible view but before committing
                // cert.toml must restore the last catalog-selected generation
                // before any operation can rewrite artifacts.
                publication::recover_selection(&slot)?;
            }
            let mut record = query::read(
                slot.parent()
                    .ok_or_else(|| io_error(StoreFile::Catalog, "the catalog has no parent"))?,
                &IssueQuery {
                    name: Some(name.clone()),
                    operation_id: Some(operation_id.clone()),
                    ..IssueQuery::default()
                },
            )?
            .into_iter()
            .next()
            .ok_or_else(|| IssueError::from(CertStoreError::NotFound(StoreEntry::Request)))?;
            let generation = slot.join(record.generation_name());
            crate::state_file::ensure_directory(&generation)
                .map_err(file_error(StoreFile::Generation))?;
            if record.name != name
                || record.operation_id != operation_id
                || !selection(&slot)?.cert.matches_record(&record)
            {
                return Err(corrupt(
                    StoreFile::Journal,
                    "the journal does not match its path",
                ));
            }
            if matches!(mode, OpenMode::Execution) {
                check_material(&generation, &record)?;
                if matches!(record.phase, IssuancePhase::Downloading) {
                    session::recover_committed_download(&slot, &generation, &mut record)?;
                }
            }
            if matches!(mode, OpenMode::Execution)
                && matches!(record.phase, IssuancePhase::Completed)
            {
                session::validate_generation_artifacts(&generation, &record)?;
            }
            Ok(Session::new(slot, generation, lease, record))
        })
        .await
        .map_err(|_| IssueError::from(CertStoreError::Worker))?
    }
}

#[cfg(test)]
mod tests;

/// Inspect immutable certificate definitions while the provider registry is exclusively locked.
///
/// # Errors
/// Returns an error when the inventory is unsafe, unreadable or malformed.
pub fn provider_referenced(root: &Path, provider: &str) -> std::io::Result<bool> {
    let directory = root.join("certs");
    if !directory.exists() {
        return Ok(false);
    }
    crate::state_file::ensure_directory(&directory)?;
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if CertificateName::new(name).is_err() {
            continue;
        }
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let slot = entry.path();
        let path = slot.join("cert.toml");
        if !path.try_exists()? {
            continue;
        }
        let config = selection(&slot)
            .map_err(|_| std::io::Error::other("cannot verify certificate provider references"))?;
        if ProviderSolverId::from_saved_id(&config.cert.solver_id) == ProviderSolverId::Current
            && config
                .cert
                .solver_config
                .get("provider_instance_id")
                .and_then(serde_json::Value::as_str)
                == Some(provider)
        {
            return Ok(true);
        }
    }
    Ok(false)
}
