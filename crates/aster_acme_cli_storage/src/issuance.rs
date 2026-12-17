//! Private issuance generations, fixed key/CSR, and atomic `in_use`-generation selection.
use crate::{
    state_file::{FileError, atomic_write, read_private},
    toml_file::{self, FileLease, LockMode},
};
use aster_acme::issuance::LeaseKind;
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile, StoreLimit};
use aster_acme::storage::issuance::{IssueSession, IssueStore};
use aster_acme::storage::query::IssueQuery;
use aster_acme::{
    account::AccountRecord,
    issuance::{
        CertificateName, DefinitionIdentity, IssueError, IssueRecord, IssueRequest, certificate,
    },
};
use aster_acme_core::{local_name::ProviderName, workflow::IssuancePhase};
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

/// What storage needs to know about a saved solver: whether it publishes
/// through a DNS provider profile, and which one. The CLI owns every other
/// solver ID; unknown or malformed values stay readable as [`SavedSolver::Other`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SavedSolver {
    /// The `dns_provider` solver. `None` when the saved configuration names no
    /// valid profile; such a record references no profile.
    DnsProvider(Option<ProviderName>),
    /// Any other solver.
    Other,
}

impl SavedSolver {
    /// The saved solver ID of the DNS provider solver.
    pub const DNS_PROVIDER_ID: &'static str = "dns_provider";

    /// Classify a saved `solver_id` and `solver_config` pair.
    #[must_use]
    pub fn of(solver_id: &str, solver_config: &serde_json::Value) -> Self {
        if solver_id != Self::DNS_PROVIDER_ID {
            return Self::Other;
        }
        Self::DnsProvider(
            solver_config
                .get("provider_instance_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|name| name.parse().ok()),
        )
    }

    /// Whether this solver publishes through the named provider profile.
    #[must_use]
    pub fn uses_profile(&self, profile: &str) -> bool {
        matches!(self, Self::DnsProvider(Some(name)) if name.as_str() == profile)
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
        .map_err(file_error(
            &self.root,
            self.root.join(".locks/certificates"),
            StoreFile::Lock,
        ))?;
        let slot = self.slot(name);
        let lease = tokio::task::spawn_blocking(move || {
            let lease = toml_file::lock(&path, LockMode::Exclusive).map_err(|error| {
                toml_file::lease_error(error, data_dir(&slot), &path, LeaseKind::Certificate)
            })?;
            if slot.join("cert.toml").is_file() {
                removal::ensure_idle(&slot)?;
                publication::recover_selection(&slot)?;
            }
            Ok::<_, IssueError>(lease)
        })
        .await
        .map_err(|_| worker(&self.root, self.slot(name)))??;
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
    /// The managed definition every generation must match. `key_algorithm` is
    /// the default for new generations, so it is not part of this identity.
    fn identity(&self) -> DefinitionIdentity<'_> {
        DefinitionIdentity {
            name: &self.name,
            identifiers: &self.identifiers,
            profile: self.profile.as_deref(),
            account_name: &self.account_name,
            account_id: &self.account_id,
            directory: &self.directory,
            challenge: self.challenge,
            solver_id: &self.solver_id,
            solver_config: &self.solver_config,
        }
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
        if record.generation_identity() != self.initial.generation_identity() {
            return Err(corrupt(
                data_dir(&self.slot),
                self.generation.join("operation.toml"),
                StoreFile::Journal,
                "the saved issuance identity changed",
            ));
        }
        Ok(())
    }
}

/// A managed path as the operator sees it: relative to the data directory
/// `data`, or unchanged when it lies outside it.
pub(crate) fn shown(data: &Path, path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    match path.strip_prefix(data) {
        Ok(relative) if relative.as_os_str().is_empty() => PathBuf::from("."),
        Ok(relative) => relative.to_path_buf(),
        Err(_) => path.to_path_buf(),
    }
}

/// Data directory of a certificate directory, which is always
/// `<data-dir>/certs/<name>` ([`CliIssueStore::slot`]).
pub(crate) fn data_dir(slot: &Path) -> &Path {
    slot.parent().and_then(Path::parent).unwrap_or(slot)
}

/// Data directory of an entry directly inside a certificate directory, such
/// as a generation `<data-dir>/certs/<name>/<generation>` or the `in_use` view.
pub(crate) fn entry_data_dir(entry: &Path) -> &Path {
    data_dir(entry.parent().unwrap_or(entry))
}

/// Data directory of a file inside a generation, such as its journal
/// `<data-dir>/certs/<name>/<generation>/operation.toml`.
pub(crate) fn journal_data_dir(file: &Path) -> &Path {
    entry_data_dir(file.parent().unwrap_or(file))
}

fn corrupt(
    data: &Path,
    path: impl AsRef<Path>,
    file: StoreFile,
    detail: &'static str,
) -> IssueError {
    CertStoreError::Corrupt {
        file,
        path: shown(data, path),
        detail,
    }
    .into()
}

fn io_error(
    data: &Path,
    path: impl AsRef<Path>,
    file: StoreFile,
    detail: &'static str,
) -> IssueError {
    CertStoreError::Io {
        file,
        path: shown(data, path),
        detail,
    }
    .into()
}

/// Saved certificate artifacts that fail a certificate check are corrupt.
fn artifact_check(
    data: &Path,
    path: impl AsRef<Path>,
) -> impl FnOnce(aster_acme::issuance::certificate::CertificateError) -> IssueError {
    let path = shown(data, path);
    move |error| {
        CertStoreError::Corrupt {
            file: StoreFile::Artifacts,
            path,
            detail: error.0,
        }
        .into()
    }
}

/// Name the managed file and its path in a typed [`FileError`].
pub(crate) fn file_error(
    data: &Path,
    path: impl AsRef<Path>,
    file: StoreFile,
) -> impl FnOnce(FileError) -> IssueError {
    let directory = shown(data, path.as_ref().parent().unwrap_or(data));
    let path = shown(data, path);
    move |error| {
        match error {
            FileError::NotFound => CertStoreError::Missing { file, path },
            FileError::TooLarge => CertStoreError::Corrupt {
                file,
                path,
                detail: "exceeds its size limit",
            },
            FileError::Unsafe => CertStoreError::Unsafe { file, path },
            FileError::UnsafeDirectory => CertStoreError::Unsafe {
                file: holder(file),
                path: directory,
            },
            FileError::Io => CertStoreError::Io {
                file,
                path,
                detail: "cannot be read or written",
            },
        }
        .into()
    }
}

/// Kind of the directory that holds a managed file.
const fn holder(file: StoreFile) -> StoreFile {
    match file {
        StoreFile::Configuration | StoreFile::Generation | StoreFile::Catalog => StoreFile::Catalog,
        StoreFile::Journal
        | StoreFile::CertificateKey
        | StoreFile::Csr
        | StoreFile::Manifest
        | StoreFile::Artifacts
        | StoreFile::Deployment
        | StoreFile::Revocation => StoreFile::Generation,
        StoreFile::View => StoreFile::View,
        StoreFile::Marker => StoreFile::Marker,
        StoreFile::Lock => StoreFile::Lock,
    }
}

/// A blocking storage task for `path` stopped before reporting.
pub(crate) fn worker(data: &Path, path: impl AsRef<Path>) -> IssueError {
    CertStoreError::Worker {
        path: shown(data, path),
    }
    .into()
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
fn managed_file_present(data: &Path, path: &Path, file: StoreFile) -> Result<bool, IssueError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(io_error(data, path, file, "cannot be inspected")),
    }
}

fn read_journal(path: &Path) -> Result<IssueRecord, IssueError> {
    let bytes = read_private(path, MAX_JOURNAL).map_err(file_error(
        journal_data_dir(path),
        &path,
        StoreFile::Journal,
    ))?;
    let mut stored: Journal = toml::from_str(std::str::from_utf8(&bytes).map_err(|_| {
        corrupt(
            journal_data_dir(path),
            path,
            StoreFile::Journal,
            "not UTF-8",
        )
    })?)
    .map_err(|_| {
        corrupt(
            journal_data_dir(path),
            path,
            StoreFile::Journal,
            "cannot be parsed",
        )
    })?;
    if let Some(encoded) = stored.order_json {
        stored.operation.order = Some(serde_json::from_str(&encoded).map_err(|_| {
            corrupt(
                journal_data_dir(path),
                path,
                StoreFile::Journal,
                "the order snapshot cannot be parsed",
            )
        })?);
    }
    if let Some(encoded) = stored.authorizations_json {
        let mut snapshot: serde_json::Value = serde_json::from_str(&encoded).map_err(|_| {
            corrupt(
                journal_data_dir(path),
                path,
                StoreFile::Journal,
                "the authorization snapshot cannot be parsed",
            )
        })?;
        upgrade_alpha4_receipts(path, &mut snapshot)?;
        if has_null_plan_ttl(&snapshot) {
            return Err(IssueError::from(CertStoreError::NullPublicationTtl {
                path: crate::issuance::shown(journal_data_dir(path), path),
            }));
        }
        stored.operation.authorizations = serde_json::from_value(snapshot).map_err(|_| {
            corrupt(
                journal_data_dir(path),
                path,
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
            journal_data_dir(path),
            path,
            StoreFile::Journal,
            "unsupported version or invalid identity",
        ));
    }
    Ok(stored.operation)
}

/// Receipts written by v0.1.0-alpha.4 repeated the plan's route (`record_name`,
/// `cname_chain`). The plan is frozen before any write, so check the copy still matches it
/// and drop it.
// TODO(v0.1.0-beta.1): remove with alpha.4 journal support.
fn upgrade_alpha4_receipts(
    path: &Path,
    authorizations: &mut serde_json::Value,
) -> Result<(), IssueError> {
    let Some(authorizations) = authorizations.as_array_mut() else {
        return Ok(());
    };
    for authorization in authorizations {
        let plan = authorization.get("publication_plan").cloned();
        let Some(receipt) = authorization
            .get_mut("publication_receipt")
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };
        match (receipt.remove("record_name"), receipt.remove("cname_chain")) {
            (None, None) => {}
            (Some(name), Some(chain))
                if plan.as_ref().and_then(|plan| plan.get("name")) == Some(&name)
                    && plan.as_ref().and_then(|plan| plan.get("cname_chain")) == Some(&chain) => {}
            _ => {
                return Err(corrupt(
                    journal_data_dir(path),
                    path,
                    StoreFile::Journal,
                    "authorizations_json[].publication_receipt record_name and cname_chain do not match publication_plan",
                ));
            }
        }
    }
    Ok(())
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
            serde_json::to_string(&order).map_err(|_| {
                io_error(
                    journal_data_dir(path),
                    path,
                    StoreFile::Journal,
                    "cannot encode the order snapshot",
                )
            })
        })
        .transpose()?;
    let authorizations_json = if operation.authorizations.is_empty() {
        None
    } else {
        Some(
            serde_json::to_string(&std::mem::take(&mut operation.authorizations)).map_err(
                |_| {
                    io_error(
                        journal_data_dir(path),
                        path,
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
    .map_err(|_| {
        io_error(
            journal_data_dir(path),
            path,
            StoreFile::Journal,
            "cannot encode the journal",
        )
    })?;
    toml_file::write_text(
        path,
        &format!("# Managed by aster-acme. DO NOT EDIT this file.\n{text}"),
        1024 * 1024,
    )
    .map_err(file_error(journal_data_dir(path), path, StoreFile::Journal))
}

fn selection(slot: &Path) -> Result<CertificateConfig, IssueError> {
    let bytes = read_private(&slot.join("cert.toml"), 64 * 1024).map_err(file_error(
        crate::issuance::data_dir(slot),
        &slot.join("cert.toml"),
        StoreFile::Configuration,
    ))?;
    let config: CertificateConfig = toml::from_str(std::str::from_utf8(&bytes).map_err(|_| {
        corrupt(
            crate::issuance::data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "the configuration is invalid",
        )
    })?)
    .map_err(|_| {
        corrupt(
            crate::issuance::data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "cannot be parsed",
        )
    })?;
    if config.version != 1 {
        return Err(corrupt(
            crate::issuance::data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "unsupported version",
        ));
    }
    if config
        .cert
        .in_use
        .as_deref()
        .is_some_and(|id| !valid_operation_id(id))
    {
        return Err(corrupt(
            crate::issuance::data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "the in_use operation ID is invalid",
        ));
    }
    Ok(config)
}

fn write_selection(slot: &Path, config: &CertificateConfig) -> Result<(), IssueError> {
    let text = toml::to_string_pretty(config).map_err(|_| {
        io_error(
            crate::issuance::data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "cannot encode the configuration",
        )
    })?;
    toml_file::write_text(
        &slot.join("cert.toml"),
        &format!("# Managed by aster-acme. DO NOT EDIT this file.\n{text}"),
        64 * 1024,
    )
    .map_err(file_error(
        crate::issuance::data_dir(slot),
        slot.join("cert.toml"),
        StoreFile::Configuration,
    ))
}

fn check_material(generation: &Path, record: &IssueRecord) -> Result<(), IssueError> {
    let key = zeroize::Zeroizing::new(
        read_private(&generation.join("private-key.pk8"), 64 * 1024).map_err(file_error(
            crate::issuance::entry_data_dir(generation),
            &generation.join("private-key.pk8"),
            StoreFile::CertificateKey,
        ))?,
    );
    record.key_algorithm.validate_key(&key)?;
    let csr = read_private(&generation.join("request.der"), 64 * 1024).map_err(file_error(
        crate::issuance::entry_data_dir(generation),
        &generation.join("request.der"),
        StoreFile::Csr,
    ))?;
    // Hash manifest binds the exact immutable key and CSR bytes across restart.
    let manifest_path = generation.join("material.sha256");
    let manifest = read_private(&manifest_path, 256).map_err(file_error(
        crate::issuance::entry_data_dir(generation),
        &manifest_path,
        StoreFile::Manifest,
    ))?;
    if manifest != material_digest(&key, &csr).as_bytes() || record.identifiers.is_empty() {
        return Err(corrupt(
            crate::issuance::entry_data_dir(generation),
            manifest_path,
            StoreFile::Manifest,
            "does not match the saved key and CSR",
        ));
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
    crate::state_file::ensure_directory(slot).map_err(file_error(
        crate::issuance::data_dir(slot),
        &slot,
        StoreFile::Catalog,
    ))?;
    let mut records = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (index, entry) in fs::read_dir(slot)
        .map_err(|_| {
            io_error(
                crate::issuance::data_dir(slot),
                slot,
                StoreFile::Generation,
                "cannot enumerate saved requests",
            )
        })?
        .enumerate()
    {
        if index >= 4096 {
            return Err(IssueError::from(CertStoreError::Limit {
                limit: StoreLimit::Scan,
                path: crate::issuance::shown(crate::issuance::data_dir(slot), slot),
            }));
        }
        let entry = entry.map_err(|_| {
            corrupt(
                crate::issuance::data_dir(slot),
                slot,
                StoreFile::Generation,
                "a generation entry is invalid",
            )
        })?;
        if !entry
            .file_type()
            .map_err(|_| {
                io_error(
                    crate::issuance::data_dir(slot),
                    slot,
                    StoreFile::Generation,
                    "cannot inspect the entry type",
                )
            })?
            .is_dir()
        {
            continue;
        }
        let journal = entry.path().join("operation.toml");
        if !managed_file_present(data_dir(slot), &journal, StoreFile::Journal)? {
            continue;
        }
        let record = read_journal(&journal)?;
        if record.name != *name
            || entry.file_name().to_str() != Some(record.generation_name().as_str())
        {
            return Err(corrupt(
                crate::issuance::data_dir(slot),
                &journal,
                StoreFile::Journal,
                "the generation does not match the certificate definition",
            ));
        }
        if !seen.insert(record.operation_id.clone()) {
            return Err(corrupt(
                crate::issuance::data_dir(slot),
                entry.path(),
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
                &self.root,
                self.slot(&request.name),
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
                &self.root,
                self.slot(name),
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
            .map_err(|_| worker(&self.root, self.root.join("certs")))?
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
            return Err(IssueError::from(CertStoreError::NotFound {
                entry: StoreEntry::Request(operation_id.escape_debug().to_string()),
                path: shown(&self.root, self.slot(name)),
            }));
        }
        let lease = self.lease(name).await?;
        let slot = self.slot(name);
        let name = name.clone();
        let operation_id = operation_id.to_owned();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            if matches!(mode, OpenMode::Execution) {
                // A crash after changing the visible view but before committing
                // cert.toml must restore the last catalog-selected generation
                // before any operation can rewrite artifacts.
                publication::recover_selection(&slot)?;
            }
            let mut record = query::read(
                slot.parent().ok_or_else(|| {
                    io_error(
                        crate::issuance::data_dir(&slot),
                        &slot,
                        StoreFile::Catalog,
                        "the catalog has no parent",
                    )
                })?,
                &IssueQuery {
                    name: Some(name.clone()),
                    operation_id: Some(operation_id.clone()),
                    ..IssueQuery::default()
                },
            )?
            .into_iter()
            .next()
            .ok_or_else(|| {
                IssueError::from(CertStoreError::NotFound {
                    entry: StoreEntry::Request(operation_id.clone()),
                    path: crate::issuance::shown(crate::issuance::data_dir(&slot), slot.clone()),
                })
            })?;
            let generation = slot.join(record.generation_name());
            crate::state_file::ensure_directory(&generation).map_err(file_error(
                crate::issuance::data_dir(&slot),
                &generation,
                StoreFile::Generation,
            ))?;
            if record.name != name
                || record.operation_id != operation_id
                || selection(&slot)?.cert.identity() != record.definition_identity()
            {
                return Err(corrupt(
                    crate::issuance::data_dir(&slot),
                    generation.join("operation.toml"),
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
        .map_err(|_| worker(crate::issuance::data_dir(&task_slot), &task_slot))?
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
        if SavedSolver::of(&config.cert.solver_id, &config.cert.solver_config)
            .uses_profile(provider)
        {
            return Ok(true);
        }
    }
    Ok(false)
}
