//! Private issuance generations, fixed key/CSR, and atomic `in_use`-generation selection.
use crate::{
    state_file::{FileError, atomic_write, read_private},
    toml_file::{self, FileLease, LockMode},
};
use aster_acme::challenge::ChallengeKind;
use aster_acme::issuance::LeaseKind;
use aster_acme::renewal::admission::RenewalRequest;
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile, StoreLimit};
use aster_acme::storage::issuance::{
    IssueSession, IssueStore, ObservationSession, RenewalPreparation,
};
use aster_acme::storage::query::IssueQuery;
use aster_acme::{
    account::AccountRecord,
    issuance::{
        CertificateName, DefinitionIdentity, Generation, IssueError, IssueLifecycle, IssueRecord,
        IssueRequest, Selection, certificate,
    },
};
use aster_acme_core::local_name::ProviderName;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

mod deployment;
mod generation;
mod legacy;
pub mod promotion;
mod publication;
mod query;
mod retry;
pub mod revocation;
mod session;
mod snapshot;
pub use deployment::{
    DeploymentArtifacts, DeploymentBinding, DeploymentDefinition, DeploymentPatch,
    DeploymentPermissions, DeploymentSession, DeploymentTarget,
    validate_id as validate_deployment_id,
};
pub mod removal;
pub use snapshot::{RenewalPreview, RenewalSnapshot};

const MAX_JOURNAL: usize = 1024 * 1024;
const JOURNAL_VERSION: u32 = 2;

aster_forge_macros::str_enum! {
    /// Stable user-facing implementation IDs, saved as `cert.toml` `solver_id`;
    /// protocol method choices remain in ACME. The doc comments are the
    /// interactive menu's descriptions.
    #[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
    #[cfg_attr(feature = "clap", value(rename_all = "snake_case"))]
    pub enum ValidationMethod {
        /// Publish DNS-01 records through a configured native or external backend profile.
        DnsProvider => "dns_provider",
        /// Publish DNS TXT values yourself.
        ManualDns => "manual_dns",
        /// Provision persistent DNS TXT records once, then reuse them for renewals (draft-02).
        DnsPersist => "dns_persist",
        /// Publish HTTP challenge files yourself using your existing HTTP server.
        ManualHttp => "manual_http",
        /// Write HTTP challenge files below the document root of your existing server.
        Webroot => "webroot",
        /// Temporarily serve HTTP-01 challenges without an existing web server.
        Standalone => "standalone",
        /// Temporarily serve TLS-ALPN-01 challenge certificates on a TLS listener.
        TlsAlpn => "tls_alpn",
    }
}

impl ValidationMethod {
    /// The ACME challenge bound to this saved implementation.
    #[must_use]
    pub const fn kind(self) -> ChallengeKind {
        match self {
            Self::ManualDns | Self::DnsProvider => ChallengeKind::Dns01,
            Self::DnsPersist => ChallengeKind::DnsPersist01,
            Self::ManualHttp | Self::Webroot | Self::Standalone => ChallengeKind::Http01,
            Self::TlsAlpn => ChallengeKind::TlsAlpn01,
        }
    }
}

/// Provider ownership, including unrecognized implementations that remain readable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SavedSolver {
    /// The `dns_provider` solver. `None` when the saved configuration names no
    /// valid profile; such a record references no profile.
    DnsProvider(Option<ProviderName>),
    /// Any other solver.
    Other,
}

impl SavedSolver {
    /// Classify only the profile reference, without interpreting CLI-specific settings.
    #[must_use]
    pub fn of(solver_id: &str, solver_config: &serde_json::Value) -> Self {
        match solver_id.parse::<ValidationMethod>() {
            Ok(ValidationMethod::DnsProvider) => Self::DnsProvider(
                solver_config
                    .get("provider_instance_id")
                    .and_then(|value| ProviderName::deserialize(value).ok()),
            ),
            _ => Self::Other,
        }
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

    async fn lock(&self, name: &CertificateName) -> Result<Arc<FileLease>, IssueError> {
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
            toml_file::lock(&path, LockMode::Exclusive).map_err(|error| {
                toml_file::lease_error(error, data_dir(&slot), &path, LeaseKind::Certificate)
            })
        })
        .await
        .map_err(|_| worker(&self.root, self.slot(name)))??;
        Ok(Arc::new(lease))
    }

    async fn lease(&self, name: &CertificateName) -> Result<Arc<FileLease>, IssueError> {
        let lease = self.lock(name).await?;
        self.reconcile_lease(name, Arc::clone(&lease)).await?;
        Ok(lease)
    }

    async fn reconcile_lease(
        &self,
        name: &CertificateName,
        lease: Arc<FileLease>,
    ) -> Result<(), IssueError> {
        let slot = self.slot(name);
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            removal::ensure_idle(&slot)?;
            promotion::reconcile(&slot, &publication::NATIVE)?;
            Ok::<_, IssueError>(())
        })
        .await
        .map_err(|_| worker(&self.root, self.slot(name)))?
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

/// Join a journal with the definition's view of it, read in the same snapshot.
fn generation_of(record: IssueRecord, config: &CertificateConfig) -> Generation {
    let selection = if config.cert.in_use.as_deref() == Some(record.operation_id.as_str()) {
        Selection::InUse
    } else {
        Selection::Historical
    };
    Generation {
        record,
        selection,
        deployments: config.cert.deployments.len(),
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

/// Certificate name of a slot directory, which is always `<data-dir>/certs/<name>`.
pub(crate) fn slot_name(slot: &Path) -> Result<aster_acme::issuance::CertificateName, IssueError> {
    let name = slot
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            corrupt(
                data_dir(slot),
                slot,
                StoreFile::Catalog,
                "a certificate directory name is invalid",
            )
        })?;
    aster_acme::issuance::CertificateName::new(name)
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
    // Dispatch before decoding the operation: a future schema may have no fields in common.
    #[derive(Deserialize)]
    struct Header {
        version: u32,
    }
    let bytes = read_private(path, MAX_JOURNAL).map_err(file_error(
        journal_data_dir(path),
        &path,
        StoreFile::Journal,
    ))?;
    let invalid = |detail| corrupt(journal_data_dir(path), path, StoreFile::Journal, detail);
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("not UTF-8"))?;
    let header: Header = toml::from_str(text).map_err(|_| invalid("cannot be parsed"))?;
    let mut stored: Journal = match header.version {
        1 => legacy::journal_v1(path, text)?,
        JOURNAL_VERSION => toml::from_str(text).map_err(|_| invalid("cannot be parsed"))?,
        _ => return Err(invalid("unsupported version")),
    };
    if let Some(encoded) = stored.order_json {
        stored.operation.order = Some(
            serde_json::from_str(&encoded)
                .map_err(|_| invalid("the order snapshot cannot be parsed"))?,
        );
    }
    if let Some(encoded) = stored.authorizations_json {
        stored.operation.authorizations = serde_json::from_str(&encoded)
            .map_err(|_| invalid("the authorization snapshot cannot be parsed"))?;
    }
    if !valid_operation_id(&stored.operation.operation_id)
        || stored.operation.identifiers.is_empty()
        || stored.operation.identifiers.len() > 100
        || stored.operation.authorizations.len() > 100
    {
        return Err(invalid("unsupported version or invalid identity"));
    }
    Ok(stored.operation)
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
    if config.cert.deployments.iter().any(|binding| {
        binding.checkpoint.phase != aster_acme::deployment::DeploymentPhase::Configured
            && binding.checkpoint.generation.is_none()
    }) {
        return Err(corrupt(
            data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "deployment checkpoint has a phase without generation",
        ));
    }
    if config.cert.deployments.iter().any(|binding| {
        binding.checkpoint.generation.as_deref() == Some("")
            || binding.checkpoint.pending_generation.as_deref() == Some("")
    }) {
        return Err(corrupt(
            data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "deployment checkpoint has an empty generation",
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

#[async_trait]
impl IssueStore for CliIssueStore {
    async fn create(
        &self,
        request: &IssueRequest,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        Ok(Box::new(self.create_generation(request, account).await?))
    }

    async fn renew(
        &self,
        name: &CertificateName,
        request: &RenewalRequest,
        account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        self.renew_generation(name, request, account).await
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

    async fn observe(
        &self,
        name: &CertificateName,
        operation_id: &str,
    ) -> Result<Box<dyn ObservationSession>, IssueError> {
        Ok(Box::new(
            self.open_session(name, operation_id, OpenMode::Observation)
                .await?,
        ))
    }

    async fn certificate_names(&self) -> Result<Vec<CertificateName>, IssueError> {
        let root = self.root.join("certs");
        tokio::task::spawn_blocking(move || query::names(&root))
            .await
            .map_err(|_| worker(&self.root, self.root.join("certs")))?
    }

    async fn query(&self, query: IssueQuery) -> Result<Vec<Generation>, IssueError> {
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
            let record = query::read(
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
            })?
            .record;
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
                let selected =
                    selection(&slot)?.cert.in_use.as_deref() == Some(record.operation_id.as_str());
                if selected {
                    promotion::require_completed(
                        &slot,
                        &record.generation_name(),
                        &publication::NATIVE,
                    )?;
                } else if matches!(record.lifecycle, IssueLifecycle::Completed { .. }) {
                    promotion::validate_generation_artifacts(&generation, &record)?;
                }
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
