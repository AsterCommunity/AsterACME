//! Implementation-independent certificate store failures.
//!
//! Each store builds the variant where the failure happens. Display text is
//! sanitized for operators and never names a product command or flag; products
//! choose their own guidance by matching the variant.
use std::path::PathBuf;
use thiserror::Error;

/// Certificate store failure, typed at its source. Every variant names where it
/// happened: the managed path, the account or the deployment.
#[derive(Debug, Error)]
pub enum CertStoreError {
    /// Another operation changed saved certificate state after this operation
    /// read it. Re-reading the latest state and retrying is safe.
    #[error("{state} at {} changed during this operation", path.display())]
    Stale {
        /// What changed.
        state: StaleState,
        /// Certificate directory or file holding that state.
        path: PathBuf,
    },
    /// Issuance and renewal need an active account; the saved account is not.
    #[error("account '{account}' is not active")]
    InactiveAccount {
        /// Local account name bound to the certificate.
        account: String,
    },
    /// The request still owns external DNS records that must be cleaned up
    /// before its journal can be removed.
    #[error("external DNS cleanup is still pending for {}", path.display())]
    CleanupPending {
        /// Generation directory whose journal still owns the records.
        path: PathBuf,
    },
    /// A per-certificate or scan bound was reached.
    #[error("{limit} limit reached at {}", path.display())]
    Limit {
        /// Which bound.
        limit: StoreLimit,
        /// Directory the bound applies to.
        path: PathBuf,
    },
    /// The selected entry does not exist.
    #[error("{entry} not found in {}", path.display())]
    NotFound {
        /// What was selected.
        entry: StoreEntry,
        /// Certificate directory that was searched.
        path: PathBuf,
    },
    /// A managed file is absent although its peers say it must exist.
    #[error("{file} {} is missing", path.display())]
    Missing {
        /// Kind of managed file.
        file: StoreFile,
        /// Its path.
        path: PathBuf,
    },
    /// The certificate configuration selects an `in_use` generation that is
    /// not on disk.
    #[error("{} selects generation {operation}, which is missing", path.display())]
    InUseMissing {
        /// The certificate configuration (`cert.toml`) holding the selection.
        path: PathBuf,
        /// Operation ID of the selected generation.
        operation: String,
    },
    /// A managed path is linked, a special file, or not private.
    #[error("{file} {} is linked, not a regular entry, or not private", path.display())]
    Unsafe {
        /// Kind of managed file.
        file: StoreFile,
        /// Its path.
        path: PathBuf,
    },
    /// A managed file cannot be parsed, exceeds its size bound, or disagrees
    /// with the state that references it.
    #[error("{file} {} is corrupt or inconsistent: {detail}", path.display())]
    Corrupt {
        /// Kind of managed file.
        file: StoreFile,
        /// Its path.
        path: PathBuf,
        /// Sanitized description of the failed check.
        detail: &'static str,
    },
    /// A saved issuance journal has a `null` DNS publication TTL. No release
    /// writes `null`; the value must be an integer number of seconds, where 0
    /// selects the DNS service default.
    #[error(
        "{}: authorizations_json[].publication_plan.ttl_seconds is null; it must be an integer TTL in seconds (0 = DNS service default)",
        path.display()
    )]
    NullPublicationTtl {
        /// Journal containing the null value.
        path: PathBuf,
    },
    /// A previous removal of this certificate stopped before finishing; its
    /// marker and remaining files are retained.
    #[error("a previous removal did not finish; its marker {} is retained", path.display())]
    RemovalIncomplete {
        /// The retained `.removing` marker.
        path: PathBuf,
        /// Whether the marker belongs to an unfinished `--all` removal that the
        /// same scope can finish, or to another removal that needs inspection.
        marker: RemovalMarker,
    },
    /// Filesystem or database failure; operating-system detail is dropped.
    #[error("{file} {} I/O failed: {detail}", path.display())]
    Io {
        /// Kind of managed file or directory.
        file: StoreFile,
        /// Its path.
        path: PathBuf,
        /// Sanitized description of the failed operation.
        detail: &'static str,
    },
    /// A deployment definition was rejected before anything was written.
    #[error("invalid deployment '{deployment}': {detail}")]
    InvalidDeployment {
        /// Deployment name.
        deployment: String,
        /// Which rule the definition breaks.
        detail: String,
    },
    /// The certificate's `in_use` version is unfinished or revoked.
    #[error("the in_use certificate at {} is unfinished or revoked and cannot be deployed", path.display())]
    NotDeployable {
        /// Certificate directory.
        path: PathBuf,
    },
    /// A PKCS#12 deployment has no usable password: none is configured, or the
    /// configured environment variable or file cannot provide one.
    #[error("deployment '{deployment}': {detail}")]
    Pkcs12Password {
        /// Deployment name.
        deployment: String,
        /// Sanitized cause; never contains the password.
        detail: String,
    },
    /// A PKCS#12 bundle could not be encoded from the saved certificate and key.
    #[error("deployment '{deployment}': cannot build the PKCS#12 bundle: {detail}")]
    Pkcs12Encoding {
        /// Deployment name.
        deployment: String,
        /// Sanitized description of the failed step.
        detail: &'static str,
    },
    /// A deployment destination outside the store could not be prepared,
    /// replaced or verified.
    #[error("deployment {stage} failed at {}: {detail}", path.display())]
    Destination {
        /// User-chosen destination path.
        path: PathBuf,
        /// Deployment step that failed.
        stage: DeploymentStage,
        /// Sanitized cause.
        detail: String,
    },
    /// Some destinations were replaced before another replacement failed; the
    /// set may be partial or changed and must not be reloaded.
    #[error(
        "{cause}; replacements completed before failure: {completed:?}; destinations may contain a partial or changed set (the failing replacement may also have taken effect)"
    )]
    PartialDeployment {
        /// Destinations replaced before the failure.
        completed: Vec<PathBuf>,
        /// The failure that stopped the set.
        cause: Box<CertStoreError>,
    },
    /// A blocking storage task stopped before reporting its result.
    #[error("certificate storage task for {} stopped before finishing", path.display())]
    Worker {
        /// Directory the task worked on.
        path: PathBuf,
    },
}

/// What a retained removal marker records about the unfinished removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalMarker {
    /// Left by an unfinished `--all` removal; running the same scope again finishes it.
    All,
    /// Left by another scope, an older release, or an unreadable marker; inspect it first.
    Other,
}

/// Saved state that changed underneath an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleState {
    /// The certificate's `in_use` generation.
    InUse,
    /// The renewal predecessor the operation started from.
    RenewalPredecessor,
    /// The deployment binding being executed.
    DeploymentBinding,
    /// The deployment checkpoint being executed.
    DeploymentCheckpoint,
    /// The certificate selected for revocation.
    RevocationTarget,
}

impl std::fmt::Display for StaleState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InUse => "the in_use certificate selection",
            Self::RenewalPredecessor => "the renewal predecessor",
            Self::DeploymentBinding => "the deployment binding",
            Self::DeploymentCheckpoint => "the deployment checkpoint",
            Self::RevocationTarget => "the revocation target certificate",
        })
    }
}

/// Bound reached by a certificate store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreLimit {
    /// Retained generations of one certificate.
    Generations,
    /// Deployments bound to one certificate.
    Deployments,
    /// Entries scanned in one directory or listing.
    Scan,
    /// Collision retries while allocating a name.
    NameAllocation,
}

impl std::fmt::Display for StoreLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Generations => "certificate generation",
            Self::Deployments => "certificate deployment",
            Self::Scan => "storage scan",
            Self::NameAllocation => "name allocation",
        })
    }
}

/// Entry an operation selected that does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreEntry {
    /// A saved certificate request (generation) by operation ID.
    Request(String),
    /// A deployment by name.
    Deployment(String),
    /// The certificate's `in_use` generation.
    InUse,
}

impl std::fmt::Display for StoreEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(operation) => {
                write!(formatter, "saved certificate request '{operation}'")
            }
            Self::Deployment(name) => write!(formatter, "deployment '{name}'"),
            Self::InUse => formatter.write_str("in_use certificate"),
        }
    }
}

/// Managed certificate store object named in a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFile {
    /// The certificate catalog directory or its entries.
    Catalog,
    /// One certificate's configuration (`cert.toml`).
    Configuration,
    /// One generation directory.
    Generation,
    /// A generation's issuance journal (`operation.toml`).
    Journal,
    /// A generation's fixed certificate private key.
    CertificateKey,
    /// A generation's fixed CSR.
    Csr,
    /// A generation's key/CSR manifest.
    Manifest,
    /// A generation's issued chain and derived artifacts.
    Artifacts,
    /// The published certificate view (link or copy).
    View,
    /// A removal or staging marker.
    Marker,
    /// A deployment checkpoint or ownership record.
    Deployment,
    /// A revocation checkpoint.
    Revocation,
    /// Process lock files.
    Lock,
}

impl std::fmt::Display for StoreFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Catalog => "certificate catalog",
            Self::Configuration => "certificate configuration",
            Self::Generation => "certificate generation",
            Self::Journal => "issuance journal",
            Self::CertificateKey => "certificate key",
            Self::Csr => "certificate CSR",
            Self::Manifest => "certificate key/CSR manifest",
            Self::Artifacts => "certificate artifacts",
            Self::View => "published certificate view",
            Self::Marker => "certificate staging or removal marker",
            Self::Deployment => "deployment state",
            Self::Revocation => "revocation checkpoint",
            Self::Lock => "certificate lock",
        })
    }
}

/// Deployment step named in [`CertStoreError::Destination`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentStage {
    /// Inspecting or preparing the destination before replacement.
    Prepare,
    /// Replacing the destination file.
    Replace,
    /// Verifying the replaced file.
    Verify,
}

impl std::fmt::Display for DeploymentStage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Prepare => "preparation",
            Self::Replace => "replacement",
            Self::Verify => "verification",
        })
    }
}
