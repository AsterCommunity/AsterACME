//! Private, per-profile storage for external and built-in DNS providers.

use aster_acme::issuance::{IssueError, LeaseKind};
use aster_acme_dns::RequestedTtl;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

const PROFILE_VERSION: u32 = 1;
const PROFILE_LIMIT: usize = 64 * 1024;

/// One provider profile. Every custom value is considered sensitive.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderProfile {
    /// Requested DNS record TTL; `0` uses the DNS service's default. Providers own
    /// the DNS service's limits.
    #[serde(default = "default_ttl")]
    pub ttl_seconds: RequestedTtl,
    /// Stable backend type selected through the validated provider registry.
    pub backend_id: String,
    /// Backend-owned configuration version, independent of profile and ADPP wire versions.
    pub backend_config_version: u32,
    /// Profile schema version passed to the provider executable.
    pub provider_profile_version: u32,
    /// Per-process timeout (1..=300 seconds).
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    /// Advisory DNS observation budget (1..=3600 seconds), within the operation budget.
    #[serde(default = "default_propagation_timeout")]
    pub propagation_timeout: u64,
    /// Delay before the single advisory DNS observation (1..=60 seconds).
    #[serde(default = "default_propagation_interval")]
    pub propagation_interval: u64,
    /// Absolute executable path.
    #[serde(default)]
    pub executable: PathBuf,
    /// Exact argv values; never interpreted by a shell.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional zone restrictions; omitted or empty allows any valid publication owner.
    #[serde(default)]
    pub allowed_zones: Vec<String>,
    /// Opaque provider-specific values, redacted by every CLI view.
    #[serde(default)]
    pub provider_custom: serde_json::Map<String, serde_json::Value>,
}

fn default_ttl() -> RequestedTtl {
    RequestedTtl::from(120)
}
fn default_timeout() -> u64 {
    30
}
fn default_propagation_timeout() -> u64 {
    5
}
fn default_propagation_interval() -> u64 {
    5
}
impl std::fmt::Debug for ProviderProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderProfile")
            .field("executable", &self.executable)
            .field("provider_custom", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Shared provider registry lease; held while issuance can create references.
pub struct ProviderLease {
    _lease: crate::toml_file::FileLease,
}

impl ProviderProfile {
    /// Current provider profile schema version used by persisted references.
    pub const CURRENT_VERSION: u32 = PROFILE_VERSION;

    /// Construct a new profile with the current profile schema version.
    /// # Errors
    /// Rejects unsupported schemas, relative executables and invalid profile limits.
    pub fn new(
        executable: PathBuf,
        args: Vec<String>,
        allowed_zones: Vec<String>,
    ) -> io::Result<Self> {
        let profile = Self {
            ttl_seconds: default_ttl(),
            backend_id: aster_acme_dns::backend::ADPP_BACKEND_ID.into(),
            provider_profile_version: PROFILE_VERSION,
            backend_config_version: 1,
            timeout_seconds: default_timeout(),
            propagation_timeout: default_propagation_timeout(),
            propagation_interval: default_propagation_interval(),
            executable,
            args,
            allowed_zones,
            provider_custom: serde_json::Map::new(),
        };
        profile.validate()?;
        Ok(profile)
    }

    /// Construct a backend-owned configuration without an executable transport.
    /// # Errors
    /// Rejects invalid common profile fields; the backend registry validates custom values.
    pub fn builtin(
        backend_id: String,
        provider_custom: serde_json::Map<String, serde_json::Value>,
        allowed_zones: Vec<String>,
    ) -> io::Result<Self> {
        let profile = Self {
            ttl_seconds: default_ttl(),
            backend_id,
            provider_profile_version: PROFILE_VERSION,
            backend_config_version: 1,
            timeout_seconds: default_timeout(),
            propagation_timeout: default_propagation_timeout(),
            propagation_interval: default_propagation_interval(),
            executable: PathBuf::new(),
            args: Vec::new(),
            allowed_zones,
            provider_custom,
        };
        profile.validate()?;
        Ok(profile)
    }

    /// Reject invalid or unsupported persisted profiles before execution.
    /// # Errors
    /// Rejects unsupported versions, invalid zones, paths, arguments and resource bounds.
    pub fn validate(&self) -> io::Result<()> {
        if !(1..=300).contains(&self.timeout_seconds)
            || self
                .ttl_seconds
                .seconds()
                .is_some_and(|ttl| ttl > i32::MAX as u32)
            || !(1..=3600).contains(&self.propagation_timeout)
            || !(1..=60).contains(&self.propagation_interval)
            || self.provider_profile_version != PROFILE_VERSION
            || self.backend_config_version == 0
            || !aster_acme_dns::backend::valid_backend_id(&self.backend_id)
            || (!self.executable.as_os_str().is_empty() && !self.executable.is_absolute())
            || (self.backend_id == aster_acme_dns::backend::ADPP_BACKEND_ID
                && !self.executable.is_absolute())
            || self
                .allowed_zones
                .iter()
                .any(|zone| validate_zone(zone).is_err())
            || self.args.iter().any(|arg| arg.contains('\0'))
            || serde_json::to_vec(&self.provider_custom)
                .map_or(true, |bytes| bytes.len() > PROFILE_LIMIT / 2)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid provider profile",
            ));
        }
        Ok(())
    }
}

/// Storage root for `<data-dir>/providers/<name>.toml` profiles.
#[derive(Debug, Clone)]
pub struct ProviderProfileStore {
    root: PathBuf,
    lock_timeout: Duration,
}

impl ProviderProfileStore {
    /// Construct a provider profile store below the common data directory.
    #[must_use]
    pub const fn new(root: PathBuf, lock_timeout: Duration) -> Self {
        Self { root, lock_timeout }
    }

    /// Acquire a shared registry lease before creating or executing certificate references.
    /// # Errors
    /// Reports lock contention through the deadline as
    /// [`IssueError::LeaseUnavailable`], so it never advances renewal backoff;
    /// unsafe lock files and I/O failures remain storage errors.
    pub async fn lease(&self) -> Result<ProviderLease, IssueError> {
        let root = self.root.clone();
        let timeout = self.lock_timeout;
        tokio::task::spawn_blocking(move || {
            catalog_lock(&root, timeout, true)
                .map(|lease| ProviderLease { _lease: lease })
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::TimedOut {
                        IssueError::LeaseUnavailable(LeaseKind::ProviderRegistry)
                    } else {
                        IssueError::Store(crate::account::store_error(&error.to_string()))
                    }
                })
        })
        .await
        .map_err(|_| {
            IssueError::Store(crate::account::store_error(
                "provider registry lock worker failed",
            ))
        })?
    }

    /// Edit the latest profile under the registry and per-profile locks.
    /// # Errors
    /// Reports unsafe/missing profiles, invalid edits, lock timeout and durable write failure.
    pub async fn edit(
        &self,
        name: String,
        edit: impl FnOnce(&mut ProviderProfile) -> io::Result<()> + Send + 'static,
    ) -> io::Result<ProviderProfile> {
        validate_name(&name)?;
        let root = self.root.clone();
        let timeout = self.lock_timeout;
        tokio::task::spawn_blocking(move || {
            let _catalog = catalog_lock(&root, timeout, false)?;
            let _lease = profile_lock(&root, &name, timeout)?;
            let path = profile_path(&root, &name)?;
            let mut profile = read_profile(&path)?;
            edit(&mut profile)?;
            write_profile(&path, &profile)?;
            Ok(profile)
        })
        .await
        .map_err(|_| io::Error::other("provider profile update worker failed"))?
    }

    /// Add a profile; existing names are never overwritten.
    /// # Errors
    /// Rejects existing names, invalid/unsafe profiles, lock timeout and durable write failure.
    pub async fn add(&self, name: String, profile: ProviderProfile) -> io::Result<()> {
        validate_name(&name)?;
        profile.validate()?;
        let root = self.root.clone();
        let timeout = self.lock_timeout;
        tokio::task::spawn_blocking(move || {
            let _catalog = catalog_lock(&root, timeout, false)?;
            let path = profile_path(&root, &name)?;
            let _lease = profile_lock(&root, &name, timeout)?;
            ensure_profile_directory(&root)?;
            match read_profile(&path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "provider profile already exists",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            write_profile(&path, &profile)
        })
        .await
        .map_err(|_| io::Error::other("provider profile worker failed"))?
    }

    /// Read one validated profile without exposing its values to diagnostics.
    /// # Errors
    /// Rejects missing, insecure, oversized or invalid profile files and lock failures.
    pub async fn get(&self, name: String) -> io::Result<ProviderProfile> {
        validate_name(&name)?;
        let root = self.root.clone();
        let timeout = self.lock_timeout;
        tokio::task::spawn_blocking(move || {
            let _lease = profile_lock(&root, &name, timeout)?;
            let path = profile_path(&root, &name)?;
            read_profile(&path)
        })
        .await
        .map_err(|_| io::Error::other("provider profile read worker failed"))?
    }

    /// List profile names only; custom values are never returned by this method.
    /// # Errors
    /// Rejects linked/unsafe directories and corrupt profiles; never exposes custom values.
    pub async fn names(&self) -> io::Result<Vec<String>> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || list_names(&root))
            .await
            .map_err(|_| io::Error::other("provider profile list worker failed"))?
    }

    /// Return the validated profile's TOML location without reading custom values.
    /// # Errors
    /// Rejects invalid profile names.
    pub fn path(&self, name: &str) -> io::Result<PathBuf> {
        profile_path(&self.root, name)
    }

    /// Replace one profile atomically, preserving the stable profile ID.
    /// # Errors
    /// Rejects missing or unsafe profiles, invalid values, lock timeout and durable write failure.
    pub async fn update(&self, name: String, profile: ProviderProfile) -> io::Result<()> {
        validate_name(&name)?;
        profile.validate()?;
        let root = self.root.clone();
        let timeout = self.lock_timeout;
        tokio::task::spawn_blocking(move || {
            let _catalog = catalog_lock(&root, timeout, false)?;
            let _lease = profile_lock(&root, &name, timeout)?;
            let path = profile_path(&root, &name)?;
            read_profile(&path)?;
            write_profile(&path, &profile)
        })
        .await
        .map_err(|_| io::Error::other("provider profile update worker failed"))?
    }

    /// Remove an unused profile. Callers check certificate references first.
    /// # Errors
    /// Rejects referenced or unsafe profiles, lock contention and removal/sync failures.
    pub async fn remove(&self, name: String) -> io::Result<()> {
        validate_name(&name)?;
        let root = self.root.clone();
        let timeout = self.lock_timeout;
        tokio::task::spawn_blocking(move || {
            let _catalog = catalog_lock(&root, timeout, false)?;
            let _lease = profile_lock(&root, &name, timeout)?;
            let path = profile_path(&root, &name)?;
            read_profile(&path)?;
            if crate::issuance::provider_referenced(&root, &name)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "provider profile is referenced by a retained certificate",
                ));
            }
            fs::remove_file(&path)?;
            crate::state_file::sync_directory(&root.join("providers"))
        })
        .await
        .map_err(|_| io::Error::other("provider profile removal worker failed"))?
    }
}

fn catalog_lock(
    root: &Path,
    timeout: Duration,
    shared: bool,
) -> io::Result<crate::toml_file::FileLease> {
    if timeout.is_zero() || timeout > Duration::from_secs(300) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid provider lock timeout",
        ));
    }
    let path =
        crate::toml_file::object_lock(root, crate::toml_file::ObjectKind::Provider, ".registry")
            .map_err(|_| io::Error::other("cannot prepare provider registry lock"))?;
    let file = crate::toml_file::open_lock(&path)?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let result = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match result {
            Ok(()) => return Ok(crate::toml_file::FileLease(file)),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "provider registry is busy",
                ));
            }
            Err(_) => return Err(io::Error::other("cannot lock provider registry")),
        }
    }
}

fn validate_name(name: &str) -> io::Result<()> {
    if name
        .parse::<aster_acme_core::local_name::ProviderName>()
        .is_ok()
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid provider profile name",
        ))
    }
}

fn validate_zone(zone: &str) -> io::Result<()> {
    aster_acme_dns::routing::absolute_name(zone)
        .map(|_| ())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid allowed DNS zone"))
}

fn profile_path(root: &Path, name: &str) -> io::Result<PathBuf> {
    validate_name(name)?;
    Ok(root.join("providers").join(format!("{name}.toml")))
}

fn profile_lock(
    root: &Path,
    name: &str,
    timeout: Duration,
) -> io::Result<crate::toml_file::FileLease> {
    let path = crate::toml_file::object_lock(root, crate::toml_file::ObjectKind::Provider, name)
        .map_err(|_| io::Error::other("cannot prepare provider profile lock"))?;
    crate::toml_file::lock(&path, timeout)
}

fn ensure_profile_directory(root: &Path) -> io::Result<()> {
    crate::toml_file::durable_private_dir(root)
        .map_err(|_| io::Error::other("cannot prepare data directory"))?;
    crate::toml_file::durable_private_dir(&root.join("providers"))
        .map_err(|_| io::Error::other("cannot prepare provider profile directory"))
}

fn read_profile(path: &Path) -> io::Result<ProviderProfile> {
    let bytes = crate::state_file::read_private(path, PROFILE_LIMIT)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "provider profile is not UTF-8"))?;
    let profile: ProviderProfile = toml::from_str(text)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid provider profile TOML"))?;
    profile.validate()?;
    Ok(profile)
}

fn write_profile(path: &Path, profile: &ProviderProfile) -> io::Result<()> {
    profile.validate()?;
    let text = toml::to_string(profile).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "cannot encode provider profile")
    })?;
    if text.len() > PROFILE_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "provider profile exceeds size limit",
        ));
    }
    crate::toml_file::atomic_write(path, text.as_bytes())
}

fn list_names(root: &Path) -> io::Result<Vec<String>> {
    let directory = root.join("providers");
    if !directory.exists() {
        return Ok(Vec::new());
    }
    crate::toml_file::ensure_real_dir(&directory).map_err(|_| {
        io::Error::new(io::ErrorKind::PermissionDenied, "unsafe provider directory")
    })?;
    let mut names = Vec::new();
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "provider directory contains a symbolic link",
            ));
        }
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("toml") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid provider filename"))?
            .to_owned();
        validate_name(&name)?;
        read_profile(&path)?;
        names.push(name);
    }
    names.sort();
    Ok(names)
}

impl From<&ProviderProfile> for aster_acme_dns::backend::BackendConfig {
    /// A profile names an executable only for an external backend; the registry refuses
    /// settings whose kind does not match the backend.
    fn from(profile: &ProviderProfile) -> Self {
        use aster_acme_dns::backend::BackendSettings;
        Self {
            version: profile.backend_config_version,
            settings: if profile.executable.as_os_str().is_empty() && profile.args.is_empty() {
                BackendSettings::Native {
                    custom: profile.provider_custom.clone(),
                }
            } else {
                BackendSettings::External {
                    executable: profile.executable.clone(),
                    args: profile.args.clone(),
                }
            },
        }
    }
}

#[cfg(test)]
mod tests;
