//! Validated provider catalog: metadata and construction share one owner.
use crate::{
    DnsProvider, ProviderError, ProviderErrorCode, SideEffect,
    operation::{OperationFactory, ProviderHost, RegisteredProvider},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

/// External executable backend; independent of the ADPP wire version.
pub const ADPP_BACKEND_ID: &str = "com.astercosm.acme.adpp";

/// Host-renderable value kinds; provider validation owns domain constraints.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFieldKind {
    /// Free-form text value.
    Text,
}

/// One provider-owned configuration field used by generic hosts.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ConfigField {
    /// Stable machine-readable field key inside `BackendConfig::custom`.
    pub name: &'static str,
    /// Human-readable field name rendered by generic hosts.
    pub label: &'static str,
    /// Whether the backend cannot construct without this field.
    pub required: bool,
    /// Value kind the host should render and validate.
    pub kind: ConfigFieldKind,
    /// Whether values must be kept out of logs and display output.
    pub sensitive: bool,
}

/// Remote write primitive required by this implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationModel {
    /// Creates and deletes one DNS record per API call.
    IndividualRecords,
    /// Replaces `RRsets` without read-back; concurrent edits may be overwritten.
    BestEffortRrsets,
    /// Mutations happen in an external process over the ADPP wire protocol.
    ExternalProtocol,
}

/// Transport-independent metadata; describes precisely the implementation built here.
#[derive(Debug, Clone)]
pub struct BackendDescriptor {
    /// Stable backend identifier matching `valid_backend_id`.
    pub id: &'static str,
    /// Human-readable backend name rendered by generic hosts.
    pub label: &'static str,
    /// Configuration schema version; configuration files carry a matching version.
    pub config_version: u32,
    /// Remote write primitive the implementation requires; `ExternalProtocol` backends take
    /// [`BackendSettings::External`], every other model takes [`BackendSettings::Native`].
    pub mutation_model: MutationModel,
    /// Configuration fields the host should render, in declaration order.
    pub fields: &'static [ConfigField],
}

/// Private construction input. Never log or display arbitrary configuration values.
#[derive(Clone)]
pub struct BackendConfig {
    /// Configuration schema version; the registry checks it against the descriptor.
    pub version: u32,
    /// Settings shaped for the backend's kind.
    pub settings: BackendSettings,
}

/// Backend settings: provider fields for in-process backends, a command for external ones.
#[derive(Clone)]
pub enum BackendSettings {
    /// In-process backend; provider-defined field values keyed by `ConfigField::name`.
    Native {
        /// Provider-defined field values.
        custom: serde_json::Map<String, serde_json::Value>,
    },
    /// External ADPP executable.
    External {
        /// Absolute executable path.
        executable: PathBuf,
        /// Exact arguments passed to the executable.
        args: Vec<String>,
    },
}

impl std::fmt::Debug for BackendConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendConfig").finish_non_exhaustive()
    }
}

/// Implementation selected by a descriptor, without host I/O during construction.
pub enum BackendImplementation {
    /// In-process provider operation state machine driven by the host runner.
    Native(Arc<dyn OperationFactory>),
    /// External ADPP executable owning its DNS-level concurrency and protocol.
    External(Arc<dyn DnsProvider>),
}

/// A configuration decoded once into its remote scope and its implementation.
pub struct Configured {
    /// Stable, non-sensitive remote scope; credential rotation must not change it.
    /// The host rejects an empty binding, one over 4096 bytes, or one containing
    /// control characters.
    pub binding: String,
    /// Operation implementation built from the same decoded configuration.
    pub implementation: BackendImplementation,
}

/// One backend owns its configuration, remote identity and operation construction.
pub trait DnsBackend: Send + Sync {
    /// Static catalog metadata describing this backend implementation.
    fn descriptor(&self) -> BackendDescriptor;
    /// Decode and validate the settings once, without I/O. Errors must not echo credentials.
    ///
    /// The registry has already checked the version and that the settings kind matches
    /// [`BackendDescriptor::mutation_model`].
    /// # Errors
    /// Rejects malformed or unsupported settings without echoing values.
    fn configure(&self, settings: &BackendSettings) -> Result<Configured, ProviderError>;
}

/// The remote scope a configuration is bound to, saved with a certificate definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// Registered backend identifier.
    pub backend_id: String,
    /// Configuration schema version the binding was computed with.
    pub config_version: u32,
    /// Backend-defined, non-sensitive remote scope.
    pub binding: String,
}

/// Why a configuration cannot be used under a saved [`Binding`].
#[derive(Debug)]
pub enum BindingError {
    /// The backend is unavailable or the configuration is invalid.
    Configuration(ProviderError),
    /// The configuration is valid but bound to a different backend, schema version or
    /// remote scope than the saved one.
    Changed,
}

impl std::fmt::Display for BindingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configuration(_) => {
                f.write_str("DNS provider configuration cannot be used for this binding")
            }
            Self::Changed => {
                f.write_str("DNS provider backend or remote scope differs from the saved binding")
            }
        }
    }
}

impl std::error::Error for BindingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Configuration(error) => Some(error),
            Self::Changed => None,
        }
    }
}

/// Statically collected factories. Runtime registry instances remain caller-owned.
pub struct BackendRegistration {
    /// Constructs the backend instance linked into this binary.
    pub create: fn() -> Arc<dyn DnsBackend>,
}

/// Distributed slice of all backends linked into this binary, traversed by
/// [`ProviderRegistry::linked`] in unspecified link order.
#[linkme::distributed_slice]
pub static BACKENDS: [BackendRegistration];

/// Explicit, immutable registry, also usable with injected third-party implementations.
#[derive(Clone)]
pub struct ProviderRegistry {
    backends: BTreeMap<String, Arc<dyn DnsBackend>>,
}

impl ProviderRegistry {
    /// Collect only backends actually linked into this binary.
    /// # Errors
    /// Rejects duplicate IDs and invalid descriptor contracts.
    pub fn linked() -> Result<Self, ProviderError> {
        Self::new(BACKENDS.iter().map(|entry| (entry.create)()).collect())
    }

    /// Construct an isolated registry without changing global runtime state.
    /// # Errors
    /// Rejects invalid descriptors and duplicate IDs instead of order-dependent overrides.
    pub fn new(backends: Vec<Arc<dyn DnsBackend>>) -> Result<Self, ProviderError> {
        let mut entries = BTreeMap::new();
        for backend in backends {
            let descriptor = backend.descriptor();
            let mut fields = BTreeSet::new();
            if !valid_backend_id(descriptor.id)
                || descriptor.label.is_empty()
                || descriptor.config_version == 0
                || descriptor.fields.iter().any(|field| {
                    field.name.is_empty() || field.label.is_empty() || !fields.insert(field.name)
                })
                || entries.insert(descriptor.id.to_owned(), backend).is_some()
            {
                return Err(configuration_error(
                    "invalid or duplicate DNS backend descriptor",
                ));
            }
        }
        Ok(Self { backends: entries })
    }

    /// Descriptor for every registered backend, sorted by backend ID.
    #[must_use]
    pub fn descriptors(&self) -> Vec<BackendDescriptor> {
        self.backends
            .values()
            .map(|backend| backend.descriptor())
            .collect()
    }

    /// Resolve both configuration and runtime dispatch through the same catalog.
    /// # Errors
    /// Unknown/disabled backend IDs fail closed.
    pub fn require(&self, id: &str) -> Result<&dyn DnsBackend, ProviderError> {
        self.backends
            .get(id)
            .map(AsRef::as_ref)
            .ok_or_else(|| configuration_error("DNS backend is unavailable in this build"))
    }

    /// Validate a configuration and compute the remote scope it is bound to.
    /// # Errors
    /// Rejects unavailable backends, version or kind mismatches and invalid settings.
    pub fn bind(&self, id: &str, config: &BackendConfig) -> Result<Binding, ProviderError> {
        self.configure(id, config).map(|(binding, _)| binding)
    }

    /// Construct a provider whose configuration is still bound to `expected`.
    /// # Errors
    /// [`BindingError::Changed`] when the configuration is valid but bound elsewhere;
    /// [`BindingError::Configuration`] for unavailable implementations, invalid
    /// configuration and an invalid host timeout.
    pub fn provider(
        &self,
        id: &str,
        config: &BackendConfig,
        expected: &Binding,
        host: ProviderHost,
    ) -> Result<Arc<dyn DnsProvider>, BindingError> {
        if host.timeout.is_zero() || host.timeout > std::time::Duration::from_secs(300) {
            return Err(BindingError::Configuration(configuration_error(
                "DNS provider timeout must be within 1..=300 seconds",
            )));
        }
        let (binding, implementation) = self.configure_bound(id, config, expected)?;
        Ok(Arc::new(RegisteredProvider::new(
            binding.backend_id,
            binding.binding,
            implementation,
            host,
        )))
    }

    /// Check that a configuration is still bound to `expected` without building a provider.
    /// # Errors
    /// [`BindingError::Changed`] when the configuration is valid but bound elsewhere;
    /// [`BindingError::Configuration`] for what [`Self::bind`] rejects.
    pub fn check(
        &self,
        id: &str,
        config: &BackendConfig,
        expected: &Binding,
    ) -> Result<(), BindingError> {
        self.configure_bound(id, config, expected).map(|_| ())
    }

    fn configure_bound(
        &self,
        id: &str,
        config: &BackendConfig,
        expected: &Binding,
    ) -> Result<(Binding, BackendImplementation), BindingError> {
        let configured = self
            .configure(id, config)
            .map_err(BindingError::Configuration)?;
        if &configured.0 != expected {
            return Err(BindingError::Changed);
        }
        Ok(configured)
    }

    fn configure(
        &self,
        id: &str,
        config: &BackendConfig,
    ) -> Result<(Binding, BackendImplementation), ProviderError> {
        let backend = self.require(id)?;
        let descriptor = backend.descriptor();
        if config.version != descriptor.config_version {
            return Err(configuration_error(
                "unsupported DNS backend configuration version",
            ));
        }
        let external = descriptor.mutation_model == MutationModel::ExternalProtocol;
        if external != matches!(config.settings, BackendSettings::External { .. }) {
            return Err(configuration_error(if external {
                "external DNS backend requires an executable"
            } else {
                "built-in DNS backend does not accept an executable or arguments"
            }));
        }
        let Configured {
            binding,
            implementation,
        } = backend.configure(&config.settings)?;
        if binding.is_empty() || binding.len() > 4096 || binding.chars().any(char::is_control) {
            return Err(configuration_error("invalid DNS backend binding"));
        }
        Ok((
            Binding {
                backend_id: descriptor.id.to_owned(),
                config_version: descriptor.config_version,
                binding,
            },
            implementation,
        ))
    }
}

/// Whether `id` is a valid reversed-DNS backend identifier: at least three
/// lowercase alphanumeric-or-hyphen labels with no empty or edge-punctuation parts.
#[must_use]
pub fn valid_backend_id(id: &str) -> bool {
    id.len() <= 192
        && id.split('.').count() >= 3
        && id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
        })
}

/// Provider error for invalid host or configuration input; never a remote side effect.
#[must_use]
pub fn configuration_error(message: &'static str) -> ProviderError {
    ProviderError::new(ProviderErrorCode::InvalidRequest, message, SideEffect::None)
}
