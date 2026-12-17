//! Safe provider report models, without credentials.
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProfileView {
    pub(super) ttl_seconds: aster_acme_dns::RequestedTtl,
    pub(super) backend_id: String,
    pub(super) backend_config_version: u32,
    pub(super) name: String,
    pub(super) profile_path: PathBuf,
    pub(super) executable: PathBuf,
    pub(super) args: Vec<String>,
    pub(super) allowed_zones: Vec<String>,
    pub(super) profile_version: u32,
    pub(super) custom_values: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CleanupView {
    pub(super) certificate: String,
    pub(super) operation: String,
    pub(super) completed: bool,
    pub(super) error: Option<String>,
}

/// What one `provider` command did; the JSON shape is [`ReportJson`].
#[derive(Debug, Clone)]
pub(crate) enum ProviderReport {
    Backends(Vec<aster_acme_dns::backend::BackendDescriptor>),
    Listed(Vec<ProfileView>),
    // One profile is a large owned snapshot (paths are wider on Windows); it
    // stays on the heap, as it did in the list this report replaced, so the
    // command report frame keeps the size of the small variants.
    Shown(Box<ProfileView>),
    Added(Box<ProfileView>),
    Updated(Box<ProfileView>),
    Removed(String),
    Cleanup {
        entries: Vec<CleanupView>,
        status: CleanupStatus,
    },
}

/// How far a provider cleanup run got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CleanupStatus {
    /// Every matching request was examined and nothing interrupted the run.
    Complete,
    /// Every matching request was examined, but cancellation or the deadline
    /// arrived while the last ones ran.
    Cancelled,
    /// Cancellation or the deadline stopped the run before every matching
    /// request was examined.
    Incomplete,
}

/// One backend in the machine output. `executable` predates the mutation model and is
/// derived from it, keeping the published JSON byte-for-byte.
#[derive(Serialize)]
struct BackendJson {
    id: &'static str,
    label: &'static str,
    config_version: u32,
    executable: bool,
    mutation_model: aster_acme_dns::backend::MutationModel,
    fields: &'static [aster_acme_dns::backend::ConfigField],
}

impl From<&aster_acme_dns::backend::BackendDescriptor> for BackendJson {
    fn from(descriptor: &aster_acme_dns::backend::BackendDescriptor) -> Self {
        Self {
            id: descriptor.id,
            label: descriptor.label,
            config_version: descriptor.config_version,
            executable: descriptor.mutation_model
                == aster_acme_dns::backend::MutationModel::ExternalProtocol,
            mutation_model: descriptor.mutation_model,
            fields: descriptor.fields,
        }
    }
}

// The machine output predates the enum; this projection keeps it byte-for-byte.
#[derive(Serialize)]
struct ReportJson<'a> {
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    backends: Vec<BackendJson>,
    operation: &'static str,
    profiles: &'a [ProfileView],
    removed: Option<&'a str>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    cleanup: &'a [CleanupView],
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    cancelled: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    incomplete: bool,
}

impl Serialize for ProviderReport {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut json = ReportJson {
            backends: Vec::new(),
            operation: "",
            profiles: &[],
            removed: None,
            cleanup: &[],
            cancelled: false,
            incomplete: false,
        };
        match self {
            Self::Backends(backends) => {
                json.operation = "backends";
                json.backends = backends.iter().map(BackendJson::from).collect();
            }
            Self::Listed(profiles) => {
                json.operation = "listed";
                json.profiles = profiles;
            }
            Self::Shown(profile) => {
                json.operation = "shown";
                json.profiles = std::slice::from_ref(&**profile);
            }
            Self::Added(profile) => {
                json.operation = "added";
                json.profiles = std::slice::from_ref(&**profile);
            }
            Self::Updated(profile) => {
                json.operation = "updated";
                json.profiles = std::slice::from_ref(&**profile);
            }
            Self::Removed(name) => {
                json.operation = "removed";
                json.removed = Some(name);
            }
            Self::Cleanup { entries, status } => {
                json.operation = "cleanup";
                json.cleanup = entries;
                json.cancelled = *status != CleanupStatus::Complete;
                json.incomplete = *status == CleanupStatus::Incomplete;
            }
        }
        json.serialize(serializer)
    }
}

impl ProviderReport {
    pub(crate) fn is_cancelled(&self) -> bool {
        matches!(
            self,
            Self::Cleanup {
                status: CleanupStatus::Cancelled | CleanupStatus::Incomplete,
                ..
            }
        )
    }

    pub(crate) fn has_failures(&self) -> bool {
        match self {
            Self::Cleanup { entries, status } => {
                *status == CleanupStatus::Incomplete || entries.iter().any(|item| !item.completed)
            }
            Self::Backends(_)
            | Self::Listed(_)
            | Self::Shown(_)
            | Self::Added(_)
            | Self::Updated(_)
            | Self::Removed(_) => false,
        }
    }
}

pub(super) fn view(
    name: String,
    profile_path: PathBuf,
    profile: aster_acme_cli_storage::provider::ProviderProfile,
) -> ProfileView {
    ProfileView {
        ttl_seconds: profile.ttl_seconds,
        backend_id: profile.backend_id,
        backend_config_version: profile.backend_config_version,
        name,
        profile_path,
        executable: profile.executable,
        args: profile.args,
        allowed_zones: profile.allowed_zones,
        profile_version: profile.provider_profile_version,
        custom_values: format!("<redacted: {} value(s)>", profile.provider_custom.len()),
    }
}
