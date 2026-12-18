//! CLI-owned deployment bindings, artifact publication and reload checkpoints.
use crate::issuance::{CertificateName, IssueError, IssueRecord};
use crate::toml_file::FileLease;
use aster_acme::deployment::DeploymentPhase;
use aster_acme::storage::issuance::CertStoreError;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};
use zeroize::Zeroizing;

mod checkpoint;
mod configuration;
mod permissions;
mod pkcs12;
mod publication;
mod session;
mod targets;
mod update;

/// Destination strategy selected through the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeploymentTarget {
    /// Publish fullchain.pem, cert.pem, ca.pem and private-key.pem in this directory.
    Directory {
        /// Directory receiving every published artifact.
        path: PathBuf,
    },
    /// Publish only the selected artifact paths; every artifact destination is optional.
    Files {
        /// Destination for the leaf certificate in PEM form.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate: Option<PathBuf>,
        /// Destination for the full certificate chain in PEM form.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fullchain: Option<PathBuf>,
        /// Destination for the CA chain (without the leaf) in PEM form.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_chain: Option<PathBuf>,
        /// Destination for the PEM private key; stored with the key mode policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key: Option<PathBuf>,
        /// Destination for the PKCS#12 bundle (leaf, chain and private key);
        /// stored with the key mode policy. Password sources are references;
        /// an explicit interactive run may instead supply a transient password.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pkcs12: Option<PathBuf>,
        /// Environment variable holding the PKCS#12 password; the value is
        /// never persisted. Mutually exclusive with `pkcs12_password_file`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pkcs12_password_env: Option<String>,
        /// File whose first line holds the PKCS#12 password, user-managed
        /// and stored 0600. Mutually exclusive with `pkcs12_password_env`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pkcs12_password_file: Option<PathBuf>,
    },
}

/// Unix permission overrides; absent fields retain the private 0600 default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentPermissions {
    /// Certificate, CA and fullchain mode, restricted to ordinary rwx bits.
    pub file_mode: Option<u32>,
    /// Private-key mode, restricted to ordinary rwx bits.
    pub key_mode: Option<u32>,
}

/// Partial binding update. None preserves each existing setting.
#[derive(Debug, Clone, Default)]
pub struct DeploymentPatch {
    /// Replace the complete destination strategy.
    pub target: Option<DeploymentTarget>,
    /// Replace executable/argv; Some(empty) disables reload.
    pub reload_command: Option<Vec<String>>,
    /// Replace the per-attempt timeout.
    pub timeout_seconds: Option<u64>,
    /// Replace additional reload attempts.
    pub max_retries: Option<u8>,
    /// Optional new permission overrides.
    pub permissions: DeploymentPermissions,
}

/// Configuration input; absent names are allocated under the certificate lease.
#[derive(Debug, Clone)]
pub struct DeploymentDefinition {
    /// Artifact file permission policy.
    pub permissions: DeploymentPermissions,
    /// Optional operator-supplied name, unique within this certificate.
    pub name: Option<String>,
    /// Artifact destination.
    pub target: DeploymentTarget,
    /// Executable and arguments; empty means publication without reload.
    pub reload_command: Vec<String>,
    /// Per-attempt reload timeout.
    pub timeout_seconds: u64,
    /// Additional attempts after a reload failure.
    pub max_retries: u8,
}

/// Per-certificate target. Reload is an executable plus argv; no shell is invoked.
/// Serialized as the flat alpha.4 record so cert.toml bytes stay unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "BindingRecord", into = "BindingRecord")]
pub struct DeploymentBinding {
    /// Artifact file permission policy.
    pub permissions: DeploymentPermissions,
    /// Operator-chosen unique ID within this certificate.
    pub id: String,
    /// File publication destination.
    pub target: DeploymentTarget,
    /// Executable and arguments; an empty vector means publication without reload.
    pub reload_command: Vec<String>,
    /// Reload process timeout.
    pub timeout_seconds: u64,
    /// Additional attempts after a nonzero exit status.
    pub max_retries: u8,
    /// Saved deployment checkpoint: generation, phase, attempts, backoff and last error.
    pub checkpoint: aster_acme::deployment::DeploymentCheckpoint,
}

/// Flat on-disk deployment record matching v0.1.0-alpha.4 field order and attributes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingRecord {
    #[serde(default)]
    permissions: DeploymentPermissions,
    id: String,
    target: DeploymentTarget,
    reload_command: Vec<String>,
    timeout_seconds: u64,
    max_retries: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_generation: Option<String>,
    #[serde(default = "configured")]
    phase: DeploymentPhase,
    #[serde(default)]
    attempts: u8,
    #[serde(default)]
    retry_failures: u32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    retry_at: Option<time::OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
}

impl From<BindingRecord> for DeploymentBinding {
    fn from(record: BindingRecord) -> Self {
        Self {
            permissions: record.permissions,
            id: record.id,
            target: record.target,
            reload_command: record.reload_command,
            timeout_seconds: record.timeout_seconds,
            max_retries: record.max_retries,
            checkpoint: aster_acme::deployment::DeploymentCheckpoint {
                generation: record.generation,
                pending_generation: record.pending_generation,
                phase: record.phase,
                attempts: record.attempts,
                backoff: aster_acme_core::retry::Backoff {
                    failures: record.retry_failures,
                    retry_at: record.retry_at,
                },
                last_error: record.last_error,
            },
        }
    }
}

impl From<DeploymentBinding> for BindingRecord {
    fn from(binding: DeploymentBinding) -> Self {
        Self {
            permissions: binding.permissions,
            id: binding.id,
            target: binding.target,
            reload_command: binding.reload_command,
            timeout_seconds: binding.timeout_seconds,
            max_retries: binding.max_retries,
            generation: binding.checkpoint.generation,
            pending_generation: binding.checkpoint.pending_generation,
            phase: binding.checkpoint.phase,
            attempts: binding.checkpoint.attempts,
            retry_failures: binding.checkpoint.backoff.failures,
            retry_at: binding.checkpoint.backoff.retry_at,
            last_error: binding.checkpoint.last_error,
        }
    }
}

fn configured() -> DeploymentPhase {
    DeploymentPhase::Configured
}

/// Certificate artifact snapshot held only while its generation lease is owned.
pub struct DeploymentArtifacts {
    /// Selected operation generation.
    pub generation: String,
    /// Full certificate chain in PEM form.
    pub fullchain: Vec<u8>,
    /// Leaf certificate in PEM form.
    pub certificate: Vec<u8>,
    /// CA chain (without the leaf) in PEM form.
    pub ca_chain: Vec<u8>,
    /// PEM private key, zeroized when this artifact snapshot is dropped.
    pub private_key: Zeroizing<Vec<u8>>,
    /// PKCS#12 bundle (leaf, chain and private key) when the binding
    /// publishes one; zeroized when this artifact snapshot is dropped.
    pub pkcs12: Option<Zeroizing<Vec<u8>>>,
}

/// Exclusive deployment operation. The lease serializes renew, remove and deploy.
pub struct DeploymentSession {
    slot: PathBuf,
    name: CertificateName,
    definition: DeploymentBinding,
    machine: aster_acme::deployment::DeploymentMachine,
    record: IssueRecord,
    artifacts: Arc<DeploymentArtifacts>,
    lease: Arc<FileLease>,
}

/// Check a deployment ID read from storage or a command, as a storage error.
///
/// # Errors
/// Refuses anything [`DeploymentId`](aster_acme_core::local_name::DeploymentId) refuses,
/// including reserved device names such as `CON`.
pub fn validate_id(id: &str) -> Result<(), IssueError> {
    id.parse::<aster_acme_core::local_name::DeploymentId>()
        .map(drop)
        .map_err(|_| invalid(&id.escape_debug().to_string(), "invalid deployment name"))
}

/// Reject a deployment definition before anything is written, naming the deployment.
fn invalid(deployment: &str, detail: impl Into<String>) -> IssueError {
    CertStoreError::InvalidDeployment {
        deployment: deployment.to_owned(),
        detail: detail.into(),
    }
    .into()
}

#[cfg(test)]
pub(crate) mod tests;
