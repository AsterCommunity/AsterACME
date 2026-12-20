//! Deployment configuration: leased file operations, not business policy.
use crate::issuance::deployment::session::selected_record;
use crate::issuance::deployment::{
    DeploymentBinding, DeploymentDefinition, DeploymentTarget, permissions, targets, validate_id,
};
use crate::issuance::{CertificateName, CliIssueStore, IssueError, selection, write_selection};
use crate::issuance::{data_dir, shown};
use aster_acme::deployment::DeploymentPhase;
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile, StoreLimit};
use std::path::Path;

const MAX_DEPLOYMENTS: usize = 32;
const MAX_RELOAD_WORDS: usize = 64;
impl CliIssueStore {
    /// Persist a deployment binding before its first file or process side effect.
    ///
    /// # Errors
    /// Returns an error for invalid bindings, missing in-use certificates, duplicates,
    /// catalog failures or persistence errors.
    pub async fn add_deployment(
        &self,
        name: &CertificateName,
        definition: DeploymentDefinition,
    ) -> Result<DeploymentBinding, IssueError> {
        let config_lease = self.deployment_config_lease().await?;
        let slot = self.slot(name);
        let lease = self.lease(name).await?;
        let name = name.clone();
        let root = self.root.clone();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _config_lease = config_lease;
            let _lease = lease;
            let mut config = selection(&slot)?;
            let current = selected_record(&slot, &name)?;
            if config.cert.name != name {
                return Err(crate::issuance::corrupt(
                    data_dir(&slot),
                    slot.join("cert.toml"),
                    StoreFile::Configuration,
                    "the certificate name does not match its directory",
                ));
            }
            if !current.deployment_eligible() {
                return Err(IssueError::from(CertStoreError::NotDeployable {
                    path: shown(data_dir(&slot), &slot),
                }));
            }
            if config.cert.deployments.len() >= MAX_DEPLOYMENTS {
                return Err(IssueError::from(CertStoreError::Limit {
                    limit: StoreLimit::Deployments,
                    path: shown(data_dir(&slot), slot.join("cert.toml")),
                }));
            }
            let id = allocate_name(&slot, definition.name, &config.cert.deployments, || {
                let random = crate::issuance::new_operation_id()?;
                Ok(format!("deploy-{}", &random[..12]))
            })?;
            let binding = DeploymentBinding {
                permissions: definition.permissions,
                id,
                target: definition.target,
                reload_command: definition.reload_command,
                timeout_seconds: definition.timeout_seconds,
                max_retries: definition.max_retries,
                checkpoint: aster_acme::deployment::DeploymentCheckpoint {
                    generation: None,
                    pending_generation: None,
                    phase: DeploymentPhase::Configured,
                    attempts: 0,
                    backoff: aster_acme_core::retry::Backoff::default(),
                    last_error: None,
                },
            };
            validate_binding(&binding)?;
            targets::check_conflicts(&root, &name, &binding)?;
            config.cert.deployments.push(binding.clone());
            write_selection(&slot, &config)?;
            Ok(binding)
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }

    /// List deployment bindings without reading certificate keys or executing commands.
    ///
    /// # Errors
    /// Returns an error if the certificate lease, catalog or worker fails.
    pub async fn deployments(
        &self,
        name: &CertificateName,
    ) -> Result<Vec<DeploymentBinding>, IssueError> {
        let slot = self.slot(name);
        let _lease = self.lease(name).await?;
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || Ok(selection(&slot)?.cert.deployments))
            .await
            .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }

    /// Read one exact binding's local configuration and saved state, without key reads or reload.
    ///
    /// # Errors
    /// Rejects invalid/missing names, unsafe catalogs or lock/worker failures.
    pub async fn deployment(
        &self,
        name: &CertificateName,
        id: &str,
    ) -> Result<DeploymentBinding, IssueError> {
        validate_id(id)?;
        let id = id.to_owned();
        let slot = self.slot(name);
        let lease = self.lease(name).await?;
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            selection(&slot)?
                .cert
                .deployments
                .into_iter()
                .find(|binding| binding.id == id)
                .ok_or_else(|| {
                    IssueError::from(CertStoreError::NotFound {
                        entry: StoreEntry::Deployment(id.clone()),
                        path: shown(data_dir(&slot), slot.join("cert.toml")),
                    })
                })
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }

    /// Remove a binding but leave files it published untouched.
    ///
    /// # Errors
    /// Returns an error if the ID is invalid or missing, or persistence fails.
    pub async fn remove_deployment(
        &self,
        name: &CertificateName,
        id: &str,
    ) -> Result<(), IssueError> {
        validate_id(id)?;
        let id = id.to_owned();
        let slot = self.slot(name);
        let lease = self.lease(name).await?;
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            let mut config = selection(&slot)?;
            let count = config.cert.deployments.len();
            config.cert.deployments.retain(|item| item.id != id);
            if count == config.cert.deployments.len() {
                return Err(IssueError::from(CertStoreError::NotFound {
                    entry: StoreEntry::Deployment(id),
                    path: shown(data_dir(&slot), slot.join("cert.toml")),
                }));
            }
            write_selection(&slot, &config)
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))??;
        Ok(())
    }
}

pub(super) fn validate_binding(binding: &DeploymentBinding) -> Result<(), IssueError> {
    validate_id(&binding.id)?;
    permissions::validate(&binding.id, &binding.permissions)?;
    let invalid = |detail: &str| super::invalid(&binding.id, detail);
    if binding.reload_command.len() > MAX_RELOAD_WORDS
        || binding.reload_command.first().is_some_and(String::is_empty)
        || binding
            .reload_command
            .iter()
            .any(|word| word.contains('\0') || word.len() > 4096)
    {
        return Err(invalid(
            "reload command must contain a program and bounded arguments",
        ));
    }
    if binding.timeout_seconds == 0 || binding.timeout_seconds > 3600 || binding.max_retries > 10 {
        return Err(invalid("deployment timeout or retry limit is out of range"));
    }
    match &binding.target {
        DeploymentTarget::Directory { path } if !path.is_absolute() => {
            return Err(invalid("deployment directory must be absolute"));
        }
        DeploymentTarget::Files {
            certificate,
            fullchain,
            ca_chain,
            private_key,
            pkcs12,
            pkcs12_password_env,
            pkcs12_password_file,
        } => {
            if certificate.is_none()
                && fullchain.is_none()
                && ca_chain.is_none()
                && private_key.is_none()
                && pkcs12.is_none()
            {
                return Err(invalid(
                    "exact deployment needs at least one file destination",
                ));
            }
            let mut seen = std::collections::HashSet::new();
            for path in private_key
                .iter()
                .chain(certificate.iter())
                .chain(fullchain.iter())
                .chain(ca_chain.iter())
                .chain(pkcs12.iter())
            {
                if !path.is_absolute() || !seen.insert(path) {
                    return Err(invalid(
                        "deployment destinations must be distinct absolute paths",
                    ));
                }
            }
            if pkcs12.is_none() && (pkcs12_password_env.is_some() || pkcs12_password_file.is_some())
            {
                return Err(invalid(
                    "PKCS#12 password sources require a PKCS#12 destination",
                ));
            }
            match (pkcs12_password_env, pkcs12_password_file) {
                (Some(name), None) => {
                    if name.is_empty()
                        || name.len() > super::pkcs12::MAX_PASSWORD_ENV
                        || !name.is_ascii()
                        || name
                            .bytes()
                            .any(|byte| byte.is_ascii_control() || byte == b'=')
                    {
                        return Err(invalid(
                            "invalid PKCS#12 password environment variable name",
                        ));
                    }
                }
                (None, Some(path)) => {
                    if !path.is_absolute() {
                        return Err(invalid("PKCS#12 password file must be absolute"));
                    }
                }
                (Some(_), Some(_)) => {
                    return Err(invalid(
                        "a PKCS#12 deployment takes one password source, not both env and file",
                    ));
                }
                (None, None) => {}
            }
        }
        DeploymentTarget::Directory { .. } => {}
    }
    Ok(())
}

pub(super) fn allocate_name(
    slot: &Path,
    explicit: Option<String>,
    existing: &[DeploymentBinding],
    mut generate: impl FnMut() -> Result<String, IssueError>,
) -> Result<String, IssueError> {
    if let Some(id) = explicit {
        validate_id(&id)?;
        if existing.iter().any(|entry| entry.id == id) {
            return Err(super::invalid(&id, "already exists for this certificate"));
        }
        return Ok(id);
    }
    for _ in 0..16 {
        let id = generate()?;
        validate_id(&id)?;
        if !existing.iter().any(|entry| entry.id == id) {
            return Ok(id);
        }
    }
    Err(IssueError::from(CertStoreError::Limit {
        limit: StoreLimit::NameAllocation,
        path: shown(data_dir(slot), slot.join("cert.toml")),
    }))
}
