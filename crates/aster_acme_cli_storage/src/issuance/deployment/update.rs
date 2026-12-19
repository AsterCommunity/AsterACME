//! Atomic patch of binding configuration; updates never publish files or execute reload.
use crate::issuance::deployment::{DeploymentBinding, DeploymentPatch, targets, validate_id};
use crate::issuance::{CertificateName, CliIssueStore, IssueError, selection, write_selection};
use crate::issuance::{data_dir, shown};
use aster_acme::storage::issuance::{CertStoreError, StoreEntry};

impl CliIssueStore {
    /// Update selected configuration fields under certificate and destination ownership leases.
    ///
    /// # Errors
    /// Rejects missing bindings, unsafe/conflicting destinations, invalid options and persistence failures.
    pub async fn update_deployment(
        &self,
        name: &CertificateName,
        id: &str,
        patch: DeploymentPatch,
    ) -> Result<DeploymentBinding, IssueError> {
        validate_id(id)?;
        let ownership = self.deployment_config_lease().await?;
        let lease = self.lease(name).await?;
        let slot = self.slot(name);
        let root = self.root.clone();
        let name = name.clone();
        let id = id.to_owned();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _ownership = ownership;
            let _lease = lease;
            let mut config = selection(&slot)?;
            let binding = config
                .cert
                .deployments
                .iter_mut()
                .find(|item| item.id == id)
                .ok_or_else(|| {
                    IssueError::from(CertStoreError::NotFound {
                        entry: StoreEntry::Deployment(id.clone()),
                        path: shown(data_dir(&slot), slot.join("cert.toml")),
                    })
                })?;
            let old = binding.clone();
            if let Some(target) = patch.target {
                binding.target = target;
            }
            if let Some(command) = patch.reload_command {
                binding.reload_command = command;
            }
            if let Some(timeout) = patch.timeout_seconds {
                binding.timeout_seconds = timeout;
            }
            if let Some(retries) = patch.max_retries {
                binding.max_retries = retries;
            }
            if let Some(mode) = patch.permissions.file_mode {
                binding.permissions.file_mode = Some(mode);
            }
            if let Some(mode) = patch.permissions.key_mode {
                binding.permissions.key_mode = Some(mode);
            }
            validate_binding(binding)?;
            targets::check_conflicts(&root, &name, binding)?;
            let reconfigured = *binding != old;
            let updated = if reconfigured {
                let (machine, _) = aster_acme::deployment::next(
                    aster_acme::deployment::DeploymentMachine::idle(binding.checkpoint.clone()),
                    aster_acme::deployment::DeploymentEvent::Reconfigured,
                )
                .map_err(IssueError::from)?;
                let mut updated = binding.clone();
                updated.checkpoint = machine.persisted().clone();
                updated
            } else {
                binding.clone()
            };
            *binding = updated.clone();
            write_selection(&slot, &config)?;
            Ok(updated)
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
}

use crate::issuance::deployment::configuration::validate_binding;
