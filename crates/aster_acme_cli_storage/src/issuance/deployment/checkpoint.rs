//! Deployment checkpoint: leased file operations, not business policy.
use crate::issuance::deployment::{DeploymentBinding, DeploymentSession};
use crate::issuance::{CertificateName, CliIssueStore, IssueError, selection, write_selection};
use crate::issuance::{data_dir, shown};
use aster_acme::deployment::DeploymentCheckpoint;
use aster_acme::deployment::{DeploymentEffect, DeploymentEvent, DeploymentMachine, next};
use aster_acme::storage::issuance::{CertStoreError, StaleState};

impl CliIssueStore {
    /// Retain the current issued generation for later deployment without loading secrets.
    /// Password or artifact preparation failures therefore cannot erase pending work.
    ///
    /// # Errors
    /// Rejects stale/ineligible generations, uncertain reloads, missing bindings and IO failures.
    pub async fn queue_deployment(
        &self,
        name: &CertificateName,
        id: &str,
        generation: &str,
    ) -> Result<DeploymentBinding, IssueError> {
        crate::issuance::deployment::validate_id(id)?;
        let slot = self.slot(name);
        let lease = self.lease(name).await?;
        let name = name.clone();
        let id = id.to_owned();
        let generation = generation.to_owned();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            let mut config = selection(&slot)?;
            let record = crate::issuance::deployment::session::selected_record(&slot, &name)?;
            if config.cert.name != name
                || !record.deployment_eligible()
                || record.generation_name() != generation
            {
                return Err(IssueError::from(CertStoreError::Stale {
                    state: StaleState::InUse,
                    path: shown(data_dir(&slot), slot.join("cert.toml")),
                }));
            }
            let binding = config
                .cert
                .deployments
                .iter_mut()
                .find(|item| item.id == id)
                .ok_or_else(|| {
                    IssueError::from(CertStoreError::Stale {
                        state: StaleState::DeploymentBinding,
                        path: shown(data_dir(&slot), slot.join("cert.toml")),
                    })
                })?;
            crate::issuance::deployment::configuration::validate_binding(binding)?;
            let (machine, effect) = next(
                DeploymentMachine::idle(binding.checkpoint.clone()),
                DeploymentEvent::Queued { generation },
            )?;
            let mut updated = binding.clone();
            updated.checkpoint = machine.persisted().clone();
            if effect == DeploymentEffect::Persist && updated != *binding {
                *binding = updated.clone();
                write_selection(&slot, &config)?;
            }
            Ok(updated)
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
}

impl DeploymentSession {
    /// Apply one deployment event through the library state machine.
    /// A `Persist` effect writes the updated checkpoint with the binding CAS before
    /// the in-memory machine advances, so a failed write leaves the session unchanged.
    ///
    /// # Errors
    /// Rejects transitions refused by [`aster_acme::deployment::next`], stale selection
    /// or binding state, and persistence failures.
    pub async fn apply(
        &mut self,
        event: DeploymentEvent,
    ) -> Result<&DeploymentCheckpoint, IssueError> {
        match &event {
            DeploymentEvent::PublishStarted { generation }
            | DeploymentEvent::Queued { generation }
                if generation != &self.artifacts.generation =>
            {
                return Err(CertStoreError::Stale {
                    state: StaleState::InUse,
                    path: shown(data_dir(&self.slot), self.slot.join("cert.toml")),
                }
                .into());
            }
            DeploymentEvent::Published { reload }
                if (*reload == aster_acme::deployment::ReloadPlan::Absent)
                    != self.definition.reload_command.is_empty() =>
            {
                return Err(aster_acme::deployment::DeploymentRefusal::Unexpected.into());
            }
            _ => {}
        }
        let (machine, effect) = next(self.machine.clone(), event)?;
        match effect {
            DeploymentEffect::Persist => {
                let mut updated = self.definition.clone();
                updated.checkpoint = machine.persisted().clone();
                if updated != self.definition {
                    self.persist_binding(updated).await?;
                }
                self.machine = machine;
            }
            DeploymentEffect::Nothing => {
                self.machine = machine;
            }
        }
        Ok(self.machine.persisted())
    }

    pub(super) async fn persist_binding(
        &mut self,
        updated: DeploymentBinding,
    ) -> Result<(), IssueError> {
        let slot = self.slot.clone();
        let name = self.name.clone();
        let id = self.definition.id.clone();
        let operation = self.record.operation_id.clone();
        let expected = self.definition.clone();
        let stored = updated.clone();
        let lease = self.lease.clone();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            let mut config = selection(&slot)?;
            if config.cert.name != name || config.cert.in_use.as_deref() != Some(operation.as_str())
            {
                return Err(IssueError::from(CertStoreError::Stale {
                    state: StaleState::InUse,
                    path: shown(data_dir(&slot), slot.join("cert.toml")),
                }));
            }
            let binding = config
                .cert
                .deployments
                .iter_mut()
                .find(|item| item.id == id)
                .ok_or_else(|| {
                    IssueError::from(CertStoreError::Stale {
                        state: StaleState::DeploymentBinding,
                        path: shown(data_dir(&slot), slot.join("cert.toml")),
                    })
                })?;
            if *binding != expected {
                return Err(IssueError::from(CertStoreError::Stale {
                    state: StaleState::DeploymentCheckpoint,
                    path: shown(data_dir(&slot), slot.join("cert.toml")),
                }));
            }
            *binding = stored;
            write_selection(&slot, &config)
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))??;
        self.definition = updated;
        Ok(())
    }
}
