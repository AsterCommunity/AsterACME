//! Locked generation reads, durable updates and certificate promotion.
use crate::issuance::{
    IssuancePhase, IssueError, IssueRecord, Session, certificate, check_material, generation_of,
    promotion, read_generations, read_journal, read_private, selection, write_journal,
};
use crate::issuance::{corrupt, file_error};
use crate::issuance::{data_dir, entry_data_dir, shown};
use aster_acme::issuance::Generation;
use aster_acme::issuance::RenewalRetryState;
use aster_acme::issuance::chain::chain_identity;
use aster_acme::storage::issuance::{CertStoreError, StaleState, StoreFile};
use aster_acme::storage::issuance::{IssueSession, ObservationSession};
use async_trait::async_trait;
use std::path::Path;

#[async_trait]
impl ObservationSession for Session {
    async fn generation(&self) -> Result<Generation, IssueError> {
        let permit = self.io.clone().lock_owned().await;
        let generation = self.generation.clone();
        let slot = self.slot.clone();
        let lease = self.lease.clone();
        let record = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _lease = lease;
            let mut record = read_journal(&generation.join("operation.toml"))?;
            let config = selection(&slot)?;
            // A generation's own selection takes precedence. The definition
            // supplies the named policy when the journal has no preference.
            record.chain_selection = record.chain_selection.or_else(|| {
                config.cert.preferred_chain.clone().map(|chain| {
                    aster_acme::issuance::ChainSelection::Named {
                        chain,
                        remember: true,
                        fingerprint_sha256: None,
                    }
                })
            });
            Ok::<_, IssueError>(generation_of(record, &config))
        })
        .await
        .map_err(|_| {
            crate::issuance::worker(entry_data_dir(&self.generation), &self.generation)
        })??;
        self.verify_identity(&record.record)?;
        Ok(record)
    }

    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError> {
        self.verify_identity(record)?;
        let record = record.clone();
        let generation = self.generation.clone();
        let lease = self.lease.clone();
        let permit = self.io.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _lease = lease;
            write_journal(&generation.join("operation.toml"), &record)
        })
        .await
        .map_err(|_| crate::issuance::worker(entry_data_dir(&self.generation), &self.generation))?
    }
}

#[async_trait]
impl IssueSession for Session {
    async fn record_renewal_failure(
        &self,
        retry_evidence: aster_acme::renewal::admission::RenewalFailure,
    ) -> Result<RenewalRetryState, IssueError> {
        let child = self.generation().await?.record;
        let predecessor = child.renewal_of.as_ref().ok_or_else(|| {
            corrupt(
                data_dir(&self.slot),
                self.generation.join("operation.toml"),
                StoreFile::Journal,
                "the failed operation is not a renewal",
            )
        })?;
        let expected_in_use = predecessor.operation_id.clone();
        let slot = self.slot.clone();
        let name = child.name.clone();
        let lease = self.lease.clone();
        let permit = self.io.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _lease = lease;
            let config = selection(&slot)?;
            if config.cert.in_use.as_deref() != Some(expected_in_use.as_str()) {
                return Err(IssueError::from(CertStoreError::Stale {
                    state: StaleState::RenewalPredecessor,
                    path: shown(data_dir(&slot), slot.join("cert.toml")),
                }));
            }
            let predecessor = read_generations(&slot, &name)?
                .into_iter()
                .find(|record| record.operation_id == expected_in_use)
                .ok_or_else(|| {
                    IssueError::from(CertStoreError::Stale {
                        state: StaleState::RenewalPredecessor,
                        path: shown(data_dir(&slot), slot.clone()),
                    })
                })?;
            let generation = slot.join(predecessor.generation_name());
            let mut previous = read_journal(&generation.join("operation.toml"))?;
            if previous.operation_id != expected_in_use || previous.name != name {
                return Err(IssueError::from(CertStoreError::Stale {
                    state: StaleState::RenewalPredecessor,
                    path: shown(
                        entry_data_dir(&generation),
                        generation.join("operation.toml"),
                    ),
                }));
            }
            let state = RenewalRetryState::after_failure(
                previous.renewal_retry.as_ref(),
                retry_evidence.occurred_at,
                retry_evidence.ca_retry_at,
                retry_evidence.blocked_reason,
            );
            previous.renewal_retry = Some(state.clone());
            write_journal(&generation.join("operation.toml"), &previous)?;
            Ok(state)
        })
        .await
        .map_err(|_| crate::issuance::worker(entry_data_dir(&self.generation), &self.generation))?
    }

    async fn csr(&self) -> Result<Vec<u8>, IssueError> {
        let generation = self.generation.clone();
        let record = self.initial.clone();
        let lease = self.lease.clone();
        let permit = self.io.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _lease = lease;
            check_material(&generation, &record)?;
            read_private(&generation.join("request.der"), 64 * 1024).map_err(file_error(
                entry_data_dir(&generation),
                &generation.join("request.der"),
                StoreFile::Csr,
            ))
        })
        .await
        .map_err(|_| crate::issuance::worker(entry_data_dir(&self.generation), &self.generation))?
    }

    async fn certificate_key(&self) -> Result<Vec<u8>, IssueError> {
        let generation = self.generation.clone();
        let record = self.initial.clone();
        let lease = self.lease.clone();
        let permit = self.io.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _lease = lease;
            check_material(&generation, &record)?;
            read_private(&generation.join("private-key.pk8"), 64 * 1024).map_err(file_error(
                entry_data_dir(&generation),
                &generation.join("private-key.pk8"),
                StoreFile::CertificateKey,
            ))
        })
        .await
        .map_err(|_| crate::issuance::worker(entry_data_dir(&self.generation), &self.generation))?
    }

    async fn complete(
        &self,
        record: &IssueRecord,
        chain: &[u8],
    ) -> Result<IssueRecord, IssueError> {
        let record = record.clone();
        let chain = chain.to_vec();
        let generation = self.generation.clone();
        let slot = self.slot.clone();
        let lease = self.lease.clone();
        self.verify_identity(&record)?;
        let permit = self.io.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _lease = lease;
            complete_generation(&slot, &generation, record, &chain)
        })
        .await
        .map_err(|_| crate::issuance::worker(entry_data_dir(&self.generation), &self.generation))?
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "P0 promotion validation and the transition-table loop form one linear flow"
)]
fn complete_generation(
    slot: &Path,
    generation: &Path,
    mut record: IssueRecord,
    chain: &[u8],
) -> Result<IssueRecord, IssueError> {
    check_material(generation, &record)?;
    let config = selection(slot)?;
    let selected = config.cert.in_use.as_deref() == Some(record.operation_id.as_str());
    if selected {
        let committed = read_journal(&generation.join("operation.toml"))?;
        if committed.generation_identity() != record.generation_identity() {
            return Err(promotion::committed_mismatch(generation));
        }
        match promotion::reconcile(slot, &crate::issuance::publication::NATIVE)? {
            promotion::Reconciled::Settled => {}
            promotion::Reconciled::Unverified { cause, .. } => return Err(cause),
        }
        let completed = promotion::verify_committed(
            slot,
            &record.generation_name(),
            &crate::issuance::publication::NATIVE,
        )?;
        if completed.phase != IssuancePhase::Completed {
            return Err(corrupt(
                data_dir(slot),
                generation.join("operation.toml"),
                StoreFile::Journal,
                "catalog selects an incomplete certificate generation",
            ));
        }
        Ok(completed)
    } else {
        let key = zeroize::Zeroizing::new(
            read_private(&generation.join("private-key.pk8"), 64 * 1024).map_err(file_error(
                data_dir(slot),
                generation.join("private-key.pk8"),
                StoreFile::CertificateKey,
            ))?,
        );
        let leaf_not_after = certificate::validate(chain, &key, &record.identifiers).map_err(
            crate::issuance::artifact_check(data_dir(slot), &generation.join("fullchain.pem")),
        )?;
        let identity = chain_identity(chain).map_err(crate::issuance::artifact_check(
            data_dir(slot),
            &generation.join("fullchain.pem"),
        ))?;
        if record
            .selected_chain
            .as_ref()
            .is_some_and(|saved| saved != &identity)
        {
            return Err(corrupt(
                data_dir(slot),
                generation.join("operation.toml"),
                StoreFile::Journal,
                "the selected chain does not match the certificate",
            ));
        }
        record.selected_chain = Some(identity);
        if record.renewal.is_none() {
            record.renewal = Some(aster_acme::renewal::RenewalPlan::from_certificate(chain)?);
        }
        if record
            .renewal
            .as_ref()
            .is_none_or(|plan| plan.not_after != leaf_not_after)
        {
            return Err(corrupt(
                data_dir(slot),
                generation.join("operation.toml"),
                StoreFile::Journal,
                "the renewal plan is inconsistent",
            ));
        }
        if !matches!(record.phase, IssuancePhase::Completed) {
            return Err(corrupt(
                data_dir(slot),
                generation.join("operation.toml"),
                StoreFile::Journal,
                "an incomplete generation cannot be promoted",
            ));
        }
        if config.cert.in_use.as_deref()
            != record
                .renewal_of
                .as_ref()
                .map(|previous| previous.operation_id.as_str())
            && config.cert.in_use.as_deref() != Some(record.operation_id.as_str())
        {
            return Err(IssueError::from(CertStoreError::Stale {
                state: StaleState::InUse,
                path: shown(data_dir(slot), slot.join("cert.toml")),
            }));
        }
        let (_, effects) = promotion::next(
            promotion::Promotion::Prepared,
            promotion::PromotionEvent::Promote,
        )
        .map_err(|_| {
            IssueError::InvalidInput("promotion event does not apply to the current state")
        })?;
        let mut run = promotion::PromotionRun::new(slot, generation, &mut record, chain, &key);
        for effect in effects {
            run.apply_effect(effect)?;
        }
        let mut state = promotion::Promotion::Prepared;
        loop {
            let (next, effects) = promotion::next(state, promotion::PromotionEvent::Applied)
                .map_err(|_| {
                    IssueError::InvalidInput("promotion event does not apply to the current state")
                })?;
            state = next;
            let done = effects.is_empty();
            let mut failed_commit = None;
            for effect in effects {
                if let Err(error) = run.apply_effect(effect) {
                    if effect == promotion::PromotionEffect::CommitCatalog {
                        failed_commit = Some(error);
                        break;
                    }
                    return Err(error);
                }
            }
            if let Some(error) = failed_commit {
                let (_, restore) = promotion::next(state, promotion::PromotionEvent::CommitFailed)
                    .map_err(|_| {
                        IssueError::InvalidInput(
                            "promotion event does not apply to the current state",
                        )
                    })?;
                for effect in restore {
                    run.apply_effect(effect)?;
                }
                return Err(error);
            }
            if done {
                break;
            }
        }
        Ok(record)
    }
}
