//! Locked generation reads, durable updates and certificate promotion.
use crate::issuance::{
    CertificateConfig, IssuancePhase, IssueError, IssueRecord, Session, atomic_write, certificate,
    check_material, generation_of, publication, read_generations, read_journal, read_private,
    selection, write_journal, write_selection,
};
use crate::issuance::{corrupt, file_error};
use crate::issuance::{data_dir, entry_data_dir, shown};
use aster_acme::issuance::Generation;
use aster_acme::issuance::RenewalRetryState;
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

fn complete_generation(
    slot: &Path,
    generation: &Path,
    mut record: IssueRecord,
    chain: &[u8],
) -> Result<IssueRecord, IssueError> {
    check_material(generation, &record)?;
    if selection(slot)?.cert.in_use.as_deref() == Some(record.operation_id.as_str()) {
        let mut committed = read_journal(&generation.join("operation.toml"))?;
        // The catalog is authoritative after promotion. Ignore any newly fetched
        // response and finish the committed generation without reselecting it.
        recover_committed_download(slot, generation, &mut committed)?;
        return Ok(committed);
    }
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
    let identity = aster_acme::issuance::chain::chain_identity(chain).map_err(
        crate::issuance::artifact_check(data_dir(slot), &generation.join("fullchain.pem")),
    )?;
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
    // Establish a durable fallback before promotion; ARI network failures cannot
    // invalidate a successfully issued certificate or erase its renewal plan.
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
            "the renewal plan expiry does not match the certificate",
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
    let config = selection(slot)?;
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
    persist_generation_artifacts(generation, chain, &key)?;
    promote_generation(slot, generation, &mut record)?;
    Ok(record)
}

fn persist_generation_artifacts(
    generation: &Path,
    chain: &[u8],
    key: &[u8],
) -> Result<(), IssueError> {
    let artifacts = certificate::artifacts(chain, key).map_err(crate::issuance::artifact_check(
        entry_data_dir(generation),
        &generation.join("fullchain.pem"),
    ))?;
    for (name, bytes) in [
        ("fullchain.pem", chain),
        ("cert.pem", artifacts.certificate.as_bytes()),
        ("ca.pem", artifacts.ca_chain.as_bytes()),
        ("private-key.pem", artifacts.private_key.as_bytes()),
    ] {
        atomic_write(&generation.join(name), bytes).map_err(file_error(
            entry_data_dir(generation),
            generation.join(name),
            StoreFile::Artifacts,
        ))?;
    }
    Ok(())
}

fn promote_generation(
    slot: &Path,
    generation: &Path,
    record: &mut IssueRecord,
) -> Result<(), IssueError> {
    // Keep the operation resumable until selection is durable. A crash
    // after catalog commitment validates these artifacts and finishes
    // the journal; it must never reselect or overwrite this generation.
    record.phase = IssuancePhase::Downloading;
    write_journal(&generation.join("operation.toml"), record)?;
    publication::NATIVE.publish(slot, record)?;
    let mut config = selection(slot)?;
    config.cert.in_use = Some(record.operation_id.clone());
    // The definition follows the promoted generation's own key choice in the
    // same write: an explicit key change only becomes the default once its
    // certificate is validated, so a CA-rejected algorithm never redirects
    // later automatic renewals.
    config.cert.key_algorithm = record.key_algorithm;
    if let Some(selection @ aster_acme::issuance::ChainSelection::Named { remember: true, .. }) =
        record.chain_selection.as_ref()
    {
        config.cert.preferred_chain = selection.persisted();
    }
    if let Err(error) = write_selection(slot, &config) {
        // The write may have replaced catalog state before a sync error;
        // recover according to what is actually persisted, not the attempted value.
        publication::recover_selection(slot)?;
        return Err(error);
    }
    publication::NATIVE.recover(slot, Some(&record.generation_name()))?;
    record.phase = IssuancePhase::Completed;
    write_journal(&generation.join("operation.toml"), record)
}

/// A catalog commit can survive a crash before the final journal phase write.
/// Renewal execution uses this before applying admission to the catalog target.
/// The certificate lease already proved that `in_use` names a saved generation
/// (see `publication::recover_selection`); only a committed download needs work.
pub(super) fn recover_catalog_download(slot: &Path) -> Result<(), IssueError> {
    let config = selection(slot)?;
    let Some(id) = &config.cert.in_use else {
        return Ok(());
    };
    let committed = read_generations(slot, &config.cert.name)?
        .into_iter()
        .find(|record| &record.operation_id == id && record.phase == IssuancePhase::Downloading);
    if let Some(mut committed) = committed {
        let generation = slot.join(committed.generation_name());
        recover_committed_download(slot, &generation, &mut committed)?;
    }
    Ok(())
}

/// A catalog commit can survive a crash before the final journal phase write.
/// Reconcile that exact committed generation before the workflow resumes, so a
/// CA response fetched on resume cannot choose and publish a different chain.
pub(super) fn recover_committed_download(
    slot: &Path,
    generation: &Path,
    record: &mut IssueRecord,
) -> Result<(), IssueError> {
    let config = selection(slot)?;
    if config.cert.in_use.as_deref() != Some(record.operation_id.as_str()) {
        return Ok(());
    }
    let mut committed = read_journal(&generation.join("operation.toml"))?;
    if committed.generation_identity() != record.generation_identity() {
        return Err(committed_mismatch(generation));
    }
    verify_committed_download(&config, generation, &committed)?;
    publication::recover_selection(slot)?;
    if !publication::NATIVE.matches(slot, &committed)? {
        return Err(corrupt(
            data_dir(slot),
            slot.join("in_use"),
            StoreFile::View,
            "the in_use view does not match its generation",
        ));
    }
    if !matches!(
        committed.phase,
        IssuancePhase::Downloading | IssuancePhase::Completed
    ) {
        return Err(corrupt(
            data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "in_use names an incomplete generation",
        ));
    }
    committed.phase = IssuancePhase::Completed;
    write_journal(&generation.join("operation.toml"), &committed)?;
    *record = committed;
    Ok(())
}

/// The read-only half of finishing a committed download: the journal matches
/// the definition and its saved artifacts are the committed chain. Recovery
/// writes after it; read-only renewal decisions count a generation that
/// passes it as completed, which is what recovery makes it.
pub(super) fn verify_committed_download(
    config: &CertificateConfig,
    generation: &Path,
    committed: &IssueRecord,
) -> Result<(), IssueError> {
    if config.cert.identity() != committed.definition_identity() {
        return Err(committed_mismatch(generation));
    }
    validate_generation_artifacts(generation, committed)
}

fn committed_mismatch(generation: &Path) -> IssueError {
    corrupt(
        entry_data_dir(generation),
        generation.join("operation.toml"),
        StoreFile::Journal,
        "the committed generation does not match its journal",
    )
}

pub(super) fn validate_generation_artifacts(
    generation: &Path,
    record: &IssueRecord,
) -> Result<(), IssueError> {
    if !matches!(
        record.phase,
        IssuancePhase::Downloading | IssuancePhase::Completed
    ) {
        return Err(corrupt(
            entry_data_dir(generation),
            generation.join("operation.toml"),
            StoreFile::Journal,
            "in_use names a generation outside publication",
        ));
    }
    check_material(generation, record)?;
    let key = zeroize::Zeroizing::new(
        read_private(&generation.join("private-key.pk8"), 64 * 1024).map_err(file_error(
            entry_data_dir(generation),
            &generation.join("private-key.pk8"),
            StoreFile::CertificateKey,
        ))?,
    );
    let chain =
        read_private(&generation.join("fullchain.pem"), 1024 * 1024).map_err(file_error(
            entry_data_dir(generation),
            &generation.join("fullchain.pem"),
            StoreFile::Artifacts,
        ))?;
    let not_after = certificate::validate_integrity(&chain, &key, &record.identifiers)
        .map_err(crate::issuance::artifact_check(
            entry_data_dir(generation),
            &generation.join("fullchain.pem"),
        ))?
        .not_after;
    let identity = aster_acme::issuance::chain::chain_identity(&chain).map_err(
        crate::issuance::artifact_check(
            entry_data_dir(generation),
            &generation.join("fullchain.pem"),
        ),
    )?;
    if record
        .selected_chain
        .as_ref()
        .is_some_and(|selected| selected != &identity)
        || (record.selected_chain.is_none() && matches!(record.phase, IssuancePhase::Downloading))
    {
        return Err(corrupt(
            entry_data_dir(generation),
            generation.join("fullchain.pem"),
            StoreFile::Artifacts,
            "the chain does not match the journal",
        ));
    }
    if record
        .renewal
        .as_ref()
        .is_none_or(|plan| plan.not_after != not_after)
    {
        return Err(corrupt(
            entry_data_dir(generation),
            generation.join("operation.toml"),
            StoreFile::Journal,
            "the renewal plan is inconsistent",
        ));
    }
    let artifacts =
        certificate::artifacts(&chain, &key).map_err(crate::issuance::artifact_check(
            entry_data_dir(generation),
            &generation.join("fullchain.pem"),
        ))?;
    for (name, expected) in [
        ("cert.pem", artifacts.certificate.as_bytes()),
        ("ca.pem", artifacts.ca_chain.as_bytes()),
        ("private-key.pem", artifacts.private_key.as_bytes()),
    ] {
        let actual = zeroize::Zeroizing::new(
            read_private(&generation.join(name), 1024 * 1024).map_err(file_error(
                entry_data_dir(generation),
                &generation.join(name),
                StoreFile::Artifacts,
            ))?,
        );
        if actual.as_slice() != expected {
            return Err(corrupt(
                entry_data_dir(generation),
                generation.join(name),
                StoreFile::Artifacts,
                "the artifacts do not match the chain",
            ));
        }
    }
    Ok(())
}
