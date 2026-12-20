//! Forward promotion execution: one durable effect at a time, in table order.
use crate::issuance::promotion::machine::PromotionEffect;
use crate::issuance::promotion::observe::{observe, plan, refusal_error};
use crate::issuance::promotion::verify::verify_plan;
use crate::issuance::promotion::verify_committed;
use crate::issuance::{
    IssueError, IssueRecord, atomic_write, certificate, entry_data_dir, file_error, publication,
    selection, write_journal, write_selection,
};
use aster_acme::issuance::ChainSelection;
use aster_acme::storage::issuance::StoreFile;
use aster_acme_core::workflow::IssuancePhase;
use std::path::Path;

/// Executes forward promotion effects for one generation and records their checkpoint.
pub(in crate::issuance) struct PromotionRun<'a> {
    slot: &'a Path,
    generation: &'a Path,
    record: &'a mut IssueRecord,
    chain: &'a [u8],
    key: &'a [u8],
}

impl<'a> PromotionRun<'a> {
    pub(in crate::issuance) fn new(
        slot: &'a Path,
        generation: &'a Path,
        record: &'a mut IssueRecord,
        chain: &'a [u8],
        key: &'a [u8],
    ) -> Self {
        Self {
            slot,
            generation,
            record,
            chain,
            key,
        }
    }

    pub(in crate::issuance) fn apply_effect(
        &mut self,
        effect: PromotionEffect,
    ) -> Result<(), IssueError> {
        match effect {
            PromotionEffect::WriteArtifacts => {
                persist_generation_artifacts(self.generation, self.chain, self.key)
            }
            PromotionEffect::StageJournal => {
                self.record.phase = IssuancePhase::Downloading;
                write_journal(&self.generation.join("operation.toml"), self.record)
            }
            PromotionEffect::PublishView => publication::NATIVE.publish(self.slot, self.record),
            PromotionEffect::CommitCatalog => commit_catalog(self.slot, self.record),
            PromotionEffect::SettleView => publication::NATIVE.remove_previous(self.slot),
            PromotionEffect::CompleteJournal => {
                self.record.phase = IssuancePhase::Completed;
                write_journal(&self.generation.join("operation.toml"), self.record)
            }
            PromotionEffect::RestoreView => {
                let observation = observe(self.slot, &publication::NATIVE)?;
                let plan =
                    plan(&observation).map_err(|refusal| refusal_error(self.slot, refusal))?;
                verify_plan(self.slot, &observation, &publication::NATIVE, &plan)?;
                let selected = plan
                    .catalog
                    .as_ref()
                    .map(|catalog| catalog.generation.as_str());
                publication::NATIVE.restore(self.slot, plan.action, selected)
            }
            PromotionEffect::VerifyCommitted => verify_committed(
                self.slot,
                &self.record.generation_name(),
                &publication::NATIVE,
            )
            .map(drop),
        }
    }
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

fn commit_catalog(slot: &Path, record: &IssueRecord) -> Result<(), IssueError> {
    let mut config = selection(slot)?;
    config.cert.in_use = Some(record.operation_id.clone());
    config.cert.key_algorithm = record.key_algorithm;
    if let Some(selection @ ChainSelection::Named { remember: true, .. }) =
        record.chain_selection.as_ref()
    {
        config.cert.preferred_chain = selection.persisted();
    }
    write_selection(slot, &config)
}
