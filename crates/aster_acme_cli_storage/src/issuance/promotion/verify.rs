//! Read-only verification of committed generations, recovery plans and
//! persisted artifacts, and the renewal previews built on them.
use crate::issuance::promotion::observe::{
    RecoveryPlan, SlotObservation, ViewObservation, observe,
};
use crate::issuance::promotion::recovery::{Recovery, recovery};
use crate::issuance::{
    CertificateConfig, IssueError, IssueRecord, certificate, corrupt, data_dir, entry_data_dir,
    file_error, publication, read_journal, read_private, selection,
};
use aster_acme::issuance::IssueLifecycle;
use aster_acme::issuance::chain::chain_identity;
use aster_acme::storage::issuance::StoreFile;
use std::path::Path;

/// Verify the catalog-selected generation's journal, definition and artifacts.
fn verify_committed_generation(slot: &Path, generation: &str) -> Result<IssueRecord, IssueError> {
    let config = selection(slot)?;
    let path = slot.join(generation);
    let committed = read_journal(&path.join("operation.toml"))?;
    if config.cert.name != committed.name
        || config.cert.identity() != committed.definition_identity()
        || config.cert.in_use.as_deref() != Some(committed.operation_id.as_str())
        || committed.generation_name() != generation
    {
        return Err(committed_mismatch(&path));
    }
    validate_generation_artifacts(&path, &committed)?;
    Ok(committed)
}

/// Verify a catalog-selected generation and the active view that shows it.
///
/// # Errors
/// Rejects catalog, journal or definition mismatches, invalid artifacts, wrong
/// phase and a view that does not match the generation.
pub(in crate::issuance) fn verify_committed(
    slot: &Path,
    generation: &str,
    visible: &publication::Publication,
) -> Result<IssueRecord, IssueError> {
    let committed = verify_committed_generation(slot, generation)?;
    if !visible.matches(slot, &committed, &slot.join("in_use"))? {
        return Err(corrupt(
            data_dir(slot),
            slot.join("in_use"),
            StoreFile::View,
            "the in_use view does not match its generation",
        ));
    }
    Ok(committed)
}

/// Verify the observed slot against its recovery plan before recovery writes.
///
/// A slot recovery could not verify is not a slot a restore may overwrite.
/// Whether a restore reads or replaces the selected operation's staging path
/// follows from the plan's action, not from a second topology derivation.
pub(super) fn verify_plan(
    slot: &Path,
    observation: &SlotObservation,
    visible: &publication::Publication,
    plan: &RecoveryPlan,
) -> Result<(), IssueError> {
    let Some(catalog) = &plan.catalog else {
        // Without a selection, recovery only withdraws the active view when
        // it proves to be this slot's own interrupted promotion.
        if plan.action != publication::ViewAction::Withdraw {
            return Ok(());
        }
        let view = slot.join("in_use");
        let Some(record) = visible.owned_for_removal(slot, &view)? else {
            return Ok(());
        };
        if !matches!(record.lifecycle, IssueLifecycle::Promoting { .. }) {
            return Err(corrupt(
                data_dir(slot),
                &view,
                StoreFile::View,
                "the unselected view does not name an interrupted promotion",
            ));
        }
        validate_generation_artifacts(&slot.join(record.generation_name()), &record)?;
        return Ok(());
    };
    let config = selection(slot)?;
    let path = slot.join(&catalog.generation);
    let record = read_journal(&path.join("operation.toml"))?;
    if config.cert.identity() != record.definition_identity()
        || config.cert.in_use.as_deref() != Some(record.operation_id.as_str())
        || record.generation_name() != catalog.generation
    {
        return Err(committed_mismatch(&path));
    }
    validate_generation_artifacts(&path, &record)?;
    let active_view = slot.join("in_use");
    let previous_view = slot.join(".in_use.previous");
    let stage = slot.join(format!(".in_use-{}", record.operation_id));
    let selected = catalog.generation.as_str();
    match &observation.view {
        ViewObservation::Link { target } => {
            // Rebuilding the link reads and replaces this operation's staging
            // path; the link already showing the selection needs nothing.
            if plan.action == publication::ViewAction::Republish {
                if target.as_deref() != Some(selected) {
                    visible.owned(slot, &active_view)?;
                }
                visible.validate_stage(slot, &stage, selected)?;
            }
        }
        ViewObservation::Copy { active, .. } => match plan.action {
            publication::ViewAction::Settled => {
                if !visible.matches(slot, &record, &active_view)? {
                    return Err(corrupt(
                        data_dir(slot),
                        &active_view,
                        StoreFile::View,
                        "the in_use view does not match its generation",
                    ));
                }
            }
            publication::ViewAction::SettlePrevious => {
                // The backup is removed, which a partial earlier removal may finish.
                visible.owned_for_removal(slot, &previous_view)?;
                if !visible.matches(slot, &record, &active_view)? {
                    return Err(corrupt(
                        data_dir(slot),
                        &active_view,
                        StoreFile::View,
                        "the in_use view does not match its generation",
                    ));
                }
            }
            publication::ViewAction::RestorePrevious => {
                if active.is_some() {
                    visible.owned_for_removal(slot, &active_view)?;
                }
                // The backup becomes the active view, so it must match in full.
                visible.owned(slot, &previous_view)?;
            }
            publication::ViewAction::InstallStaged => {
                visible.owned_for_removal(slot, &previous_view)?;
                visible.owned(slot, &stage)?;
            }
            publication::ViewAction::Republish => {
                if active.is_some() {
                    visible.owned_for_removal(slot, &active_view)?;
                }
                // Rebuilding the view reads and replaces the staging path.
                visible.validate_stage(slot, &stage, selected)?;
            }
            // Copy-only actions never derive without a catalog selection.
            publication::ViewAction::Withdraw => {}
        },
    }
    Ok(())
}

/// Read-only prediction of whether the view shows `record` after lease recovery.
///
/// Uses the same recovery decision and verification as [`crate::issuance::promotion::recovery::reconcile`],
/// so a preview never predicts success for a slot recovery reports as unverified.
///
/// # Errors
/// Reports view observation failures from the slot.
pub(in crate::issuance) fn view_matches_after_reconcile(
    slot: &Path,
    record: &IssueRecord,
    visible: &publication::Publication,
) -> Result<bool, IssueError> {
    let observation = observe(slot, visible)?;
    if observation
        .catalog
        .as_ref()
        .is_none_or(|selected| selected.generation != record.generation_name())
    {
        return Ok(false);
    }
    match recovery(slot, &observation, visible)? {
        Recovery::Settled => visible.matches(slot, record, &slot.join("in_use")),
        Recovery::Unverified { .. } => Ok(false),
        Recovery::Restore { .. } | Recovery::Settle => {
            match observation
                .catalog
                .as_ref()
                .map(|catalog| &catalog.lifecycle)
            {
                Some(IssueLifecycle::Promoting { .. }) => {
                    verify_committed_generation(slot, &record.generation_name()).map(|_| true)
                }
                Some(IssueLifecycle::Completed { .. }) => Ok(true),
                _ => Ok(false),
            }
        }
        Recovery::Complete { .. } => Ok(true),
    }
}

/// Read-only committed-download verification used by renewal previews.
///
/// # Errors
/// Rejects a definition mismatch or invalid generation artifacts.
pub(in crate::issuance) fn verify_committed_download(
    config: &CertificateConfig,
    generation: &Path,
    committed: &IssueRecord,
) -> Result<(), IssueError> {
    if config.cert.identity() != committed.definition_identity() {
        return Err(committed_mismatch(generation));
    }
    validate_generation_artifacts(generation, committed)
}

pub(in crate::issuance) fn committed_mismatch(generation: &Path) -> IssueError {
    corrupt(
        entry_data_dir(generation),
        generation.join("operation.toml"),
        StoreFile::Journal,
        "the committed generation does not match its journal",
    )
}

/// Validate persisted artifacts and journal consistency for a generation.
///
/// # Errors
/// Rejects material, chain, renewal-plan, phase or artifact mismatches.
pub(in crate::issuance) fn validate_generation_artifacts(
    generation: &Path,
    record: &IssueRecord,
) -> Result<(), IssueError> {
    if !matches!(
        record.lifecycle,
        IssueLifecycle::Promoting { .. } | IssueLifecycle::Completed { .. }
    ) {
        return Err(corrupt(
            entry_data_dir(generation),
            generation.join("operation.toml"),
            StoreFile::Journal,
            "in_use names a generation outside publication",
        ));
    }
    crate::issuance::check_material(generation, record)?;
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
    let identity = chain_identity(&chain).map_err(crate::issuance::artifact_check(
        entry_data_dir(generation),
        &generation.join("fullchain.pem"),
    ))?;
    if record
        .selected_chain
        .as_ref()
        .is_some_and(|selected| selected != &identity)
        || (record.selected_chain.is_none()
            && matches!(record.lifecycle, IssueLifecycle::Promoting { .. }))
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
        // rcgen uses the host's line ending for PKCS#8 PEM. The fixed DER
        // also authenticates the same key when the store came from another OS.
        let matches = if name == "private-key.pem" {
            pem_bytes(&actual).eq(pem_bytes(expected))
        } else {
            actual.as_slice() == expected
        };
        if !matches {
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

fn pem_bytes(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    bytes
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(index, byte)| {
            (byte != b'\r' || bytes.get(index + 1) != Some(&b'\n')).then_some(byte)
        })
}
