//! Generation promotion and crash reconciliation state machine.
//!
//! A generation moves from validated artifacts to the catalog selection in
//! ordered effects. Crashes leave only disk-observable combinations of catalog
//! selection, visible view and journal phase. The exported transition table
//! [`next`] handles the durable promotion states; storage derives crash actions
//! from its disk observations before applying that same table.
use crate::issuance::{
    CertificateConfig, IssueError, IssueRecord, atomic_write, certificate, corrupt, data_dir,
    entry_data_dir, file_error, io_error, publication, read_journal, read_private, selection,
    shown, write_journal, write_selection,
};
use crate::state_file::ViewKind;
use aster_acme::issuance::{ChainSelection, chain::chain_identity};
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use aster_acme::storage::query::IssueQuery;
use aster_acme_core::workflow::IssuancePhase;
use std::path::Path;
use thiserror::Error;

/// Single-generation promotion progress inferred from disk state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Promotion {
    /// Validated chain is ready; artifact files have not been written.
    Prepared,
    /// fullchain, leaf, CA and private-key files are durable.
    ArtifactsWritten,
    /// The Downloading journal with selected chain and renewal plan is durable.
    Staged,
    /// The visible view names this generation; the catalog has not selected it.
    ViewPublished,
    /// The catalog selects this generation; a copy view may retain a previous directory.
    CatalogCommitted,
    /// Only this generation is visible; its journal still says Downloading.
    ViewSettled,
    /// Catalog selects this generation and its journal says Completed.
    Completed,
}

/// Observation or recovery event driving [`next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionEvent {
    /// Begin forward promotion from `Prepared`, or finish an already committed generation.
    Promote,
    /// The effect returned by the previous transition completed successfully.
    Applied,
    /// Writing cert.toml returned an error and its durable result is unknown.
    CommitFailed,
    /// Recover from an observed disk state.
    Reconcile,
}

/// Durable side effect required by a promotion transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionEffect {
    /// W1: write fullchain, leaf, CA and private-key PEM files.
    WriteArtifacts,
    /// W2: write the Downloading journal with selected chain and renewal plan.
    StageJournal,
    /// W3: publish the staged view for this generation.
    PublishView,
    /// W4: commit `in_use`, `key_algorithm` and remembered chain in `cert.toml`.
    CommitCatalog,
    /// W5: remove the retained previous copy view.
    SettleView,
    /// W6: write the Completed journal.
    CompleteJournal,
    /// Restore the view to the catalog selection.
    RestoreView,
    /// Read-only identity, artifact, view and phase verification.
    VerifyCommitted,
}

/// Refusal of an observation or transition; the input state is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PromotionRefusal {
    /// A copy view retains only a previous generation that disagrees with the catalog.
    #[error("previous certificate view does not match selection")]
    PreviousViewMismatch,
    /// A copy view contains active and previous generations neither matching the catalog.
    #[error("certificate view swap does not match selection")]
    ViewSwapMismatch,
    /// The catalog selects a generation whose journal is not in a publishable phase.
    #[error("catalog selects an incomplete certificate generation")]
    IncompleteSelection,
    /// The event does not apply to the current promotion state.
    #[error("promotion event does not apply to the current state")]
    Unexpected,
}

/// Catalog selection observed without writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogObservation {
    /// Generation directory name selected by `cert.toml`.
    pub generation: String,
    /// Persisted journal phase of that generation.
    pub phase: aster_acme_core::workflow::IssuancePhase,
}

/// Visible view targets observed without writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewObservation {
    /// Symlink view: the generation named by `in_use`, when present.
    Link {
        /// Target generation name, if the link exists.
        target: Option<String>,
    },
    /// Complete-copy view: marker targets of active and previous directories.
    Copy {
        /// Target generation name of `in_use`, if present.
        active: Option<String>,
        /// Target generation name of `.in_use.previous`, if present.
        previous: Option<String>,
        /// Fully identified staged copy that can finish an interrupted repair.
        staged: Option<String>,
    },
}

/// Read-only observation of one certificate slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotObservation {
    /// Catalog selection and journal phase.
    pub catalog: Option<CatalogObservation>,
    /// Current visible view.
    pub view: ViewObservation,
}

/// Result of reconciling one slot under its certificate lease.
#[derive(Debug)]
pub enum Reconciled {
    /// No promotion action remains.
    Settled,
    /// The catalog-selected generation failed verification or is incomplete;
    /// nothing was written and the lease remains usable.
    Unverified {
        /// Read-only verification failure.
        cause: IssueError,
    },
}

/// Transition table for generation promotion and reconciliation.
///
/// ```text
/// State                  | Event        | Next state                         | Effects
/// Prepared               | Promote      | Prepared                           | WriteArtifacts
/// Prepared               | Applied      | ArtifactsWritten                   | StageJournal
/// ArtifactsWritten       | Applied      | Staged                             | PublishView
/// Staged                 | Applied      | ViewPublished                      | CommitCatalog
/// ViewPublished          | Applied      | CatalogCommitted                   | SettleView
/// ViewPublished          | CommitFailed | ViewPublished, then reclassified   | RestoreView
/// CatalogCommitted       | Applied      | ViewSettled                        | CompleteJournal
/// ViewSettled            | Applied      | Completed                          | —
/// CatalogCommitted       | Promote / Reconcile | ViewSettled                 | SettleView
/// ViewSettled            | Promote / Reconcile | Completed                   | VerifyCommitted, CompleteJournal
/// Completed              | Promote / Reconcile | Completed                   | —
/// ViewPublished          | Reconcile    | ViewPublished, then reclassified   | RestoreView
/// anything else          | any          | Err(Unexpected), state unchanged   | —
/// ```
///
/// Reconcile rows re-observe and classify after each effect; their returned
/// state is provisional when the next state depends on the resulting disk.
///
/// # Errors
/// Returns [`PromotionRefusal::Unexpected`] for any pair not in the table.
pub fn next(
    state: Promotion,
    event: PromotionEvent,
) -> Result<(Promotion, Vec<PromotionEffect>), PromotionRefusal> {
    use Promotion as P;
    use PromotionEffect as F;
    use PromotionEvent as E;
    Ok(match (state, event) {
        (P::Prepared, E::Promote) => (P::Prepared, vec![F::WriteArtifacts]),
        (P::Prepared, E::Applied) => (P::ArtifactsWritten, vec![F::StageJournal]),
        (P::ArtifactsWritten, E::Applied) => (P::Staged, vec![F::PublishView]),
        (P::Staged, E::Applied) => (P::ViewPublished, vec![F::CommitCatalog]),
        (P::ViewPublished, E::Applied) => (P::CatalogCommitted, vec![F::SettleView]),
        (P::CatalogCommitted, E::Applied) => (P::ViewSettled, vec![F::CompleteJournal]),
        (P::ViewSettled, E::Applied) | (P::Completed, E::Promote | E::Reconcile) => {
            (P::Completed, Vec::new())
        }
        (P::ViewPublished, E::CommitFailed | E::Reconcile) => {
            (P::ViewPublished, vec![F::RestoreView])
        }
        (P::CatalogCommitted, E::Promote | E::Reconcile) => (P::ViewSettled, vec![F::SettleView]),
        (P::ViewSettled, E::Promote | E::Reconcile) => {
            (P::Completed, vec![F::VerifyCommitted, F::CompleteJournal])
        }
        _ => return Err(PromotionRefusal::Unexpected),
    })
}

/// Read the catalog selection, journal phase and visible view without writing.
///
/// # Errors
/// Reports lease-independent catalog, selection, journal or view inspection failures.
pub(super) fn observe(
    slot: &Path,
    visible: &publication::Publication,
) -> Result<SlotObservation, IssueError> {
    // Every path below is reached through the slot, so a slot that is itself a
    // link or reparse point would let reconciliation inspect and withdraw views
    // in a directory this store does not own. A missing slot is a first issuance.
    match crate::state_file::ensure_directory(slot) {
        Ok(()) | Err(crate::state_file::FileError::NotFound) => {}
        Err(_) => {
            return Err(CertStoreError::Unsafe {
                file: StoreFile::Catalog,
                path: shown(data_dir(slot), slot),
            }
            .into());
        }
    }
    let config_path = slot.join("cert.toml");
    let catalog = match std::fs::symlink_metadata(&config_path) {
        Ok(_) => {
            let config = selection(slot)?;
            if slot.file_name() != Some(std::ffi::OsStr::new(config.cert.name.as_str())) {
                return Err(corrupt(
                    data_dir(slot),
                    &config_path,
                    StoreFile::Configuration,
                    "the saved name does not match its directory",
                ));
            }
            match config.cert.in_use.as_ref() {
                Some(id) => {
                    let root = slot.parent().ok_or_else(|| {
                        io_error(
                            data_dir(slot),
                            slot,
                            StoreFile::Catalog,
                            "the catalog has no parent",
                        )
                    })?;
                    let generation = crate::issuance::query::read(
                        root,
                        &IssueQuery {
                            name: Some(config.cert.name.clone()),
                            operation_id: Some(id.clone()),
                            ..IssueQuery::default()
                        },
                    )?
                    .into_iter()
                    .find(|generation| &generation.record.operation_id == id)
                    .ok_or_else(|| crate::issuance::generation::missing_in_use(slot, id))?;
                    Some(CatalogObservation {
                        generation: generation.record.generation_name(),
                        phase: generation.record.phase,
                    })
                }
                None => None,
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => {
            return Err(io_error(
                data_dir(slot),
                &config_path,
                StoreFile::Configuration,
                "cannot inspect the certificate configuration",
            ));
        }
    };
    let active = visible.view_target(&slot.join("in_use"))?;
    let view = match visible.kind {
        ViewKind::Link => ViewObservation::Link { target: active },
        ViewKind::Copy => {
            let previous = visible.view_target(&slot.join(".in_use.previous"))?;
            let staged = match &catalog {
                Some(selected)
                    if active.is_none()
                        && previous
                            .as_ref()
                            .is_some_and(|value| value != &selected.generation) =>
                {
                    let record =
                        read_journal(&slot.join(&selected.generation).join("operation.toml"))?;
                    visible.view_target(&slot.join(format!(".in_use-{}", record.operation_id)))?
                }
                _ => None,
            };
            ViewObservation::Copy {
                active,
                previous,
                staged,
            }
        }
    };
    Ok(SlotObservation { catalog, view })
}

/// The recovery decision for one observed slot, derived without writing.
///
/// Classification, recovery verification and view restoration all consume
/// this one plan, so the catalog/view topology is decided in exactly one
/// place instead of three.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecoveryPlan {
    /// Catalog selection observed for the slot, when `cert.toml` selects one.
    catalog: Option<CatalogObservation>,
    /// Promotion state the observation classifies to.
    state: Promotion,
    /// What recovery does with the visible view.
    action: publication::ViewAction,
}

/// Derive the recovery plan for one observed slot without writing.
///
/// # Errors
/// Returns the refusal row for conflicting copy views or an incomplete
/// catalog-selected generation.
fn plan(observation: &SlotObservation) -> Result<RecoveryPlan, PromotionRefusal> {
    if let Some(catalog) = &observation.catalog
        && !matches!(
            catalog.phase,
            IssuancePhase::Downloading | IssuancePhase::Completed
        )
    {
        return Err(PromotionRefusal::IncompleteSelection);
    }
    let (active, previous, staged) = match &observation.view {
        ViewObservation::Link { target } => (target.as_deref(), None, None),
        ViewObservation::Copy {
            active,
            previous,
            staged,
        } => (active.as_deref(), previous.as_deref(), staged.as_deref()),
    };
    let action = match observation
        .catalog
        .as_ref()
        .map(|catalog| catalog.generation.as_str())
    {
        Some(selected) => match active {
            // The active view already shows the selection: only a
            // retained previous copy may remain to settle.
            Some(active) if active == selected => {
                if previous.is_some() {
                    publication::ViewAction::SettlePrevious
                } else {
                    publication::ViewAction::Settled
                }
            }
            Some(_) => match previous {
                Some(previous) if previous == selected => publication::ViewAction::RestorePrevious,
                Some(_) => return Err(PromotionRefusal::ViewSwapMismatch),
                None => publication::ViewAction::Republish,
            },
            None => match previous {
                Some(previous) if previous == selected => publication::ViewAction::RestorePrevious,
                Some(_) if staged == Some(selected) => publication::ViewAction::InstallStaged,
                Some(_) => return Err(PromotionRefusal::PreviousViewMismatch),
                None => publication::ViewAction::Republish,
            },
        },
        // Without a selection, only this slot's own interrupted promotion
        // may be withdrawn; a retained previous copy alone proves nothing.
        None => match (active, previous) {
            (None, None) => publication::ViewAction::Settled,
            (Some(_), None) => publication::ViewAction::Withdraw,
            (None, Some(_)) => return Err(PromotionRefusal::PreviousViewMismatch),
            (Some(_), Some(_)) => return Err(PromotionRefusal::ViewSwapMismatch),
        },
    };
    let state = match (&observation.catalog, &action) {
        (_, publication::ViewAction::Withdraw)
        | (
            Some(_),
            publication::ViewAction::RestorePrevious
            | publication::ViewAction::InstallStaged
            | publication::ViewAction::Republish,
        ) => Promotion::ViewPublished,
        (None, _) => Promotion::Completed,
        (Some(catalog), publication::ViewAction::Settled) => match catalog.phase {
            IssuancePhase::Downloading => Promotion::ViewSettled,
            _ => Promotion::Completed,
        },
        (Some(_), publication::ViewAction::SettlePrevious) => Promotion::CatalogCommitted,
    };
    Ok(RecoveryPlan {
        catalog: observation.catalog.clone(),
        state,
        action,
    })
}

fn incomplete_cause(slot: &Path, generation: &str) -> IssueError {
    corrupt(
        data_dir(slot),
        slot.join(generation).join("operation.toml"),
        StoreFile::Journal,
        "catalog selects an incomplete certificate generation",
    )
}

pub(super) fn refusal_error(slot: &Path, refusal: PromotionRefusal) -> IssueError {
    match refusal {
        PromotionRefusal::PreviousViewMismatch => corrupt(
            data_dir(slot),
            slot.join(".in_use.previous"),
            StoreFile::View,
            "the previous view does not match the selection",
        ),
        PromotionRefusal::ViewSwapMismatch => corrupt(
            data_dir(slot),
            slot.join(".in_use.previous"),
            StoreFile::View,
            "the view swap does not match the selection",
        ),
        PromotionRefusal::IncompleteSelection | PromotionRefusal::Unexpected => {
            IssueError::InvalidInput("promotion transition does not apply to the current state")
        }
    }
}

/// One read-only recovery decision for an observed slot.
enum Recovery {
    /// No promotion action remains.
    Settled,
    /// Verification failed; nothing was written and the lease stays usable.
    Unverified { cause: IssueError },
    /// Execute one view action, restoring the catalog selection's view.
    Restore {
        action: publication::ViewAction,
        expected: Option<String>,
    },
    /// Remove the retained previous copy after a committed catalog selection.
    Settle,
    /// Write the selected generation's journal as Completed.
    Complete { record: Box<IssueRecord> },
}

/// Decide what recovery does with the observed slot without writing.
fn recovery(
    slot: &Path,
    observation: &SlotObservation,
    visible: &publication::Publication,
) -> Result<Recovery, IssueError> {
    let plan = match plan(observation) {
        Ok(plan) => plan,
        Err(PromotionRefusal::IncompleteSelection) => {
            let generation = observation
                .catalog
                .as_ref()
                .map_or_else(String::new, |catalog| catalog.generation.clone());
            return Ok(Recovery::Unverified {
                cause: incomplete_cause(slot, &generation),
            });
        }
        Err(refusal) => return Err(refusal_error(slot, refusal)),
    };
    let (_, effects) = next(plan.state, PromotionEvent::Reconcile)
        .map_err(|_| refusal_error(slot, PromotionRefusal::Unexpected))?;
    if effects.is_empty() {
        return Ok(Recovery::Settled);
    }
    if let Err(cause) = verify_plan(slot, observation, visible, &plan) {
        return Ok(Recovery::Unverified { cause });
    }
    match effects.as_slice() {
        [PromotionEffect::RestoreView] => Ok(Recovery::Restore {
            action: plan.action,
            expected: plan
                .catalog
                .as_ref()
                .map(|catalog| catalog.generation.clone()),
        }),
        [PromotionEffect::SettleView] => Ok(Recovery::Settle),
        [
            PromotionEffect::VerifyCommitted,
            PromotionEffect::CompleteJournal,
        ] => {
            let selected = plan
                .catalog
                .as_ref()
                .map(|catalog| catalog.generation.clone())
                .ok_or_else(|| refusal_error(slot, PromotionRefusal::Unexpected))?;
            match verify_committed(slot, &selected, visible) {
                Ok(record) => Ok(Recovery::Complete {
                    record: Box::new(record),
                }),
                Err(cause) => Ok(Recovery::Unverified { cause }),
            }
        }
        _ => Err(refusal_error(slot, PromotionRefusal::Unexpected)),
    }
}

/// Reconcile an observed slot under the certificate lease.
///
/// Restores mismatched views, settles retained copy views, verifies a
/// catalog-committed generation and finishes its journal. Verification failure
/// or an incomplete selected journal yields [`Reconciled::Unverified`] without
/// failing the lease; conflicting copy views still fail with the view error.
///
/// # Errors
/// Reports unreadable or conflicting slot state and persistence failures.
pub(super) fn reconcile(
    slot: &Path,
    visible: &publication::Publication,
) -> Result<Reconciled, IssueError> {
    let mut observation = observe(slot, visible)?;
    for _ in 0..4 {
        match recovery(slot, &observation, visible)? {
            Recovery::Settled => {
                visible.clean_empty_views(slot)?;
                return Ok(Reconciled::Settled);
            }
            Recovery::Unverified { cause } => return Ok(Reconciled::Unverified { cause }),
            Recovery::Restore { action, expected } => {
                visible.restore(slot, action, expected.as_deref())?;
            }
            Recovery::Settle => visible.remove_previous(slot)?,
            Recovery::Complete { record } => {
                let mut record = *record;
                record.phase = IssuancePhase::Completed;
                write_journal(
                    &slot.join(record.generation_name()).join("operation.toml"),
                    &record,
                )?;
                return Ok(Reconciled::Settled);
            }
        }
        observation = observe(slot, visible)?;
    }
    Err(refusal_error(slot, PromotionRefusal::Unexpected))
}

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
pub(super) fn verify_committed(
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

/// Reconcile the slot and refuse any unresolved recovery state.
///
/// Forward promotion that rewrites views calls this first: a slot recovery
/// could not verify is not a slot a new publication may overwrite.
///
/// # Errors
/// Propagates the reason reconciliation left the slot unverified.
pub(super) fn require_settled(
    slot: &Path,
    visible: &publication::Publication,
) -> Result<(), IssueError> {
    match reconcile(slot, visible)? {
        Reconciled::Settled => Ok(()),
        Reconciled::Unverified { cause } => Err(cause),
    }
}

/// Finish reconciliation and return the catalog-selected generation, completed.
///
/// Execution entries that resume the selected generation call this: a slot
/// reconciliation could not verify is refused with that reason, and a selected
/// generation whose journal is still not completed is refused as incomplete.
/// Entries that only inspect or remove a certificate are not gated by it.
///
/// # Errors
/// Propagates the reason reconciliation left the slot unverified, a committed
/// generation that fails verification, or an incomplete selected journal.
pub(super) fn require_completed(
    slot: &Path,
    generation: &str,
    visible: &publication::Publication,
) -> Result<IssueRecord, IssueError> {
    require_settled(slot, visible)?;
    let completed = verify_committed(slot, generation, visible)?;
    if completed.phase != IssuancePhase::Completed {
        return Err(incomplete_cause(slot, generation));
    }
    Ok(completed)
}

/// Verify the observed slot against its recovery plan before recovery writes.
///
/// A slot recovery could not verify is not a slot a restore may overwrite.
/// Whether a restore reads or replaces the selected operation's staging path
/// follows from the plan's action, not from a second topology derivation.
fn verify_plan(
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
        if record.phase != IssuancePhase::Downloading {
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
/// Uses the same recovery decision and verification as [`reconcile`], so a
/// preview never predicts success for a slot recovery reports as unverified.
///
/// # Errors
/// Reports view observation failures from the slot.
pub(super) fn view_matches_after_reconcile(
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
            match observation.catalog.as_ref().map(|catalog| catalog.phase) {
                Some(IssuancePhase::Downloading) => {
                    verify_committed_generation(slot, &record.generation_name()).map(|_| true)
                }
                Some(IssuancePhase::Completed) => Ok(true),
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

pub(super) fn committed_mismatch(generation: &Path) -> IssueError {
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

/// Executes forward promotion effects for one generation and records their checkpoint.
pub(super) struct PromotionRun<'a> {
    slot: &'a Path,
    generation: &'a Path,
    record: &'a mut IssueRecord,
    chain: &'a [u8],
    key: &'a [u8],
}

impl<'a> PromotionRun<'a> {
    pub(super) fn new(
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

    pub(super) fn apply_effect(&mut self, effect: PromotionEffect) -> Result<(), IssueError> {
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

#[cfg(test)]
mod tests;
