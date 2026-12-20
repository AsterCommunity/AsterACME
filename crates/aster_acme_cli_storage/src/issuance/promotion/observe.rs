//! Read-only slot observation and the recovery plan derived from it.
use crate::issuance::promotion::machine::{Promotion, PromotionRefusal};
use crate::issuance::{
    IssueError, corrupt, data_dir, io_error, publication, read_journal, selection, shown,
};
use crate::state_file::ViewKind;
use aster_acme::issuance::IssueLifecycle;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use aster_acme::storage::query::IssueQuery;
use std::path::Path;

/// Catalog selection observed without writing.
#[derive(Debug, Clone)]
pub struct CatalogObservation {
    /// Generation directory name selected by `cert.toml`.
    pub generation: String,
    /// Persisted journal lifecycle of that generation.
    pub lifecycle: IssueLifecycle,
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
#[derive(Debug, Clone)]
pub struct SlotObservation {
    /// Catalog selection and journal lifecycle.
    pub catalog: Option<CatalogObservation>,
    /// Current visible view.
    pub view: ViewObservation,
}

/// The recovery decision for one observed slot, derived without writing.
///
/// Classification, recovery verification and view restoration all consume
/// this one plan, so the catalog/view topology is decided in exactly one
/// place instead of three.
#[derive(Debug, Clone)]
pub(super) struct RecoveryPlan {
    /// Catalog selection observed for the slot, when `cert.toml` selects one.
    pub(super) catalog: Option<CatalogObservation>,
    /// Promotion state the observation classifies to.
    pub(super) state: Promotion,
    /// What recovery does with the visible view.
    pub(super) action: publication::ViewAction,
}

/// Read the catalog selection, journal lifecycle and visible view without writing.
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
                        lifecycle: generation.record.lifecycle,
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

/// Derive the recovery plan for one observed slot without writing.
///
/// # Errors
/// Returns the refusal row for conflicting copy views or an incomplete
/// catalog-selected generation.
pub(super) fn plan(observation: &SlotObservation) -> Result<RecoveryPlan, PromotionRefusal> {
    if let Some(catalog) = &observation.catalog
        && !matches!(
            catalog.lifecycle,
            IssueLifecycle::Promoting { .. } | IssueLifecycle::Completed { .. }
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
        (Some(catalog), publication::ViewAction::Settled) => match catalog.lifecycle {
            IssueLifecycle::Promoting { .. } => Promotion::ViewSettled,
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
