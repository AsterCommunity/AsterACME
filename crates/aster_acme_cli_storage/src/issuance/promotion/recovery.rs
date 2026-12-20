//! Lease-time reconciliation: the recovery decision, the reconcile loop and
//! the entry gates storage calls before acting on a certificate.
use crate::issuance::promotion::machine::{
    PromotionEffect, PromotionEvent, PromotionRefusal, next,
};
use crate::issuance::promotion::observe::{SlotObservation, plan, refusal_error};
use crate::issuance::promotion::verify::verify_plan;
use crate::issuance::promotion::verify_committed;
use crate::issuance::{IssueError, IssueRecord, corrupt, data_dir, publication, write_journal};
use aster_acme::storage::issuance::StoreFile;
use aster_acme_core::workflow::IssuancePhase;
use std::path::Path;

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

fn incomplete_cause(slot: &Path, generation: &str) -> IssueError {
    corrupt(
        data_dir(slot),
        slot.join(generation).join("operation.toml"),
        StoreFile::Journal,
        "catalog selects an incomplete certificate generation",
    )
}

/// One read-only recovery decision for an observed slot.
pub(super) enum Recovery {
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
pub(super) fn recovery(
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
pub(in crate::issuance) fn reconcile(
    slot: &Path,
    visible: &publication::Publication,
) -> Result<Reconciled, IssueError> {
    let mut observation = crate::issuance::promotion::observe::observe(slot, visible)?;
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
        observation = crate::issuance::promotion::observe::observe(slot, visible)?;
    }
    Err(refusal_error(slot, PromotionRefusal::Unexpected))
}

/// Reconcile the slot and refuse any unresolved recovery state.
///
/// Forward promotion that rewrites views calls this first: a slot recovery
/// could not verify is not a slot a new publication may overwrite.
///
/// # Errors
/// Propagates the reason reconciliation left the slot unverified.
pub(in crate::issuance) fn require_settled(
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
pub(in crate::issuance) fn require_completed(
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
