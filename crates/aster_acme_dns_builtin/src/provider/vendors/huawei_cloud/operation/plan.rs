//! Pure publication decisions: the operation's start, the observed `RRset` and the
//! outcome of a write, each against the saved phase.
use crate::provider::{
    common::native::invalid, vendors::huawei_cloud::operation::checkpoint::Phase,
};
use aster_acme_dns::{
    CleanupStatus, ProviderError, ProviderErrorCode, RecordOwnership, SideEffect,
    operation::RequestKind,
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Present,
    Cleanup,
}

/// Fixed inputs of one operation.
#[derive(Clone, Copy, Debug)]
pub(super) struct Context<'a> {
    pub(super) action: Action,
    /// Ownership the cleanup receipt claims; `None` when publishing.
    pub(super) receipt: Option<RecordOwnership>,
    /// Whether this invocation may send another publication write.
    pub(super) writes_left: bool,
    /// This publication's wire value.
    pub(super) target: &'a str,
}

/// What the executor saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Observation {
    /// The operation (re)started from its saved phase.
    Started,
    Listed(Rrset),
    /// A write's outcome: the `RRset` ID it acknowledged, or the failure.
    Written(Result<String, ProviderError>),
}

/// The TXT `RRset` at the owner, reduced to what a decision needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Rrset {
    /// No TXT `RRset` exists at the owner.
    Missing,
    /// The `RRset` is still being changed by the DNS service.
    Pending,
    /// The `RRset` is frozen, disabled or failed.
    Inactive,
    Found(Observed),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Observed {
    pub(super) id: String,
    /// Wire values currently in the `RRset`.
    pub(super) values: BTreeSet<String>,
    /// The wire value equal to this publication's value, if present.
    pub(super) matching: Option<String>,
    /// The description carries this publication's marker.
    pub(super) owned: bool,
    /// This publication's marker can be added to the description.
    pub(super) room: bool,
    /// The description carries another publication's marker for the same value.
    pub(super) foreign: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WriteKind {
    Create,
    Update,
    Delete,
}

/// What follows a saved phase.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Then {
    /// Read the `RRset` again.
    List,
    /// Report this failure.
    Fail(ProviderError),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Decision {
    /// Resolve what is missing and read the `RRset`.
    Read,
    /// An earlier invocation already decided; report it without reading or saving.
    Complete(CleanupStatus),
    /// Save `phase`, then do `then`.
    Save {
        phase: Phase,
        then: Then,
    },
    /// The observation cannot happen in this phase.
    Invariant(&'static str),
    /// The value is published under this ownership.
    Present {
        ownership: RecordOwnership,
    },
    /// Write the `RRset` with exactly these wire values.
    Write {
        kind: WriteKind,
        desired: BTreeSet<String>,
    },
    /// Read again after a short wait.
    Poll,
    Cleaned(CleanupStatus),
    Reject(ProviderError),
}

/// Decide the next step from the saved `phase` and one observation.
pub(super) fn decide(context: Context<'_>, phase: &Phase, observation: Observation) -> Decision {
    match observation {
        Observation::Started => started(context, phase),
        Observation::Listed(rrset) => listed(context.action, rrset, phase, context.target),
        Observation::Written(result) => written(context, phase, result),
    }
}

fn started(context: Context<'_>, phase: &Phase) -> Decision {
    // A borrowed value is never touched; a finished cleanup reports its saved result.
    if context.receipt == Some(RecordOwnership::Preexisting) {
        return Decision::Complete(CleanupStatus::Retained);
    }
    match phase {
        Phase::Cleaned { status, .. } => Decision::Complete(*status),
        _ => Decision::Read,
    }
}

/// An acknowledged write is not a receipt: save it, then re-read until the `RRset` is
/// active. A refused publication write is saved; a structured conflict is retried while
/// the write budget lasts.
fn written(context: Context<'_>, phase: &Phase, result: Result<String, ProviderError>) -> Decision {
    let cleanup = match (context.action, phase) {
        (Action::Present, Phase::PresentIntent { .. }) => false,
        (Action::Cleanup, Phase::CleanupIntent { .. }) => true,
        _ => return Decision::Invariant("Huawei DNS write outcome without a saved intent"),
    };
    match result {
        Ok(id) if phase.recordset_id().is_some_and(|saved| saved != id) => {
            Decision::Reject(invalid(RequestKind::Mutation))
        }
        Ok(recordset_id) => Decision::Save {
            phase: if cleanup {
                Phase::CleanupWritten { recordset_id }
            } else {
                Phase::PresentIntent {
                    recordset_id: Some(recordset_id),
                }
            },
            then: Then::List,
        },
        Err(failure) if cleanup || failure.side_effect != SideEffect::None => {
            Decision::Reject(failure)
        }
        Err(failure) => Decision::Save {
            phase: Phase::Rejected,
            then: if failure.code == ProviderErrorCode::RecordConflict && context.writes_left {
                Then::List
            } else {
                Then::Fail(failure)
            },
        },
    }
}

fn listed(action: Action, rrset: Rrset, phase: &Phase, target: &str) -> Decision {
    let observed = match rrset {
        Rrset::Pending => return Decision::Poll,
        Rrset::Inactive => {
            return Decision::Reject(conflict("Huawei DNS RRset is not active"));
        }
        Rrset::Missing => None,
        Rrset::Found(observed) => Some(observed),
    };
    // A saved RRset ID pins the publication to that exact object.
    if let (Some(saved), Some(observed)) = (phase.recordset_id(), &observed)
        && saved != observed.id
    {
        return Decision::Reject(not_owned());
    }
    let present = observed.as_ref().filter(|set| set.matching.is_some());
    match (action, present) {
        (Action::Present, Some(set)) => {
            if set.foreign {
                return Decision::Reject(conflict(
                    "Huawei TXT value belongs to another publication",
                ));
            }
            match phase {
                // After our write the marker must be there; before it, it must not be.
                Phase::PresentIntent { .. }
                | Phase::Presented {
                    ownership: RecordOwnership::Created,
                    ..
                } if !set.owned => Decision::Reject(not_owned()),
                Phase::Resolved | Phase::Rejected if set.owned => Decision::Reject(not_owned()),
                Phase::Resolved
                | Phase::Rejected
                | Phase::PresentIntent { .. }
                | Phase::Presented { .. } => Decision::Present {
                    ownership: if set.owned {
                        RecordOwnership::Created
                    } else {
                        RecordOwnership::Preexisting
                    },
                },
                Phase::CleanupIntent { .. }
                | Phase::CleanupWritten { .. }
                | Phase::Cleaned { .. } => Decision::Reject(not_owned()),
            }
        }
        (Action::Present, None) => match phase {
            // Adding the marker would exceed the 255-byte description another writer shares.
            Phase::Resolved | Phase::Rejected if observed.as_ref().is_some_and(|set| !set.room) => {
                Decision::Reject(conflict(
                    "Huawei DNS RRset description has no room for the publication marker",
                ))
            }
            Phase::Resolved | Phase::Rejected => {
                let mut desired = observed
                    .as_ref()
                    .map_or_else(BTreeSet::new, |set| set.values.clone());
                desired.insert(target.to_owned());
                Decision::Write {
                    kind: if observed.is_some() {
                        WriteKind::Update
                    } else {
                        WriteKind::Create
                    },
                    desired,
                }
            }
            // Our write was intended or confirmed, yet the value is gone.
            _ => Decision::Reject(not_owned()),
        },
        (Action::Cleanup, None) => Decision::Cleaned(match phase {
            Phase::CleanupWritten { .. } => CleanupStatus::Removed,
            _ => CleanupStatus::AlreadyAbsent,
        }),
        (Action::Cleanup, Some(set)) => {
            if !set.owned
                || set.foreign
                || !matches!(
                    phase,
                    Phase::Presented {
                        ownership: RecordOwnership::Created,
                        ..
                    } | Phase::CleanupIntent { .. }
                )
            {
                return Decision::Reject(not_owned());
            }
            let mut desired = set.values.clone();
            if let Some(matching) = &set.matching {
                desired.remove(matching);
            }
            Decision::Write {
                kind: if desired.is_empty() {
                    WriteKind::Delete
                } else {
                    WriteKind::Update
                },
                desired,
            }
        }
    }
}

pub(super) fn conflict(message: &'static str) -> ProviderError {
    ProviderError::new(ProviderErrorCode::RecordConflict, message, SideEffect::None)
}

pub(super) fn not_owned() -> ProviderError {
    ProviderError::new(
        ProviderErrorCode::RecordNotOwned,
        "Huawei DNS RRset ownership cannot be proved",
        SideEffect::Unknown,
    )
}

#[cfg(test)]
mod tests;
