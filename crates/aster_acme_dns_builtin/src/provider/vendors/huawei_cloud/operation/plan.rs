//! Pure publication decisions over one observed `RRset`.
use crate::provider::vendors::huawei_cloud::operation::checkpoint::Phase;
use aster_acme_dns::{
    CleanupStatus, ProviderError, ProviderErrorCode, RecordOwnership, SideEffect,
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Present,
    Cleanup,
}

/// The TXT `RRset` at the owner, reduced to what a decision needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Observation {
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
    /// The description carries another publication's marker for the same value.
    pub(super) foreign: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WriteKind {
    Create,
    Update,
    Delete,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Decision {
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

/// Decide the next step for `action` from the saved `phase` and the observed `RRset`;
/// `target` is this publication's wire value.
pub(super) fn decide(
    action: Action,
    observation: Observation,
    phase: &Phase,
    target: &str,
) -> Decision {
    let observed = match observation {
        Observation::Pending => return Decision::Poll,
        Observation::Inactive => {
            return Decision::Reject(conflict("Huawei DNS RRset is not active"));
        }
        Observation::Missing => None,
        Observation::Found(observed) => Some(observed),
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
            Phase::Resolved | Phase::Rejected => {
                let mut desired = observed
                    .as_ref()
                    .map(|set| set.values.clone())
                    .unwrap_or_default();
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
