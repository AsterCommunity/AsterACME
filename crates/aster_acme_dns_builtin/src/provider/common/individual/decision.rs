//! Pure publication decisions for individual-record APIs.
//!
//! [`next`] maps the durable [`Phase`] and one complete [`Observation`] to a [`Decision`];
//! the executor in `lifecycle` performs the I/O, pagination and persistence around it.
use aster_acme_dns::{
    CleanupStatus, ProviderError, ProviderErrorCode, RecordOwnership, SideEffect,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Largest set of same-value record IDs kept in a checkpoint.
pub(in crate::provider) const MAX_SNAPSHOT: usize = 1000;

/// Durable publication phase; the serialized form is the published checkpoint format.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state", deny_unknown_fields)]
pub(in crate::provider) enum Phase {
    /// The zone is known; nothing was written.
    Resolved,
    /// The value already existed under these IDs; nothing was written.
    Preexisting { ids: BTreeSet<String> },
    /// A create request may be in flight.
    CreateIntent,
    /// The DNS service rejected the create request.
    Rejected,
    /// This publication created the record; its marker was sent inline.
    Created { id: String },
    /// This publication created the record; a remark request may be in flight.
    RemarkIntent { id: String },
    /// This publication created and marked the record.
    Marked { id: String },
    /// A delete request may be in flight.
    DeleteIntent { id: String },
}

impl Phase {
    /// The one record this phase tracks.
    pub(in crate::provider) fn record_id(&self) -> Option<&str> {
        match self {
            Self::Created { id }
            | Self::RemarkIntent { id }
            | Self::Marked { id }
            | Self::DeleteIntent { id } => Some(id),
            Self::Resolved | Self::Preexisting { .. } | Self::CreateIntent | Self::Rejected => None,
        }
    }
}

/// Where the API puts the publication marker. `R` is how the vendor sets a marker after
/// create; the table only hands it back in [`Then::Remark`], so it stays a pure value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::provider) enum Mark<R = ()> {
    /// The create request carries the marker.
    #[cfg_attr(
        not(any(test, feature = "cloudflare", feature = "tencent_cloud")),
        expect(dead_code, reason = "Alibaba Cloud DNS alone marks after create")
    )]
    Inline,
    /// The marker is set by a separate request after the record exists.
    #[cfg_attr(
        not(any(test, feature = "aliyun")),
        expect(dead_code, reason = "only Alibaba Cloud DNS marks after create")
    )]
    AfterCreate(R),
}

impl<R> Mark<R> {
    pub(in crate::provider) const fn inline(&self) -> bool {
        matches!(self, Self::Inline)
    }
}

/// Marker found on an observed record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::provider) enum MarkerState {
    /// No note, or an empty one.
    Absent,
    /// This publication's marker.
    Ours,
    /// Another publication's marker.
    OtherPublication,
    /// Operator text that is not a publication marker.
    Operator,
}

/// One observed record, reduced to what the decision needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::provider) struct Facts {
    pub id: String,
    /// Same owner, TXT type and exact value as the publication.
    pub same_value: bool,
    pub default_line: bool,
    pub enabled: bool,
    pub ttl: u32,
    pub marker: MarkerState,
}

/// Records carrying this publication's inline marker.
#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::provider) enum Ours {
    #[default]
    None,
    One(Facts),
    /// Two marked records, or a marked record with a different value.
    Conflicting,
}

/// A complete listing of the owner's TXT records, summarized one record at a time.
#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::provider) struct Listing {
    pub ours: Ours,
    pub same_value: BTreeSet<String>,
    /// An unmarked, enabled same-value record this publication may use without owning it.
    pub borrowable: Option<Facts>,
}

impl Listing {
    /// Add one record; `false` when the same-value set outgrows a checkpoint.
    pub(in crate::provider) fn add<R>(&mut self, mark: &Mark<R>, record: Facts) -> bool {
        if record.same_value {
            self.same_value.insert(record.id.clone());
        }
        if mark.inline() {
            if record.marker == MarkerState::Ours {
                self.ours = match self.ours {
                    Ours::None if record.same_value => Ours::One(record),
                    _ => Ours::Conflicting,
                };
            } else if record.same_value
                && record.enabled
                && record.default_line
                && record.ttl > 0
                && matches!(record.marker, MarkerState::Absent | MarkerState::Operator)
            {
                self.borrowable = Some(record);
            }
        }
        self.same_value.len() <= MAX_SNAPSHOT
    }
}

/// One complete observation, after the executor finished any pagination.
#[derive(Debug)]
pub(in crate::provider) enum Observation {
    /// The operation (re)started with its zone known.
    Resumed,
    Listed(Listing),
    /// The tracked record by ID, or `None` when the API says it does not exist.
    Inspected(Option<Facts>),
    /// The create response: the new record ID, or the failure.
    Created(Result<String, ProviderError>),
    Remarked,
    Deleted(CleanupStatus),
}

/// Fixed inputs of one operation.
#[derive(Clone, Copy, Debug)]
pub(in crate::provider) struct Context<R = ()> {
    pub cleanup: bool,
    pub mark: Mark<R>,
    /// Ownership of the saved receipt, for cleanup.
    pub receipt: Option<RecordOwnership>,
    /// Whether the read-retry budget allows one more wait.
    pub retry: bool,
}

/// Terminal result of a publication or cleanup.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::provider) enum Outcome {
    Presented {
        record: Facts,
        ownership: RecordOwnership,
    },
    Cleaned(CleanupStatus),
}

/// Work that follows a durable checkpoint.
#[derive(Debug)]
pub(in crate::provider) enum Then<R = ()> {
    Read,
    Create,
    /// Set the marker with the vendor's after-create request.
    Remark(R),
    Delete,
    Finish(Result<Outcome, ProviderError>),
}

#[derive(Debug)]
pub(in crate::provider) enum Decision<R = ()> {
    /// Read again: inspect the tracked record, or list the owner's records.
    Read,
    /// Wait for remote reads to converge, then read again.
    Wait,
    /// Persist `phase`, then do `then`.
    Save {
        phase: Phase,
        then: Then<R>,
    },
    Finish(Result<Outcome, ProviderError>),
    /// The observation cannot happen in this phase.
    Invariant(&'static str),
}

pub(in crate::provider) fn next<R: Copy>(
    context: Context<R>,
    phase: &Phase,
    observation: Observation,
) -> Decision<R> {
    if !context.cleanup && matches!(phase, Phase::DeleteIntent { .. }) {
        return Decision::Invariant("publication after its cleanup started");
    }
    match observation {
        Observation::Resumed
            if context.cleanup && context.receipt == Some(RecordOwnership::Preexisting) =>
        {
            Decision::Finish(Ok(Outcome::Cleaned(CleanupStatus::Retained)))
        }
        Observation::Resumed => Decision::Read,
        Observation::Listed(listing) => match phase {
            Phase::Resolved | Phase::Preexisting { .. } | Phase::Rejected | Phase::CreateIntent
                if !context.cleanup =>
            {
                listed(context, phase, listing)
            }
            _ => Decision::Invariant("record listing outside publication discovery"),
        },
        Observation::Inspected(record) => match phase.record_id() {
            Some(id) => inspected(context, phase, id, record),
            None => Decision::Invariant("record inspection without a tracked record"),
        },
        Observation::Created(_) if context.cleanup => {
            Decision::Invariant("create response during cleanup")
        }
        Observation::Created(result) => match (phase, result) {
            (Phase::CreateIntent, Ok(id)) => Decision::Save {
                phase: match context.mark {
                    Mark::Inline => Phase::Created { id },
                    Mark::AfterCreate(_) => Phase::RemarkIntent { id },
                },
                // Re-read the exact ID before giving a receipt or acknowledging the CA.
                then: Then::Read,
            },
            (Phase::CreateIntent, Err(error)) if error.side_effect == SideEffect::None => {
                Decision::Save {
                    phase: Phase::Rejected,
                    then: Then::Finish(Err(error)),
                }
            }
            (Phase::CreateIntent, Err(error)) => Decision::Finish(Err(error)),
            _ => Decision::Invariant("create response without a create intent"),
        },
        Observation::Remarked => match phase {
            Phase::RemarkIntent { id } if !context.cleanup => Decision::Save {
                phase: Phase::Marked { id: id.clone() },
                then: Then::Read,
            },
            _ => Decision::Invariant("remark response without a remark intent"),
        },
        Observation::Deleted(status) => match phase {
            Phase::DeleteIntent { .. } if context.cleanup => {
                Decision::Finish(Ok(Outcome::Cleaned(status)))
            }
            _ => Decision::Invariant("delete response without a delete intent"),
        },
    }
}

fn listed<R: Copy>(context: Context<R>, phase: &Phase, listing: Listing) -> Decision<R> {
    let uncertain = matches!(phase, Phase::CreateIntent);
    match listing.ours {
        Ours::Conflicting => return Decision::Finish(Err(not_owned(true))),
        // Only a lost create response explains our marker on a record we hold no ID for.
        Ours::One(record) if uncertain && listing.same_value.len() == 1 => {
            return Decision::Save {
                phase: Phase::Created { id: record.id },
                then: Then::Read,
            };
        }
        Ours::One(_) => return Decision::Finish(Err(not_owned(uncertain))),
        Ours::None => {}
    }
    if uncertain {
        // Without an inline marker a lost create can never be told apart from an
        // operator's record, so waiting cannot help.
        return if context.mark.inline() && context.retry {
            Decision::Wait
        } else {
            Decision::Finish(Err(not_owned(true)))
        };
    }
    if listing.same_value.is_empty() {
        return Decision::Save {
            phase: Phase::CreateIntent,
            then: Then::Create,
        };
    }
    let result = match listing.borrowable {
        Some(record) if listing.same_value.len() == 1 => Ok(Outcome::Presented {
            record,
            ownership: RecordOwnership::Preexisting,
        }),
        _ => Err(ProviderError::new(
            ProviderErrorCode::RecordConflict,
            "an existing TXT value is reserved by another publication or operator",
            SideEffect::None,
        )),
    };
    Decision::Save {
        phase: Phase::Preexisting {
            ids: listing.same_value,
        },
        then: Then::Finish(result),
    }
}

fn inspected<R: Copy>(
    context: Context<R>,
    phase: &Phase,
    id: &str,
    record: Option<Facts>,
) -> Decision<R> {
    if context.cleanup && matches!(phase, Phase::RemarkIntent { .. }) {
        return Decision::Invariant("cleanup of a record that was never marked");
    }
    let Some(record) = record else {
        return if context.cleanup {
            Decision::Finish(Ok(Outcome::Cleaned(CleanupStatus::AlreadyAbsent)))
        } else if context.retry {
            // A freshly created record may not be readable yet.
            Decision::Wait
        } else {
            Decision::Finish(Err(not_owned(true)))
        };
    };
    let marker_required =
        context.mark.inline() || matches!(phase, Phase::Marked { .. } | Phase::DeleteIntent { .. });
    if record.id != id
        || !record.same_value
        || !record.default_line
        || (marker_required && record.marker != MarkerState::Ours)
    {
        return Decision::Finish(Err(not_owned(!context.cleanup)));
    }
    if let Phase::RemarkIntent { id } = phase {
        return match (record.marker, context.mark) {
            (MarkerState::Ours, _) => Decision::Save {
                phase: Phase::Marked { id: id.clone() },
                then: Then::Read,
            },
            // Each write needs its own acknowledged intent, so save before re-sending.
            (MarkerState::Absent, Mark::AfterCreate(remark)) => Decision::Save {
                phase: Phase::RemarkIntent { id: id.clone() },
                then: Then::Remark(remark),
            },
            // An inline marker was required above, so only foreign notes reach here.
            (MarkerState::Absent, Mark::Inline)
            | (MarkerState::OtherPublication | MarkerState::Operator, _) => {
                Decision::Finish(Err(not_owned(true)))
            }
        };
    }
    if context.cleanup {
        return Decision::Save {
            phase: Phase::DeleteIntent { id: record.id },
            then: Then::Delete,
        };
    }
    if !record.enabled || record.ttl == 0 {
        return Decision::Finish(Err(not_owned(true)));
    }
    Decision::Finish(Ok(Outcome::Presented {
        record,
        ownership: RecordOwnership::Created,
    }))
}

pub(in crate::provider) fn not_owned(uncertain: bool) -> ProviderError {
    ProviderError::new(
        ProviderErrorCode::RecordNotOwned,
        "cannot prove ownership of the exact TXT record; inspect remote DNS before retrying",
        if uncertain {
            SideEffect::Unknown
        } else {
            SideEffect::None
        },
    )
}

#[cfg(test)]
mod tests;
