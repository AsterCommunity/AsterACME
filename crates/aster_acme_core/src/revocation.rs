//! Explicit certificate revocation state machine, independent of order/account lifecycle.
//!
//! The persisted [`Revocation`] is driven only by [`next`]; the client executor
//! performs the returned [`RevocationEffect`] and feeds back the classified
//! submission result as the next [`RevocationEvent`].
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Phase of the last durable revocation observation; pending is never presented as revoked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationState {
    /// No revocation has been requested, or the CA explicitly rejected it.
    #[default]
    NotRequested,
    /// A request may have reached the CA; its result is not confirmed locally.
    Pending,
    /// HTTP 200 or the CA's alreadyRevoked problem confirmed revocation.
    Confirmed,
}

/// Persisted revocation of one certificate. `B` is the client's binding of one
/// submission (target, CA, authority and reason). A requested revocation always
/// carries its binding and request time, so incomplete checkpoints cannot exist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Revocation<B> {
    /// Nothing requested, or the only request was explicitly rejected.
    #[default]
    NotRequested,
    /// The latest request may have reached the CA.
    Pending {
        /// Binding of the most recent attempt.
        #[serde(flatten)]
        binding: B,
        /// First submission time, retained across explicit retries.
        #[serde(with = "time::serde::rfc3339")]
        requested_at: OffsetDateTime,
    },
    /// The CA confirmed revocation.
    Confirmed {
        /// Binding of the confirmed attempt.
        #[serde(flatten)]
        binding: B,
        /// First submission time.
        #[serde(with = "time::serde::rfc3339")]
        requested_at: OffsetDateTime,
        /// Local time at which the CA confirmed success or alreadyRevoked.
        #[serde(with = "time::serde::rfc3339")]
        confirmed_at: OffsetDateTime,
    },
}

impl<B> Revocation<B> {
    /// Phase used by renewal and removal decisions.
    #[must_use]
    pub const fn state(&self) -> RevocationState {
        match self {
            Self::NotRequested => RevocationState::NotRequested,
            Self::Pending { .. } => RevocationState::Pending,
            Self::Confirmed { .. } => RevocationState::Confirmed,
        }
    }

    /// Binding of the latest request, absent when nothing was requested.
    #[must_use]
    pub const fn binding(&self) -> Option<&B> {
        match self {
            Self::NotRequested => None,
            Self::Pending { binding, .. } | Self::Confirmed { binding, .. } => Some(binding),
        }
    }

    /// First submission time, absent when nothing was requested.
    #[must_use]
    pub const fn requested_at(&self) -> Option<OffsetDateTime> {
        match self {
            Self::NotRequested => None,
            Self::Pending { requested_at, .. } | Self::Confirmed { requested_at, .. } => {
                Some(*requested_at)
            }
        }
    }

    /// Confirmation time, present only once confirmed.
    #[must_use]
    pub const fn confirmed_at(&self) -> Option<OffsetDateTime> {
        match self {
            Self::Confirmed { confirmed_at, .. } => Some(*confirmed_at),
            Self::NotRequested | Self::Pending { .. } => None,
        }
    }
}

/// Whether a repeated request keeps the reason of the saved one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonMatch {
    /// The reason is unchanged.
    Same,
    /// The reason differs from the saved request.
    Different,
}

/// Action for an explicit revoke invocation, never an automatic background retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationAction {
    /// Send a durable request; a pending request must retain its exact original reason.
    Submit,
    /// No request is needed for an already confirmed certificate.
    AlreadyConfirmed,
    /// Do not change the semantics of an uncertain request.
    ReasonConflict,
}

/// Repeating an explicit revoke is safe for the same certificate and reason: the CA
/// either revokes it or reports alreadyRevoked. Network failures are not auto-replayed.
#[must_use]
pub const fn revocation_action(state: RevocationState, reason: ReasonMatch) -> RevocationAction {
    match (state, reason) {
        (RevocationState::Confirmed, _) => RevocationAction::AlreadyConfirmed,
        (RevocationState::Pending, ReasonMatch::Different) => RevocationAction::ReasonConflict,
        (RevocationState::NotRequested | RevocationState::Pending, _) => RevocationAction::Submit,
    }
}

/// Machine state: a settled record, or this invocation's request in flight.
/// An in-flight request is persisted as [`Revocation::Pending`] by its intent write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationMachine<B> {
    /// No request of this invocation is outstanding.
    Settled(Revocation<B>),
    /// This invocation's request is being submitted.
    InFlight {
        /// Record before this attempt; restored when nothing was sent and kept
        /// pending when an earlier attempt may still have reached the CA.
        previous: Revocation<B>,
        /// Binding of this attempt.
        binding: B,
        /// First submission time, inherited from an earlier pending request.
        requested_at: OffsetDateTime,
    },
}

impl<B: Clone> RevocationMachine<B> {
    /// The record to persist for this state.
    #[must_use]
    pub fn persisted(&self) -> Revocation<B> {
        match self {
            Self::Settled(record) => record.clone(),
            Self::InFlight {
                binding,
                requested_at,
                ..
            } => Revocation::Pending {
                binding: binding.clone(),
                requested_at: *requested_at,
            },
        }
    }
}

/// Input to [`next`]: an explicit request, or the classified submission result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationEvent<B> {
    /// An explicit revoke invocation with this attempt's binding.
    Requested {
        /// Binding of this attempt.
        binding: B,
        /// Whether the requested reason matches the saved request.
        reason: ReasonMatch,
        /// Invocation time, used when no earlier request exists.
        at: OffsetDateTime,
    },
    /// Preparation failed before the intent write; nothing was persisted or sent.
    Unsent,
    /// The intent write (or a check after it) failed; nothing was sent.
    IntentFailed,
    /// The CA explicitly refused the request.
    Rejected,
    /// The CA confirmed the revocation (HTTP 200).
    Confirmed {
        /// Local confirmation time.
        at: OffsetDateTime,
    },
    /// The CA reported the certificate as already revoked.
    AlreadyRevoked {
        /// Local confirmation time.
        at: OffsetDateTime,
    },
    /// The result does not establish whether the CA revoked the certificate.
    Unknown,
}

/// The single effect the executor applies after a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationEffect {
    /// Nothing to do; the persisted record is already current.
    Nothing,
    /// Persist the new state's record.
    Persist,
    /// Persist the in-flight record as intent, then send the request.
    Submit,
}

/// A transition [`next`] refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RevocationRefusal {
    /// A pending request must keep its original reason.
    #[error("an unconfirmed revocation must retain its original reason")]
    ReasonConflict,
    /// The event cannot occur in this state; the executor has a bug.
    #[error("revocation event does not apply to the current state")]
    Unexpected,
}

/// The pure revocation transition function.
///
/// | state | event | new state | effect |
/// | --- | --- | --- | --- |
/// | `NotRequested`, or `Pending` with the same reason | `Requested` | `InFlight` | `Submit` |
/// | `Pending`, different reason | `Requested` | refused: `ReasonConflict` | — |
/// | `Confirmed` | `Requested` | unchanged | `Nothing` |
/// | `InFlight` | `Unsent` | previous | `Nothing` |
/// | `InFlight` | `IntentFailed` | previous | `Persist` |
/// | `InFlight` from `NotRequested` | `Rejected` | `NotRequested` | `Persist` |
/// | `InFlight` from `Pending` | `Rejected` | `Pending` (this attempt) | `Nothing` |
/// | `InFlight` | `Confirmed` / `AlreadyRevoked` | `Confirmed` | `Persist` |
/// | `InFlight` | `Unknown` | `Pending` (this attempt) | `Nothing` |
/// | any other pair | — | refused: `Unexpected` | — |
///
/// # Errors
/// Refuses a changed reason for a pending request and events that cannot occur.
pub fn next<B>(
    state: RevocationMachine<B>,
    event: RevocationEvent<B>,
) -> Result<(RevocationMachine<B>, RevocationEffect), RevocationRefusal> {
    use RevocationMachine::{InFlight, Settled};
    match (state, event) {
        (
            Settled(previous),
            RevocationEvent::Requested {
                binding,
                reason,
                at,
            },
        ) => match revocation_action(previous.state(), reason) {
            RevocationAction::AlreadyConfirmed => {
                Ok((Settled(previous), RevocationEffect::Nothing))
            }
            RevocationAction::ReasonConflict => Err(RevocationRefusal::ReasonConflict),
            RevocationAction::Submit => {
                let requested_at = previous.requested_at().unwrap_or(at);
                Ok((
                    InFlight {
                        previous,
                        binding,
                        requested_at,
                    },
                    RevocationEffect::Submit,
                ))
            }
        },
        (InFlight { previous, .. }, RevocationEvent::Unsent) => {
            Ok((Settled(previous), RevocationEffect::Nothing))
        }
        (InFlight { previous, .. }, RevocationEvent::IntentFailed) => {
            Ok((Settled(previous), RevocationEffect::Persist))
        }
        (
            InFlight {
                previous: Revocation::NotRequested,
                ..
            },
            RevocationEvent::Rejected,
        ) => Ok((Settled(Revocation::NotRequested), RevocationEffect::Persist)),
        (
            InFlight {
                binding,
                requested_at,
                ..
            },
            RevocationEvent::Rejected | RevocationEvent::Unknown,
        ) => Ok((
            Settled(Revocation::Pending {
                binding,
                requested_at,
            }),
            RevocationEffect::Nothing,
        )),
        (
            InFlight {
                binding,
                requested_at,
                ..
            },
            RevocationEvent::Confirmed { at } | RevocationEvent::AlreadyRevoked { at },
        ) => Ok((
            Settled(Revocation::Confirmed {
                binding,
                requested_at,
                confirmed_at: at,
            }),
            RevocationEffect::Persist,
        )),
        (
            Settled(_),
            RevocationEvent::Unsent
            | RevocationEvent::IntentFailed
            | RevocationEvent::Rejected
            | RevocationEvent::Confirmed { .. }
            | RevocationEvent::AlreadyRevoked { .. }
            | RevocationEvent::Unknown,
        )
        | (InFlight { .. }, RevocationEvent::Requested { .. }) => {
            Err(RevocationRefusal::Unexpected)
        }
    }
}

#[cfg(test)]
mod tests;
