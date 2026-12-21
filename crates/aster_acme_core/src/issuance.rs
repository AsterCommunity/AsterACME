//! Local issuance checkpoints. Order and authorization observations remain independent.
use serde::{Deserialize, Serialize};

/// Only a located order can enter the authorization, issuance and promotion stages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum IssuanceState<U, F> {
    /// No order request has been sent.
    Planned,
    /// The CA may have created the order; never submit it again.
    OrderIntentSaved,
    /// A complete HTTP failure, not an order resource.
    CreationFailed {
        /// Response evidence, including any retry deadline.
        failure: F,
    },
    /// Location is durable, even if the response body was unusable.
    Authorizing {
        /// Exact order Location.
        order_url: U,
    },
    /// Finalization was explicitly refused; query before retrying.
    AwaitingOrderReady {
        /// Exact order Location.
        order_url: U,
    },
    /// A deferral permits retry on a fresh ready order, but does not rule out issuance.
    FinalizeDeferred {
        /// Exact order Location.
        order_url: U,
    },
    /// The fixed CSR may have been submitted; do not replay it.
    FinalizeSubmitted {
        /// Exact order Location.
        order_url: U,
    },
    /// The CA rejected the fixed CSR.
    CsrRejected {
        /// Exact order Location.
        order_url: U,
        /// Explicit rejection of this generation's CSR.
        failure: F,
    },
    /// Finalization succeeded; wait for a valid order.
    AwaitingCertificate {
        /// Exact order Location.
        order_url: U,
    },
    /// Retrieve and validate the chain.
    Downloading {
        /// Exact order Location.
        order_url: U,
    },
    /// The selected chain is being committed by the storage adapter.
    Promoting {
        /// Exact order Location.
        order_url: U,
    },
    /// The catalog committed this generation.
    Completed {
        /// Exact order Location.
        order_url: U,
    },
}

impl<U, F> IssuanceState<U, F> {
    /// Exact order Location, never reconstructed from a resource identifier.
    #[must_use]
    pub const fn order_url(&self) -> Option<&U> {
        match self {
            Self::Planned | Self::OrderIntentSaved | Self::CreationFailed { .. } => None,
            Self::Authorizing { order_url }
            | Self::AwaitingOrderReady { order_url }
            | Self::FinalizeDeferred { order_url }
            | Self::FinalizeSubmitted { order_url }
            | Self::CsrRejected { order_url, .. }
            | Self::AwaitingCertificate { order_url }
            | Self::Downloading { order_url }
            | Self::Promoting { order_url }
            | Self::Completed { order_url } => Some(order_url),
        }
    }
    /// Durable response evidence for admission and reporting.
    #[must_use]
    pub const fn failure(&self) -> Option<&F> {
        match self {
            Self::CreationFailed { failure } | Self::CsrRejected { failure, .. } => Some(failure),
            _ => None,
        }
    }
    /// Submission evidence shared by fresh order decisions and offline cleanup.
    #[must_use]
    pub const fn finalize(&self) -> FinalizeState {
        match self {
            Self::Planned
            | Self::OrderIntentSaved
            | Self::CreationFailed { .. }
            | Self::Authorizing { .. }
            | Self::AwaitingOrderReady { .. } => FinalizeState::NotSubmitted,
            Self::FinalizeDeferred { .. } => FinalizeState::Deferred,
            Self::FinalizeSubmitted { .. }
            | Self::CsrRejected { .. }
            | Self::AwaitingCertificate { .. }
            | Self::Downloading { .. }
            | Self::Promoting { .. }
            | Self::Completed { .. } => FinalizeState::Submitted,
        }
    }
    /// Payload-free label for checkpoint diagnostics.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::OrderIntentSaved => "order_intent_saved",
            Self::CreationFailed { .. } => "creation_failed",
            Self::Authorizing { .. } => "authorizing",
            Self::AwaitingOrderReady { .. } => "awaiting_order_ready",
            Self::FinalizeDeferred { .. } => "finalize_deferred",
            Self::FinalizeSubmitted { .. } => "finalize_submitted",
            Self::CsrRejected { .. } => "csr_rejected",
            Self::AwaitingCertificate { .. } => "awaiting_certificate",
            Self::Downloading { .. } => "downloading",
            Self::Promoting { .. } => "promoting",
            Self::Completed { .. } => "completed",
        }
    }
}

/// Evidence about the fixed CSR, derived from the durable issuance checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizeState {
    /// No outstanding submission; local expiry can establish failure.
    NotSubmitted,
    /// Retry only after a fresh ready observation. Expiry alone proves nothing.
    Deferred,
    /// Do not replay, even on a ready order. This does not imply CA acceptance.
    Submitted,
}

/// Checkpoints from which a finalize submission can begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizeOrigin {
    /// First submission after authorization.
    Authorizing,
    /// A later attempt following explicit refusal.
    AwaitingOrderReady,
    /// A later attempt after an HTTP deferral.
    FinalizeDeferred,
}

/// An in-flight request belongs only to the invocation that initiated it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuanceMachine<U, F> {
    /// Last durable checkpoint.
    Settled(IssuanceState<U, F>),
    /// This invocation is creating an order.
    CreatingOrder,
    /// This invocation is submitting its fixed CSR.
    Finalizing {
        /// Saved Location.
        order_url: U,
        /// A failed retry must not erase evidence from an earlier attempt.
        previous: FinalizeOrigin,
    },
}

impl<U: Clone, F: Clone> IssuanceMachine<U, F> {
    /// Intent is written before sending; a restarted process only sees settled states.
    #[must_use]
    pub fn persisted(&self) -> IssuanceState<U, F> {
        match self {
            Self::Settled(state) => state.clone(),
            Self::CreatingOrder => IssuanceState::OrderIntentSaved,
            Self::Finalizing { order_url, .. } => IssuanceState::FinalizeSubmitted {
                order_url: order_url.clone(),
            },
        }
    }
}

/// Protocol results and local observations consumed by [`next`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuanceEvent<U, F> {
    /// Begin a new order.
    SubmitOrder,
    /// A usable Location was received, before parsing the body.
    OrderLocated(U),
    /// A complete failure response to order creation.
    CreationFailed(F),
    /// A pending order requires authorizations.
    AuthorizationStarted,
    /// A ready order requires a CSR.
    SubmitFinalize,
    /// A valid response to finalization.
    FinalizeAccepted,
    /// Explicit refusal permitting a later submission.
    FinalizeRefused,
    /// Explicit rejection of this CSR.
    CsrRejected(F),
    /// HTTP 408 or 429: wait for the next order observation before retrying.
    Deferred,
    /// Preparation failed before the intent write.
    Unsent,
    /// Intent may have landed but the request was not sent.
    IntentFailed,
    /// No usable response; keep the durable intent.
    Unknown,
    /// A valid order permits retrieval.
    DownloadStarted,
    /// Hand the verified chain to the promotion executor.
    ChainSelected,
    /// The catalog selected the generation.
    Committed,
}

/// Required external action after a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceEffect {
    /// The checkpoint is already durable.
    Nothing,
    /// Save the checkpoint and observations.
    Persist,
    /// Persist intent, then send the request.
    Submit,
    /// Run the adapter's promotion protocol.
    Promote,
}

/// Why an issuance event was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IssuanceRefusal {
    /// Order creation must not be replayed.
    #[error("order creation was already attempted")]
    CreationUncertain,
    /// A submitted CSR cannot be replayed.
    #[error("finalize was already submitted")]
    FinalizeUncertain,
    /// Executor invariant violation.
    #[error("issuance event does not apply to the current state")]
    Unexpected,
}

/// Advance one issuance checkpoint without inspecting remote snapshots or doing I/O.
///
#[doc = include_str!("issuance/transitions.md")]
///
/// # Errors
/// Rejects replays and events that do not apply to the current checkpoint.
pub fn next<U, F>(
    machine: IssuanceMachine<U, F>,
    event: IssuanceEvent<U, F>,
) -> Result<(IssuanceMachine<U, F>, IssuanceEffect), IssuanceRefusal> {
    use IssuanceEffect::{Nothing, Persist, Promote, Submit};
    use IssuanceEvent as E;
    use IssuanceMachine::{CreatingOrder, Finalizing, Settled};
    use IssuanceState as S;
    let (state, effect) = match (machine, event) {
        (Settled(S::Planned), E::SubmitOrder) => return Ok((CreatingOrder, Submit)),
        (Settled(S::OrderIntentSaved | S::CreationFailed { .. }), E::SubmitOrder) => {
            return Err(IssuanceRefusal::CreationUncertain);
        }
        (CreatingOrder, E::Unsent) => (S::Planned, Nothing),
        (CreatingOrder, E::IntentFailed) => (S::Planned, Persist),
        (CreatingOrder, E::CreationFailed(failure)) => (S::CreationFailed { failure }, Persist),
        (CreatingOrder, E::Unknown) => (S::OrderIntentSaved, Nothing),
        (
            Settled(
                s @ (S::Authorizing { .. }
                | S::FinalizeDeferred { .. }
                | S::FinalizeSubmitted { .. }
                | S::AwaitingCertificate { .. }),
            ),
            E::AuthorizationStarted,
        )
        | (Settled(s @ S::Completed { .. }), E::Committed) => (s, Nothing),
        (CreatingOrder, E::OrderLocated(order_url))
        | (Settled(S::AwaitingOrderReady { order_url }), E::AuthorizationStarted) => {
            (S::Authorizing { order_url }, Persist)
        }
        (Settled(state), E::SubmitFinalize) => {
            let (order_url, previous) = match state {
                S::Authorizing { order_url } => (order_url, FinalizeOrigin::Authorizing),
                S::AwaitingOrderReady { order_url } => {
                    (order_url, FinalizeOrigin::AwaitingOrderReady)
                }
                S::FinalizeDeferred { order_url } => (order_url, FinalizeOrigin::FinalizeDeferred),
                S::FinalizeSubmitted { .. } => return Err(IssuanceRefusal::FinalizeUncertain),
                _ => return Err(IssuanceRefusal::Unexpected),
            };
            return Ok((
                Finalizing {
                    order_url,
                    previous,
                },
                Submit,
            ));
        }
        (
            Finalizing {
                previous,
                order_url,
            },
            e @ (E::Unsent | E::IntentFailed | E::FinalizeRefused),
        ) => {
            // A refusal answers only the current attempt, not an earlier deferred POST.
            let state = match (previous, &e) {
                (FinalizeOrigin::FinalizeDeferred, _) => S::FinalizeDeferred { order_url },
                (FinalizeOrigin::AwaitingOrderReady, _) | (_, E::FinalizeRefused) => {
                    S::AwaitingOrderReady { order_url }
                }
                (FinalizeOrigin::Authorizing, _) => S::Authorizing { order_url },
            };
            let effect = if matches!(e, E::Unsent) {
                Nothing
            } else {
                Persist
            };
            (state, effect)
        }
        (Finalizing { order_url, .. }, E::FinalizeAccepted) => {
            (S::AwaitingCertificate { order_url }, Persist)
        }
        (Finalizing { order_url, .. }, E::Deferred) => (S::FinalizeDeferred { order_url }, Persist),
        (Finalizing { order_url, .. }, E::CsrRejected(failure)) => {
            (S::CsrRejected { order_url, failure }, Persist)
        }
        (Finalizing { order_url, .. }, E::Unknown) => (S::FinalizeSubmitted { order_url }, Nothing),
        (
            Settled(
                S::Authorizing { order_url }
                | S::AwaitingOrderReady { order_url }
                | S::FinalizeDeferred { order_url }
                | S::FinalizeSubmitted { order_url }
                | S::AwaitingCertificate { order_url }
                | S::Downloading { order_url }
                | S::Promoting { order_url },
            ),
            E::DownloadStarted,
        ) => (S::Downloading { order_url }, Persist),
        (Settled(S::Downloading { order_url }), E::ChainSelected) => {
            (S::Promoting { order_url }, Promote)
        }
        (Settled(S::Promoting { order_url }), E::Committed) => {
            (S::Completed { order_url }, Persist)
        }
        _ => return Err(IssuanceRefusal::Unexpected),
    };
    Ok((Settled(state), effect))
}

#[cfg(test)]
mod tests;
