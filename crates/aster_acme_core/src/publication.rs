//! Publication checkpoints. The provider deadline is an observation, not a stage.
use serde::{Deserialize, Serialize};

/// Whether a publication is withdrawn at a terminal state or retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationLifetime {
    /// Challenge-scoped material eligible for terminal cleanup.
    Temporary,
    /// Long-lived authorization retained for future issuance.
    Persistent,
}

/// A stable publication identity owns its immutable DNS route and receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum PublicationState<I, P, R> {
    /// No material was prepared.
    NotPrepared,
    /// Long-lived material is never cleaned up by a generation.
    Persistent {
        /// Stable idempotency identity.
        id: I,
    },
    /// Temporary material; non-provider methods need no route.
    Planned {
        /// Stable idempotency identity.
        id: I,
    },
    /// A provider may already have acted on this route.
    Routed {
        /// Stable idempotency identity.
        id: I,
        /// Frozen before contacting the provider.
        plan: P,
    },
    /// An exact record was confirmed.
    Published {
        /// Stable idempotency identity.
        id: I,
        /// Original route.
        plan: P,
        /// Provider evidence.
        receipt: R,
    },
    /// No further cleanup is pending.
    Cleaned {
        /// Stable idempotency identity.
        id: I,
        /// Preserve provider evidence for manual reconciliation.
        receipt: Option<R>,
    },
}
impl<I, P, R> PublicationState<I, P, R> {
    /// Identity of the prepared material.
    #[must_use]
    pub const fn id(&self) -> Option<&I> {
        match self {
            Self::NotPrepared => None,
            Self::Planned { id }
            | Self::Persistent { id }
            | Self::Routed { id, .. }
            | Self::Published { id, .. }
            | Self::Cleaned { id, .. } => Some(id),
        }
    }
    /// The exact route to use while a provider write or cleanup is outstanding.
    #[must_use]
    pub const fn plan(&self) -> Option<&P> {
        match self {
            Self::Routed { plan, .. } | Self::Published { plan, .. } => Some(plan),
            _ => None,
        }
    }
    /// Evidence survives cleanup even though the route does not.
    #[must_use]
    pub const fn receipt(&self) -> Option<&R> {
        match self {
            Self::Published { receipt, .. } => Some(receipt),
            Self::Cleaned { receipt, .. } => receipt.as_ref(),
            _ => None,
        }
    }
    /// Only temporary material owned by this generation may need cleanup.
    #[must_use]
    pub const fn cleanup_pending(&self) -> bool {
        matches!(
            self,
            Self::Planned { .. } | Self::Routed { .. } | Self::Published { .. }
        )
    }
}
/// Solver or preparation evidence for a single authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationEvent<I, P, R> {
    /// Derived material with a stable ID and retention policy.
    Prepared {
        /// Identity bound to the authorization.
        id: I,
        /// Lifetime required by this method.
        lifetime: PublicationLifetime,
    },
    /// Resolved the provider write target.
    Routed(P),
    /// Provider confirmed the record.
    Receipt(R),
    /// Solver confirmed cleanup.
    Cleaned,
}
/// Whether this change needs to be included in the next atomic checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationEffect {
    /// Identical observation.
    Nothing,
    /// Persist before the next side effect.
    Persist,
}
/// Refused changes to immutable publication evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationRefusal {
    /// A retry targeted a different route.
    PlanChanged,
    /// A retry returned different ownership evidence.
    ReceiptChanged,
    /// A write was not preceded by a plan.
    ReceiptWithoutPlan,
    /// The event does not apply to this publication.
    Unexpected,
}
/// | From | Event | To / effect |
/// |---|---|---|
/// | NotPrepared | Prepared | Planned or Persistent / persist |
/// | Planned | Routed | Routed / persist |
/// | Routed | Receipt | Published / persist |
/// | Planned, Routed, Published | Cleaned | Cleaned / persist |
/// | live | identical preparation, route or receipt | unchanged / nothing |
///
/// # Errors
/// Refuses changed evidence, out-of-order calls and resurrection after cleanup.
pub fn next<I: PartialEq, P: PartialEq, R: PartialEq>(
    state: PublicationState<I, P, R>,
    event: PublicationEvent<I, P, R>,
) -> Result<(PublicationState<I, P, R>, PublicationEffect), PublicationRefusal> {
    use PublicationEvent as E;
    use PublicationLifetime::{Persistent, Temporary};
    use PublicationRefusal as Refusal;
    use PublicationState as S;
    let next = match (state, event) {
        (
            S::NotPrepared,
            E::Prepared {
                id,
                lifetime: Temporary,
            },
        ) => S::Planned { id },
        (
            S::NotPrepared,
            E::Prepared {
                id,
                lifetime: Persistent,
            },
        ) => S::Persistent { id },
        (s, E::Prepared { id, lifetime })
            if s.id() == Some(&id)
                && match lifetime {
                    Temporary => s.cleanup_pending(),
                    Persistent => matches!(s, S::Persistent { .. }),
                } =>
        {
            return Ok((s, PublicationEffect::Nothing));
        }
        (S::Planned { id }, E::Routed(plan)) => S::Routed { id, plan },
        (s @ (S::Routed { .. } | S::Published { .. }), E::Routed(plan)) => {
            return if s.plan() == Some(&plan) {
                Ok((s, PublicationEffect::Nothing))
            } else {
                Err(Refusal::PlanChanged)
            };
        }
        (S::Routed { id, plan }, E::Receipt(receipt)) => S::Published { id, plan, receipt },
        (s @ S::Published { .. }, E::Receipt(receipt)) => {
            return if s.receipt() == Some(&receipt) {
                Ok((s, PublicationEffect::Nothing))
            } else {
                Err(Refusal::ReceiptChanged)
            };
        }
        (S::Planned { .. }, E::Receipt(_)) => return Err(Refusal::ReceiptWithoutPlan),
        (S::Published { id, receipt, .. }, E::Cleaned) => S::Cleaned {
            id,
            receipt: Some(receipt),
        },
        (S::Planned { id } | S::Routed { id, .. }, E::Cleaned) => S::Cleaned { id, receipt: None },
        _ => return Err(Refusal::Unexpected),
    };
    Ok((next, PublicationEffect::Persist))
}
#[cfg(test)]
mod tests;
