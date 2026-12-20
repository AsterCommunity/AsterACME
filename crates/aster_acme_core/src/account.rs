//! Explicit pure account lifecycle decisions; effects belong to the client orchestrator.
use crate::protocol::AccountStatus;
use serde::{Deserialize, Serialize};

/// Durable local progress for [RFC 8555 §7.3.5](https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.5) key rollover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotation {
    /// Thumbprint of the new key staged locally before the CA request.
    pub new_thumbprint: String,
    /// Server outcome; confirmed allows the adapter to finish an interrupted local swap.
    pub phase: KeyRotationPhase,
}

aster_forge_macros::str_enum! {
    /// Progress of a single durable proposal; pending never authorizes replay.
    pub enum KeyRotationPhase {
        /// The saved proposal has not crossed the request boundary.
        Prepared => "prepared",
        /// Reconcile with the staged key at the original account URL.
        Pending => "pending",
        /// The CA accepted the new key; finish the local swap only.
        Confirmed => "confirmed",
    }
}

/// Local intent and mutation results. The most recent CA status is a separate observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AccountLifecycle<U> {
    /// Only a lookup can establish the server identifier.
    RegistrationPending,
    /// No outstanding intent; active use still requires a usable standing.
    Active {
        /// Exact CA account identifier.
        url: U,
    },
    /// The deactivation outcome must be reconciled before another mutation.
    Deactivating {
        /// Exact CA account identifier.
        url: U,
    },
    /// The CA confirmed deactivation.
    Deactivated {
        /// Exact CA account identifier.
        url: U,
    },
    /// The key proposal and its account identifier must survive together.
    Rotating {
        /// Original identifier, unchanged by rollover.
        url: U,
        /// Proposal held until local commit or definitive rejection.
        #[serde(flatten)]
        rotation: KeyRotation,
    },
}

impl<U> AccountLifecycle<U> {
    /// Exact `kid`, absent only before registration.
    #[must_use]
    pub const fn url(&self) -> Option<&U> {
        match self {
            Self::RegistrationPending => None,
            Self::Active { url }
            | Self::Deactivating { url }
            | Self::Deactivated { url }
            | Self::Rotating { url, .. } => Some(url),
        }
    }

    /// Outstanding proposal, including a confirmed but not yet installed key.
    #[must_use]
    pub const fn rotation(&self) -> Option<&KeyRotation> {
        match self {
            Self::Rotating { rotation, .. } => Some(rotation),
            _ => None,
        }
    }
}

/// Requested account operation, independent of transport and storage.
#[derive(Debug, Clone, Copy)]
pub enum AccountOperation {
    /// Fetch the current authoritative account object without mutating anything.
    Inspect,
    /// Create the account at the CA, or look up an existing registration.
    Register,
    /// Deactivate the account at the CA.
    Deactivate,
    /// Select the stored account for use without sending a mutation request.
    Select,
    /// Update account contacts at the CA.
    Update,
    /// Begin or resume [RFC 8555 §7.3.5](https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.5) key rollover.
    RotateKey,
}

/// Next permitted action, or an explicit refusal requiring reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountAction {
    /// Look up an existing account URL with `onlyReturnExisting` before any mutation.
    LookupExisting,
    /// Fetch the authoritative account object from the CA.
    Inspect,
    /// POST the deactivation request to the CA.
    SendDeactivation,
    /// No request is needed; deactivation is already durably confirmed.
    AlreadyDeactivated,
    /// Use the stored account as-is; no request is required.
    Select,
    /// POST the account contact update.
    Update,
    /// The new key is staged; send the `keyChange` request.
    SendKeyChange,
    /// The `keyChange` outcome is unknown; query the original account URL with the saved new key.
    /// A failed query does not authorize another `keyChange` request.
    ReconcileKeyChange,
    /// The CA confirmed the new key; finish the interrupted local key swap.
    FinalizeKeyChange,
}

/// Account lifecycle refusal; the caller maps it to its user-facing error contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccountStateError {
    /// The operation requires a durable registration, and none exists yet.
    #[error("account is not registered")]
    NotRegistered,
    /// The last authoritative observation shows the account is deactivated, revoked, or unknown.
    #[error("account is not active")]
    NotActive,
    /// A deactivation intent is pending with unknown remote outcome and must reconcile first.
    #[error("account deactivation requires reconciliation")]
    ReconciliationRequired,
    /// A key rotation is in progress; other operations stay blocked until it finalizes.
    #[error("account key rotation requires reconciliation")]
    KeyRotationUncertain,
    /// The executor supplied an impossible state/event pair.
    #[error("unexpected account lifecycle transition")]
    Unexpected,
}

/// Eligibility derived from the most recent authoritative status, not a fresh CA check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// No adverse observation.
    Usable,
    /// Revoked, deactivated or unknown.
    Inactive,
}

impl From<Option<&AccountStatus>> for Standing {
    fn from(status: Option<&AccountStatus>) -> Self {
        match status {
            None | Some(AccountStatus::Valid) => Self::Usable,
            Some(
                AccountStatus::Revoked | AccountStatus::Deactivated | AccountStatus::Unknown(_),
            ) => Self::Inactive,
        }
    }
}

/// Decide which operation is permitted without performing a transition.
///
/// # Errors
/// Refuses missing registration, inactive standing or unresolved intent.
pub fn account_action<U>(
    operation: AccountOperation,
    state: &AccountLifecycle<U>,
    status: Option<&AccountStatus>,
) -> Result<AccountAction, AccountStateError> {
    action(operation, state, status.into())
}

fn action<U>(
    operation: AccountOperation,
    state: &AccountLifecycle<U>,
    standing: Standing,
) -> Result<AccountAction, AccountStateError> {
    use AccountLifecycle::{Active, Deactivated, Deactivating, RegistrationPending, Rotating};
    use AccountOperation::{Deactivate, Inspect, Register, RotateKey, Select, Update};
    use AccountStateError::{
        KeyRotationUncertain, NotActive, NotRegistered, ReconciliationRequired,
    };
    match (state, operation) {
        (Rotating { rotation, .. }, RotateKey) => Ok(match rotation.phase {
            KeyRotationPhase::Prepared => AccountAction::SendKeyChange,
            KeyRotationPhase::Pending => AccountAction::ReconcileKeyChange,
            KeyRotationPhase::Confirmed => AccountAction::FinalizeKeyChange,
        }),
        (Rotating { .. }, _) => Err(KeyRotationUncertain),
        (RegistrationPending, Inspect | Register) => Ok(AccountAction::LookupExisting),
        (RegistrationPending, _) => Err(NotRegistered),
        (_, Inspect) => Ok(AccountAction::Inspect),
        (Deactivated { .. }, Deactivate) => Ok(AccountAction::AlreadyDeactivated),
        (Deactivating { .. }, _) => Err(ReconciliationRequired),
        (Deactivated { .. }, _) => Err(NotActive),
        (Active { .. }, _) if standing == Standing::Inactive => Err(NotActive),
        (Active { .. }, Register) => Ok(AccountAction::Inspect),
        (Active { .. }, Deactivate) => Ok(AccountAction::SendDeactivation),
        (Active { .. }, Select) => Ok(AccountAction::Select),
        (Active { .. }, Update) => Ok(AccountAction::Update),
        (Active { .. }, RotateKey) => Ok(AccountAction::SendKeyChange),
    }
}

/// Mutation whose submission outcome belongs to this invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountMutation {
    /// Irreversible request to deactivate an active account.
    Deactivation,
    /// Submit a prepared proposal.
    KeyChange,
}

/// Only an in-flight mutation may roll back to its pre-submission state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountMachine<U> {
    /// Checkpoint, including uncertain outcomes from previous invocations.
    Settled(AccountLifecycle<U>),
    /// This invocation owns the submission boundary.
    InFlight {
        /// Restored when nothing was sent.
        previous: AccountLifecycle<U>,
        /// Determines the durable intent and confirmation rules.
        mutation: AccountMutation,
    },
}

impl<U: Clone> AccountMachine<U> {
    /// Checkpoint to save at the intent boundary or after a transition.
    ///
    /// # Errors
    /// Rejects an in-flight state not produced by [`next`].
    pub fn persisted(&self) -> Result<AccountLifecycle<U>, AccountStateError> {
        use AccountLifecycle::{Active, Deactivating, Rotating};
        match self {
            Self::Settled(state) => Ok(state.clone()),
            Self::InFlight {
                previous: Active { url },
                mutation: AccountMutation::Deactivation,
            } => Ok(Deactivating { url: url.clone() }),
            Self::InFlight {
                previous: Rotating { url, rotation },
                mutation: AccountMutation::KeyChange,
            } if rotation.phase == KeyRotationPhase::Prepared => Ok(Rotating {
                url: url.clone(),
                rotation: KeyRotation {
                    new_thumbprint: rotation.new_thumbprint.clone(),
                    phase: KeyRotationPhase::Pending,
                },
            }),
            Self::InFlight { .. } => Err(AccountStateError::Unexpected),
        }
    }
}

/// Inputs from registration, inspection, submission and local key installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountEvent<U> {
    /// Account creation or recovery yielded a Location.
    Registered {
        /// Exact identifier supplied by the CA.
        url: U,
    },
    /// A valid account object, never an HTTP error.
    Observed {
        /// Latest authoritative status.
        status: AccountStatus,
    },
    /// Explicit deactivation request.
    DeactivationRequested {
        /// Eligibility at the locked snapshot.
        standing: Standing,
    },
    /// A proposed key is durable locally.
    KeyChangeStaged {
        /// Identity of the proposed key.
        new_thumbprint: String,
        /// Eligibility at the locked snapshot.
        standing: Standing,
    },
    /// Start or resume rollover.
    KeyChangeRequested,
    /// Preparation failed before intent persistence.
    Unsent,
    /// Intent persistence failed, possibly after replacement.
    IntentFailed,
    /// Definitive CA refusal.
    Rejected,
    /// The outcome is not known, including deferred responses.
    Unknown,
    /// Authoritative confirmation, including successful staged-key reconciliation.
    Confirmed,
    /// Local key installation completed.
    Committed,
}

/// Work the account executor must perform for a successful transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "the executor must apply the account effect"]
pub enum AccountEffect {
    /// No further write or request.
    Nothing,
    /// Save the returned checkpoint.
    Persist,
    /// Save intent at the submission boundary, then send once.
    Submit,
    /// Query using the staged key; never resend the change.
    Reconcile,
    /// Ensure confirmation is durable and finish installing the proposed key.
    Commit,
}

/// Advance a local account. Registration and its observation share one write.
///
/// | From | Event | To | Effect |
/// |---|---|---|---|
/// | non-rotating | Registered | replace URL; pending becomes active | Persist |
/// | registered | Observed | valid clears / deactivated confirms, except during rotation | Persist |
/// | active / deactivated | DeactivationRequested | in flight / unchanged | Submit / Nothing |
/// | active / same prepared | KeyChangeStaged | prepared | Persist / Nothing |
/// | prepared / pending / confirmed | KeyChangeRequested | in flight / unchanged / unchanged | Submit / Reconcile / Commit |
/// | in flight | Unsent / IntentFailed | previous | Nothing / Persist |
/// | in flight | Rejected / Unknown | active / durable intent | Persist / Nothing |
/// | deactivation in flight | Confirmed | deactivated | Persist |
/// | key change in flight or pending | Confirmed | confirmed | Commit |
/// | confirmed | Committed | active | Nothing |
///
/// # Errors
/// Returns the operation refusal or [`AccountStateError::Unexpected`] for illegal events.
pub fn next<U: Clone>(
    state: AccountMachine<U>,
    event: AccountEvent<U>,
) -> Result<(AccountMachine<U>, AccountEffect), AccountStateError> {
    use AccountEffect::{Commit, Nothing, Persist, Reconcile, Submit};
    use AccountEvent::{
        Committed, Confirmed, DeactivationRequested, IntentFailed, KeyChangeRequested,
        KeyChangeStaged, Observed, Registered, Rejected, Unknown, Unsent,
    };
    use AccountLifecycle::{Active, Deactivated, Deactivating, RegistrationPending, Rotating};
    use AccountMachine::{InFlight, Settled};
    use AccountMutation::{Deactivation, KeyChange};
    use AccountStateError::Unexpected;
    let settled = |state, effect| Ok((Settled(state), effect));
    match (state, event) {
        (Settled(previous), Registered { url }) => settled(
            match previous {
                RegistrationPending | Active { .. } => Active { url },
                Deactivating { .. } => Deactivating { url },
                Deactivated { .. } => Deactivated { url },
                Rotating { .. } => return Err(AccountStateError::KeyRotationUncertain),
            },
            Persist,
        ),
        (Settled(previous), Observed { status }) => settled(
            match (previous, status) {
                (RegistrationPending, _) => return Err(Unexpected),
                (rotating @ Rotating { .. }, _) => rotating,
                (
                    Active { url } | Deactivating { url } | Deactivated { url },
                    AccountStatus::Valid,
                ) => Active { url },
                (
                    Active { url } | Deactivating { url } | Deactivated { url },
                    AccountStatus::Deactivated,
                ) => Deactivated { url },
                (state, AccountStatus::Revoked | AccountStatus::Unknown(_)) => state,
            },
            Persist,
        ),
        (Settled(previous), DeactivationRequested { standing }) => {
            match action(AccountOperation::Deactivate, &previous, standing)? {
                AccountAction::AlreadyDeactivated => settled(previous, Nothing),
                AccountAction::SendDeactivation => Ok((
                    InFlight {
                        previous,
                        mutation: Deactivation,
                    },
                    Submit,
                )),
                _ => Err(Unexpected),
            }
        }
        (
            Settled(previous),
            KeyChangeStaged {
                new_thumbprint,
                standing,
            },
        ) => {
            action(AccountOperation::RotateKey, &previous, standing)?;
            match previous {
                Active { url } => settled(
                    Rotating {
                        url,
                        rotation: KeyRotation {
                            new_thumbprint,
                            phase: KeyRotationPhase::Prepared,
                        },
                    },
                    Persist,
                ),
                Rotating { ref rotation, .. }
                    if rotation.phase == KeyRotationPhase::Prepared
                        && rotation.new_thumbprint == new_thumbprint =>
                {
                    settled(previous, Nothing)
                }
                _ => Err(Unexpected),
            }
        }
        (Settled(previous @ Rotating { .. }), KeyChangeRequested) => {
            match action(AccountOperation::RotateKey, &previous, Standing::Usable)? {
                AccountAction::SendKeyChange => Ok((
                    InFlight {
                        previous,
                        mutation: KeyChange,
                    },
                    Submit,
                )),
                AccountAction::ReconcileKeyChange => settled(previous, Reconcile),
                AccountAction::FinalizeKeyChange => settled(previous, Commit),
                _ => Err(Unexpected),
            }
        }
        (flight @ InFlight { .. }, outcome) => {
            let intent = flight.persisted()?;
            let InFlight { previous, .. } = flight else {
                return Err(Unexpected);
            };
            match outcome {
                Unsent => settled(previous, Nothing),
                IntentFailed => settled(previous, Persist),
                Unknown => settled(intent, Nothing),
                Rejected => match intent {
                    Deactivating { url } | Rotating { url, .. } => settled(Active { url }, Persist),
                    _ => Err(Unexpected),
                },
                Confirmed => confirm(intent),
                _ => Err(Unexpected),
            }
        }
        (Settled(state @ Rotating { .. }), Confirmed) => confirm(state),
        (Settled(Rotating { url, rotation }), Committed)
            if rotation.phase == KeyRotationPhase::Confirmed =>
        {
            settled(Active { url }, Nothing)
        }
        _ => Err(Unexpected),
    }
}

fn confirm<U>(
    intent: AccountLifecycle<U>,
) -> Result<(AccountMachine<U>, AccountEffect), AccountStateError> {
    use AccountLifecycle::{Deactivated, Deactivating, Rotating};
    match intent {
        Deactivating { url } => Ok((
            AccountMachine::Settled(Deactivated { url }),
            AccountEffect::Persist,
        )),
        Rotating { url, mut rotation } if rotation.phase == KeyRotationPhase::Pending => {
            rotation.phase = KeyRotationPhase::Confirmed;
            Ok((
                AccountMachine::Settled(Rotating { url, rotation }),
                AccountEffect::Commit,
            ))
        }
        _ => Err(AccountStateError::Unexpected),
    }
}

#[cfg(test)]
mod tests;
