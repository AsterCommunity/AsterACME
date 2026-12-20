use crate::account::*;
use AccountLifecycle::{Active, Deactivated, Deactivating, RegistrationPending, Rotating};
use AccountMachine::{InFlight, Settled};
use AccountStateError::{
    KeyRotationUncertain, NotActive, NotRegistered, ReconciliationRequired, Unexpected,
};
use KeyRotationPhase::{Confirmed, Pending, Prepared};

type Machine = AccountMachine<&'static str>;

fn rotation(phase: KeyRotationPhase) -> AccountLifecycle<&'static str> {
    Rotating {
        url: "kid",
        rotation: KeyRotation {
            new_thumbprint: "staged".into(),
            phase,
        },
    }
}

fn states() -> [Machine; 9] {
    [
        Settled(RegistrationPending),
        Settled(Active { url: "kid" }),
        Settled(Deactivating { url: "kid" }),
        Settled(Deactivated { url: "kid" }),
        Settled(rotation(Prepared)),
        Settled(rotation(Pending)),
        Settled(rotation(Confirmed)),
        InFlight {
            previous: Active { url: "kid" },
            mutation: AccountMutation::Deactivation,
        },
        InFlight {
            previous: rotation(Prepared),
            mutation: AccountMutation::KeyChange,
        },
    ]
}

#[test]
fn every_state_event_pair_has_an_exact_result() {
    use AccountEffect::{Commit, Nothing, Persist, Reconcile, Submit};
    use AccountEvent::{
        Committed, DeactivationRequested, IntentFailed, KeyChangeRequested, KeyChangeStaged,
        Observed, Registered, Rejected, Unknown, Unsent,
    };
    use Standing::{Inactive, Usable};
    let [
        _,
        active,
        stopping,
        stopped,
        prepared,
        pending,
        confirmed,
        deactivating,
        changing,
    ] = states();
    let x = Err(Unexpected);
    let missing = Err(NotRegistered);
    let inactive = Err(NotActive);
    let reconcile = Err(ReconciliationRequired);
    let busy = Err(KeyRotationUncertain);
    let a = Ok((&active, Persist));
    let d = Ok((&stopping, Persist));
    let c = Ok((&stopped, Persist));
    let p = Ok((&prepared, Persist));
    let q = Ok((&pending, Persist));
    let k = Ok((&confirmed, Persist));
    let commit = Ok((&confirmed, Commit));
    let registered = Settled(Active { url: "new" });
    let refreshed = Ok((&registered, Persist));
    let stop = Settled(Deactivating { url: "new" });
    let done = Settled(Deactivated { url: "new" });
    let stage = |key: &str, standing| KeyChangeStaged {
        new_thumbprint: key.into(),
        standing,
    };
    // Columns: unregistered, active, stopping, stopped, prepared, pending,
    // confirmed, deactivation in flight, key change in flight. Include payload boundaries.
    let table = [
        (
            Registered { url: "new" },
            [
                refreshed,
                refreshed,
                Ok((&stop, Persist)),
                Ok((&done, Persist)),
                busy,
                busy,
                busy,
                x,
                x,
            ],
        ),
        (
            Observed {
                status: AccountStatus::Valid,
            },
            [x, a, a, a, p, q, k, x, x],
        ),
        (
            Observed {
                status: AccountStatus::Deactivated,
            },
            [x, c, c, c, p, q, k, x, x],
        ),
        (
            Observed {
                status: AccountStatus::Revoked,
            },
            [x, a, d, c, p, q, k, x, x],
        ),
        (
            Observed {
                status: AccountStatus::Unknown("future".into()),
            },
            [x, a, d, c, p, q, k, x, x],
        ),
        (
            DeactivationRequested { standing: Usable },
            [
                missing,
                Ok((&deactivating, Submit)),
                reconcile,
                Ok((&stopped, Nothing)),
                busy,
                busy,
                busy,
                x,
                x,
            ],
        ),
        (
            DeactivationRequested { standing: Inactive },
            [
                missing,
                inactive,
                reconcile,
                Ok((&stopped, Nothing)),
                busy,
                busy,
                busy,
                x,
                x,
            ],
        ),
        (
            stage("staged", Usable),
            [
                missing,
                p,
                reconcile,
                inactive,
                Ok((&prepared, Nothing)),
                x,
                x,
                x,
                x,
            ],
        ),
        (
            stage("staged", Inactive),
            [
                missing,
                inactive,
                reconcile,
                inactive,
                Ok((&prepared, Nothing)),
                x,
                x,
                x,
                x,
            ],
        ),
        (
            KeyChangeRequested,
            [
                x,
                x,
                x,
                x,
                Ok((&changing, Submit)),
                Ok((&pending, Reconcile)),
                commit,
                x,
                x,
            ],
        ),
        (
            Unsent,
            [
                x,
                x,
                x,
                x,
                x,
                x,
                x,
                Ok((&active, Nothing)),
                Ok((&prepared, Nothing)),
            ],
        ),
        (IntentFailed, [x, x, x, x, x, x, x, a, p]),
        (Rejected, [x, x, x, x, x, x, x, a, a]),
        (
            Unknown,
            [
                x,
                x,
                x,
                x,
                x,
                x,
                x,
                Ok((&stopping, Nothing)),
                Ok((&pending, Nothing)),
            ],
        ),
        (
            AccountEvent::Confirmed,
            [x, x, x, x, x, commit, x, c, commit],
        ),
        (Committed, [x, x, x, x, x, x, Ok((&active, Nothing)), x, x]),
    ];
    for (event, expected) in table {
        for (state, result) in states().into_iter().zip(expected) {
            let actual = next(state.clone(), event.clone());
            assert_eq!(
                actual,
                result.map(|(state, effect)| (state.clone(), effect)),
                "{state:?} + {event:?}"
            );
        }
    }
    for state in [prepared, pending, confirmed] {
        assert_eq!(next(state, stage("other", Usable)), Err(Unexpected));
    }
    assert_eq!(deactivating.persisted(), Ok(Deactivating { url: "kid" }));
    assert_eq!(changing.persisted(), Ok(rotation(Pending)));
}

#[test]
fn malformed_flights_never_erase_an_older_intent() {
    for previous in [
        rotation(Pending),
        rotation(Confirmed),
        RegistrationPending,
        Deactivating { url: "kid" },
    ] {
        for mutation in [AccountMutation::KeyChange, AccountMutation::Deactivation] {
            let flight = InFlight {
                previous: previous.clone(),
                mutation,
            };
            assert_eq!(flight.persisted(), Err(Unexpected));
            assert_eq!(next(flight, AccountEvent::Rejected), Err(Unexpected));
        }
    }
}

#[test]
fn admission_covers_every_operation_including_inactive_observations() {
    use AccountAction::{
        AlreadyDeactivated, FinalizeKeyChange, Inspect, LookupExisting, ReconcileKeyChange, Select,
        SendDeactivation, SendKeyChange, Update,
    };
    let busy = Err(KeyRotationUncertain);
    let inactive = Err(NotActive);
    let missing = Err(NotRegistered);
    let reconcile = Err(ReconciliationRequired);
    for (state, permissions) in [
        (
            RegistrationPending,
            [
                Ok(LookupExisting),
                Ok(LookupExisting),
                missing,
                missing,
                missing,
                missing,
            ],
        ),
        (
            Active { url: "kid" },
            [
                Ok(Inspect),
                Ok(Inspect),
                Ok(SendDeactivation),
                Ok(Select),
                Ok(Update),
                Ok(SendKeyChange),
            ],
        ),
        (
            Deactivating { url: "kid" },
            [
                Ok(Inspect),
                reconcile,
                reconcile,
                reconcile,
                reconcile,
                reconcile,
            ],
        ),
        (
            Deactivated { url: "kid" },
            [
                Ok(Inspect),
                inactive,
                Ok(AlreadyDeactivated),
                inactive,
                inactive,
                inactive,
            ],
        ),
        (
            rotation(Prepared),
            [busy, busy, busy, busy, busy, Ok(SendKeyChange)],
        ),
        (
            rotation(Pending),
            [busy, busy, busy, busy, busy, Ok(ReconcileKeyChange)],
        ),
        (
            rotation(Confirmed),
            [busy, busy, busy, busy, busy, Ok(FinalizeKeyChange)],
        ),
    ] {
        let operations = [
            AccountOperation::Inspect,
            AccountOperation::Register,
            AccountOperation::Deactivate,
            AccountOperation::Select,
            AccountOperation::Update,
            AccountOperation::RotateKey,
        ];
        for (operation, permission) in operations.into_iter().zip(permissions) {
            for status in [
                None,
                Some(AccountStatus::Valid),
                Some(AccountStatus::Deactivated),
                Some(AccountStatus::Revoked),
                Some(AccountStatus::Unknown("future".into())),
            ] {
                let expected = if matches!(state, Active { .. })
                    && !matches!(operation, AccountOperation::Inspect)
                    && !matches!(status, None | Some(AccountStatus::Valid))
                {
                    inactive
                } else {
                    permission
                };
                assert_eq!(
                    account_action(operation, &state, status.as_ref()),
                    expected,
                    "{state:?} + {operation:?} + {status:?}"
                );
            }
        }
    }
}

#[test]
fn phase_spellings_match_the_pre_macro_json_and_toml() {
    for (phase, label) in [
        (Prepared, "prepared"),
        (Pending, "pending"),
        (Confirmed, "confirmed"),
    ] {
        let proposal = KeyRotation {
            new_thumbprint: "n".into(),
            phase,
        };
        assert_eq!(
            serde_json::to_string(&phase).unwrap(),
            format!("\"{label}\"")
        );
        assert_eq!(
            toml::to_string(&proposal).unwrap(),
            format!("new_thumbprint = \"n\"\nphase = \"{label}\"\n")
        );
    }
}
