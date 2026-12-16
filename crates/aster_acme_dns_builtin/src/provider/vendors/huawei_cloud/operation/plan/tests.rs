//! The decision table: every action, saved phase and observed `RRset`.
use crate::provider::vendors::huawei_cloud::operation::{
    checkpoint::Phase,
    plan::{Action, Decision, Observation, Observed, WriteKind, decide},
};
use aster_acme_dns::{CleanupStatus, ProviderErrorCode, RecordOwnership};
use std::collections::BTreeSet;

const TARGET: &str = "\"ours\"";

fn set(id: &str, values: &[&str], with_target: bool, owned: bool, foreign: bool) -> Observation {
    let mut values: BTreeSet<String> = values.iter().map(|value| (*value).to_owned()).collect();
    if with_target {
        values.insert(TARGET.into());
    }
    Observation::Found(Observed {
        id: id.into(),
        values,
        matching: with_target.then(|| TARGET.to_owned()),
        owned,
        foreign,
    })
}

fn phases() -> Vec<Phase> {
    let id = || "rs-1".to_owned();
    vec![
        Phase::Resolved,
        Phase::Rejected,
        Phase::PresentIntent { recordset_id: None },
        Phase::PresentIntent {
            recordset_id: Some(id()),
        },
        Phase::Presented {
            recordset_id: id(),
            ownership: RecordOwnership::Created,
        },
        Phase::Presented {
            recordset_id: id(),
            ownership: RecordOwnership::Preexisting,
        },
        Phase::CleanupIntent { recordset_id: id() },
        Phase::CleanupWritten { recordset_id: id() },
        Phase::Cleaned {
            recordset_id: id(),
            status: CleanupStatus::Removed,
        },
    ]
}

fn observations() -> Vec<Observation> {
    let mut all = vec![
        Observation::Missing,
        Observation::Pending,
        Observation::Inactive,
    ];
    for id in ["rs-1", "rs-2"] {
        for with_target in [false, true] {
            for owned in [false, true] {
                for foreign in [false, true] {
                    all.push(set(id, &["\"user\""], with_target, owned, foreign));
                }
            }
        }
        all.push(set(id, &[], true, true, false));
    }
    all
}

fn rejected(decision: &Decision, code: ProviderErrorCode) -> bool {
    matches!(decision, Decision::Reject(error) if error.code == code)
}

#[test]
fn every_combination_is_safe() {
    let mut checked = 0;
    for action in [Action::Present, Action::Cleanup] {
        for phase in phases() {
            for observation in observations() {
                let label = format!("{action:?} / {phase:?} / {observation:?}");
                let (present, found_id) = match &observation {
                    Observation::Found(set) => (set.matching.is_some(), Some(set.id.clone())),
                    _ => (false, None),
                };
                let owned = matches!(&observation, Observation::Found(set) if set.owned);
                let foreign = matches!(&observation, Observation::Found(set) if set.foreign);
                let decision = decide(action, observation.clone(), &phase, TARGET);
                checked += 1;
                match observation {
                    Observation::Pending => {
                        assert_eq!(decision, Decision::Poll, "{label}");
                        continue;
                    }
                    Observation::Inactive => {
                        assert!(
                            rejected(&decision, ProviderErrorCode::RecordConflict),
                            "{label}"
                        );
                        continue;
                    }
                    Observation::Missing | Observation::Found(_) => {}
                }
                // A saved RRset ID pins the publication to that exact object.
                if phase.recordset_id().is_some()
                    && found_id.as_deref().is_some_and(|id| id != "rs-1")
                {
                    assert!(
                        rejected(&decision, ProviderErrorCode::RecordNotOwned),
                        "{label}"
                    );
                    continue;
                }
                match (&decision, action) {
                    (Decision::Present { ownership }, Action::Present) => {
                        assert!(present && !foreign, "{label}");
                        assert_eq!(*ownership == RecordOwnership::Created, owned, "{label}");
                    }
                    (Decision::Write { kind, desired }, Action::Present) => {
                        assert!(!present, "{label}");
                        assert!(
                            matches!(phase, Phase::Resolved | Phase::Rejected),
                            "{label}"
                        );
                        assert!(desired.contains(TARGET), "{label}");
                        assert_eq!(*kind == WriteKind::Create, found_id.is_none(), "{label}");
                    }
                    (Decision::Write { kind, desired }, Action::Cleanup) => {
                        // Only our own, still present value is removed; others are kept.
                        assert!(present && owned && !foreign, "{label}");
                        assert!(!desired.contains(TARGET), "{label}");
                        assert_eq!(*kind == WriteKind::Delete, desired.is_empty(), "{label}");
                        assert!(
                            matches!(
                                phase,
                                Phase::CleanupIntent { .. }
                                    | Phase::Presented {
                                        ownership: RecordOwnership::Created,
                                        ..
                                    }
                            ),
                            "{label}"
                        );
                    }
                    (Decision::Cleaned(status), Action::Cleanup) => {
                        assert!(!present, "{label}");
                        assert_eq!(
                            *status == CleanupStatus::Removed,
                            matches!(phase, Phase::CleanupWritten { .. }),
                            "{label}"
                        );
                    }
                    (Decision::Reject(_), _) => {}
                    _ => panic!("{label}: {decision:?} does not belong to {action:?}"),
                }
            }
        }
    }
    assert_eq!(checked, 2 * phases().len() * observations().len());
}

#[test]
fn key_rows_of_the_table() {
    let resolved = Phase::Resolved;
    // Publish into an existing RRset without dropping its values.
    assert_eq!(
        decide(
            Action::Present,
            set("rs-1", &["\"user\""], false, false, false),
            &resolved,
            TARGET
        ),
        Decision::Write {
            kind: WriteKind::Update,
            desired: BTreeSet::from(["\"user\"".to_owned(), TARGET.to_owned()]),
        }
    );
    assert!(matches!(
        decide(Action::Present, Observation::Missing, &resolved, TARGET),
        Decision::Write {
            kind: WriteKind::Create,
            ..
        }
    ));
    // An existing, unmarked value is borrowed; our marker before any write is not trusted.
    assert_eq!(
        decide(
            Action::Present,
            set("rs-1", &[], true, false, false),
            &resolved,
            TARGET
        ),
        Decision::Present {
            ownership: RecordOwnership::Preexisting
        }
    );
    assert!(rejected(
        &decide(
            Action::Present,
            set("rs-1", &[], true, true, false),
            &resolved,
            TARGET
        ),
        ProviderErrorCode::RecordNotOwned
    ));
    assert!(rejected(
        &decide(
            Action::Present,
            set("rs-1", &[], true, false, true),
            &resolved,
            TARGET
        ),
        ProviderErrorCode::RecordConflict
    ));
    // After our write the value must carry our marker, and must not vanish.
    let intent = Phase::PresentIntent { recordset_id: None };
    assert_eq!(
        decide(
            Action::Present,
            set("rs-1", &[], true, true, false),
            &intent,
            TARGET
        ),
        Decision::Present {
            ownership: RecordOwnership::Created
        }
    );
    for observation in [Observation::Missing, set("rs-1", &[], true, false, false)] {
        assert!(rejected(
            &decide(Action::Present, observation, &intent, TARGET),
            ProviderErrorCode::RecordNotOwned
        ));
    }
}

#[test]
fn cleanup_rows_of_the_table() {
    // Cleanup keeps later values and confirms its own write by absence.
    let presented = Phase::Presented {
        recordset_id: "rs-1".into(),
        ownership: RecordOwnership::Created,
    };
    assert_eq!(
        decide(
            Action::Cleanup,
            set("rs-1", &["\"later\""], true, true, false),
            &presented,
            TARGET
        ),
        Decision::Write {
            kind: WriteKind::Update,
            desired: BTreeSet::from(["\"later\"".to_owned()]),
        }
    );
    assert!(matches!(
        decide(
            Action::Cleanup,
            set("rs-1", &[], true, true, false),
            &presented,
            TARGET
        ),
        Decision::Write {
            kind: WriteKind::Delete,
            ..
        }
    ));
    let written = Phase::CleanupWritten {
        recordset_id: "rs-1".into(),
    };
    assert_eq!(
        decide(Action::Cleanup, Observation::Missing, &written, TARGET),
        Decision::Cleaned(CleanupStatus::Removed)
    );
    assert_eq!(
        decide(Action::Cleanup, Observation::Missing, &presented, TARGET),
        Decision::Cleaned(CleanupStatus::AlreadyAbsent)
    );
    // A value still present after our acknowledged cleanup write was put back by someone.
    assert!(rejected(
        &decide(
            Action::Cleanup,
            set("rs-1", &[], true, true, false),
            &written,
            TARGET
        ),
        ProviderErrorCode::RecordNotOwned
    ));
}
