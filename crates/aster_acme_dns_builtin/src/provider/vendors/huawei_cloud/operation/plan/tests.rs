//! The decision table: every action, saved phase and observed `RRset`.
use crate::provider::vendors::huawei_cloud::operation::{
    checkpoint::Phase,
    plan::{
        Action, Context, Decision, Observation, Observed, Rrset, Then, WriteKind, decide as table,
    },
};
use aster_acme_dns::{
    CleanupStatus, ProviderError, ProviderErrorCode, RecordOwnership, SideEffect,
};
use std::collections::BTreeSet;

const TARGET: &str = "\"ours\"";

fn context(
    action: Action,
    receipt: Option<RecordOwnership>,
    writes_left: bool,
) -> Context<'static> {
    Context {
        action,
        receipt,
        writes_left,
        target: TARGET,
    }
}

/// The listing rows: an observed `RRset` under `action`.
fn decide(action: Action, rrset: Rrset, phase: &Phase, _: &str) -> Decision {
    let receipt = (action == Action::Cleanup).then_some(RecordOwnership::Created);
    table(
        context(action, receipt, true),
        phase,
        Observation::Listed(rrset),
    )
}

fn set(id: &str, values: &[&str], with_target: bool, owned: bool, foreign: bool) -> Rrset {
    let mut values: BTreeSet<String> = values.iter().map(|value| (*value).to_owned()).collect();
    if with_target {
        values.insert(TARGET.into());
    }
    Rrset::Found(Observed {
        id: id.into(),
        values,
        matching: with_target.then(|| TARGET.to_owned()),
        owned,
        foreign,
        room: true,
    })
}

/// An unowned `RRset` whose description cannot take this publication's marker.
fn crowded(id: &str) -> Rrset {
    let Rrset::Found(mut observed) = set(id, &["\"user\""], false, false, false) else {
        unreachable!()
    };
    observed.room = false;
    Rrset::Found(observed)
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

fn observations() -> Vec<Rrset> {
    let mut all = vec![Rrset::Missing, Rrset::Pending, Rrset::Inactive];
    for id in ["rs-1", "rs-2"] {
        for with_target in [false, true] {
            for owned in [false, true] {
                for foreign in [false, true] {
                    all.push(set(id, &["\"user\""], with_target, owned, foreign));
                }
            }
        }
        all.push(set(id, &[], true, true, false));
        all.push(crowded(id));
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
                    Rrset::Found(set) => (set.matching.is_some(), Some(set.id.clone())),
                    _ => (false, None),
                };
                let owned = matches!(&observation, Rrset::Found(set) if set.owned);
                let foreign = matches!(&observation, Rrset::Found(set) if set.foreign);
                let decision = decide(action, observation.clone(), &phase, TARGET);
                checked += 1;
                match observation {
                    Rrset::Pending => {
                        assert_eq!(decision, Decision::Poll, "{label}");
                        continue;
                    }
                    Rrset::Inactive => {
                        assert!(
                            rejected(&decision, ProviderErrorCode::RecordConflict),
                            "{label}"
                        );
                        continue;
                    }
                    Rrset::Missing | Rrset::Found(_) => {}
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
                        // A write never truncates a description another writer owns.
                        assert!(
                            !matches!(&observation, Rrset::Found(set) if !set.room),
                            "{label}"
                        );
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
        decide(Action::Present, Rrset::Missing, &resolved, TARGET),
        Decision::Write {
            kind: WriteKind::Create,
            ..
        }
    ));
    // A description without room for our marker is a remote conflict, never truncated.
    assert!(rejected(
        &decide(Action::Present, crowded("rs-1"), &resolved, TARGET),
        ProviderErrorCode::RecordConflict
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
    for observation in [Rrset::Missing, set("rs-1", &[], true, false, false)] {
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
        decide(Action::Cleanup, Rrset::Missing, &written, TARGET),
        Decision::Cleaned(CleanupStatus::Removed)
    );
    assert_eq!(
        decide(Action::Cleanup, Rrset::Missing, &presented, TARGET),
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

fn failure(code: ProviderErrorCode, side_effect: SideEffect) -> ProviderError {
    ProviderError::new(code, "write failed", side_effect)
}

fn results() -> Vec<Result<String, ProviderError>> {
    vec![
        Ok("rs-1".into()),
        Ok("rs-2".into()),
        Err(failure(ProviderErrorCode::RecordConflict, SideEffect::None)),
        Err(failure(ProviderErrorCode::RateLimited, SideEffect::None)),
        Err(failure(
            ProviderErrorCode::RecordConflict,
            SideEffect::Unknown,
        )),
        Err(failure(
            ProviderErrorCode::ProviderTimeout,
            SideEffect::Unknown,
        )),
    ]
}

#[test]
fn every_write_outcome_is_safe() {
    let mut checked = 0;
    for action in [Action::Present, Action::Cleanup] {
        for phase in phases() {
            for result in results() {
                for writes_left in [false, true] {
                    let label = format!("{action:?} / {phase:?} / {result:?} / {writes_left}");
                    let receipt = (action == Action::Cleanup).then_some(RecordOwnership::Created);
                    let decision = table(
                        context(action, receipt, writes_left),
                        &phase,
                        Observation::Written(result.clone()),
                    );
                    checked += 1;
                    // Only the intent saved before the write can see its outcome.
                    let intent = matches!(
                        (action, &phase),
                        (Action::Present, Phase::PresentIntent { .. })
                            | (Action::Cleanup, Phase::CleanupIntent { .. })
                    );
                    if !intent {
                        assert!(matches!(decision, Decision::Invariant(_)), "{label}");
                        continue;
                    }
                    match (&result, &decision) {
                        // An acknowledged write is saved and confirmed by reading again.
                        (Ok(id), Decision::Save { phase: saved, then }) => {
                            assert_eq!(*then, Then::List, "{label}");
                            assert_eq!(saved.recordset_id(), Some(id.as_str()), "{label}");
                            assert_eq!(
                                matches!(saved, Phase::CleanupWritten { .. }),
                                action == Action::Cleanup,
                                "{label}"
                            );
                        }
                        // ...unless it names an RRset other than the saved one.
                        (Ok(id), Decision::Reject(error)) => {
                            assert!(
                                phase.recordset_id().is_some_and(|saved| saved != id),
                                "{label}"
                            );
                            assert_eq!(error.code, ProviderErrorCode::InternalError, "{label}");
                        }
                        // A refusal is saved only when it proves nothing was written.
                        (Err(failure), Decision::Save { phase: saved, then }) => {
                            assert_eq!(action, Action::Present, "{label}");
                            assert_eq!(failure.side_effect, SideEffect::None, "{label}");
                            assert_eq!(*saved, Phase::Rejected, "{label}");
                            let retry =
                                failure.code == ProviderErrorCode::RecordConflict && writes_left;
                            assert_eq!(*then == Then::List, retry, "{label}");
                        }
                        (Err(failure), Decision::Reject(error)) => {
                            assert_eq!(error, failure, "{label}");
                            assert!(
                                action == Action::Cleanup
                                    || failure.side_effect != SideEffect::None,
                                "{label}"
                            );
                        }
                        _ => panic!("{label}: {decision:?}"),
                    }
                }
            }
        }
    }
    assert_eq!(checked, 2 * phases().len() * results().len() * 2);
}

#[test]
fn starting_reports_settled_cleanups_without_reading() {
    for phase in phases() {
        for (action, receipt) in [
            (Action::Present, None),
            (Action::Cleanup, Some(RecordOwnership::Created)),
            (Action::Cleanup, Some(RecordOwnership::Preexisting)),
        ] {
            let decision = table(context(action, receipt, true), &phase, Observation::Started);
            let expected = match (&phase, receipt) {
                (_, Some(RecordOwnership::Preexisting)) => {
                    Decision::Complete(CleanupStatus::Retained)
                }
                (Phase::Cleaned { status, .. }, _) => Decision::Complete(*status),
                _ => Decision::Read,
            };
            assert_eq!(decision, expected, "{action:?} / {phase:?} / {receipt:?}");
        }
    }
}
