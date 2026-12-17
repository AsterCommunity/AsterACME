//! Every phase against every observation, for both actions, markings, receipts and budgets.
use crate::provider::common::individual::decision::{
    Context, Decision, Facts, Listing, Mark, MarkerState, Observation, Ours, Outcome, Phase, Then,
    next,
};
use aster_acme_dns::{
    CleanupStatus, ProviderError, ProviderErrorCode, RecordOwnership, SideEffect,
};
use std::collections::BTreeSet;

fn facts(id: &str, marker: MarkerState) -> Facts {
    Facts {
        id: id.into(),
        same_value: true,
        default_line: true,
        enabled: true,
        ttl: 300,
        marker,
    }
}

fn phases() -> Vec<Phase> {
    vec![
        Phase::Resolved,
        Phase::Preexisting {
            ids: BTreeSet::from(["1".into()]),
        },
        Phase::CreateIntent,
        Phase::Rejected,
        Phase::Created { id: "1".into() },
        Phase::RemarkIntent { id: "1".into() },
        Phase::Marked { id: "1".into() },
        Phase::DeleteIntent { id: "1".into() },
    ]
}

fn listing(ours: Ours, same: &[&str], borrowable: Option<Facts>) -> Listing {
    Listing {
        ours,
        same_value: same.iter().map(|id| (*id).to_owned()).collect(),
        borrowable,
    }
}

fn rejection(side_effect: SideEffect) -> ProviderError {
    ProviderError::new(ProviderErrorCode::InvalidRequest, "refused", side_effect)
}

fn observations() -> Vec<Observation> {
    let mut all = vec![
        Observation::Resumed,
        Observation::Listed(Listing::default()),
        Observation::Listed(listing(
            Ours::One(facts("1", MarkerState::Ours)),
            &["1"],
            None,
        )),
        Observation::Listed(listing(
            Ours::One(facts("1", MarkerState::Ours)),
            &["1", "2"],
            None,
        )),
        Observation::Listed(listing(Ours::Conflicting, &["1"], None)),
        Observation::Listed(listing(
            Ours::None,
            &["2"],
            Some(facts("2", MarkerState::Absent)),
        )),
        Observation::Listed(listing(
            Ours::None,
            &["2", "3"],
            Some(facts("2", MarkerState::Absent)),
        )),
        Observation::Listed(listing(Ours::None, &["2"], None)),
        Observation::Inspected(None),
        Observation::Created(Ok("1".into())),
        Observation::Created(Err(rejection(SideEffect::None))),
        Observation::Created(Err(rejection(SideEffect::Unknown))),
        Observation::Remarked,
        Observation::Deleted(CleanupStatus::Removed),
        Observation::Deleted(CleanupStatus::AlreadyAbsent),
    ];
    for marker in [
        MarkerState::Ours,
        MarkerState::Absent,
        MarkerState::Operator,
        MarkerState::OtherPublication,
    ] {
        all.push(Observation::Inspected(Some(facts("1", marker))));
    }
    let mut changed = facts("2", MarkerState::Ours);
    all.push(Observation::Inspected(Some(changed.clone())));
    changed.id = "1".into();
    changed.same_value = false;
    all.push(Observation::Inspected(Some(changed.clone())));
    changed.same_value = true;
    changed.default_line = false;
    all.push(Observation::Inspected(Some(changed.clone())));
    changed.default_line = true;
    changed.enabled = false;
    all.push(Observation::Inspected(Some(changed)));
    all
}

fn contexts() -> Vec<Context> {
    let mut all = Vec::new();
    for cleanup in [false, true] {
        for mark in [Mark::Inline, Mark::AfterCreate(())] {
            for retry in [false, true] {
                let receipts: &[Option<RecordOwnership>] = if cleanup {
                    &[
                        Some(RecordOwnership::Created),
                        Some(RecordOwnership::Preexisting),
                    ]
                } else {
                    &[None]
                };
                for receipt in receipts {
                    all.push(Context {
                        cleanup,
                        mark,
                        receipt: *receipt,
                        retry,
                    });
                }
            }
        }
    }
    all
}

/// Whether the observation can follow the phase at all.
fn possible(context: Context, phase: &Phase, observation: &Observation) -> bool {
    if !context.cleanup && matches!(phase, Phase::DeleteIntent { .. }) {
        return false;
    }
    match observation {
        Observation::Resumed => true,
        Observation::Listed(_) => !context.cleanup && phase.record_id().is_none(),
        Observation::Inspected(_) => {
            phase.record_id().is_some()
                && !(context.cleanup && matches!(phase, Phase::RemarkIntent { .. }))
        }
        Observation::Created(_) => !context.cleanup && matches!(phase, Phase::CreateIntent),
        Observation::Remarked => !context.cleanup && matches!(phase, Phase::RemarkIntent { .. }),
        Observation::Deleted(_) => context.cleanup && matches!(phase, Phase::DeleteIntent { .. }),
    }
}

#[test]
fn every_transition_keeps_the_lifecycle_invariants() {
    let mut checked = 0;
    for context in contexts() {
        for phase in phases() {
            for observation in observations() {
                let label = format!("{context:?} / {phase:?} / {observation:?}");
                let possible = possible(context, &phase, &observation);
                let resumed = matches!(observation, Observation::Resumed);
                let decision = next(context, &phase, observation);
                checked += 1;
                if !possible {
                    assert!(
                        matches!(decision, Decision::Invariant(_)),
                        "{label}: {decision:?}"
                    );
                    continue;
                }
                match &decision {
                    Decision::Invariant(_) => panic!("{label}: possible pair refused"),
                    // Waiting is spent from a budget; without one the decision must end.
                    Decision::Wait => assert!(context.retry, "{label}"),
                    Decision::Read => assert!(resumed, "{label}"),
                    // Every write follows its own durable intent.
                    Decision::Save { phase: saved, then } => match then {
                        Then::Create => {
                            assert!(!context.cleanup, "{label}");
                            assert_eq!(saved, &Phase::CreateIntent, "{label}");
                            // A create only follows a state in which nothing is in flight.
                            assert!(
                                matches!(
                                    phase,
                                    Phase::Resolved | Phase::Preexisting { .. } | Phase::Rejected
                                ),
                                "{label}"
                            );
                        }
                        Then::Remark(()) => {
                            assert!(
                                !context.cleanup && context.mark == Mark::AfterCreate(()),
                                "{label}"
                            );
                            assert!(matches!(saved, Phase::RemarkIntent { .. }), "{label}");
                        }
                        Then::Delete => {
                            assert!(context.cleanup, "{label}");
                            assert!(matches!(saved, Phase::DeleteIntent { .. }), "{label}");
                        }
                        // `remark_intent` also records a created, not yet marked record,
                        // which is read back before the remark is sent.
                        Then::Read | Then::Finish(_) => assert!(
                            !matches!(saved, Phase::CreateIntent | Phase::DeleteIntent { .. }),
                            "{label}: an intent saved without its write"
                        ),
                    },
                    Decision::Finish(Ok(Outcome::Presented { record, ownership })) => {
                        assert!(!context.cleanup, "{label}");
                        // Ownership is only claimed for the exact record this publication tracks.
                        if *ownership == RecordOwnership::Created {
                            assert_eq!(phase.record_id(), Some(record.id.as_str()), "{label}");
                        }
                    }
                    Decision::Finish(Ok(Outcome::Cleaned(status))) => {
                        assert!(context.cleanup, "{label}");
                        if *status == CleanupStatus::Retained {
                            assert_eq!(context.receipt, Some(RecordOwnership::Preexisting));
                        }
                    }
                    Decision::Finish(Err(_)) => {}
                }
                // A borrowed value is retained before anything is read.
                if resumed {
                    let retained =
                        context.cleanup && context.receipt == Some(RecordOwnership::Preexisting);
                    assert_eq!(
                        matches!(
                            decision,
                            Decision::Finish(Ok(Outcome::Cleaned(CleanupStatus::Retained)))
                        ),
                        retained,
                        "{label}"
                    );
                }
            }
        }
    }
    assert_eq!(checked, 12 * 8 * observations().len());
}

const INLINE: Mark = Mark::Inline;

const PRESENT: Context = Context {
    cleanup: false,
    mark: Mark::Inline,
    receipt: None,
    retry: true,
};
const CLEANUP: Context = Context {
    cleanup: true,
    mark: Mark::Inline,
    receipt: Some(RecordOwnership::Created),
    retry: true,
};

fn not_owned(decision: &Decision, side_effect: SideEffect) -> bool {
    matches!(decision, Decision::Finish(Err(error))
        if error.code == ProviderErrorCode::RecordNotOwned && error.side_effect == side_effect)
}

#[test]
fn listings_create_borrow_reconcile_or_refuse() {
    let decide = |phase: &Phase, listing| next(PRESENT, phase, Observation::Listed(listing));
    assert!(matches!(
        decide(&Phase::Resolved, Listing::default()),
        Decision::Save {
            phase: Phase::CreateIntent,
            then: Then::Create
        }
    ));
    assert!(matches!(
        decide(
            &Phase::Resolved,
            listing(Ours::None, &["2"], Some(facts("2", MarkerState::Absent)))
        ),
        Decision::Save {
            phase: Phase::Preexisting { .. },
            then: Then::Finish(Ok(Outcome::Presented {
                ownership: RecordOwnership::Preexisting,
                ..
            }))
        }
    ));
    assert!(matches!(
        decide(&Phase::Resolved, listing(Ours::None, &["2", "3"], Some(facts("2", MarkerState::Absent)))),
        Decision::Save { then: Then::Finish(Err(ref error)), .. } if error.code == ProviderErrorCode::RecordConflict
    ));
    // Our marker after a lost create response is the record we made.
    assert!(matches!(
        decide(&Phase::CreateIntent, listing(Ours::One(facts("7", MarkerState::Ours)), &["7"], None)),
        Decision::Save { phase: Phase::Created { ref id }, then: Then::Read } if id == "7"
    ));
    // Our marker without a create in flight, or beside a second copy, proves nothing.
    assert!(not_owned(
        &decide(
            &Phase::Resolved,
            listing(Ours::One(facts("7", MarkerState::Ours)), &["7"], None)
        ),
        SideEffect::None
    ));
    assert!(not_owned(
        &decide(
            &Phase::CreateIntent,
            listing(Ours::One(facts("7", MarkerState::Ours)), &["7", "8"], None)
        ),
        SideEffect::Unknown
    ));
    assert!(matches!(
        decide(&Phase::CreateIntent, Listing::default()),
        Decision::Wait
    ));
    let exhausted = Context {
        retry: false,
        ..PRESENT
    };
    assert!(not_owned(
        &next(
            exhausted,
            &Phase::CreateIntent,
            Observation::Listed(Listing::default())
        ),
        SideEffect::Unknown
    ));
    // Without an inline marker a lost create can never be reconciled by waiting.
    let after = Context {
        mark: Mark::AfterCreate(()),
        ..PRESENT
    };
    assert!(not_owned(
        &next(
            after,
            &Phase::CreateIntent,
            Observation::Listed(Listing::default())
        ),
        SideEffect::Unknown
    ));
}

#[test]
fn inspection_gives_receipts_remarks_and_deletes_only_for_the_exact_record() {
    let created = Phase::Created { id: "1".into() };
    assert!(matches!(
        next(
            PRESENT,
            &created,
            Observation::Inspected(Some(facts("1", MarkerState::Ours)))
        ),
        Decision::Finish(Ok(Outcome::Presented {
            ownership: RecordOwnership::Created,
            ..
        }))
    ));
    assert!(not_owned(
        &next(
            PRESENT,
            &created,
            Observation::Inspected(Some(facts("1", MarkerState::Absent)))
        ),
        SideEffect::Unknown
    ));
    assert!(matches!(
        next(
            CLEANUP,
            &created,
            Observation::Inspected(Some(facts("1", MarkerState::Ours)))
        ),
        Decision::Save {
            phase: Phase::DeleteIntent { .. },
            then: Then::Delete
        }
    ));
    assert!(not_owned(
        &next(
            CLEANUP,
            &created,
            Observation::Inspected(Some(facts("1", MarkerState::Operator)))
        ),
        SideEffect::None
    ));
    assert!(matches!(
        next(CLEANUP, &created, Observation::Inspected(None)),
        Decision::Finish(Ok(Outcome::Cleaned(CleanupStatus::AlreadyAbsent)))
    ));
    assert!(matches!(
        next(PRESENT, &created, Observation::Inspected(None)),
        Decision::Wait
    ));

    let after = Context {
        mark: Mark::AfterCreate(()),
        ..PRESENT
    };
    let remark = Phase::RemarkIntent { id: "1".into() };
    assert!(matches!(
        next(
            after,
            &remark,
            Observation::Inspected(Some(facts("1", MarkerState::Absent)))
        ),
        Decision::Save {
            phase: Phase::RemarkIntent { .. },
            then: Then::Remark(())
        }
    ));
    assert!(matches!(
        next(
            after,
            &remark,
            Observation::Inspected(Some(facts("1", MarkerState::Ours)))
        ),
        Decision::Save {
            phase: Phase::Marked { .. },
            then: Then::Read
        }
    ));
    for operator in [MarkerState::Operator, MarkerState::OtherPublication] {
        assert!(not_owned(
            &next(
                after,
                &remark,
                Observation::Inspected(Some(facts("1", operator)))
            ),
            SideEffect::Unknown
        ));
    }
    // A marked record must keep its marker even where marking happens after create.
    assert!(not_owned(
        &next(
            after,
            &Phase::Marked { id: "1".into() },
            Observation::Inspected(Some(facts("1", MarkerState::Absent)))
        ),
        SideEffect::Unknown
    ));
}

#[test]
fn listing_summary_classifies_markers_once() {
    let mut listing = Listing::default();
    assert!(listing.add(&INLINE, facts("1", MarkerState::Operator)));
    assert_eq!(
        listing.borrowable.as_ref().map(|r| r.id.as_str()),
        Some("1")
    );
    assert!(listing.add(&INLINE, facts("2", MarkerState::Ours)));
    assert!(matches!(listing.ours, Ours::One(ref record) if record.id == "2"));
    assert!(listing.add(&INLINE, facts("3", MarkerState::Ours)));
    assert_eq!(listing.ours, Ours::Conflicting);
    let mut other = facts("4", MarkerState::Ours);
    other.same_value = false;
    let mut different = Listing::default();
    different.add(&INLINE, other);
    assert_eq!(different.ours, Ours::Conflicting);
    // After-create marking never borrows or reconciles from a listing.
    let mut after = Listing::default();
    after.add(&Mark::AfterCreate(()), facts("5", MarkerState::Ours));
    after.add(&Mark::AfterCreate(()), facts("6", MarkerState::Absent));
    assert_eq!(after.ours, Ours::None);
    assert!(after.borrowable.is_none());
    assert_eq!(after.same_value.len(), 2);
    let mut publication = Listing::default();
    publication.add(&INLINE, facts("7", MarkerState::OtherPublication));
    assert!(publication.borrowable.is_none());
}
