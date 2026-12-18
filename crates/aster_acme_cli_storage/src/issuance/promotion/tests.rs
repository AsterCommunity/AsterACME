//! Promotion machine table, reconciliation rows and crash-window coverage.
use crate::issuance::promotion::{
    Promotion, PromotionEffect as F, PromotionEvent as E, PromotionRefusal, SlotObservation,
    ViewObservation, classify, next,
};

fn all_states() -> [Promotion; 7] {
    [
        Promotion::Prepared,
        Promotion::ArtifactsWritten,
        Promotion::Staged,
        Promotion::ViewPublished,
        Promotion::CatalogCommitted,
        Promotion::ViewSettled,
        Promotion::Completed,
    ]
}

fn all_events() -> [E; 4] {
    [E::Promote, E::Applied, E::CommitFailed, E::Reconcile]
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one flat table covers every state and event pair"
)]
fn every_state_event_pair_is_explicit_and_illegal_pairs_return_unexpected() {
    let legal = [
        (
            Promotion::Prepared,
            E::Promote,
            Promotion::Prepared,
            vec![F::WriteArtifacts],
        ),
        (
            Promotion::Prepared,
            E::Applied,
            Promotion::ArtifactsWritten,
            vec![F::StageJournal],
        ),
        (
            Promotion::ArtifactsWritten,
            E::Applied,
            Promotion::Staged,
            vec![F::PublishView],
        ),
        (
            Promotion::Staged,
            E::Applied,
            Promotion::ViewPublished,
            vec![F::CommitCatalog],
        ),
        (
            Promotion::ViewPublished,
            E::Applied,
            Promotion::CatalogCommitted,
            vec![F::SettleView],
        ),
        (
            Promotion::ViewPublished,
            E::CommitFailed,
            Promotion::ViewPublished,
            vec![F::RestoreView],
        ),
        (
            Promotion::CatalogCommitted,
            E::Applied,
            Promotion::ViewSettled,
            vec![F::CompleteJournal],
        ),
        (
            Promotion::ViewSettled,
            E::Applied,
            Promotion::Completed,
            vec![],
        ),
        (
            Promotion::ViewPublished,
            E::Reconcile,
            Promotion::ViewPublished,
            vec![F::RestoreView],
        ),
        (
            Promotion::CatalogCommitted,
            E::Promote,
            Promotion::ViewSettled,
            vec![F::SettleView],
        ),
        (
            Promotion::CatalogCommitted,
            E::Reconcile,
            Promotion::ViewSettled,
            vec![F::SettleView],
        ),
        (
            Promotion::ViewSettled,
            E::Promote,
            Promotion::Completed,
            vec![F::VerifyCommitted, F::CompleteJournal],
        ),
        (
            Promotion::ViewSettled,
            E::Reconcile,
            Promotion::Completed,
            vec![F::VerifyCommitted, F::CompleteJournal],
        ),
        (
            Promotion::Completed,
            E::Promote,
            Promotion::Completed,
            vec![],
        ),
        (
            Promotion::Completed,
            E::Reconcile,
            Promotion::Completed,
            vec![],
        ),
    ];
    for state in all_states() {
        for event in all_events() {
            let result = next(state, event);
            match legal.iter().find(|(s, e, _, _)| *s == state && *e == event) {
                Some((_, _, wanted_state, wanted_effects)) => {
                    assert_eq!(
                        result,
                        Ok((*wanted_state, wanted_effects.clone())),
                        "{state:?} {event:?}"
                    );
                }
                None => assert_eq!(
                    result,
                    Err(PromotionRefusal::Unexpected),
                    "{state:?} {event:?}"
                ),
            }
        }
    }
}

#[test]
fn forward_effects_follow_the_six_write_steps_in_order() {
    let mut state = Promotion::Prepared;
    let (next_state, effects) = next(state, E::Promote).unwrap();
    state = next_state;
    assert_eq!(effects, [F::WriteArtifacts]);
    let mut observed = Vec::new();
    loop {
        let (next_state, effects) = next(state, E::Applied).unwrap();
        state = next_state;
        if effects.is_empty() {
            assert_eq!(state, Promotion::Completed);
            break;
        }
        observed.extend(effects);
    }
    assert_eq!(
        observed,
        [
            F::StageJournal,
            F::PublishView,
            F::CommitCatalog,
            F::SettleView,
            F::CompleteJournal
        ]
    );
}

fn observation(
    catalog: Option<(&str, aster_acme_core::workflow::IssuancePhase)>,
    view: ViewObservation,
) -> SlotObservation {
    SlotObservation {
        catalog: catalog.map(|(generation, phase)| {
            crate::issuance::promotion::CatalogObservation {
                generation: generation.into(),
                phase,
            }
        }),
        view,
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one flat test covers every classification row"
)]
fn classify_covers_every_reconcile_table_row() {
    use ViewObservation::{Copy, Link};
    use aster_acme_core::workflow::IssuancePhase::{Completed, Downloading, Finalizing};
    let link = |target: Option<&str>| Link {
        target: target.map(str::to_owned),
    };
    let copy = |active: Option<&str>, previous: Option<&str>| Copy {
        active: active.map(str::to_owned),
        previous: previous.map(str::to_owned),
        staged: None,
    };
    // c=None
    assert_eq!(
        classify(&observation(None, link(None))),
        Ok((None, Promotion::Completed))
    );
    assert_eq!(
        classify(&observation(None, link(Some("x")))),
        Ok((Some("x".into()), Promotion::ViewPublished))
    );
    assert_eq!(
        classify(&observation(None, copy(None, None))),
        Ok((None, Promotion::Completed))
    );
    assert_eq!(
        classify(&observation(None, copy(Some("x"), None))),
        Ok((Some("x".into()), Promotion::ViewPublished))
    );
    assert_eq!(
        classify(&observation(None, copy(None, Some("p")))),
        Err(PromotionRefusal::PreviousViewMismatch)
    );
    assert_eq!(
        classify(&observation(None, copy(Some("x"), Some("p")))),
        Err(PromotionRefusal::ViewSwapMismatch)
    );
    // c selected
    assert_eq!(
        classify(&observation(Some(("c", Downloading)), link(Some("c")))),
        Ok((Some("c".into()), Promotion::ViewSettled))
    );
    assert_eq!(
        classify(&observation(Some(("c", Completed)), link(Some("c")))),
        Ok((Some("c".into()), Promotion::Completed))
    );
    assert_eq!(
        classify(&observation(Some(("c", Finalizing)), link(Some("c")))),
        Err(PromotionRefusal::IncompleteSelection)
    );
    assert_eq!(
        classify(&observation(Some(("c", Completed)), link(Some("x")))),
        Ok((Some("c".into()), Promotion::ViewPublished))
    );
    assert_eq!(
        classify(&observation(Some(("c", Completed)), link(None))),
        Ok((Some("c".into()), Promotion::ViewPublished))
    );
    assert_eq!(
        classify(&observation(
            Some(("c", Downloading)),
            copy(Some("c"), Some("old"))
        )),
        Ok((Some("c".into()), Promotion::CatalogCommitted))
    );
    assert_eq!(
        classify(&observation(
            Some(("c", Downloading)),
            copy(None, Some("c"))
        )),
        Ok((Some("c".into()), Promotion::ViewPublished))
    );
    assert_eq!(
        classify(&observation(Some(("c", Downloading)), copy(None, None))),
        Ok((Some("c".into()), Promotion::ViewPublished))
    );
    assert_eq!(
        classify(&observation(
            Some(("c", Downloading)),
            copy(Some("x"), Some("c"))
        )),
        Ok((Some("c".into()), Promotion::ViewPublished))
    );
    assert_eq!(
        classify(&observation(
            Some(("c", Downloading)),
            copy(Some("c"), None)
        )),
        Ok((Some("c".into()), Promotion::ViewSettled))
    );
    assert_eq!(
        classify(&observation(Some(("c", Completed)), copy(Some("c"), None))),
        Ok((Some("c".into()), Promotion::Completed))
    );
    assert_eq!(
        classify(&observation(
            Some(("c", Downloading)),
            copy(None, Some("p"))
        )),
        Err(PromotionRefusal::PreviousViewMismatch)
    );
    assert_eq!(
        classify(&observation(
            Some(("c", Downloading)),
            copy(Some("x"), Some("p"))
        )),
        Err(PromotionRefusal::ViewSwapMismatch)
    );
    assert_eq!(
        classify(&observation(
            Some(("c", Downloading)),
            copy(Some("x"), None)
        )),
        Ok((Some("c".into()), Promotion::ViewPublished))
    );
    assert_eq!(
        classify(&observation(
            Some(("c", Completed)),
            Copy {
                active: None,
                previous: Some("x".into()),
                staged: Some("c".into())
            }
        )),
        Ok((Some("c".into()), Promotion::ViewPublished))
    );
    for view in [
        link(None),
        copy(None, Some("c")),
        copy(Some("c"), Some("x")),
    ] {
        assert_eq!(
            classify(&observation(Some(("c", Finalizing)), view)),
            Err(PromotionRefusal::IncompleteSelection)
        );
    }
}

#[test]
fn refusals_name_their_contract() {
    assert_eq!(
        PromotionRefusal::PreviousViewMismatch.to_string(),
        "previous certificate view does not match selection"
    );
    assert_eq!(
        PromotionRefusal::ViewSwapMismatch.to_string(),
        "certificate view swap does not match selection"
    );
    assert_eq!(
        PromotionRefusal::IncompleteSelection.to_string(),
        "catalog selects an incomplete certificate generation"
    );
    assert_eq!(
        PromotionRefusal::Unexpected.to_string(),
        "promotion event does not apply to the current state"
    );
}

#[test]
fn promotion_refusals_and_effect_order_are_distinct() {
    // CommitFailed only applies after a published view; forward effects never
    // emit RestoreView and recovery never forwards WriteArtifacts.
    assert_eq!(
        next(Promotion::ViewPublished, E::CommitFailed),
        Ok((Promotion::ViewPublished, vec![F::RestoreView]))
    );
    assert_eq!(
        next(Promotion::Prepared, E::CommitFailed),
        Err(PromotionRefusal::Unexpected)
    );
    assert_eq!(
        next(Promotion::Completed, E::Applied),
        Err(PromotionRefusal::Unexpected)
    );
    assert_eq!(
        next(Promotion::CatalogCommitted, E::Reconcile),
        Ok((Promotion::ViewSettled, vec![F::SettleView]))
    );
    assert_eq!(
        next(Promotion::ViewSettled, E::Reconcile),
        Ok((
            Promotion::Completed,
            vec![F::VerifyCommitted, F::CompleteJournal]
        ))
    );
}
