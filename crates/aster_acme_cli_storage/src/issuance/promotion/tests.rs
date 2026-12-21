//! Promotion machine table, recovery plan rows and crash-window coverage.
use crate::issuance::promotion::machine::{
    Promotion, PromotionEffect as F, PromotionEvent as E, PromotionRefusal, next,
};
use crate::issuance::promotion::observe::{
    RecoveryPlan, SlotObservation, ViewObservation, plan, refusal_error,
};
use crate::issuance::publication::ViewAction as A;
use aster_acme::issuance::IssueError;
use std::{fmt::Write as _, fs, path::Path};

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
    let mut table = String::from(
        "Unlisted pairs return `Unexpected`. Effects run in order.\n\n| State | Event | Next | Effects |\n|---|---|---|---|\n",
    );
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
            if let Ok((to, effects)) = result {
                writeln!(
                    table,
                    "| `{state:?}` | `{event:?}` | `{to:?}` | `{effects:?}` |"
                )
                .unwrap();
            }
        }
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/issuance/promotion/transitions.md");
    if std::env::var_os("ASTER_ACME_UPDATE_ISSUANCE_TABLES").is_some() {
        fs::write(&path, &table).unwrap();
    }
    assert_eq!(fs::read_to_string(path).unwrap(), table);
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
    catalog: Option<(&str, aster_acme::issuance::IssueLifecycle)>,
    view: ViewObservation,
) -> SlotObservation {
    SlotObservation {
        catalog: catalog.map(|(generation, lifecycle)| {
            crate::issuance::promotion::CatalogObservation {
                generation: generation.into(),
                lifecycle,
            }
        }),
        view,
    }
}

/// The recovery plan as one comparable row: selected generation, state, action.
fn row(plan: Result<RecoveryPlan, PromotionRefusal>) -> (Option<String>, Promotion, A) {
    let plan = plan.unwrap();
    (
        plan.catalog.map(|catalog| catalog.generation),
        plan.state,
        plan.action,
    )
}

#[test]
#[expect(clippy::too_many_lines, reason = "one flat test covers every plan row")]
fn plan_covers_every_reconcile_table_row() {
    use crate::issuance::tests::{order_url, promoting};
    use ViewObservation::{Copy, Link};
    use aster_acme::issuance::IssueLifecycle;
    let completed = || IssueLifecycle::Completed {
        order_url: order_url(),
    };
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
        row(plan(&observation(None, link(None)))),
        (None, Promotion::Completed, A::Settled)
    );
    assert_eq!(
        row(plan(&observation(None, link(Some("x"))))),
        (None, Promotion::ViewPublished, A::Withdraw)
    );
    assert_eq!(
        row(plan(&observation(None, copy(None, None)))),
        (None, Promotion::Completed, A::Settled)
    );
    assert_eq!(
        row(plan(&observation(None, copy(Some("x"), None)))),
        (None, Promotion::ViewPublished, A::Withdraw)
    );
    assert_eq!(
        plan(&observation(None, copy(None, Some("p")))).unwrap_err(),
        PromotionRefusal::PreviousViewMismatch
    );
    assert_eq!(
        plan(&observation(None, copy(Some("x"), Some("p")))).unwrap_err(),
        PromotionRefusal::ViewSwapMismatch
    );
    // c selected
    assert_eq!(
        row(plan(&observation(
            Some(("c", promoting())),
            link(Some("c"))
        ))),
        (Some("c".into()), Promotion::ViewSettled, A::Settled)
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", completed())),
            link(Some("c"))
        ))),
        (Some("c".into()), Promotion::Completed, A::Settled)
    );
    assert_eq!(
        plan(&observation(
            Some((
                "c",
                IssueLifecycle::FinalizeSubmitted {
                    order_url: order_url()
                }
            )),
            link(Some("c"))
        ))
        .unwrap_err(),
        PromotionRefusal::IncompleteSelection
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", completed())),
            link(Some("x"))
        ))),
        (Some("c".into()), Promotion::ViewPublished, A::Republish)
    );
    assert_eq!(
        row(plan(&observation(Some(("c", completed())), link(None)))),
        (Some("c".into()), Promotion::ViewPublished, A::Republish)
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", promoting())),
            copy(Some("c"), Some("old"))
        ))),
        (
            Some("c".into()),
            Promotion::CatalogCommitted,
            A::SettlePrevious
        )
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", promoting())),
            copy(None, Some("c"))
        ))),
        (
            Some("c".into()),
            Promotion::ViewPublished,
            A::RestorePrevious
        )
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", promoting())),
            copy(None, None)
        ))),
        (Some("c".into()), Promotion::ViewPublished, A::Republish)
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", promoting())),
            copy(Some("x"), Some("c"))
        ))),
        (
            Some("c".into()),
            Promotion::ViewPublished,
            A::RestorePrevious
        )
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", promoting())),
            copy(Some("c"), None)
        ))),
        (Some("c".into()), Promotion::ViewSettled, A::Settled)
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", completed())),
            copy(Some("c"), None)
        ))),
        (Some("c".into()), Promotion::Completed, A::Settled)
    );
    assert_eq!(
        plan(&observation(
            Some(("c", promoting())),
            copy(None, Some("p"))
        ))
        .unwrap_err(),
        PromotionRefusal::PreviousViewMismatch
    );
    assert_eq!(
        plan(&observation(
            Some(("c", promoting())),
            copy(Some("x"), Some("p"))
        ))
        .unwrap_err(),
        PromotionRefusal::ViewSwapMismatch
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", promoting())),
            copy(Some("x"), None)
        ))),
        (Some("c".into()), Promotion::ViewPublished, A::Republish)
    );
    assert_eq!(
        row(plan(&observation(
            Some(("c", completed())),
            Copy {
                active: None,
                previous: Some("x".into()),
                staged: Some("c".into())
            }
        ))),
        (Some("c".into()), Promotion::ViewPublished, A::InstallStaged)
    );
    for view in [
        link(None),
        copy(None, Some("c")),
        copy(Some("c"), Some("x")),
    ] {
        assert_eq!(
            plan(&observation(
                Some((
                    "c",
                    IssueLifecycle::FinalizeSubmitted {
                        order_url: order_url()
                    }
                )),
                view
            ))
            .unwrap_err(),
            PromotionRefusal::IncompleteSelection
        );
    }
}

/// Every plan row's view action is the one its reconcile effects execute.
#[test]
fn every_plan_action_agrees_with_its_reconcile_effects() {
    use crate::issuance::tests::{order_url, promoting};
    use aster_acme::issuance::IssueLifecycle;
    let completed = || IssueLifecycle::Completed {
        order_url: order_url(),
    };
    let link = |target: Option<&str>| ViewObservation::Link {
        target: target.map(str::to_owned),
    };
    let copy = |active: Option<&str>, previous: Option<&str>| ViewObservation::Copy {
        active: active.map(str::to_owned),
        previous: previous.map(str::to_owned),
        staged: None,
    };
    for (catalog, view) in [
        (None, link(None)),
        (None, link(Some("x"))),
        (None, copy(None, None)),
        (None, copy(Some("x"), None)),
        (Some(("c", promoting())), link(Some("c"))),
        (Some(("c", completed())), link(Some("c"))),
        (Some(("c", completed())), link(Some("x"))),
        (Some(("c", completed())), link(None)),
        (Some(("c", promoting())), copy(Some("c"), Some("old"))),
        (Some(("c", promoting())), copy(None, Some("c"))),
        (Some(("c", promoting())), copy(None, None)),
        (Some(("c", promoting())), copy(Some("x"), Some("c"))),
        (Some(("c", promoting())), copy(Some("c"), None)),
        (Some(("c", completed())), copy(Some("c"), None)),
        (Some(("c", promoting())), copy(Some("x"), None)),
    ] {
        let plan = plan(&observation(catalog, view)).unwrap();
        let (_, effects) = next(plan.state, E::Reconcile).unwrap();
        let agrees = match plan.action {
            A::Settled => effects.is_empty() || effects == [F::VerifyCommitted, F::CompleteJournal],
            A::SettlePrevious => effects == [F::SettleView],
            A::RestorePrevious | A::InstallStaged | A::Republish | A::Withdraw => {
                effects == [F::RestoreView]
            }
        };
        assert!(agrees, "{plan:?}: {effects:?}");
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

/// Conflicting copy topologies refuse at plan time with the corrupt error the
/// conflicting view names, relative to the data directory.
#[test]
fn conflicting_copy_views_refuse_at_plan_time_with_the_view_error() {
    use ViewObservation::Copy;
    use aster_acme::storage::issuance::{CertStoreError, StoreFile};
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    for (view, detail) in [
        (
            Copy {
                active: None,
                previous: Some("x".into()),
                staged: None,
            },
            "the previous view does not match the selection",
        ),
        (
            Copy {
                active: Some("x".into()),
                previous: Some("p".into()),
                staged: None,
            },
            "the view swap does not match the selection",
        ),
    ] {
        let error = refusal_error(&slot, plan(&observation(None, view)).unwrap_err());
        assert!(
            matches!(
                &error,
                IssueError::Store(CertStoreError::Corrupt {
                    file: StoreFile::View,
                    path,
                    detail: failed
                }) if *path == Path::new("certs/example.com/.in_use.previous")
                    && *failed == detail
            ),
            "{detail}: {error:?}"
        );
    }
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
