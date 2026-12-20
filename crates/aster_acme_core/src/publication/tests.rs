use crate::publication::{
    PublicationEffect::{Nothing, Persist},
    PublicationEvent as E,
    PublicationLifetime::{Persistent, Temporary},
    PublicationRefusal::{PlanChanged, ReceiptChanged, ReceiptWithoutPlan, Unexpected},
    PublicationState as S, next,
};
use std::fmt::Write as _;

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the full state/event grid and its independent oracle together"
)]
fn every_publication_pair_checks_identity_and_preserves_evidence() {
    let id = "pub";
    let plan = "owner";
    let receipt = "id";
    let empty = S::NotPrepared;
    let retained = S::Persistent { id };
    let planned = S::Planned { id };
    let routed = S::Routed { id, plan };
    let published = S::Published { id, plan, receipt };
    let cleaned = S::Cleaned {
        id,
        receipt: Some(receipt),
    };
    let removed = S::Cleaned { id, receipt: None };
    let events = [
        E::Prepared {
            id,
            lifetime: Temporary,
        },
        E::Prepared {
            id,
            lifetime: Persistent,
        },
        E::Prepared {
            id: "different",
            lifetime: Temporary,
        },
        E::Routed(plan),
        E::Routed("new"),
        E::Receipt(receipt),
        E::Receipt("new"),
        E::Cleaned,
    ];
    let no = Err(Unexpected);
    let save = |state| Ok((state, Persist));
    let keep = |state| Ok((state, Nothing));
    let other_plan = S::Routed { id, plan: "new" };
    let other_receipt = S::Published {
        id,
        plan,
        receipt: "new",
    };
    let different = S::Planned { id: "different" };
    let rows = [
        (
            &empty,
            [
                save(&planned),
                save(&retained),
                save(&different),
                no,
                no,
                no,
                no,
                no,
            ],
        ),
        (&retained, [no, keep(&retained), no, no, no, no, no, no]),
        (
            &planned,
            [
                keep(&planned),
                no,
                no,
                save(&routed),
                save(&other_plan),
                Err(ReceiptWithoutPlan),
                Err(ReceiptWithoutPlan),
                save(&removed),
            ],
        ),
        (
            &routed,
            [
                keep(&routed),
                no,
                no,
                keep(&routed),
                Err(PlanChanged),
                save(&published),
                save(&other_receipt),
                save(&removed),
            ],
        ),
        (
            &published,
            [
                keep(&published),
                no,
                no,
                keep(&published),
                Err(PlanChanged),
                keep(&published),
                Err(ReceiptChanged),
                save(&cleaned),
            ],
        ),
        (&cleaned, [no; 8]),
        (&removed, [no; 8]),
    ];
    let mut doc = String::new();
    for (i, (state, row)) in rows.into_iter().enumerate() {
        assert_eq!(state.cleanup_pending(), matches!(i, 2..=4));
        assert_eq!(state.id(), (i != 0).then_some(&id));
        assert_eq!(state.plan(), matches!(i, 3 | 4).then_some(&plan));
        assert_eq!(state.receipt(), matches!(i, 4 | 5).then_some(&receipt));
        for (event, expected) in events.iter().zip(row) {
            let actual = next(state.clone(), event.clone());
            assert_eq!(
                actual
                    .as_ref()
                    .map(|(state, effect)| (state, *effect))
                    .map_err(|e| *e),
                expected,
                "{state:?} x {event:?}"
            );
            if !matches!(actual, Err(Unexpected)) {
                writeln!(doc, "| `{state:?}` | `{event:?}` | `{actual:?}` |").unwrap();
            }
        }
    }
    crate::tests::check_table("publication", &doc);
}
