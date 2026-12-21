use crate::issuance::{
    FinalizeOrigin, FinalizeState,
    IssuanceEffect::{Nothing, Persist, Promote, Submit},
    IssuanceEvent as E,
    IssuanceMachine::{CreatingOrder, Finalizing, Settled},
    IssuanceRefusal::{CreationUncertain, FinalizeUncertain, Unexpected},
    IssuanceState as S, next,
};
use std::fmt::Write as _;

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the full state/event grid and its independent oracle together"
)]
fn every_issuance_pair_has_one_exact_result() {
    let order_url = "location";
    let failure = "saved failure";
    let planned = Settled(S::Planned);
    let intent = Settled(S::OrderIntentSaved);
    let refused = Settled(S::CreationFailed { failure });
    let auth = Settled(S::Authorizing { order_url });
    let ready = Settled(S::AwaitingOrderReady { order_url });
    let deferred = Settled(S::FinalizeDeferred { order_url });
    let sent = Settled(S::FinalizeSubmitted { order_url });
    let rejected = Settled(S::CsrRejected { order_url, failure });
    let waiting = Settled(S::AwaitingCertificate { order_url });
    let downloading = Settled(S::Downloading { order_url });
    let promoting = Settled(S::Promoting { order_url });
    let done = Settled(S::Completed { order_url });
    let first = Finalizing {
        order_url,
        previous: FinalizeOrigin::Authorizing,
    };
    let later = Finalizing {
        order_url,
        previous: FinalizeOrigin::AwaitingOrderReady,
    };
    let retry = Finalizing {
        order_url,
        previous: FinalizeOrigin::FinalizeDeferred,
    };
    let states = [
        &planned,
        &intent,
        &refused,
        &auth,
        &ready,
        &deferred,
        &sent,
        &rejected,
        &waiting,
        &downloading,
        &promoting,
        &done,
        &CreatingOrder,
        &first,
        &later,
        &retry,
    ];
    let events = [
        E::SubmitOrder,
        E::OrderLocated(order_url),
        E::CreationFailed(failure),
        E::AuthorizationStarted,
        E::SubmitFinalize,
        E::FinalizeAccepted,
        E::FinalizeRefused,
        E::CsrRejected(failure),
        E::Deferred,
        E::Unsent,
        E::IntentFailed,
        E::Unknown,
        E::DownloadStarted,
        E::ChainSelected,
        E::Committed,
    ];
    let mut table = vec![vec![Err(Unexpected); events.len()]; states.len()];
    let cell = |from, event| {
        let i = states.iter().position(|s| *s == from).unwrap();
        let j = events.iter().position(|e| *e == event).unwrap();
        (i, j)
    };
    let mut permit = |from, event, to, effect| {
        let (i, j) = cell(from, event);
        table[i][j] = Ok((to, effect));
    };
    permit(&planned, E::SubmitOrder, &CreatingOrder, Submit);
    permit(&CreatingOrder, E::Unsent, &planned, Nothing);
    permit(&CreatingOrder, E::IntentFailed, &planned, Persist);
    permit(&CreatingOrder, E::OrderLocated(order_url), &auth, Persist);
    permit(
        &CreatingOrder,
        E::CreationFailed(failure),
        &refused,
        Persist,
    );
    permit(&CreatingOrder, E::Unknown, &intent, Nothing);
    for s in [&auth, &deferred, &sent, &waiting] {
        permit(s, E::AuthorizationStarted, s, Nothing);
    }
    permit(&ready, E::AuthorizationStarted, &auth, Persist);
    for (before, flight) in [(&auth, &first), (&ready, &later), (&deferred, &retry)] {
        permit(before, E::SubmitFinalize, flight, Submit);
        permit(flight, E::Unsent, before, Nothing);
        permit(flight, E::IntentFailed, before, Persist);
        permit(flight, E::FinalizeAccepted, &waiting, Persist);
        permit(flight, E::CsrRejected(failure), &rejected, Persist);
        permit(flight, E::Deferred, &deferred, Persist);
        permit(flight, E::Unknown, &sent, Nothing);
    }
    permit(&first, E::FinalizeRefused, &ready, Persist);
    permit(&later, E::FinalizeRefused, &ready, Persist);
    permit(&retry, E::FinalizeRefused, &deferred, Persist);
    for s in [
        &auth,
        &ready,
        &deferred,
        &sent,
        &waiting,
        &downloading,
        &promoting,
    ] {
        permit(s, E::DownloadStarted, &downloading, Persist);
    }
    permit(&downloading, E::ChainSelected, &promoting, Promote);
    permit(&promoting, E::Committed, &done, Persist);
    permit(&done, E::Committed, &done, Nothing);
    for (state, event, refusal) in [
        (&intent, E::SubmitOrder, CreationUncertain),
        (&refused, E::SubmitOrder, CreationUncertain),
        (&sent, E::SubmitFinalize, FinalizeUncertain),
    ] {
        let (i, j) = cell(state, event);
        table[i][j] = Err(refusal);
    }
    assert_eq!(states.len() * events.len(), 240);
    let mut doc = String::new();
    for (state, row) in states.into_iter().zip(table) {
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
    for state in states {
        let durable = state.persisted();
        let expected = match state {
            CreatingOrder => &intent,
            Finalizing { .. } => &sent,
            Settled(_) => state,
        };
        assert_eq!(&Settled(durable.clone()), expected);
        assert_eq!(
            durable.order_url().is_some(),
            ![&planned, &intent, &refused].contains(&expected)
        );
        assert_eq!(
            durable.failure().is_some(),
            [&refused, &rejected].contains(&expected)
        );
        let evidence = if expected == &deferred {
            FinalizeState::Deferred
        } else if [&planned, &intent, &refused, &auth, &ready].contains(&expected) {
            FinalizeState::NotSubmitted
        } else {
            FinalizeState::Submitted
        };
        assert_eq!(durable.finalize(), evidence, "{state:?}");
        assert_eq!(
            serde_json::to_value(&durable).unwrap()["state"],
            durable.label()
        );
    }
    crate::tests::check_table("issuance", &doc);
}
