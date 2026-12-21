use crate::issuance::{
    FinalizeOrigin,
    IssuanceEffect::{Nothing, Persist, Promote, Submit},
    IssuanceEvent as E,
    IssuanceMachine::{CreatingOrder, Finalizing, Settled},
    IssuanceRefusal::{CreationUncertain, FinalizeUncertain, Unexpected},
    IssuanceState as S, next,
};
use crate::workflow::SubmissionState;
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
    let states = [
        &planned,
        &intent,
        &refused,
        &auth,
        &ready,
        &sent,
        &rejected,
        &waiting,
        &downloading,
        &promoting,
        &done,
        &CreatingOrder,
        &first,
        &later,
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
    let mut permit = |from, event, to, effect| {
        let i = states.iter().position(|s| *s == from).unwrap();
        let j = events.iter().position(|e| *e == event).unwrap();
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
    for s in [&auth, &sent, &waiting] {
        permit(s, E::AuthorizationStarted, s, Nothing);
    }
    permit(&ready, E::AuthorizationStarted, &auth, Persist);
    for (before, flight) in [(&auth, &first), (&ready, &later)] {
        permit(before, E::SubmitFinalize, flight, Submit);
        permit(flight, E::Unsent, before, Nothing);
        permit(flight, E::IntentFailed, before, Persist);
        permit(flight, E::FinalizeAccepted, &waiting, Persist);
        permit(flight, E::FinalizeRefused, &ready, Persist);
        permit(flight, E::CsrRejected(failure), &rejected, Persist);
        permit(flight, E::Deferred, &ready, Persist);
        permit(flight, E::Unknown, &sent, Nothing);
    }
    for s in [&auth, &ready, &sent, &waiting, &downloading, &promoting] {
        permit(s, E::DownloadStarted, &downloading, Persist);
    }
    permit(&downloading, E::ChainSelected, &promoting, Promote);
    permit(&promoting, E::Committed, &done, Persist);
    permit(&done, E::Committed, &done, Nothing);
    table[1][0] = Err(CreationUncertain);
    table[2][0] = Err(CreationUncertain);
    table[5][4] = Err(FinalizeUncertain);
    assert_eq!(states.len() * events.len(), 210);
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
    for (i, state) in states.into_iter().enumerate() {
        let durable = state.persisted();
        let expected = match i {
            11 => &intent,
            12 | 13 => &sent,
            _ => state,
        };
        assert_eq!(&Settled(durable.clone()), expected);
        assert_eq!(durable.order_url().is_some(), !matches!(i, 0..=2 | 11));
        assert_eq!(durable.failure().is_some(), matches!(i, 2 | 6));
        assert_eq!(
            durable.finalize() == SubmissionState::Submitted,
            matches!(i, 5..=10 | 12 | 13)
        );
        assert_eq!(
            serde_json::to_value(&durable).unwrap()["state"],
            durable.label()
        );
    }
    crate::tests::check_table("issuance", &doc);
}
