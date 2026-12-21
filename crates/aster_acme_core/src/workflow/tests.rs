use crate::workflow::{
    AckEffect::{Nothing, Persist, Submit},
    AckEvent as E,
    AckRefusal::Unexpected,
    Acknowledgement::{Sending, Settled},
    SubmissionState::{NotSubmitted, Submitted},
    next,
};
use std::fmt::Write as _;

#[test]
fn every_acknowledgement_pair_has_one_exact_result() {
    let idle = Settled(NotSubmitted);
    let sent = Settled(Submitted);
    let events = [
        E::Requested,
        E::Unsent,
        E::IntentFailed,
        E::Rejected,
        E::Deferred,
        E::Unknown,
        E::Accepted,
    ];
    let mut initial = [Err(Unexpected); 7];
    initial[0] = Ok((Sending, Submit));
    let results = [
        Err(Unexpected),
        Ok((idle, Nothing)),
        Ok((idle, Persist)),
        Ok((idle, Persist)),
        Ok((sent, Persist)),
        Ok((sent, Nothing)),
        Ok((sent, Persist)),
    ];
    let mut doc = String::new();
    for (state, expected, checkpoint) in [
        (idle, initial, NotSubmitted),
        (sent, [Err(Unexpected); 7], Submitted),
        (Sending, results, Submitted),
    ] {
        assert_eq!(state.persisted(), checkpoint);
        for (event, result) in events.into_iter().zip(expected) {
            let actual = next(state, event);
            assert_eq!(actual, result, "{state:?} x {event:?}");
            if let Ok((to, effect)) = actual {
                writeln!(doc, "| `{state:?}` | `{event:?}` | `{to:?} / {effect:?}` |").unwrap();
            }
        }
    }
    crate::tests::check_table("workflow", &doc);
}
