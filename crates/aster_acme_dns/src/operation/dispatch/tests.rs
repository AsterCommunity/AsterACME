use crate::SideEffect::{None, Unknown};
use crate::operation::RequestKind::{Mutation, Read};
use crate::operation::dispatch::{Effect::*, Event::*, State::*, next};
use std::fmt::Write as _;

#[test]
fn every_dispatch_preserves_prior_evidence_and_consumes_at_most_one_permit() {
    let mut table = String::from("| State | Event | Result |\n|---|---|---|\n");
    let events = [
        Saved,
        Send(Read),
        Expired(Read),
        Send(Mutation),
        Expired(Mutation),
    ];
    for risk in [None, Unknown] {
        let locked = Unarmed(risk);
        let saved = Armed(risk);
        for (state, expected) in [
            (
                locked,
                [
                    (saved, Acknowledge),
                    (locked, Dispatch),
                    (locked, Interrupted),
                    (locked, Refuse),
                    (locked, Refuse),
                ],
            ),
            (
                saved,
                [
                    (saved, Acknowledge),
                    (saved, Dispatch),
                    (saved, Interrupted),
                    (Unarmed(Unknown), Dispatch),
                    (locked, Interrupted),
                ],
            ),
        ] {
            for (event, want) in events.into_iter().zip(expected) {
                let actual = next(state, event);
                assert_eq!(actual, want, "{state:?} x {event:?}");
                writeln!(table, "| `{state:?}` | `{event:?}` | `{actual:?}` |").unwrap();
            }
        }
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/operation/dispatch/transitions.md");
    if std::env::var_os("ASTER_ACME_UPDATE_ISSUANCE_TABLES").is_some() {
        std::fs::write(&path, &table).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), table);
}
