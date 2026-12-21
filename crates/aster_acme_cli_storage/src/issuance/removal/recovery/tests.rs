use crate::issuance::removal::recovery::{Changed, Effect, Event, State, next};
use aster_acme::storage::issuance::RemovalMarker;
use std::fmt::Write as _;

#[test]
fn every_confirmation_consumes_only_its_original_authority() {
    use Effect::{ContinueAll, CreateMarker, FinishDirectory, MoveHistory};
    use State::{Consumed, DirectoryOnly, Fresh, Resuming};
    let all = Some(RemovalMarker::All);
    let other = Some(RemovalMarker::Other);
    let events = [
        Event::Confirm(None),
        Event::Confirm(all),
        Event::Confirm(other),
        Event::History(None),
        Event::History(all),
        Event::History(other),
    ];
    let mut table = String::from(
        "Unlisted pairs return `Changed`.\n\n| State | Confirmation | Result |\n|---|---|---|\n",
    );
    for (state, expected) in [
        (
            Fresh,
            [
                Some(CreateMarker),
                None,
                None,
                Some(MoveHistory),
                None,
                None,
            ],
        ),
        (Resuming, [None, Some(ContinueAll), None, None, None, None]),
        (
            DirectoryOnly,
            [Some(FinishDirectory), None, None, None, None, None],
        ),
        (Consumed, [None; 6]),
    ] {
        for (event, effect) in events.into_iter().zip(expected) {
            let actual = next(state, event);
            assert_eq!(
                actual,
                effect.map(|e| (Consumed, e)).ok_or(Changed),
                "{state:?} x {event:?}"
            );
            if actual.is_ok() {
                writeln!(table, "| `{state:?}` | `{event:?}` | `{actual:?}` |").unwrap();
            }
        }
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/issuance/removal/recovery/transitions.md");
    if std::env::var_os("ASTER_ACME_UPDATE_ISSUANCE_TABLES").is_some() {
        std::fs::write(&path, &table).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), table);
}
