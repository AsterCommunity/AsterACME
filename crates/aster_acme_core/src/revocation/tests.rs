use crate::revocation::*;
use std::fmt::Write as _;
use time::OffsetDateTime;

// Days after 2026-01-01T00:00:00Z.
fn day(offset: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_767_225_600 + offset * 86_400).unwrap()
}

type Machine = RevocationMachine<&'static str>;
type Event = RevocationEvent<&'static str>;
type Outcome = Result<(Machine, RevocationEffect), RevocationRefusal>;

fn pending(binding: &'static str, requested_at: OffsetDateTime) -> Revocation<&'static str> {
    Revocation::Pending {
        binding,
        requested_at,
    }
}

fn states() -> [(&'static str, Machine); 5] {
    [
        ("settled-none", Machine::Settled(Revocation::NotRequested)),
        ("settled-pending", Machine::Settled(pending("old", day(0)))),
        (
            "settled-confirmed",
            Machine::Settled(Revocation::Confirmed {
                binding: "old",
                requested_at: day(0),
                confirmed_at: day(1),
            }),
        ),
        (
            "fresh-flight",
            Machine::InFlight {
                previous: Revocation::NotRequested,
                binding: "new",
                requested_at: day(1),
            },
        ),
        (
            "retry-flight",
            Machine::InFlight {
                previous: pending("old", day(0)),
                binding: "new",
                requested_at: day(0),
            },
        ),
    ]
}

fn events() -> [(&'static str, Event); 8] {
    [
        (
            "requested-same",
            Event::Requested {
                binding: "new",
                reason: ReasonMatch::Same,
                at: day(1),
            },
        ),
        (
            "requested-different",
            Event::Requested {
                binding: "new",
                reason: ReasonMatch::Different,
                at: day(1),
            },
        ),
        ("unsent", Event::Unsent),
        ("intent-failed", Event::IntentFailed),
        ("rejected", Event::Rejected),
        ("confirmed", Event::Confirmed { at: day(2) }),
        ("already-revoked", Event::AlreadyRevoked { at: day(2) }),
        ("unknown", Event::Unknown),
    ]
}

fn expected(state: &str, event: &str) -> Outcome {
    use RevocationEffect::{Nothing, Persist, Submit};
    let settled = Machine::Settled;
    let confirmed = |requested_at| {
        settled(Revocation::Confirmed {
            binding: "new",
            requested_at,
            confirmed_at: day(2),
        })
    };
    match (state, event) {
        ("settled-none", "requested-same" | "requested-different") => Ok((
            Machine::InFlight {
                previous: Revocation::NotRequested,
                binding: "new",
                requested_at: day(1),
            },
            Submit,
        )),
        ("settled-pending", "requested-same") => Ok((
            Machine::InFlight {
                previous: pending("old", day(0)),
                binding: "new",
                requested_at: day(0),
            },
            Submit,
        )),
        ("settled-pending", "requested-different") => Err(RevocationRefusal::ReasonConflict),
        ("settled-confirmed", "requested-same" | "requested-different") => Ok((
            settled(Revocation::Confirmed {
                binding: "old",
                requested_at: day(0),
                confirmed_at: day(1),
            }),
            Nothing,
        )),
        ("fresh-flight", "unsent") => Ok((settled(Revocation::NotRequested), Nothing)),
        ("fresh-flight", "intent-failed" | "rejected") => {
            Ok((settled(Revocation::NotRequested), Persist))
        }
        ("retry-flight", "unsent") => Ok((settled(pending("old", day(0))), Nothing)),
        ("retry-flight", "intent-failed") => Ok((settled(pending("old", day(0))), Persist)),
        ("fresh-flight", "unknown") => Ok((settled(pending("new", day(1))), Nothing)),
        ("retry-flight", "rejected" | "unknown") => Ok((settled(pending("new", day(0))), Nothing)),
        ("fresh-flight", "confirmed" | "already-revoked") => Ok((confirmed(day(1)), Persist)),
        ("retry-flight", "confirmed" | "already-revoked") => Ok((confirmed(day(0)), Persist)),
        _ => Err(RevocationRefusal::Unexpected),
    }
}

#[test]
fn every_state_event_pair_matches_the_transition_table() {
    let mut checked = 0;
    let mut rows = String::new();
    for (state_name, state) in states() {
        for (event_name, event) in events() {
            let actual = next(state.clone(), event);
            assert_eq!(
                actual,
                expected(state_name, event_name),
                "{state_name} x {event_name}"
            );
            checked += 1;
            let result = match actual {
                Ok((Machine::Settled(record), effect)) => {
                    format!("{:?} / {effect:?}", record.state())
                }
                Ok((Machine::InFlight { .. }, effect)) => format!("InFlight / {effect:?}"),
                Err(RevocationRefusal::Unexpected) => continue,
                Err(refusal) => format!("Err({refusal:?})"),
            };
            writeln!(rows, "| `{state_name}` | `{event_name}` | `{result}` |").unwrap();
        }
    }
    assert_eq!(checked, 40);
    crate::tests::check_table("revocation", &rows);
}

#[test]
fn in_flight_requests_persist_as_pending_with_the_inherited_request_time() {
    let (state, _) = next(
        Machine::Settled(pending("old", day(0))),
        Event::Requested {
            binding: "new",
            reason: ReasonMatch::Same,
            at: day(2),
        },
    )
    .unwrap();
    assert_eq!(state.persisted(), pending("new", day(0)));
    assert_eq!(state.persisted().state(), RevocationState::Pending);
}

#[test]
fn admission_decisions_preserve_uncertain_request_identity() {
    use RevocationAction::{AlreadyConfirmed, ReasonConflict, Submit};
    for (state, reason, action) in [
        (
            RevocationState::NotRequested,
            ReasonMatch::Different,
            Submit,
        ),
        (RevocationState::Pending, ReasonMatch::Same, Submit),
        (
            RevocationState::Pending,
            ReasonMatch::Different,
            ReasonConflict,
        ),
        (
            RevocationState::Confirmed,
            ReasonMatch::Different,
            AlreadyConfirmed,
        ),
    ] {
        assert_eq!(revocation_action(state, reason), action);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Binding {
    reason: Option<u8>,
    certificate_sha256: String,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Holder {
    revocation: Revocation<Binding>,
}

#[test]
fn records_serialize_as_a_state_tagged_table_with_flattened_binding() {
    let holder = Holder {
        revocation: Revocation::Confirmed {
            binding: Binding {
                reason: Some(1),
                certificate_sha256: "sha".into(),
            },
            requested_at: day(0),
            confirmed_at: day(1),
        },
    };
    let text = toml::to_string(&holder).unwrap();
    let value: toml::Table = text.parse().unwrap();
    let table = value["revocation"].as_table().unwrap();
    assert_eq!(table["state"].as_str(), Some("confirmed"));
    assert_eq!(table["certificate_sha256"].as_str(), Some("sha"));
    assert_eq!(table["reason"].as_integer(), Some(1));
    assert_eq!(table["confirmed_at"].as_str(), Some("2026-01-02T00:00:00Z"));
    assert_eq!(toml::from_str::<Holder>(&text).unwrap(), holder);
    let none: Holder = toml::from_str("[revocation]\nstate = \"not_requested\"\n").unwrap();
    assert_eq!(none.revocation, Revocation::NotRequested);
    assert!(toml::from_str::<Holder>("[revocation]\nstate = \"pending\"\n").is_err());
}
