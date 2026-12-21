use crate::renewal::refresh::{Effect as F, Event as E, State::*, Unexpected, next};
use std::fmt::Write as _;
use time::OffsetDateTime;

#[test]
fn every_refresh_attempt_preserves_the_server_floor_and_retry_budget() {
    let at = Some(OffsetDateTime::UNIX_EPOCH);
    let events = [
        E::Unavailable,
        E::DiscoveryFailed(None),
        E::DiscoveryFailed(at),
        E::Begin,
        E::Expired,
        E::Transient,
        E::Failed(None),
        E::Failed(at),
        E::Advice("plan", None),
        E::Advice("plan", at),
    ];
    let mut table = String::new();
    for (state, transient) in [
        (Due, None),
        (First, Some((Second, F::RetryIn(1)))),
        (Second, Some((Last, F::RetryIn(2)))),
        (Last, Some((Finished, F::Retain(None)))),
        (Finished, None),
    ] {
        for event in events {
            let expected = if let Some(retry) = transient {
                match event {
                    E::Expired if state == First => Ok((Finished, F::RestoreUnsent)),
                    E::Expired => Ok((Finished, F::SkipExpired)),
                    E::Transient => Ok(retry),
                    E::Failed(hint) => Ok((Finished, F::Retain(hint))),
                    E::Advice(plan, hint) => Ok((Finished, F::Apply(plan, hint))),
                    _ => Err(Unexpected),
                }
            } else if state == Due {
                match event {
                    E::Begin => Ok((First, F::SaveIntent)),
                    E::Expired => Ok((Finished, F::SkipExpired)),
                    E::Unavailable => Ok((Finished, F::Unavailable)),
                    E::DiscoveryFailed(hint) => Ok((Finished, F::DiscoveryFailed(hint))),
                    _ => Err(Unexpected),
                }
            } else {
                Err(Unexpected)
            };
            let actual = next(state, event);
            assert_eq!(actual, expected, "{state:?} x {event:?}");
            if actual.is_ok() {
                writeln!(table, "| `{state:?}` | `{event:?}` | `{actual:?}` |").unwrap();
            }
        }
    }
    crate::tests::check_table("renewal/refresh", &table);
}
