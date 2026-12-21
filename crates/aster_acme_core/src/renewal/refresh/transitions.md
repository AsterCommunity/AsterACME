Unlisted pairs return `Unexpected`. Payloads are illustrative.

| State | Event | Result |
|---|---|---|
| `Due` | `Unavailable` | `Ok((Finished, Unavailable))` |
| `Due` | `DiscoveryFailed(None)` | `Ok((Finished, DiscoveryFailed(None)))` |
| `Due` | `DiscoveryFailed(Some(1970-01-01 0:00:00.0 +00:00:00))` | `Ok((Finished, DiscoveryFailed(Some(1970-01-01 0:00:00.0 +00:00:00))))` |
| `Due` | `Begin` | `Ok((First, SaveIntent))` |
| `Due` | `Expired` | `Ok((Finished, SkipExpired))` |
| `First` | `Expired` | `Ok((Finished, RestoreUnsent))` |
| `First` | `Transient` | `Ok((Second, RetryIn(1)))` |
| `First` | `Failed(None)` | `Ok((Finished, Retain(None)))` |
| `First` | `Failed(Some(1970-01-01 0:00:00.0 +00:00:00))` | `Ok((Finished, Retain(Some(1970-01-01 0:00:00.0 +00:00:00))))` |
| `First` | `Advice("plan", None)` | `Ok((Finished, Apply("plan", None)))` |
| `First` | `Advice("plan", Some(1970-01-01 0:00:00.0 +00:00:00))` | `Ok((Finished, Apply("plan", Some(1970-01-01 0:00:00.0 +00:00:00))))` |
| `Second` | `Expired` | `Ok((Finished, SkipExpired))` |
| `Second` | `Transient` | `Ok((Last, RetryIn(2)))` |
| `Second` | `Failed(None)` | `Ok((Finished, Retain(None)))` |
| `Second` | `Failed(Some(1970-01-01 0:00:00.0 +00:00:00))` | `Ok((Finished, Retain(Some(1970-01-01 0:00:00.0 +00:00:00))))` |
| `Second` | `Advice("plan", None)` | `Ok((Finished, Apply("plan", None)))` |
| `Second` | `Advice("plan", Some(1970-01-01 0:00:00.0 +00:00:00))` | `Ok((Finished, Apply("plan", Some(1970-01-01 0:00:00.0 +00:00:00))))` |
| `Last` | `Expired` | `Ok((Finished, SkipExpired))` |
| `Last` | `Transient` | `Ok((Finished, Retain(None)))` |
| `Last` | `Failed(None)` | `Ok((Finished, Retain(None)))` |
| `Last` | `Failed(Some(1970-01-01 0:00:00.0 +00:00:00))` | `Ok((Finished, Retain(Some(1970-01-01 0:00:00.0 +00:00:00))))` |
| `Last` | `Advice("plan", None)` | `Ok((Finished, Apply("plan", None)))` |
| `Last` | `Advice("plan", Some(1970-01-01 0:00:00.0 +00:00:00))` | `Ok((Finished, Apply("plan", Some(1970-01-01 0:00:00.0 +00:00:00))))` |
