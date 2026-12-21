Unlisted pairs return `Unexpected`. Payloads are illustrative.

| State | Event | Result |
|---|---|---|
| `Settled(NotSubmitted)` | `Requested` | `Sending / Submit` |
| `Sending` | `Unsent` | `Settled(NotSubmitted) / Nothing` |
| `Sending` | `IntentFailed` | `Settled(NotSubmitted) / Persist` |
| `Sending` | `Rejected` | `Settled(NotSubmitted) / Persist` |
| `Sending` | `Deferred` | `Settled(Submitted) / Persist` |
| `Sending` | `Unknown` | `Settled(Submitted) / Nothing` |
| `Sending` | `Accepted` | `Settled(Submitted) / Persist` |
