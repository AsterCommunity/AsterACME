Unlisted pairs return `Unexpected`. Payloads are illustrative.

| State | Event | Result |
|---|---|---|
| `settled-none` | `requested-same` | `InFlight / Submit` |
| `settled-none` | `requested-different` | `InFlight / Submit` |
| `settled-pending` | `requested-same` | `InFlight / Submit` |
| `settled-pending` | `requested-different` | `Err(ReasonConflict)` |
| `settled-confirmed` | `requested-same` | `Confirmed / Nothing` |
| `settled-confirmed` | `requested-different` | `Confirmed / Nothing` |
| `fresh-flight` | `unsent` | `NotRequested / Nothing` |
| `fresh-flight` | `intent-failed` | `NotRequested / Persist` |
| `fresh-flight` | `rejected` | `NotRequested / Persist` |
| `fresh-flight` | `confirmed` | `Confirmed / Persist` |
| `fresh-flight` | `already-revoked` | `Confirmed / Persist` |
| `fresh-flight` | `unknown` | `Pending / Nothing` |
| `retry-flight` | `unsent` | `Pending / Nothing` |
| `retry-flight` | `intent-failed` | `Pending / Persist` |
| `retry-flight` | `rejected` | `Pending / Nothing` |
| `retry-flight` | `confirmed` | `Confirmed / Persist` |
| `retry-flight` | `already-revoked` | `Confirmed / Persist` |
| `retry-flight` | `unknown` | `Pending / Nothing` |
