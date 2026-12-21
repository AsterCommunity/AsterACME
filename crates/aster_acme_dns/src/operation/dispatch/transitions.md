| State | Event | Result |
|---|---|---|
| `Unarmed(None)` | `Saved` | `(Armed(None), Acknowledge)` |
| `Unarmed(None)` | `Send(Read)` | `(Unarmed(None), Dispatch)` |
| `Unarmed(None)` | `Expired(Read)` | `(Unarmed(None), Interrupted)` |
| `Unarmed(None)` | `Send(Mutation)` | `(Unarmed(None), Refuse)` |
| `Unarmed(None)` | `Expired(Mutation)` | `(Unarmed(None), Refuse)` |
| `Armed(None)` | `Saved` | `(Armed(None), Acknowledge)` |
| `Armed(None)` | `Send(Read)` | `(Armed(None), Dispatch)` |
| `Armed(None)` | `Expired(Read)` | `(Armed(None), Interrupted)` |
| `Armed(None)` | `Send(Mutation)` | `(Unarmed(Unknown), Dispatch)` |
| `Armed(None)` | `Expired(Mutation)` | `(Unarmed(None), Interrupted)` |
| `Unarmed(Unknown)` | `Saved` | `(Armed(Unknown), Acknowledge)` |
| `Unarmed(Unknown)` | `Send(Read)` | `(Unarmed(Unknown), Dispatch)` |
| `Unarmed(Unknown)` | `Expired(Read)` | `(Unarmed(Unknown), Interrupted)` |
| `Unarmed(Unknown)` | `Send(Mutation)` | `(Unarmed(Unknown), Refuse)` |
| `Unarmed(Unknown)` | `Expired(Mutation)` | `(Unarmed(Unknown), Refuse)` |
| `Armed(Unknown)` | `Saved` | `(Armed(Unknown), Acknowledge)` |
| `Armed(Unknown)` | `Send(Read)` | `(Armed(Unknown), Dispatch)` |
| `Armed(Unknown)` | `Expired(Read)` | `(Armed(Unknown), Interrupted)` |
| `Armed(Unknown)` | `Send(Mutation)` | `(Unarmed(Unknown), Dispatch)` |
| `Armed(Unknown)` | `Expired(Mutation)` | `(Unarmed(Unknown), Interrupted)` |
