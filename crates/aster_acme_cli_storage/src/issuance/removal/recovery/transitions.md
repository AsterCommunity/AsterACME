Unlisted pairs return `Changed`.

| State | Confirmation | Result |
|---|---|---|
| `Fresh` | `Confirm(None)` | `Ok((Consumed, CreateMarker))` |
| `Fresh` | `History(None)` | `Ok((Consumed, MoveHistory))` |
| `Resuming` | `Confirm(Some(All))` | `Ok((Consumed, ContinueAll))` |
| `DirectoryOnly` | `Confirm(None)` | `Ok((Consumed, FinishDirectory))` |
