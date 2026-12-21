Unlisted pairs return `Unexpected`. Effects run in order.

| State | Event | Next | Effects |
|---|---|---|---|
| `Prepared` | `Promote` | `Prepared` | `[WriteArtifacts]` |
| `Prepared` | `Applied` | `ArtifactsWritten` | `[StageJournal]` |
| `ArtifactsWritten` | `Applied` | `Staged` | `[PublishView]` |
| `Staged` | `Applied` | `ViewPublished` | `[CommitCatalog]` |
| `ViewPublished` | `Applied` | `CatalogCommitted` | `[SettleView]` |
| `ViewPublished` | `CommitFailed` | `ViewPublished` | `[RestoreView]` |
| `ViewPublished` | `Reconcile` | `ViewPublished` | `[RestoreView]` |
| `CatalogCommitted` | `Promote` | `ViewSettled` | `[SettleView]` |
| `CatalogCommitted` | `Applied` | `ViewSettled` | `[CompleteJournal]` |
| `CatalogCommitted` | `Reconcile` | `ViewSettled` | `[SettleView]` |
| `ViewSettled` | `Promote` | `Completed` | `[VerifyCommitted, CompleteJournal]` |
| `ViewSettled` | `Applied` | `Completed` | `[]` |
| `ViewSettled` | `Reconcile` | `Completed` | `[VerifyCommitted, CompleteJournal]` |
| `Completed` | `Promote` | `Completed` | `[]` |
| `Completed` | `Reconcile` | `Completed` | `[]` |
