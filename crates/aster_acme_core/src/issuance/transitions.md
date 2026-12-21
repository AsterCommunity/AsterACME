Unlisted pairs return `Unexpected`. Payloads are illustrative.

| State | Event | Result |
|---|---|---|
| `Settled(Planned)` | `SubmitOrder` | `Ok((CreatingOrder, Submit))` |
| `Settled(OrderIntentSaved)` | `SubmitOrder` | `Err(CreationUncertain)` |
| `Settled(CreationFailed { failure: "saved failure" })` | `SubmitOrder` | `Err(CreationUncertain)` |
| `Settled(Authorizing { order_url: "location" })` | `AuthorizationStarted` | `Ok((Settled(Authorizing { order_url: "location" }), Nothing))` |
| `Settled(Authorizing { order_url: "location" })` | `SubmitFinalize` | `Ok((Finalizing { order_url: "location", previous: Authorizing }, Submit))` |
| `Settled(Authorizing { order_url: "location" })` | `DownloadStarted` | `Ok((Settled(Downloading { order_url: "location" }), Persist))` |
| `Settled(AwaitingOrderReady { order_url: "location" })` | `AuthorizationStarted` | `Ok((Settled(Authorizing { order_url: "location" }), Persist))` |
| `Settled(AwaitingOrderReady { order_url: "location" })` | `SubmitFinalize` | `Ok((Finalizing { order_url: "location", previous: AwaitingOrderReady }, Submit))` |
| `Settled(AwaitingOrderReady { order_url: "location" })` | `DownloadStarted` | `Ok((Settled(Downloading { order_url: "location" }), Persist))` |
| `Settled(FinalizeDeferred { order_url: "location" })` | `AuthorizationStarted` | `Ok((Settled(FinalizeDeferred { order_url: "location" }), Nothing))` |
| `Settled(FinalizeDeferred { order_url: "location" })` | `SubmitFinalize` | `Ok((Finalizing { order_url: "location", previous: FinalizeDeferred }, Submit))` |
| `Settled(FinalizeDeferred { order_url: "location" })` | `DownloadStarted` | `Ok((Settled(Downloading { order_url: "location" }), Persist))` |
| `Settled(FinalizeSubmitted { order_url: "location" })` | `AuthorizationStarted` | `Ok((Settled(FinalizeSubmitted { order_url: "location" }), Nothing))` |
| `Settled(FinalizeSubmitted { order_url: "location" })` | `SubmitFinalize` | `Err(FinalizeUncertain)` |
| `Settled(FinalizeSubmitted { order_url: "location" })` | `DownloadStarted` | `Ok((Settled(Downloading { order_url: "location" }), Persist))` |
| `Settled(AwaitingCertificate { order_url: "location" })` | `AuthorizationStarted` | `Ok((Settled(AwaitingCertificate { order_url: "location" }), Nothing))` |
| `Settled(AwaitingCertificate { order_url: "location" })` | `DownloadStarted` | `Ok((Settled(Downloading { order_url: "location" }), Persist))` |
| `Settled(Downloading { order_url: "location" })` | `DownloadStarted` | `Ok((Settled(Downloading { order_url: "location" }), Persist))` |
| `Settled(Downloading { order_url: "location" })` | `ChainSelected` | `Ok((Settled(Promoting { order_url: "location" }), Promote))` |
| `Settled(Promoting { order_url: "location" })` | `DownloadStarted` | `Ok((Settled(Downloading { order_url: "location" }), Persist))` |
| `Settled(Promoting { order_url: "location" })` | `Committed` | `Ok((Settled(Completed { order_url: "location" }), Persist))` |
| `Settled(Completed { order_url: "location" })` | `Committed` | `Ok((Settled(Completed { order_url: "location" }), Nothing))` |
| `CreatingOrder` | `OrderLocated("location")` | `Ok((Settled(Authorizing { order_url: "location" }), Persist))` |
| `CreatingOrder` | `CreationFailed("saved failure")` | `Ok((Settled(CreationFailed { failure: "saved failure" }), Persist))` |
| `CreatingOrder` | `Unsent` | `Ok((Settled(Planned), Nothing))` |
| `CreatingOrder` | `IntentFailed` | `Ok((Settled(Planned), Persist))` |
| `CreatingOrder` | `Unknown` | `Ok((Settled(OrderIntentSaved), Nothing))` |
| `Finalizing { order_url: "location", previous: Authorizing }` | `FinalizeAccepted` | `Ok((Settled(AwaitingCertificate { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: Authorizing }` | `FinalizeRefused` | `Ok((Settled(AwaitingOrderReady { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: Authorizing }` | `CsrRejected("saved failure")` | `Ok((Settled(CsrRejected { order_url: "location", failure: "saved failure" }), Persist))` |
| `Finalizing { order_url: "location", previous: Authorizing }` | `Deferred` | `Ok((Settled(FinalizeDeferred { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: Authorizing }` | `Unsent` | `Ok((Settled(Authorizing { order_url: "location" }), Nothing))` |
| `Finalizing { order_url: "location", previous: Authorizing }` | `IntentFailed` | `Ok((Settled(Authorizing { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: Authorizing }` | `Unknown` | `Ok((Settled(FinalizeSubmitted { order_url: "location" }), Nothing))` |
| `Finalizing { order_url: "location", previous: AwaitingOrderReady }` | `FinalizeAccepted` | `Ok((Settled(AwaitingCertificate { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: AwaitingOrderReady }` | `FinalizeRefused` | `Ok((Settled(AwaitingOrderReady { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: AwaitingOrderReady }` | `CsrRejected("saved failure")` | `Ok((Settled(CsrRejected { order_url: "location", failure: "saved failure" }), Persist))` |
| `Finalizing { order_url: "location", previous: AwaitingOrderReady }` | `Deferred` | `Ok((Settled(FinalizeDeferred { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: AwaitingOrderReady }` | `Unsent` | `Ok((Settled(AwaitingOrderReady { order_url: "location" }), Nothing))` |
| `Finalizing { order_url: "location", previous: AwaitingOrderReady }` | `IntentFailed` | `Ok((Settled(AwaitingOrderReady { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: AwaitingOrderReady }` | `Unknown` | `Ok((Settled(FinalizeSubmitted { order_url: "location" }), Nothing))` |
| `Finalizing { order_url: "location", previous: FinalizeDeferred }` | `FinalizeAccepted` | `Ok((Settled(AwaitingCertificate { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: FinalizeDeferred }` | `FinalizeRefused` | `Ok((Settled(FinalizeDeferred { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: FinalizeDeferred }` | `CsrRejected("saved failure")` | `Ok((Settled(CsrRejected { order_url: "location", failure: "saved failure" }), Persist))` |
| `Finalizing { order_url: "location", previous: FinalizeDeferred }` | `Deferred` | `Ok((Settled(FinalizeDeferred { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: FinalizeDeferred }` | `Unsent` | `Ok((Settled(FinalizeDeferred { order_url: "location" }), Nothing))` |
| `Finalizing { order_url: "location", previous: FinalizeDeferred }` | `IntentFailed` | `Ok((Settled(FinalizeDeferred { order_url: "location" }), Persist))` |
| `Finalizing { order_url: "location", previous: FinalizeDeferred }` | `Unknown` | `Ok((Settled(FinalizeSubmitted { order_url: "location" }), Nothing))` |
