| Event | Unregistered | Active | Deactivating | Deactivated | prepared | pending | confirmed | Sending deactivation | Sending rollover |
|---|---|---|---|---|---|---|---|---|---|
| `Registered { url: "new" }` | `Active / Persist` | `Active / Persist` | `Deactivating / Persist` | `Deactivated / Persist` | `KeyRotationUncertain` | `KeyRotationUncertain` | `KeyRotationUncertain` | `Unexpected` | `Unexpected` |
| `Observed { status: Valid }` | `Unexpected` | `Active / Persist` | `Active / Persist` | `Active / Persist` | `prepared / Persist` | `pending / Persist` | `confirmed / Persist` | `Unexpected` | `Unexpected` |
| `Observed { status: Deactivated }` | `Unexpected` | `Deactivated / Persist` | `Deactivated / Persist` | `Deactivated / Persist` | `prepared / Persist` | `pending / Persist` | `confirmed / Persist` | `Unexpected` | `Unexpected` |
| `Observed { status: Revoked }` | `Unexpected` | `Active / Persist` | `Deactivating / Persist` | `Deactivated / Persist` | `prepared / Persist` | `pending / Persist` | `confirmed / Persist` | `Unexpected` | `Unexpected` |
| `Observed { status: Unknown("future") }` | `Unexpected` | `Active / Persist` | `Deactivating / Persist` | `Deactivated / Persist` | `prepared / Persist` | `pending / Persist` | `confirmed / Persist` | `Unexpected` | `Unexpected` |
| `DeactivationRequested { standing: Usable }` | `NotRegistered` | `Sending deactivation / Submit` | `ReconciliationRequired` | `Deactivated / Nothing` | `KeyRotationUncertain` | `KeyRotationUncertain` | `KeyRotationUncertain` | `Unexpected` | `Unexpected` |
| `DeactivationRequested { standing: Inactive }` | `NotRegistered` | `NotActive` | `ReconciliationRequired` | `Deactivated / Nothing` | `KeyRotationUncertain` | `KeyRotationUncertain` | `KeyRotationUncertain` | `Unexpected` | `Unexpected` |
| `KeyChangeStaged { new_thumbprint: "staged", standing: Usable }` | `NotRegistered` | `prepared / Persist` | `ReconciliationRequired` | `NotActive` | `prepared / Nothing` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` |
| `KeyChangeStaged { new_thumbprint: "staged", standing: Inactive }` | `NotRegistered` | `NotActive` | `ReconciliationRequired` | `NotActive` | `prepared / Nothing` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` |
| `KeyChangeRequested` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Sending rollover / Submit` | `pending / Reconcile` | `confirmed / Commit` | `Unexpected` | `Unexpected` |
| `Unsent` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Active / Nothing` | `prepared / Nothing` |
| `IntentFailed` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Active / Persist` | `prepared / Persist` |
| `Rejected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Active / Persist` | `Active / Persist` |
| `Unknown` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Deactivating / Nothing` | `pending / Nothing` |
| `Confirmed` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `confirmed / Commit` | `Unexpected` | `Deactivated / Persist` | `confirmed / Commit` |
| `Committed` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Unexpected` | `Active / Nothing` | `Unexpected` | `Unexpected` |
