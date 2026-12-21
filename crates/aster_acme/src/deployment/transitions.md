Representative payloads only. `Unexpected` results are omitted. `Queued` and `PublishStarted` target a new generation. The `Published(ReloadFailed)` input has two prior attempts.

| State | Event | Result |
|---|---|---|
| `Idle(Configured)` | `Queued { generation: "next" }` | `Idle(Configured, pending=next) / Persist` |
| `Idle(Configured)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(Configured)` | `PublishStarted { generation: "next" }` | `Publishing(from Configured) / Persist` |
| `Idle(Configured, pending=pending)` | `Queued { generation: "next" }` | `Idle(Configured, pending=next) / Persist` |
| `Idle(Configured, pending=pending)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(Configured, pending=pending)` | `PublishStarted { generation: "next" }` | `Publishing(from Configured) / Persist` |
| `Idle(Publishing)` | `Queued { generation: "next" }` | `Idle(Publishing, pending=next) / Persist` |
| `Idle(Publishing)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(Publishing)` | `PublishStarted { generation: "next" }` | `Publishing(from Publishing) / Persist` |
| `Idle(Publishing, pending=pending)` | `Queued { generation: "next" }` | `Idle(Publishing, pending=next) / Persist` |
| `Idle(Publishing, pending=pending)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(Publishing, pending=pending)` | `PublishStarted { generation: "next" }` | `Publishing(from Publishing) / Persist` |
| `Idle(PublishFailed)` | `Queued { generation: "next" }` | `Idle(PublishFailed, pending=next) / Persist` |
| `Idle(PublishFailed)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(PublishFailed)` | `PublishStarted { generation: "next" }` | `Publishing(from PublishFailed) / Persist` |
| `Idle(PublishFailed, pending=pending)` | `Queued { generation: "next" }` | `Idle(PublishFailed, pending=next) / Persist` |
| `Idle(PublishFailed, pending=pending)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(PublishFailed, pending=pending)` | `PublishStarted { generation: "next" }` | `Publishing(from PublishFailed) / Persist` |
| `Idle(PublicationComplete)` | `Queued { generation: "next" }` | `Idle(PublicationComplete, pending=next) / Persist` |
| `Idle(PublicationComplete)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(PublicationComplete)` | `PublishStarted { generation: "next" }` | `Publishing(from PublicationComplete) / Persist` |
| `Idle(PublicationComplete, pending=pending)` | `Queued { generation: "next" }` | `Idle(PublicationComplete, pending=next) / Persist` |
| `Idle(PublicationComplete, pending=pending)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(PublicationComplete, pending=pending)` | `PublishStarted { generation: "next" }` | `Publishing(from PublicationComplete) / Persist` |
| `Idle(Reloading)` | `Queued { generation: "next" }` | `Err(UncertainReload)` |
| `Idle(Reloading)` | `Reconfigured` | `Idle(Reloading) / Nothing` |
| `Idle(Reloading)` | `PublishStarted { generation: "next" }` | `Publishing(from Reloading) / Nothing` |
| `Idle(Reloading, pending=pending)` | `Queued { generation: "next" }` | `Err(UncertainReload)` |
| `Idle(Reloading, pending=pending)` | `Reconfigured` | `Idle(Reloading, pending=pending) / Nothing` |
| `Idle(Reloading, pending=pending)` | `PublishStarted { generation: "next" }` | `Publishing(from Reloading) / Nothing` |
| `Idle(ReloadFailed)` | `Queued { generation: "next" }` | `Idle(ReloadFailed, pending=next) / Persist` |
| `Idle(ReloadFailed)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(ReloadFailed)` | `PublishStarted { generation: "next" }` | `Publishing(from ReloadFailed) / Persist` |
| `Idle(ReloadFailed, pending=pending)` | `Queued { generation: "next" }` | `Idle(ReloadFailed, pending=next) / Persist` |
| `Idle(ReloadFailed, pending=pending)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(ReloadFailed, pending=pending)` | `PublishStarted { generation: "next" }` | `Publishing(from ReloadFailed) / Persist` |
| `Idle(ReloadUncertain)` | `Queued { generation: "next" }` | `Err(UncertainReload)` |
| `Idle(ReloadUncertain)` | `Reconfigured` | `Idle(ReloadUncertain) / Nothing` |
| `Idle(ReloadUncertain)` | `PublishStarted { generation: "next" }` | `Publishing(from ReloadUncertain) / Nothing` |
| `Idle(ReloadUncertain, pending=pending)` | `Queued { generation: "next" }` | `Err(UncertainReload)` |
| `Idle(ReloadUncertain, pending=pending)` | `Reconfigured` | `Idle(ReloadUncertain, pending=pending) / Nothing` |
| `Idle(ReloadUncertain, pending=pending)` | `PublishStarted { generation: "next" }` | `Publishing(from ReloadUncertain) / Nothing` |
| `Idle(Deployed)` | `Queued { generation: "next" }` | `Idle(Deployed, pending=next) / Persist` |
| `Idle(Deployed)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(Deployed)` | `PublishStarted { generation: "next" }` | `Publishing(from Deployed) / Persist` |
| `Idle(Deployed, pending=pending)` | `Queued { generation: "next" }` | `Idle(Deployed, pending=next) / Persist` |
| `Idle(Deployed, pending=pending)` | `Reconfigured` | `Idle(Configured) / Persist` |
| `Idle(Deployed, pending=pending)` | `PublishStarted { generation: "next" }` | `Publishing(from Deployed) / Persist` |
| `Publishing(from ReloadFailed)` | `NotStarted` | `Idle(ReloadFailed, pending=queued) / Persist` |
| `Publishing(from ReloadFailed)` | `PublishFailed { error: "publication failed", at: 1970-01-01 0:00:00.0 +00:00:00 }` | `Idle(PublishFailed) / Persist` |
| `Publishing(from ReloadFailed)` | `Published { reload: Configured }` | `Published(PublicationComplete) / Persist` |
| `Publishing(from ReloadFailed)` | `Published { reload: Absent }` | `Idle(Deployed) / Persist` |
| `Publishing(from Reloading)` | `NotStarted` | `Idle(Reloading, pending=queued) / Nothing` |
| `Publishing(from Reloading)` | `PublishFailed { error: "publication failed", at: 1970-01-01 0:00:00.0 +00:00:00 }` | `Idle(Reloading, pending=queued) / Nothing` |
| `Publishing(from Reloading)` | `Published { reload: Configured }` | `Published(Reloading) / Nothing` |
| `Publishing(from Reloading)` | `Published { reload: Absent }` | `Idle(Reloading, pending=queued) / Nothing` |
| `Publishing(from ReloadUncertain)` | `NotStarted` | `Idle(ReloadUncertain, pending=queued) / Nothing` |
| `Publishing(from ReloadUncertain)` | `PublishFailed { error: "publication failed", at: 1970-01-01 0:00:00.0 +00:00:00 }` | `Idle(ReloadUncertain, pending=queued) / Nothing` |
| `Publishing(from ReloadUncertain)` | `Published { reload: Configured }` | `Published(ReloadUncertain) / Nothing` |
| `Publishing(from ReloadUncertain)` | `Published { reload: Absent }` | `Idle(ReloadUncertain, pending=queued) / Nothing` |
| `Published(Configured)` | `ReloadStarted { attempt: 1 }` | `Reloading(1, from Configured) / Persist` |
| `Published(Publishing)` | `ReloadStarted { attempt: 1 }` | `Reloading(1, from Publishing) / Persist` |
| `Published(PublishFailed)` | `ReloadStarted { attempt: 1 }` | `Reloading(1, from PublishFailed) / Persist` |
| `Published(PublicationComplete)` | `ReloadDeferred { error: "deferred", at: 1970-01-01 0:00:01.0 +00:00:00 }` | `Idle(PublicationComplete) / Persist` |
| `Published(PublicationComplete)` | `ReloadStarted { attempt: 1 }` | `Reloading(1, from PublicationComplete) / Persist` |
| `Published(Reloading)` | `ReloadDeferred { error: "deferred", at: 1970-01-01 0:00:01.0 +00:00:00 }` | `Idle(Reloading) / Nothing` |
| `Published(Reloading)` | `ReloadStarted { attempt: 1 }` | `Reloading(1, from Reloading) / Persist` |
| `Published(ReloadFailed)` | `ReloadStarted { attempt: 3 }` | `Reloading(3, from ReloadFailed) / Persist` |
| `Published(ReloadFailed)` | `GaveUp { at: 1970-01-01 0:00:00.0 +00:00:00, error: "reload command exited unsuccessfully" }` | `Idle(ReloadFailed) / Persist` |
| `Published(ReloadUncertain)` | `ReloadDeferred { error: "deferred", at: 1970-01-01 0:00:01.0 +00:00:00 }` | `Idle(ReloadUncertain) / Nothing` |
| `Published(ReloadUncertain)` | `ReloadStarted { attempt: 1 }` | `Reloading(1, from ReloadUncertain) / Persist` |
| `Published(Deployed)` | `ReloadStarted { attempt: 1 }` | `Reloading(1, from Deployed) / Persist` |
| `Reloading(1, from PublicationComplete)` | `NotStarted` | `Published(PublicationComplete) / Persist` |
| `Reloading(1, from PublicationComplete)` | `ReloadSucceeded` | `Idle(Deployed) / Persist` |
| `Reloading(1, from PublicationComplete)` | `ReloadFailed { error: "exited 1" }` | `Published(ReloadFailed) / Persist` |
| `Reloading(1, from PublicationComplete)` | `ReloadSpawnFailed { error: "missing program" }` | `Published(ReloadFailed) / Persist` |
| `Reloading(1, from PublicationComplete)` | `ReloadUnobservable { error: "unconfirmed" }` | `Idle(ReloadUncertain) / Persist` |
| `Reloading(2, from ReloadFailed)` | `NotStarted` | `Published(ReloadFailed) / Persist` |
| `Reloading(2, from ReloadFailed)` | `ReloadSucceeded` | `Idle(Deployed) / Persist` |
| `Reloading(2, from ReloadFailed)` | `ReloadFailed { error: "exited 1" }` | `Published(ReloadFailed) / Persist` |
| `Reloading(2, from ReloadFailed)` | `ReloadSpawnFailed { error: "missing program" }` | `Published(ReloadFailed) / Persist` |
| `Reloading(2, from ReloadFailed)` | `ReloadUnobservable { error: "unconfirmed" }` | `Idle(ReloadUncertain) / Persist` |
| `Reloading(1, from Reloading)` | `NotStarted` | `Published(Reloading) / Persist` |
| `Reloading(1, from Reloading)` | `ReloadSucceeded` | `Idle(Deployed) / Persist` |
| `Reloading(1, from Reloading)` | `ReloadFailed { error: "exited 1" }` | `Published(ReloadFailed) / Persist` |
| `Reloading(1, from Reloading)` | `ReloadSpawnFailed { error: "missing program" }` | `Idle(Reloading) / Persist` |
| `Reloading(1, from Reloading)` | `ReloadUnobservable { error: "unconfirmed" }` | `Idle(ReloadUncertain) / Persist` |
| `Reloading(1, from ReloadUncertain)` | `NotStarted` | `Published(ReloadUncertain) / Persist` |
| `Reloading(1, from ReloadUncertain)` | `ReloadSucceeded` | `Idle(Deployed) / Persist` |
| `Reloading(1, from ReloadUncertain)` | `ReloadFailed { error: "exited 1" }` | `Published(ReloadFailed) / Persist` |
| `Reloading(1, from ReloadUncertain)` | `ReloadSpawnFailed { error: "missing program" }` | `Idle(ReloadUncertain) / Persist` |
| `Reloading(1, from ReloadUncertain)` | `ReloadUnobservable { error: "unconfirmed" }` | `Idle(ReloadUncertain) / Persist` |
