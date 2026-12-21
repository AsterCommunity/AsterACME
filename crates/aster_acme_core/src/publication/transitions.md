Unlisted pairs return `Unexpected`. Payloads are illustrative.

| State | Event | Result |
|---|---|---|
| `NotPrepared` | `Prepared { id: "pub", lifetime: Temporary }` | `Ok((Planned { id: "pub" }, Persist))` |
| `NotPrepared` | `Prepared { id: "pub", lifetime: Persistent }` | `Ok((Persistent { id: "pub" }, Persist))` |
| `NotPrepared` | `Prepared { id: "different", lifetime: Temporary }` | `Ok((Planned { id: "different" }, Persist))` |
| `Persistent { id: "pub" }` | `Prepared { id: "pub", lifetime: Persistent }` | `Ok((Persistent { id: "pub" }, Nothing))` |
| `Planned { id: "pub" }` | `Prepared { id: "pub", lifetime: Temporary }` | `Ok((Planned { id: "pub" }, Nothing))` |
| `Planned { id: "pub" }` | `Routed("owner")` | `Ok((Routed { id: "pub", plan: "owner" }, Persist))` |
| `Planned { id: "pub" }` | `Routed("new")` | `Ok((Routed { id: "pub", plan: "new" }, Persist))` |
| `Planned { id: "pub" }` | `Receipt("id")` | `Err(ReceiptWithoutPlan)` |
| `Planned { id: "pub" }` | `Receipt("new")` | `Err(ReceiptWithoutPlan)` |
| `Planned { id: "pub" }` | `Cleaned` | `Ok((Cleaned { id: "pub", receipt: None }, Persist))` |
| `Routed { id: "pub", plan: "owner" }` | `Prepared { id: "pub", lifetime: Temporary }` | `Ok((Routed { id: "pub", plan: "owner" }, Nothing))` |
| `Routed { id: "pub", plan: "owner" }` | `Routed("owner")` | `Ok((Routed { id: "pub", plan: "owner" }, Nothing))` |
| `Routed { id: "pub", plan: "owner" }` | `Routed("new")` | `Err(PlanChanged)` |
| `Routed { id: "pub", plan: "owner" }` | `Receipt("id")` | `Ok((Published { id: "pub", plan: "owner", receipt: "id" }, Persist))` |
| `Routed { id: "pub", plan: "owner" }` | `Receipt("new")` | `Ok((Published { id: "pub", plan: "owner", receipt: "new" }, Persist))` |
| `Routed { id: "pub", plan: "owner" }` | `Cleaned` | `Ok((Cleaned { id: "pub", receipt: None }, Persist))` |
| `Published { id: "pub", plan: "owner", receipt: "id" }` | `Prepared { id: "pub", lifetime: Temporary }` | `Ok((Published { id: "pub", plan: "owner", receipt: "id" }, Nothing))` |
| `Published { id: "pub", plan: "owner", receipt: "id" }` | `Routed("owner")` | `Ok((Published { id: "pub", plan: "owner", receipt: "id" }, Nothing))` |
| `Published { id: "pub", plan: "owner", receipt: "id" }` | `Routed("new")` | `Err(PlanChanged)` |
| `Published { id: "pub", plan: "owner", receipt: "id" }` | `Receipt("id")` | `Ok((Published { id: "pub", plan: "owner", receipt: "id" }, Nothing))` |
| `Published { id: "pub", plan: "owner", receipt: "id" }` | `Receipt("new")` | `Err(ReceiptChanged)` |
| `Published { id: "pub", plan: "owner", receipt: "id" }` | `Cleaned` | `Ok((Cleaned { id: "pub", receipt: Some("id") }, Persist))` |
