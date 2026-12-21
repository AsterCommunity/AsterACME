# aster_acme_core

Pure ACME state and policy decisions. This crate has no network, filesystem, runtime, DNS, cryptography, or CLI dependencies.

It owns account, order, authorization, challenge, CAA, and local workflow state transitions. Functions return the next action for an observation; callers perform every side effect.

```rust
use aster_acme_core::{
    issuance::FinalizeState,
    machine::{order_action, OrderAction},
    protocol::OrderStatus,
};

assert_eq!(
    order_action(&OrderStatus::Ready, Some(&[]), FinalizeState::Deferred),
    Ok(OrderAction::Finalize)
);
```

`IssuanceState::finalize()` distinguishes a deferred CSR from a confirmed refusal and a submission that must not be replayed. Only a fresh `ready` order permits retry after deferral; local expiry alone does not prove failure. Challenge acknowledgement still uses `SubmissionState`. Unknown wire values remain representable. CAA evaluation is advisory and never performs DNS queries or authorizes a CA request.

```sh
cargo test -p aster_acme_core --locked
```

License: MIT OR Apache-2.0.
