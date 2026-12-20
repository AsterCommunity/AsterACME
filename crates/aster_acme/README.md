# aster_acme

Embeddable ACME orchestration for account management, certificate issuance, recovery, renewal, revocation, challenge publication, and deployment policy.

The crate owns protocol progression and durable operation contracts while callers inject `AcmeClient`, storage sessions, signers, and `ChallengeSolver` implementations. It does not print terminal UI, manage CLI files, run background tasks, or ship vendor DNS clients.

Key modules:

- `account`, `crypto`, and `transport` implement account identity, JWS signing, nonce handling, HTTPS directory discovery, and bounded requests.
- `issuance` persists fixed keys, CSRs, challenge requirements, CA observations, recovery evidence, and cleanup checkpoints.
- `challenge` and `solver` define method capabilities, typed validation material, publication lifecycles, and shutdown boundaries.
- `renewal`, `revocation`, and `maintenance` define ARI plans, retry admission, explicit signing identity, and host-supplied maintenance execution.
- `precheck` is optional and advisory; it never replaces CA validation.

`AccountRecord.lifecycle` holds the local registration, deactivation or key-change checkpoint. Read the exact account identifier with `record.lifecycle.url()` and check eligibility with `record.action(operation)`. A known URL is not evidence of current CA validity. An `AccountRotation` adapter installs the staged key and writes the result of `record.clone().committed_rotation(algorithm)` under the same lease, after verifying the staged thumbprint.

`AccountService::update_contacts` returns `ContactUpdateError` to distinguish no submission, explicit CA rejection, an unconfirmed remote result, and CA acceptance followed by failed local persistence. Callers must retain that evidence and must not automatically replay an unconfirmed update.

DNS provider records use the protocol-neutral contracts in `aster_acme_dns`. The CLI supplies the ADPP executable adapter; embedded applications can provide another solver.

`issuance::workflow::Workflow` is the composed issuance entry point: it discovers the directory, then drives a saved issuance to completion or to the next manual step. The host supplies the account identity, a storage session and a solver; [`examples/embedded_issuance.rs`](examples/embedded_issuance.rs) wires all of them end to end.

```rust,ignore
use aster_acme::issuance::{IssueOutcome, workflow::Workflow};

let workflow = Workflow::new(pool, directory, transport)?;
match workflow.run(identity, session.as_mut(), &solver, &execution, None).await? {
    IssueOutcome::Completed { record, cleanup } => { /* read the promoted artifacts */ }
    IssueOutcome::ActionRequired { record, records } => { /* publish the listed material, then run again */ }
}
```

```sh
cargo test -p aster_acme --locked
```

License: MIT OR Apache-2.0.
