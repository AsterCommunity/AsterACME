---
title: "RFC 0003: State machines and evidence for side effects"
---

| Field | Value |
| --- | --- |
| Number | RFC 0003 |
| Status | Implemented |
| Date | 2026-12-21 |
| Tracking issue | [#144](https://github.com/AsterCommunity/AsterACME/issues/144) |
| Decision | [2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836) |

## Decision: answer retry and cleanup separately

A `finalize` POST gets a 429. A fresh `ready` can authorize a retry of the original CSR, but local expiry of yesterday's `ready` snapshot does not rule out issuance. One `submitted` bit forces a choice between polling forever and risking deletion of the key. Decide retry permission, side-effect evidence and cleanup eligibility separately.

## State machine contract

1. Cross-layer workflows with side effects should expose domain states, events, a pure `next(state, event)`, effects and refusal reasons. One executor owns clock reads, sampling, network and file operations. Do not bypass transitions by editing several persisted fields. Snapshot queries, input validation and rendering need no additional machine.
2. Persist intent after signing preparation and before the first send. Distinguish preparation failure, failed intent writes and lost answers after dispatch. Restart from the durable checkpoint, not the previous invocation's in-flight permission. Cancellation cannot erase an observed result.
3. `SubmissionOutcome` describes transport evidence, not business success. Even a 2xx needs endpoint-specific checks of status, Location and body. HTTP 408/429 take precedence over problem names. Other 4xx responses establish refusal only with a valid ACME problem. A broken connection, 5xx or bare 4xx does not prove non-execution.

## The same observation can mean different things

| Observation | Permitted action | Invalid inference |
| --- | --- | --- |
| Lost `newOrder` Location | Keep intent and report uncertainty | Creating another order is equivalent and safe |
| `badNonce` rejection, replacement preparation fails | Save the last sent request's refusal, problem and deadline | A local signing failure erased the rejection |
| Challenge acknowledgement gets 408/429 | Keep `Submitted` and the lower bound; observe | Automatically acknowledge again |
| `finalize` gets 408/429 | Save `FinalizeDeferred`, wait and query. Retry the same CSR only on a fresh `ready`; download on `valid`. | Local expiry alone permits deletion or validation cleanup |
| `finalize` transport timeout or lost response | Keep `FinalizeSubmitted` and poll only | Equivalent to receiving HTTP 408 |
| A later POST gets `orderNotReady` | An initial refusal permits `AwaitingOrderReady`; retain any earlier deferral | Rejection of this attempt settles the previous one |
| Explicit `badCSR` rejection of the fixed CSR | Retain full failure evidence and stop resuming this CSR | The order itself must be `invalid` |

For account rollover, reconcile `Pending` with the saved new key. `Confirmed` only needs the local commit. A `Pending` revocation is not confirmed; a later refusal cannot clear an earlier uncertain intent. Never generalize one endpoint's retry rule to every POST.

## DNS write permission

The native DNS host starts at `Unarmed(Unknown)` when loading a prior checkpoint. It shows a possible write, not authority for a new one. Only a successful save in this invocation arms the host. Reads preserve permission; a write consumes it exactly once, without dispatch if expired. Host failures retain previous risk; preserve definitive provider evidence as supplied. External executables follow [ADPP](/en/rfcs/0001-dns-provider-protocol/), not a copy of the native host's permit model.

## Compatibility and acceptance

Do not infer deferral from older journals lacking response evidence. For new machines, compare each state/event pair with an independent oracle for resulting state, effect and refusal. Generate tables from `next` after verification. Mutate each new rule and exercise interruption before and after writes, session close, reopen and exact request counts. The revocation, deployment and promotion tables now use the same test-driven approach. Vendor-specific decisions keep independent matrices.

Inspect the [issuance table](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_core/src/issuance/transitions.md), [DNS dispatch table](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_dns/src/operation/dispatch/transitions.md) and [restart tests](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_cli_storage/src/issuance/tests/resubmission.rs). See also [RFC 0004](/en/rfcs/0004-durable-recovery/) and [RFC 0005](/en/rfcs/0005-renewal-scheduling/).

## Implementation and verification

The 40 revocation pairs distinguish initial submission from a retry with an outstanding intent. The independent oracle checks the binding, original request time and outcome before writing the table. Issuance and acknowledgements test deferrals, refusals and unknown results separately.

[Revocation](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_core/src/revocation.rs) · [Transition table](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_core/src/revocation/transitions.md) · [Restart tests](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/tests/resubmission.rs) · [PR #148](https://github.com/AsterCommunity/AsterACME/pull/148) · [CI checks](https://github.com/AsterCommunity/AsterACME/pull/148/checks)
