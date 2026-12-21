---
title: "RFC 0002: Crate boundaries and public contracts"
---

| Field | Value |
| --- | --- |
| Number | RFC 0002 |
| Status | Implemented |
| Date | 2026-12-21 |
| Tracking issue | [#143](https://github.com/AsterCommunity/AsterACME/issues/143) |
| Decision | [2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836) |

## Problem

If the CLI decides which renewals are due and the store independently chooses a generation after locking, the plan an operator sees can disagree with execution. Putting the entire flow in the CLI would force embedders to repeat the decisions. This RFC assigns **one owner to each policy. Repeat observations, not rules.**

## Dependency direction

Arrows show normal build dependencies, omitting third-party, test and some direct edges. Optional features must respect the same direction.

```text
aster_acme_cli ──→ aster_acme_cli_storage ──→ aster_acme
              ├──→ aster_acme_validation ───→ aster_acme (optional)
              └──→ DNS adapters ────────────→ aster_acme_dns
aster_acme ──────→ aster_acme_protocol ─────→ aster_acme_core
           ├─────→ aster_acme_core
           └─────→ aster_acme_dns
```

| Owner | Question it answers | Outside its boundary |
| --- | --- | --- |
| `aster_acme_core` | Which action follows from the state and observation? | HTTP, files, system clocks and async runtimes |
| `aster_acme_protocol` | What did the CA send? Preserve exact URLs, named wire data and unknown extensions. | Dispatch, signing and inferring business outcomes |
| `aster_acme` | How do accounts, orders, revocation, renewal and maintenance progress? Define store, signer and solver contracts. | User directory layout, interaction and launching reloads |
| `aster_acme_dns` | DNS routing, record identity, receipts, dispatch and propagation policy | Deciding whether an ACME order succeeded |
| `aster_acme_validation` | Optional CAA, DNS prechecks and visibility observations | Granting CA authorization; the HTTP precheck stays in the client |
| `aster_acme_cli_storage` | Which files and generation belong to this operation? Reread, validate and conditionally persist under lease. | Reimplementing renewal admission or calculating retry delays |
| `aster_acme_cli` | How does the host select adapters, collect input, execute tasks and report results? | Classifying errors by text or running a second issuance flow |

The four DNS adapters own vendor decisions (`aster_acme_dns_builtin`), HTTP execution (`aster_acme_dns_http`), the external process protocol (`aster_acme_dns_adpp`) and resolution (`aster_acme_dns_resolver`). AsterForge can supply HTTP pools, process management and crash reporting. It does not define ADPP, certificate or reload success.

## Interfaces and alternatives

- Require a real caller for each new public interface. Keep one preferred path per use case. Migrate callers, examples and tests rather than keeping forwarding aliases. Record breaking changes in both changelogs. Reading a released format is a boundary conversion, not a reason to retain an old Rust API.
- Use enums for domain choices and construct typed errors at their source. The CLI projects them. For example, storage defines the persisted `ValidationMethod` IDs and the CLI consumes them through the optional `clap` feature. Protocol `ChallengeKind` does not own CLI spellings.
- Do not move every decision into core. Rules requiring concrete certificate, deployment or file ownership evidence belong with that evidence. An embedder can replace adapters without creating a CLI data directory.

## Dependencies and verification

The workspace declares versions, sources and third-party features. Members inherit dependencies and expose only optional capabilities with real consumers. Tokio `test-util` belongs to tests only. The current HTTP stack uses rustls and AWS-LC. Check the resolved production dependency tree, not just individual manifests, when adding dependencies.

Production code uses no `unsafe` and does not handle recoverable errors with panics. Split modules by responsibility and keep source and test files within 1,000 lines each. Exercise real call boundaries rather than adding test branches to production state. Cite the applicable standard for protocol changes and test vendor behavior at its adapter. A mock CA is not evidence of live service acceptance.

## Compatibility and acceptance

This RFC introduces no API or disk format. Exercise the [embedded issuance example](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme/examples/embedded_issuance.rs), library builds without the CLI, optional prechecks off by default, individual vendors and the CLI combinations. Preview and locked execution must agree on an identical snapshot and refuse stale input. Dependency checks alone cannot establish policy ownership.

Evidence: [storage ownership #6](https://github.com/AsterCommunity/AsterACME/issues/6), [shared solver identities #141](https://github.com/AsterCommunity/AsterACME/pull/141). Next: [state machines and side effects](/en/rfcs/0003-workflow-evidence/).

## Implementation and verification

Cargo metadata checks direct workspace edges against each non-CLI member’s allowed dependencies. Isolated builds also run the embedding example against a loopback CA with independent adapters. CLI and persisted spellings are compared across all seven validation methods.

[Dependency guard](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/scripts/check-precheck-features.py) · [Embedding tests](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme/examples/embedded_issuance/tests.rs) · [Solver IDs](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli/src/commands/cert/validation/tests/method_golden.rs) · [PR #148](https://github.com/AsterCommunity/AsterACME/pull/148) · [CI checks](https://github.com/AsterCommunity/AsterACME/pull/148/checks)
