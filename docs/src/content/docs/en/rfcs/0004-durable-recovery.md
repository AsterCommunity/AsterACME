---
title: "RFC 0004: Journals, promotion and removal"
---

| Field | Value |
| --- | --- |
| Number | RFC 0004 |
| Status | Implemented |
| Date | 2026-12-21 |
| Tracking issue | [#145](https://github.com/AsterCommunity/AsterACME/issues/145) |
| Decision | [2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836) |

## Decision: who selects the current certificate?

Generation A is in use and generation B has a validated chain. The process exits between replacing `in_use` and saving `cert.toml`. Trusting the link alone could report a false commit. Trusting B's journal alone could miss a completed one. **The `cert.toml` catalog selects a generation. The view and artifacts establish whether that selection is safe to use.** Names, modification times and the latest order are not substitutes.

## Identity and write order

- A managed name is not an operation ID. A CA can even reuse an order URL. Each generation fixes its key, CSR and account binding. Never regenerate material on recovery or let history overwrite a newer selection.
- Queries return snapshots. When both are needed, acquire the account lease before the certificate lease. Deployment configuration locks precede certificate locks. Reread identity, definition and checkpoints under lease; reject stale confirmations. Cancelling the waiter does not release a blocking writer's lease early.
- Promotion writes verified artifacts, saves `Promoting`, publishes the internal view, commits the catalog selection, settles the view and saves `Completed`, in order. A write error does not prove the commit failed. Observe disk again. Preview and execution must share one recovery plan.

| Evidence after restart | Decision |
| --- | --- |
| The view points to B; the catalog still selects A | B is uncommitted. Verify ownership and restore A. Never silently promote B. |
| The catalog selects B; its journal is incomplete | Verify B's artifacts and view. Finish local work only if reconcilable; do not place another order. |
| Conflicting copies, missing material or unverifiable ownership | Retain evidence and report the problem. Listing a record does not authorize using or overwriting it. |

Unix uses a relative link and Windows uses recoverable copies. There is no atomic set replacement or blanket power-loss guarantee for directory entries. Proving that a complete copy is usable differs from proving ownership of files left by interrupted deletion.

## Removal and deployment are independent

`cert remove --failed` selects only non-current, unissued generations with affirmative failure evidence. Resuming `--all` requires the original `all` marker. Recheck after confirmation; stop if the marker disappears, the scope changes or remaining configuration is unsafe. With no marker, catalog or generations, only try to remove an empty directory. `--history` first renames selected old directories into `.removed`; later runs can finish deleting managed files. Never recursively delete unknown user content.

External deployment does not switch `in_use`. Prepare all regular files, replace them individually and reload only after every publication succeeds. There is no automatic rollback of a partial replacement. Do not replay `ReloadUncertain` automatically. Even successful deployment does not prove service health. Revocation, local removal, DNS cleanup and withdrawal of deployed copies are separate operations.

## Compatibility and acceptance

Preserve the `account.toml` and `operation.toml` boundary: reading alpha.4 v1 does not itself rewrite it. The next save writes v2, which the older release cannot read. This is not a promise to read all historical formats. See [backups and migration](/en/admin/data-dir/).

Check the [promotion matrix](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_cli_storage/src/issuance/promotion/tests.rs), [interrupted removal tests](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_cli_storage/src/issuance/tests/removal_recovery.rs) and [deployment matrix](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme/src/deployment/tests.rs). Exercise both sides of commit, cancellation while waiting on a lease, stale snapshots, links and copies, unsafe configuration and uncertain reloads. Platform guarantees require native tests, not just cross-compilation.

## Implementation and verification

Promotion checks effect order across 28 pairs. The 465 deployment pairs distinguish ordinary spawn failure from failure with an earlier uncertain reload. Tests exercise alpha.4 artifacts, both sides of catalog commit, changed markers and retained material.

[Promotion](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/promotion/transitions.md) · [Deployment](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme/src/deployment/transitions.md) · [Released fixtures](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/tests/alpha4_promotions.rs) · [Removal recovery](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/tests/removal_recovery.rs) · [PR #148](https://github.com/AsterCommunity/AsterACME/pull/148) · [CI checks](https://github.com/AsterCommunity/AsterACME/pull/148/checks)
