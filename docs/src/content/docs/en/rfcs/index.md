---
title: AsterACME RFC process and index
description: Find an architecture decision, propose an amendment, and distinguish approval from implementation evidence.
---

These are **AsterACME's own cross-crate decisions**. This repository owns its numbers, tracking issues and approvals. For example, RFC 0003 here concerns side effects, not the AsterForge TLS policy. For ACME Internet standards see the separate [IETF reference](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/rfc-reference.md).

## Decision index

| Number | Decision | Status | Tracking issue |
| --- | --- | --- | --- |
| [0001](/en/rfcs/0001-dns-provider-protocol/) | DNS Provider Protocol (ADPP) | Accepted | — |
| [0002](/en/rfcs/0002-crate-boundaries/) | Crate boundaries and public contracts | Implemented | [#143](https://github.com/AsterCommunity/AsterACME/issues/143) |
| [0003](/en/rfcs/0003-workflow-evidence/) | State machines and evidence for side effects | Implemented | [#144](https://github.com/AsterCommunity/AsterACME/issues/144) |
| [0004](/en/rfcs/0004-durable-recovery/) | Journals, promotion and removal | Implemented | [#145](https://github.com/AsterCommunity/AsterACME/issues/145) |
| [0005](/en/rfcs/0005-renewal-scheduling/) | Renewal admission and retry deadlines | Implemented | [#146](https://github.com/AsterCommunity/AsterACME/issues/146) |

0001 was accepted before the tracking-issue process. Its original number and text stand. The maintainer [accepted RFCs 0002–0005 on 2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836). Acceptance establishes the design contract. See [implementation and verification in #148](https://github.com/AsterCommunity/AsterACME/pull/148) and the evidence linked from each RFC. This does not mark ADPP interoperability complete.

## When to write an RFC

Write one for changes to crate ownership or dependency direction, cross-layer embedding contracts, public protocols, durable identities, recovery or side-effect boundaries. A useful test: would a replacement store or solver have to follow the same rule? Local organization, CLI wording and fixes that restore an existing contract belong in the owner module, tests and relevant guides.

## From proposal to implementation

1. Check the index and [existing tracking issues](https://github.com/AsterCommunity/AsterACME/issues?q=is%3Aissue%20RFC%20in%3Atitle). Use the [RFC form](https://github.com/AsterCommunity/AsterACME/issues/new?template=rfc.yml) to open `RFC NNNN: <title>` here with the next unreserved four-digit number. Never reuse a withdrawn or superseded number. Recheck for competing reservations before merge.
2. Use the [authoring template](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/rfc/README.md). Add matching `NNNN-<slug>.md` files in `docs/src/content/docs/rfcs/` and `docs/src/content/docs/en/rfcs/`. Update both indexes, sidebar, developer navigation and tracking issue together. Keep the number, date, status, issue and decision aligned across languages.
3. After **explicit approval by an AsterACME maintainer** in the issue or PR, record the date and decision link and mark both versions `Accepted`. Reference the issue from implementation PRs. Record evidence against each acceptance item; keep the issue open while work remains.
4. Mark `Implemented` only after linking the implementation, tests and any required external verification. This neither publishes a release nor establishes support at every CA.

| Status | Meaning |
| --- | --- |
| `Proposed` | Under review. Does not override an accepted contract. |
| `Accepted` | Approved implementation target. Work may remain. |
| `Implemented` | The agreed implementation and verification are in place. |
| `Withdrawn` | Proposal withdrawn. Keep its text and reason. |
| `Superseded` | Replaced by a successor. Link both ways and explain migration. |

## Amendments

Fix editorial errors in a normal PR. For a change within the same decision, append a dated amendment naming the replaced rule, compatibility impact, verification and approval. Do not silently change active requirements while an amendment is pending. Give a replacement design a new number; mark the old RFC `Superseded` only after approval of its successor. Update the guides and both changelogs for user-facing or public API changes.
