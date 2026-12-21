---
title: "RFC 0001: DNS Provider Protocol (ADPP)"
---

| Field | Value |
| --- | --- |
| Number | RFC 0001 |
| Status | Accepted |
| Date | 2026-11-14 |
| Tracking issue | — |

## Which text governs?

The [original ADPP specification](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md) remains the sole protocol text. It predates tracking issues. This reading guide does not replace the field definitions, error codes or acceptance criteria in that document.

## Publication and cleanup operate per record

ADPP v1 identifies itself as `com.astercosm.acme.adpp`. The client launches a trusted executable directly, not through a shell. Each invocation reads one JSON request on stdin and returns one JSON response on stdout. Treat the entire `provider_custom` object as sensitive. Keep it out of logs and issuance journals.

Suppose two certificates share `_acme-challenge.example.org`. If a `present` response is lost, reconcile with the same `publication_id` and saved record tuple. Do not allocate a replacement ID. `request_id` correlates one invocation only. Each record needs its own receipt or error; process exit alone cannot establish that every record was published.

For `cleanup`, a `preexisting` value stays. Even a `created` receipt cannot authorize deleting a sibling TXT value. A CNAME change does not transfer a receipt to the new target.

## Evidence

The workspace contains the executable adapter, profiles, routing and receipt storage. The original real-DNS and staging interoperability gates are separate from local tests. Status remains `Accepted`. See the [provider guide](/en/admin/dns-providers/) and [host write permissions in RFC 0003](/en/rfcs/0003-workflow-evidence/).

The [acceptance record](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/issuance-testing.md#adpp-验收证据边界) distinguishes the historical Cloudflare staging test from local checks of current code. This verification did not repeat live DNS writes or CA issuance.
