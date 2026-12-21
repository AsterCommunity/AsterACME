---
title: "RFC 0005: Renewal admission and retry deadlines"
---

| Field | Value |
| --- | --- |
| Number | RFC 0005 |
| Status | Implemented |
| Date | 2026-12-21 |
| Tracking issue | [#146](https://github.com/AsterCommunity/AsterACME/issues/146) |
| Decision | [2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836) |

## Three clocks, three questions

A certificate is due for renewal tomorrow. Today's ARI query gets `429 Retry-After: 43200`. This delays the next advice query by 12 hours, not the renewal itself. Conversely, manual `--now` cannot waive a CA limit received while creating an order.

| Durable evidence | Question | What it does not imply |
| --- | --- | --- |
| `renew_at` | When is renewal due? | A new order is necessarily allowed then |
| `next_check_at` | When may we query ARI again? | Renewal depends on a successful refresh |
| `renewal_retry` and unfinished children | May this invocation retry, resume or start an order? | Failure permits forgetting a prior attempt |

## Advice refresh

[ARI (RFC 9773)](https://www.rfc-editor.org/rfc/rfc9773.html) supplies a window, not the client's scheduler. Refresh only the current completed, unrevoked, unexpired generation with a certificate ID. Persist intent and a conservative six-hour schedule before GET. Failed discovery or a missing endpoint is not a GET. Do not redraw the same window or overwrite the saved renewal time with invalid advice.

- Successful query with valid advice: honor a valid `Retry-After` within one minute to one day. With no valid hint, still apply the window and retain the six-hour schedule.
- Discovery failure, HTTP error or unusable body: preserve the plan. Use the later of the six-hour conservative deadline and the bounded server hint. A 503 with a valid hint stops immediate retries.
- Only timeouts and 5xx without valid hints permit short retries: three attempts at most, with 1 s and 2 s delays, subject to cancellation and the overall deadline. Restart does not inherit the previous invocation's short retry allowance.

## Renewal admission

Scheduling preview and locked execution use the same policy. Evaluate the selected predecessor's state and timing, then its unfinished children. Resume eligible work with its original material. Never automatically replay an uncertain `newOrder` or guess between several candidates. Pending revocation is a barrier. An explicit algorithm change may bring a single renewal forward; batch and daemon runs cannot change the algorithm.

If the process exits after saving a CA deadline on a child but before recording predecessor backoff, a new order must still respect it. The original request can wait in its own polling loop. Order expiry does not erase that deadline. **Within one attempt**, use the explicit refusal deadline first and a CA poll hint only as fallback. **Across failures**, preserve the later existing CA floor and unresolved uncertainty on the predecessor. The 100 ms anti-spin minimum after `Retry-After: 0` is local, not a CA prohibition.

Counted failures back off for 1, 10 and 100 minutes, then once per day. `--now` can bypass local backoff and normal renewal timing, never CA deadlines or unknown outcomes. Report an unreadable certificate individually rather than returning an empty inventory or stopping other certificates in a maintenance cycle.

## Compatibility and acceptance

Reuse the plan and generation journals, not a new schedule file. Test just before, at and after deadlines, including lost responses, restart, cancellation, repeated invocations and clock precision. Check the [ARI table](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_core/src/renewal/refresh/transitions.md), [backoff table](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme/src/issuance/retry/transitions.md) and [leased retry tests](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_cli_storage/src/issuance/tests/retry.rs). See [renewal and ARI](/en/using/renewal/) for operator examples.

## Implementation and verification

The ARI executor checks the clock before each GET, after saving intent or waiting for a short retry. Expiry before intent writes nothing. Expiry during the intent save restores the previous query history if no GET ran. A real failure remains recorded when a later retry is skipped. A controlled-clock regression expires the certificate before GET 1, 2 or 3 and observes exactly 0, 1 or 2 requests.

[Refresh executor](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme/src/renewal/refresh.rs) · [Clock tests](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme/src/renewal/tests.rs) · [Isolation tests](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/tests/maintenance/isolation.rs) · [PR #148](https://github.com/AsterCommunity/AsterACME/pull/148) · [CI checks](https://github.com/AsterCommunity/AsterACME/pull/148/checks)
