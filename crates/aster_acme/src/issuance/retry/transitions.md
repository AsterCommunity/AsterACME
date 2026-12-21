| Previous | Failure barrier | Persisted barrier |
|---|---|---|
| `initial` | `None` | `None` |
| `initial` | `Some(NewOrderLocationMissing)` | `Some(NewOrderLocationMissing)` |
| `initial` | `Some(NewOrderOutcomeUnknown)` | `Some(NewOrderOutcomeUnknown)` |
| `initial` | `Some(RetryDeadlineOverflow)` | `Some(RetryDeadlineOverflow)` |
| `backoff` | `None` | `None` |
| `backoff` | `Some(NewOrderLocationMissing)` | `Some(NewOrderLocationMissing)` |
| `backoff` | `Some(NewOrderOutcomeUnknown)` | `Some(NewOrderOutcomeUnknown)` |
| `backoff` | `Some(RetryDeadlineOverflow)` | `Some(RetryDeadlineOverflow)` |
| `new_order_location_missing` | `None` | `Some(NewOrderLocationMissing)` |
| `new_order_location_missing` | `Some(NewOrderLocationMissing)` | `Some(NewOrderLocationMissing)` |
| `new_order_location_missing` | `Some(NewOrderOutcomeUnknown)` | `Some(NewOrderLocationMissing)` |
| `new_order_location_missing` | `Some(RetryDeadlineOverflow)` | `Some(NewOrderLocationMissing)` |
| `new_order_outcome_unknown` | `None` | `Some(NewOrderOutcomeUnknown)` |
| `new_order_outcome_unknown` | `Some(NewOrderLocationMissing)` | `Some(NewOrderOutcomeUnknown)` |
| `new_order_outcome_unknown` | `Some(NewOrderOutcomeUnknown)` | `Some(NewOrderOutcomeUnknown)` |
| `new_order_outcome_unknown` | `Some(RetryDeadlineOverflow)` | `Some(NewOrderOutcomeUnknown)` |
| `retry_deadline_overflow` | `None` | `Some(RetryDeadlineOverflow)` |
| `retry_deadline_overflow` | `Some(NewOrderLocationMissing)` | `Some(RetryDeadlineOverflow)` |
| `retry_deadline_overflow` | `Some(NewOrderOutcomeUnknown)` | `Some(RetryDeadlineOverflow)` |
| `retry_deadline_overflow` | `Some(RetryDeadlineOverflow)` | `Some(RetryDeadlineOverflow)` |
