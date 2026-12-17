//! The key choices behind a renewal: what it replaces, and a change that failed.
use crate::crypto::key_algorithm::KeyAlgorithm;
use crate::issuance::{IssueRecord, TerminalFailure};
use time::OffsetDateTime;

/// Key algorithms a host shows when a renewal starts, read from the same
/// snapshot that admitted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyHistory {
    /// Algorithm of the `in_use` generation being replaced.
    pub previous: KeyAlgorithm,
    /// A requested key change that was never completed and that this renewal
    /// does not retry.
    pub abandoned: Option<AbandonedKeyChange>,
}

/// A renewal for another algorithm that can no longer issue. The definition
/// takes a new algorithm only when its certificate is promoted, so later
/// renewals return to the old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbandonedKeyChange {
    /// Algorithm that was requested.
    pub key_algorithm: KeyAlgorithm,
    /// Why that request can never be completed.
    pub reason: TerminalFailure,
}

impl KeyHistory {
    /// The history of a renewal of `in_use` with `renewing`. Only renewals of
    /// this very generation count, so the notice ends with the next promotion;
    /// of several abandoned changes the latest is reported.
    #[must_use]
    pub fn new(
        in_use: &IssueRecord,
        generations: &[IssueRecord],
        renewing: KeyAlgorithm,
        now: OffsetDateTime,
    ) -> Self {
        let abandoned = generations
            .iter()
            .filter(|record| {
                record.key_algorithm != renewing
                    && record.key_algorithm != in_use.key_algorithm
                    && record
                        .renewal_of
                        .as_ref()
                        .is_some_and(|previous| previous.operation_id == in_use.operation_id)
            })
            .filter_map(|record| {
                let change = AbandonedKeyChange {
                    key_algorithm: record.key_algorithm,
                    reason: record.terminal_failure(now)?,
                };
                Some((record.created_at, change))
            })
            .max_by_key(|(created_at, _)| *created_at)
            .map(|(_, change)| change);
        Self {
            previous: in_use.key_algorithm,
            abandoned,
        }
    }
}
