//! Storage shortcuts shared by certificate command tests.
use aster_acme::account::AccountRecord;
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::issuance::{CertificateName, IssueError};
use aster_acme::renewal::admission::RenewalRequest;
use aster_acme::storage::issuance::{IssueSession, IssueStore, RenewalPreparation};
use aster_acme_cli_storage::issuance::CliIssueStore;
use aster_acme_core::renewal::RenewalTiming;

/// A renewal request for `expected_in_use` at its saved time or now.
pub(crate) fn renewal(
    expected_in_use: &str,
    now: bool,
    key_algorithm: Option<KeyAlgorithm>,
) -> RenewalRequest {
    RenewalRequest {
        expected_in_use: expected_in_use.into(),
        timing: if now {
            RenewalTiming::Now
        } else {
            RenewalTiming::Scheduled
        },
        key_algorithm,
    }
}

pub(crate) trait RenewNow {
    /// Renew the current `in_use` generation now through the public entry.
    async fn renew_now(
        &self,
        name: &CertificateName,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError>;
}

impl RenewNow for CliIssueStore {
    async fn renew_now(
        &self,
        name: &CertificateName,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        let in_use = self
            .query(aster_acme::storage::query::IssueQuery {
                name: Some(name.clone()),
                in_use: Some(true),
                ..aster_acme::storage::query::IssueQuery::default()
            })
            .await?
            .pop()
            .ok_or(IssueError::InvalidInput("no in_use certificate"))?;
        match self
            .renew(
                name,
                &renewal(&in_use.record.operation_id, true, None),
                account,
            )
            .await?
        {
            RenewalPreparation::Ready { session, .. } => Ok(session),
            RenewalPreparation::NotDue(_) => Err(IssueError::InvalidInput("renewal not due")),
        }
    }
}
