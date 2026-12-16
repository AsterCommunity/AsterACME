//! Hickory-based DNS TXT visibility checks without publication or deletion.

use aster_acme::solver::{ChallengePublication, ChallengeSolver, ReadyResult};
use aster_acme::{
    issuance::{IssueError, ValidationRequirement},
    solver::ExecutionContext,
};
use async_trait::async_trait;

/// System recursive resolver visibility check. It publishes/deletes no DNS resources.
/// Successful local resolution is readiness evidence, never proof of CA authorization.
pub struct DnsVisibility;

#[async_trait]
impl ChallengeSolver for DnsVisibility {
    fn kind(&self) -> aster_acme::challenge::ChallengeKind {
        aster_acme::challenge::ChallengeKind::Dns01
    }
    async fn ready(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<ReadyResult, IssueError> {
        execution.check().map_err(IssueError::from)?;
        let resolver = crate::resolver::system().map_err(|error| {
            aster_acme::issuance::PublicationError::Webroot {
                detail: error.to_string(),
            }
        })?;
        for publication in publications {
            let requirement = &publication.requirement;
            let ValidationRequirement::Dns01 { name, value } = requirement else {
                return Err(IssueError::InvalidInput(
                    "DNS visibility received another validation method",
                ));
            };
            let lookup = tokio::select! {
                biased;
                ()=execution.cancellation.cancelled()=>return Err(IssueError::Cancelled),
                result=tokio::time::timeout_at(tokio::time::Instant::from_std(execution.deadline),resolver.txt_lookup(format!("{name}.")))=>result.map_err(|_|IssueError::TimedOut)?,
            };
            if !observe_lookup(lookup, value).map_err(|error| {
                aster_acme::issuance::PublicationError::Webroot {
                    detail: error.to_string(),
                }
            })? {
                return Ok(ReadyResult::default());
            }
        }
        Ok(ReadyResult {
            ready: true,
            ..ReadyResult::default()
        })
    }
}

pub(crate) fn observe_lookup(
    lookup: Result<hickory_resolver::lookup::Lookup, hickory_resolver::net::NetError>,
    expected: &str,
) -> Result<bool, hickory_resolver::net::NetError> {
    match lookup {
        Ok(lookup) => Ok(txt_value_present(lookup.answers(), expected)),
        Err(error) if crate::dns::empty_answer(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

// A TXT RR can contain several character strings; concatenate within that RR only.
// Distinct RRs at one owner must not be concatenated or treated as replacements.
pub(crate) fn txt_value_present(
    records: &[hickory_resolver::proto::rr::Record],
    expected: &str,
) -> bool {
    records.iter().any(|record| match &record.data {
        hickory_resolver::proto::rr::RData::TXT(txt) => txt
            .txt_data
            .iter()
            .flat_map(|part| part.iter().copied())
            .eq(expected.bytes()),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use crate::dns01::visibility::*;
    use hickory_resolver::{
        net::{NetError, NoRecords},
        proto::{
            op::{Query, ResponseCode},
            rr::{Name, RecordType},
        },
    };
    use std::time::{Duration, Instant};
    use tokio_util::sync::CancellationToken;

    #[test]
    fn txt_chunks_join_within_one_record_and_multiple_values_coexist() {
        use hickory_resolver::proto::rr::{Name, RData, Record, rdata::TXT};
        let owner = Name::from_ascii("_acme-challenge.example.com.").unwrap();
        let records = [
            Record::from_rdata(
                owner.clone(),
                30,
                RData::TXT(TXT::new(vec!["first".into(), "-value".into()])),
            ),
            Record::from_rdata(owner, 30, RData::TXT(TXT::new(vec!["second-value".into()]))),
        ];
        assert!(txt_value_present(&records, "first-value"));
        assert!(txt_value_present(&records, "second-value"));
        assert!(!txt_value_present(&records, "first-valuesecond-value"));
        assert!(!txt_value_present(&records, "missing"));
        assert!(!txt_value_present(&[], "missing"));
    }

    #[test]
    fn negative_answers_are_absent_but_server_failures_keep_the_resolver_cause() {
        let query = || {
            Query::query(
                Name::from_ascii("_acme-challenge.example.com.").unwrap(),
                RecordType::TXT,
            )
        };
        let nodata = NetError::from(NoRecords::new(query(), ResponseCode::NoError));
        let nxdomain = NetError::from(NoRecords::new(query(), ResponseCode::NXDomain));
        assert!(!observe_lookup(Err(nodata), "expected").unwrap());
        assert!(!observe_lookup(Err(nxdomain), "expected").unwrap());

        let servfail = NetError::from(NoRecords::new(query(), ResponseCode::ServFail));
        let expected_reason = servfail.to_string();
        assert_eq!(
            observe_lookup(Err(servfail), "expected")
                .unwrap_err()
                .to_string(),
            expected_reason
        );
        assert!(matches!(
            observe_lookup(Err(NetError::Timeout), "expected"),
            Err(NetError::Timeout)
        ));
    }

    #[tokio::test]
    async fn cancellation_and_deadline_prevent_resolver_work() {
        let cancelled = ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: Instant::now() + Duration::from_secs(1),
        };
        cancelled.cancellation.cancel();
        assert!(matches!(
            DnsVisibility.ready(&[], &cancelled).await,
            Err(IssueError::Cancelled)
        ));
        let expired = ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: Instant::now(),
        };
        assert!(matches!(
            DnsVisibility.ready(&[], &expired).await,
            Err(IssueError::TimedOut)
        ));
    }
}
