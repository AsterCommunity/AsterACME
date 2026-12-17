//! A broken observation remains one item failure and preserves both causes.
use crate::{
    account::AccountRecord,
    issuance::{CertificateName, Generation, IssueError, IssueRecord, IssueRequest, Selection},
    maintenance::{Options, Outcome, run_once},
    renewal::{admission::RenewalRequest, refresh::RefreshStatus},
    storage::{
        issuance::{IssueSession, IssueStore, ObservationSession, RenewalPreparation},
        query::IssueQuery,
    },
    transport::HttpPool,
};
use async_trait::async_trait;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio_util::sync::CancellationToken;

struct Store;
struct Session {
    record: IssueRecord,
    reads: AtomicUsize,
}
fn record(name: &str) -> IssueRecord {
    let mut record: IssueRecord = serde_json::from_value(serde_json::json!({"operation_id":"a".repeat(43),"name":name,"created_at":"2026-11-12T00:00:00Z","account_name":"default","account_id":"a".repeat(43),"directory":"https://ca.example/directory","account_url":"https://ca.example/account/1","account_thumbprint":"a".repeat(43),"key_algorithm":"ecdsa-p256","identifiers":["example.com"],"solver_id":"manual_dns","solver_config":{},"challenge":"dns-01","phase":"creating_order","new_order_intent_saved":false,"authorizations":[],"finalize_submitted":"not_submitted"})).unwrap();
    record.renewal = Some(crate::renewal::RenewalPlan {
        certificate_id: None,
        not_before: time::OffsetDateTime::UNIX_EPOCH,
        not_after: time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(90),
        renew_at: time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(60),
        source: crate::renewal::RenewalSource::Fallback,
        suggested_window: None,
        explanation_url: None,
        last_checked_at: None,
        next_check_at: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(1)),
        last_query_failed: false,
    });
    record
}
fn in_use(record: IssueRecord) -> Generation {
    Generation {
        record,
        selection: Selection::InUse,
        deployments: 0,
    }
}
#[async_trait]
impl ObservationSession for Session {
    async fn generation(&self) -> Result<Generation, IssueError> {
        if self.record.name.as_str() == "a-broken" {
            let read = self.reads.fetch_add(1, Ordering::SeqCst);
            return Err(IssueError::InvalidInput(if read == 0 {
                "original refresh read failed"
            } else {
                "durable readback failed"
            }));
        }
        Ok(in_use(self.record.clone()))
    }
    async fn save(&self, _: &IssueRecord) -> Result<(), IssueError> {
        unreachable!()
    }
}
#[async_trait]
impl IssueStore for Store {
    async fn create(
        &self,
        _: &IssueRequest,
        _: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        unreachable!()
    }
    async fn renew(
        &self,
        _: &CertificateName,
        _: &RenewalRequest,
        _: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        unreachable!()
    }
    async fn open(
        &self,
        _: &CertificateName,
        _: &str,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        unreachable!()
    }
    async fn observe(
        &self,
        name: &CertificateName,
        _: &str,
    ) -> Result<Box<dyn ObservationSession>, IssueError> {
        Ok(Box::new(Session {
            record: record(name.as_str()),
            reads: AtomicUsize::new(0),
        }))
    }
    async fn certificate_names(&self) -> Result<Vec<CertificateName>, IssueError> {
        Ok(vec![
            CertificateName::new("a-broken").unwrap(),
            CertificateName::new("b-healthy").unwrap(),
        ])
    }

    async fn query(&self, query: IssueQuery) -> Result<Vec<Generation>, IssueError> {
        match query.name.as_ref().map(CertificateName::as_str) {
            Some("a-broken") => Ok(vec![in_use(record("a-broken"))]),
            Some("b-healthy") => Ok(vec![in_use(record("b-healthy"))]),
            _ => Ok(Vec::new()),
        }
    }
}
#[tokio::test]
async fn failed_readback_preserves_original_failure_and_later_items_still_run() {
    let report = run_once(
        &Store,
        &HttpPool::default(),
        &Options::default(),
        &CancellationToken::new(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(report.entries.len(), 2);
    assert!(!report.cancelled);
    let broken = &report.entries[0];
    match &broken.outcome {
        Outcome::Failed(IssueError::MaintenanceReadback {
            operation,
            readback,
        }) => {
            assert_eq!(operation.to_string(), "original refresh read failed");
            assert_eq!(readback.to_string(), "durable readback failed");
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert!(broken.renew_at.is_none() && broken.next_check_at.is_none());
    assert!(matches!(
        report.entries[1].outcome,
        Outcome::Refresh(RefreshStatus::Skipped)
    ));
}
