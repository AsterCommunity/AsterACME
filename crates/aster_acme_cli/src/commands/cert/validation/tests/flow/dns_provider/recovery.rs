//! Receipt recovery, failed checkpoint saves and rate-limit backoff.

use crate::commands::cert::validation::tests::flow::dns_provider::*;

struct ReceiptRecovery {
    cleanup_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl ChallengeSolver for ReceiptRecovery {
    fn kind(&self) -> aster_acme::challenge::ChallengeKind {
        aster_acme::challenge::ChallengeKind::Dns01
    }
    fn dns_publication(&self) -> Option<&dyn DnsPublication> {
        Some(self)
    }
    async fn ready(
        &self,
        publications: &[ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        let receipts = publications
            .iter()
            .map(|publication| {
                let plan = publication.plan.as_ref().unwrap();
                PublicationReceiptUpdate {
                    publication_id: publication.publication_id.clone(),
                    receipt: PublicationReceipt {
                        effective_ttl_seconds: None,
                        record_id: format!("recovered-{}", publication.publication_id),
                        ownership: RecordOwnership::Created,
                        record_name: plan.name.clone(),
                        cname_chain: plan.cname_chain.clone(),
                    },
                }
            })
            .collect();
        Ok(PublicationReport {
            outcome: ReadyOutcome::Ready,
            receipts,
            retry_at: Some(time::OffsetDateTime::now_utc() + time::Duration::minutes(1)),
        })
    }
    async fn cleanup(
        &self,
        publications: &[ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<CleanupOutcome, IssueError> {
        self.cleanup_calls.fetch_add(1, Ordering::SeqCst);
        Ok(CleanupOutcome {
            completed: publications
                .iter()
                .map(|publication| publication.publication_id.clone())
                .collect(),
            failure: None,
            retry_at: None,
        })
    }
}

// Routes are already saved by the fixture; only the receipt policy matters here.
#[async_trait]
impl DnsPublication for ReceiptRecovery {
    async fn prepare(
        &self,
        _: &[ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<Vec<aster_acme::solver::PublicationPlanUpdate>, IssueError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn recovered_receipt_retry_checkpoint_blocks_provider_cleanup() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    let solver = solver(dns.clone());
    let IssueOutcome::Completed { .. } = run(&mut fixture, &solver, &controls()).await.unwrap()
    else {
        panic!("issuance did not complete");
    };
    let session = fixture.session.as_ref().unwrap();
    let mut saved = session.generation().await.unwrap().record;
    let auth = &mut saved.authorizations[0];
    auth.cleanup_pending = true;
    auth.publication_receipt = None;
    auth.publication_retry_at = None;
    session.save(&saved).await.unwrap();
    let cleanup_calls = Arc::new(AtomicUsize::new(0));
    let recovery = ReceiptRecovery {
        cleanup_calls: cleanup_calls.clone(),
    };
    let result =
        aster_acme::issuance::publication::cleanup(session.as_ref(), &recovery, &execution()).await;
    assert!(matches!(result, Err(IssueError::DnsRetryAt(_))));
    assert_eq!(cleanup_calls.load(Ordering::SeqCst), 0);
    assert!(
        session.generation().await.unwrap().record.authorizations[0]
            .publication_receipt
            .is_some()
    );
}

struct FailSave<'a> {
    inner: &'a dyn aster_acme::storage::issuance::IssueSession,
    receipt_stage: bool,
    failed: AtomicBool,
}

#[async_trait]
impl aster_acme::storage::issuance::ObservationSession for FailSave<'_> {
    async fn generation(&self) -> Result<aster_acme::issuance::Generation, IssueError> {
        self.inner.generation().await
    }
    async fn save(&self, record: &aster_acme::issuance::IssueRecord) -> Result<(), IssueError> {
        let reached = record.authorizations.iter().any(|auth| {
            if self.receipt_stage {
                auth.publication_receipt.is_some()
            } else {
                auth.publication_plan.is_some()
            }
        });
        if reached && !self.failed.swap(true, Ordering::SeqCst) {
            return Err(IssueError::InvalidInput(
                "injected durable publication write failure",
            ));
        }
        self.inner.save(record).await
    }
}

#[async_trait]
impl aster_acme::storage::issuance::IssueSession for FailSave<'_> {
    async fn certificate_key(&self) -> Result<Vec<u8>, IssueError> {
        self.inner.certificate_key().await
    }
    async fn csr(&self) -> Result<Vec<u8>, IssueError> {
        self.inner.csr().await
    }
    async fn complete(
        &self,
        record: &aster_acme::issuance::IssueRecord,
        chain: &[u8],
    ) -> Result<aster_acme::issuance::IssueRecord, IssueError> {
        self.inner.complete(record, chain).await
    }
    async fn record_renewal_failure(
        &self,
        retry_evidence: aster_acme::renewal::admission::RenewalFailure,
    ) -> Result<aster_acme::issuance::RenewalRetryState, IssueError> {
        self.inner.record_renewal_failure(retry_evidence).await
    }
}

#[tokio::test]
async fn failed_route_or_receipt_save_never_acknowledges_and_recovery_never_duplicates_dns() {
    for receipt_stage in [false, true] {
        let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
        let dns = Arc::new(Dns::default());
        let handler = solver(dns.clone());
        {
            let mut session = FailSave {
                inner: fixture.session.as_ref().unwrap().as_ref(),
                receipt_stage,
                failed: AtomicBool::new(false),
            };
            assert!(
                fixture
                    .service
                    .run(&mut session, &handler, &controls())
                    .await
                    .is_err()
            );
            assert!(session.failed.load(Ordering::SeqCst));
        }
        assert_eq!(fixture.count("/dns-challenge").await, 0);
        assert_eq!(
            dns.writes.load(Ordering::SeqCst),
            usize::from(receipt_stage)
        );
        fixture.reopen().await;
        assert!(matches!(
            run(&mut fixture, &handler, &controls()).await.unwrap(),
            IssueOutcome::Completed { .. }
        ));
        assert_eq!(dns.writes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.count("/orders/create").await, 1);
    }
}

#[tokio::test]
async fn rate_limit_backoff_is_saved_and_resume_cannot_reinvoke_before_it() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    dns.rate_limited.store(true, Ordering::SeqCst);
    let solver = solver(dns.clone());
    assert!(run(&mut fixture, &solver, &controls()).await.is_err());
    let saved = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert!(saved.authorizations[0].publication_retry_at.is_some());
    fixture.reopen().await;
    assert!(run(&mut fixture, &solver, &controls()).await.is_err());
    assert_eq!(dns.present_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dns.writes.load(Ordering::SeqCst), 0);
    let mut saved = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    saved.authorizations[0].publication_retry_at =
        Some(time::OffsetDateTime::now_utc() - time::Duration::seconds(1));
    fixture
        .session
        .as_ref()
        .unwrap()
        .save(&saved)
        .await
        .unwrap();
    dns.rate_limited.store(false, Ordering::SeqCst);
    assert!(matches!(
        run(&mut fixture, &solver, &controls()).await.unwrap(),
        IssueOutcome::Completed { .. }
    ));
}
