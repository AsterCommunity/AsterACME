//! Provider call timeouts against the execution deadline and per record.

use crate::commands::cert::validation::tests::flow::dns_provider::*;

fn timed_publication(id: &str, ownership: RecordOwnership) -> ChallengePublication {
    let plan = DnsRecord {
        publication_id: id.parse().unwrap(),
        challenge_name: "_acme-challenge.example.com.".into(),
        cname_chain: vec![
            "_acme-challenge.example.com.".into(),
            "delegated.validation.net.".into(),
        ],
        name: "delegated.validation.net.".into(),
        value: "expected".into(),
        ttl_seconds: 120.into(),
    };
    let receipt = PublicationReceipt {
        effective_ttl_seconds: Some(120),
        record_id: format!("record-{id}"),
        ownership,
        record_name: plan.name.clone(),
        cname_chain: plan.cname_chain.clone(),
    };
    ChallengePublication {
        identifier: aster_acme::identifier::Identifier::Dns(
            aster_acme::identifier::DnsIdentifier::new("example.com").unwrap(),
        ),
        publication_id: id.parse().unwrap(),
        requirement: ChallengeMaterial::Dns01(aster_acme::challenge::dns01::Dns01Record {
            record_name: aster_acme::identifier::DnsName::new("_acme-challenge.example.com")
                .unwrap(),
            txt_value: "expected".into(),
        }),
        receipt: Some(receipt),
        plan: Some(plan),
    }
}

fn short_execution(deadline: Duration) -> aster_acme::solver::ExecutionContext {
    aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(std::time::Instant::now() + deadline),
    }
}

#[tokio::test]
async fn provider_timeouts_respect_the_execution_deadline_and_cancellation() {
    let dns = Arc::new(Dns::default());
    let provider = solver(dns.clone());
    let mut unpublished = timed_publication("present-timeout", RecordOwnership::Created);
    unpublished.receipt = None;
    dns.timeout_present.store(true, Ordering::SeqCst);
    let present = provider
        .ready(
            &[unpublished.clone()],
            &short_execution(Duration::from_millis(100)),
        )
        .await
        .unwrap();
    assert!(
        matches!(present.outcome, ReadyOutcome::Failed(IssueError::TimedOut)),
        "{:?}",
        present.outcome
    );
    assert_eq!(
        present.receipts,
        [] as [aster_acme::solver::PublicationReceiptUpdate; 0]
    );
    assert_eq!(dns.writes.load(Ordering::SeqCst), 0);

    dns.timeout_present.store(true, Ordering::SeqCst);
    dns.cancel_during_present_timeout
        .store(true, Ordering::SeqCst);
    let present = provider
        .ready(&[unpublished], &short_execution(Duration::from_millis(100)))
        .await
        .unwrap();
    assert!(matches!(
        present.outcome,
        ReadyOutcome::Failed(IssueError::Cancelled)
    ));

    dns.timeout_cleanup.store(true, Ordering::SeqCst);
    let cleanup = provider
        .cleanup(
            &[
                timed_publication("preexisting", RecordOwnership::Preexisting),
                timed_publication("cleanup-timeout", RecordOwnership::Created),
            ],
            &short_execution(Duration::from_millis(100)),
        )
        .await
        .unwrap();
    assert!(matches!(
        cleanup.outcome.failure,
        Some(IssueError::TimedOut)
    ));
    assert_eq!(
        cleanup
            .outcome
            .completed
            .iter()
            .map(aster_acme_dns::PublicationId::as_str)
            .collect::<Vec<_>>(),
        ["preexisting"]
    );
    assert_eq!(dns.cleanups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn per_record_timeouts_preserve_successful_receipts_and_cleanup_results() {
    let dns = Arc::new(Dns::default());
    let provider = solver(dns.clone());
    dns.per_record_timeout.store(true, Ordering::SeqCst);
    dns.timeout_present.store(true, Ordering::SeqCst);
    let mut publications = [
        timed_publication("success", RecordOwnership::Created),
        timed_publication("timeout", RecordOwnership::Created),
    ];
    for publication in &mut publications {
        publication.receipt = None;
    }
    let present = provider
        .ready(&publications, &short_execution(Duration::from_millis(100)))
        .await
        .unwrap();
    assert!(matches!(
        present.outcome,
        ReadyOutcome::Failed(IssueError::TimedOut)
    ));
    assert_eq!(present.receipts.len(), 1);
    assert_eq!(present.receipts[0].publication_id.as_str(), "success");
    assert_eq!(dns.writes.load(Ordering::SeqCst), 1);

    dns.timeout_cleanup.store(true, Ordering::SeqCst);
    let mut saved = timed_publication("success", RecordOwnership::Created);
    saved.receipt = Some(present.receipts[0].receipt.clone());
    let cleanup = provider
        .cleanup(
            &[
                saved,
                timed_publication("timeout", RecordOwnership::Created),
            ],
            &short_execution(Duration::from_millis(100)),
        )
        .await
        .unwrap();
    assert!(matches!(
        cleanup.outcome.failure,
        Some(IssueError::TimedOut)
    ));
    assert_eq!(
        cleanup
            .outcome
            .completed
            .iter()
            .map(aster_acme_dns::PublicationId::as_str)
            .collect::<Vec<_>>(),
        ["success"]
    );
    assert!(dns.records.lock().unwrap().is_empty());
}
