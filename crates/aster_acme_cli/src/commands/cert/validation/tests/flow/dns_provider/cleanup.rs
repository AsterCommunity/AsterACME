//! Provider cleanup after issuance, rejection and invalid saved routes.

use crate::commands::cert::validation::tests::flow::dns_provider::*;

#[tokio::test]
async fn failed_cleanup_retains_certificate_and_retries_without_any_ca_request() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    dns.fail_cleanup.store(true, Ordering::SeqCst);
    let mut solver = solver(dns.clone());
    let (output, _, diagnostics) = crate::common::session::tests::session(false);
    solver.progress = Arc::new(crate::commands::cert::progress::Progress::new(output));
    let IssueOutcome::Completed { record, cleanup } =
        run(&mut fixture, &solver, &controls()).await.unwrap()
    else {
        panic!("missing completed certificate");
    };
    assert_eq!(cleanup.len(), 1);
    assert!(record.authorizations[0].cleanup_pending);
    assert!(diagnostics.text().contains("Adding 1 DNS TXT record(s)"));
    assert!(
        diagnostics
            .text()
            .contains("Cleaning up 1 DNS TXT publication(s)")
    );
    assert!(
        diagnostics
            .text()
            .contains("cleanup remains pending for retry")
    );
    let before = fixture.server.received_requests().await.unwrap().len();
    dns.fail_cleanup.store(false, Ordering::SeqCst);
    let cleaned = aster_acme::issuance::publication::cleanup(
        fixture.session.as_ref().unwrap().as_ref(),
        &solver,
        &execution(),
    )
    .await
    .unwrap();
    assert!(!cleaned.authorizations[0].cleanup_pending);
    assert_eq!(
        before,
        fixture.server.received_requests().await.unwrap().len()
    );
    assert!(dns.records.lock().unwrap().is_empty());
    assert!(
        diagnostics
            .text()
            .contains("1/1 publication(s) confirmed complete")
    );
}

#[tokio::test]
async fn deterministic_bad_csr_rejection_allows_dns_cleanup() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    let solver = solver(dns);
    let IssueOutcome::Completed { .. } = run(&mut fixture, &solver, &controls()).await.unwrap()
    else {
        panic!("issuance did not complete");
    };
    let session = fixture.session.as_ref().unwrap();
    let mut saved = session.record().await.unwrap();
    saved.phase = aster_acme_core::workflow::IssuancePhase::Finalizing;
    saved.order.as_mut().unwrap().status = aster_acme_core::protocol::OrderStatus::Ready;
    saved.finalize_rejection = Some(aster_acme::issuance::RequestFailure {
        status: 400,
        problem: None,
        retry_at: None,
    });
    saved.authorizations[0].cleanup_pending = true;
    session.save(&saved).await.unwrap();
    assert!(saved.publication_cleanup_eligible(time::OffsetDateTime::now_utc()));
    let cleaned =
        aster_acme::issuance::publication::cleanup(session.as_ref(), &solver, &execution())
            .await
            .unwrap();
    assert!(!cleaned.authorizations[0].cleanup_pending);
}

#[tokio::test]
async fn cleanup_keeps_processing_later_records_after_invalid_saved_routes() {
    let dns = Arc::new(Dns::default());
    let solver = solver(dns.clone());
    let make_publication = |id: &str, plan: Option<DnsRecord>| {
        let (name, value) = ("_acme-challenge.example.com", "expected");
        let receipt = PublicationReceipt {
            effective_ttl_seconds: None,
            record_id: format!("record-{id}"),
            ownership: RecordOwnership::Created,
            record_name: plan
                .as_ref()
                .map_or_else(|| "target.validation.net.".into(), |p| p.name.clone()),
            cname_chain: plan.as_ref().map_or_else(
                || vec!["_acme-challenge.example.com.".into()],
                |p| p.cname_chain.clone(),
            ),
        };
        ChallengePublication {
            identifier: aster_acme::identifier::Identifier::Dns(
                aster_acme::identifier::DnsIdentifier::new("example.com").unwrap(),
            ),
            publication_id: id.parse().unwrap(),
            requirement: ChallengeMaterial::Dns01(aster_acme::challenge::dns01::Dns01Record {
                record_name: aster_acme::identifier::DnsName::new(name).unwrap(),
                txt_value: value.into(),
            }),
            receipt: Some(receipt),
            plan,
        }
    };
    let mut invalid_chain = DnsRecord {
        publication_id: "invalid-chain".parse().unwrap(),
        challenge_name: "_acme-challenge.example.com.".into(),
        cname_chain: vec![
            "_acme-challenge.example.com.".into(),
            "target.attacker.test.".into(),
        ],
        name: "target.attacker.test.".into(),
        value: "expected".into(),
        ttl_seconds: 120.into(),
    };
    let mut valid = invalid_chain.clone();
    valid.publication_id = "valid".parse().unwrap();
    valid.cname_chain = vec![
        "_acme-challenge.example.com.".into(),
        "delegated.validation.net.".into(),
    ];
    valid.name = "delegated.validation.net.".into();
    invalid_chain.publication_id = "invalid-chain".parse().unwrap();
    let outcome = solver
        .cleanup(
            &[
                make_publication("missing-plan", None),
                make_publication("invalid-chain", Some(invalid_chain)),
                make_publication("valid", Some(valid)),
            ],
            &execution(),
        )
        .await
        .unwrap();
    assert!(outcome.outcome.failure.is_some());
    assert_eq!(
        outcome
            .outcome
            .completed
            .iter()
            .map(aster_acme_dns::PublicationId::as_str)
            .collect::<Vec<_>>(),
        ["valid"]
    );
    assert_eq!(dns.cleanups.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn preexisting_txt_is_retained_without_calling_provider_cleanup() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    dns.preexisting.store(true, Ordering::SeqCst);
    let IssueOutcome::Completed { cleanup, .. } =
        run(&mut fixture, &solver(dns.clone()), &controls())
            .await
            .unwrap()
    else {
        panic!("missing completed certificate");
    };
    if !cleanup.is_empty() {
        let result = aster_acme::issuance::publication::cleanup(
            fixture.session.as_ref().unwrap().as_ref(),
            &solver(dns.clone()),
            &execution(),
        )
        .await;
        panic!("preexisting cleanup pending: {result:?}");
    }
    assert_eq!(dns.records.lock().unwrap().len(), 1);
    assert_eq!(dns.cleanups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn explicit_cleanup_rejects_nonterminal_orders_without_side_effects() {
    let fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    assert!(
        aster_acme::issuance::publication::cleanup(
            fixture.session.as_ref().unwrap().as_ref(),
            &solver(dns.clone()),
            &execution()
        )
        .await
        .is_err()
    );
    assert_eq!(dns.cleanups.load(Ordering::SeqCst), 0);
}
