//! Requested TTL frozen into publication plans, including the DNS service default.
use crate::commands::cert::validation::{
    ValidationMethod,
    tests::flow::{
        Fixture,
        dns_provider::{Dns, controls, run, solver},
    },
};
use aster_acme::issuance::IssueOutcome;
use aster_acme_dns::RequestedTtl;
use std::sync::{Arc, atomic::Ordering};

#[tokio::test]
async fn saved_publication_ttl_survives_profile_changes_and_lost_response_reconciliation() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    dns.lose_response.store(true, Ordering::SeqCst);
    let mut first = solver(dns.clone());
    first.ttl_seconds = 300.into();
    assert!(run(&mut fixture, &first, &controls()).await.is_err());
    let saved = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert_eq!(
        saved.authorizations[0]
            .publication_plan
            .as_ref()
            .unwrap()
            .ttl_seconds,
        RequestedTtl::from(300)
    );
    assert_eq!(
        dns.records
            .lock()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .0
            .ttl_seconds,
        RequestedTtl::from(300)
    );
    fixture.reopen().await;
    let mut changed = solver(dns.clone());
    changed.ttl_seconds = 900.into();
    let IssueOutcome::Completed { record, .. } =
        run(&mut fixture, &changed, &controls()).await.unwrap()
    else {
        panic!("not completed")
    };
    assert_eq!(
        record.authorizations[0]
            .publication_plan
            .as_ref()
            .unwrap()
            .ttl_seconds,
        RequestedTtl::from(300)
    );
    assert_eq!(dns.writes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn frozen_service_default_plan_resumes_without_requesting_a_ttl() {
    // A profile TTL of 0 freezes ServiceDefault, saved as the same integer 0 that
    // released versions wrote; recovery keeps it even after the profile changes.
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    dns.lose_response.store(true, Ordering::SeqCst);
    let mut first = solver(dns.clone());
    first.ttl_seconds = RequestedTtl::ServiceDefault;
    assert!(run(&mut fixture, &first, &controls()).await.is_err());
    let saved = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let plan = saved.authorizations[0].publication_plan.as_ref().unwrap();
    assert_eq!(plan.ttl_seconds, RequestedTtl::ServiceDefault);
    assert_eq!(serde_json::to_value(plan).unwrap()["ttl_seconds"], 0);
    fixture.reopen().await;
    let mut changed = solver(dns.clone());
    changed.ttl_seconds = 900.into();
    let IssueOutcome::Completed { record, .. } =
        run(&mut fixture, &changed, &controls()).await.unwrap()
    else {
        panic!("not completed")
    };
    assert_eq!(
        record.authorizations[0]
            .publication_plan
            .as_ref()
            .unwrap()
            .ttl_seconds,
        RequestedTtl::ServiceDefault
    );
    // Cleanup has removed the remote record by now, so check what every present
    // call actually received: the lost first call and the reconciling retry.
    let received = dns.received_ttls.lock().unwrap().clone();
    assert_eq!(received, [RequestedTtl::ServiceDefault; 2]);
    assert_eq!(dns.writes.load(Ordering::SeqCst), 1);
}
