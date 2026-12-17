//! Provider presentation: lost responses, saved receipts, targets and owners.

use crate::commands::cert::validation::tests::flow::dns_provider::*;

#[tokio::test]
async fn lost_present_response_reuses_saved_route_and_id_then_cleans_owned_record() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    dns.lose_response.store(true, Ordering::SeqCst);
    let solver = solver(dns.clone());
    assert!(run(&mut fixture, &solver, &controls()).await.is_err());
    assert_eq!(fixture.count("/dns-challenge").await, 0);
    let saved = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert!(saved.authorizations[0].publication_plan.is_some());
    assert!(saved.authorizations[0].publication_receipt.is_none());
    let publication_id = saved.authorizations[0].publication_id.clone();
    fixture.reopen().await;
    let IssueOutcome::Completed { record, cleanup } =
        run(&mut fixture, &solver, &controls()).await.unwrap()
    else {
        panic!("issuance did not complete");
    };
    assert_eq!(cleanup, [] as [aster_acme::challenge::ChallengeMaterial; 0]);
    assert_eq!(record.authorizations[0].publication_id, publication_id);
    assert_eq!(dns.writes.load(Ordering::SeqCst), 1);
    assert_eq!(dns.route_queries.load(Ordering::SeqCst), 2);
    assert!(dns.records.lock().unwrap().is_empty());
    assert_eq!(fixture.count("/orders/create").await, 1);
    assert_eq!(fixture.count("/dns-challenge").await, 1);
    let journal =
        std::fs::read_to_string(fixture.generation.lock().unwrap().join("operation.toml")).unwrap();
    assert!(!journal.contains("must-not-be-journaled"));
}

#[tokio::test]
async fn cancellation_after_provider_success_persists_receipt_before_waiting() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    dns.cancel_after_present.store(true, Ordering::SeqCst);
    assert!(
        run(&mut fixture, &solver(dns.clone()), &controls())
            .await
            .is_err()
    );
    let saved = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert!(saved.authorizations[0].publication_receipt.is_some());
    assert!(saved.authorizations[0].cleanup_pending);
    assert_eq!(fixture.count("/dns-challenge").await, 0);
    assert_eq!(dns.cleanups.load(Ordering::SeqCst), 0);
    dns.cancel_after_present.store(false, Ordering::SeqCst);
    fixture.reopen().await;
    assert!(matches!(
        run(&mut fixture, &solver(dns.clone()), &controls())
            .await
            .unwrap(),
        IssueOutcome::Completed { .. }
    ));
    assert_eq!(dns.writes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unconfirmed_local_txt_still_requests_ca_after_grace_period_and_cleans_up() {
    for json in [false, true] {
        let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
        let dns = Arc::new(Dns::default());
        dns.hide_txt.store(true, Ordering::SeqCst);
        let mut solver = solver(dns.clone());
        let (output, _, diagnostics) = crate::common::session::tests::session(json);
        solver.progress = Arc::new(crate::commands::cert::progress::Progress::new(output));
        assert!(matches!(
            run(&mut fixture, &solver, &controls()).await.unwrap(),
            IssueOutcome::Completed { .. }
        ));
        assert_eq!(fixture.count("/dns-challenge").await, 1);
        assert!(dns.records.lock().unwrap().is_empty());
        if json {
            assert_eq!(diagnostics.text(), "");
        } else {
            let text = diagnostics.text();
            assert!(text.contains("before the advisory TXT check"));
            assert!(text.contains("Local DNS could not confirm all TXT values"));
            assert!(text.contains("continuing to CA validation with local visibility unconfirmed"));
            assert!(text.contains("1/1 publication(s) confirmed complete"));
        }
    }
}

#[tokio::test]
async fn explicit_target_skips_cname_lookup_survives_restart_and_cleans_saved_target() {
    let mut fixture = Fixture::new(ValidationMethod::DnsProvider).await;
    let dns = Arc::new(Dns::default());
    dns.lose_response.store(true, Ordering::SeqCst);
    let mut solver = solver(dns.clone());
    solver
        .dns_targets
        .insert("example.com".into(), "explicit.validation.net.".into());
    assert!(run(&mut fixture, &solver, &controls()).await.is_err());
    let saved = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let plan = saved.authorizations[0].publication_plan.as_ref().unwrap();
    assert_eq!(plan.name, "explicit.validation.net.");
    assert_eq!(plan.cname_chain, [] as [String; 0]);
    assert_eq!(dns.route_queries.load(Ordering::SeqCst), 0);
    fixture.reopen().await;
    assert!(matches!(
        run(&mut fixture, &solver, &controls()).await.unwrap(),
        IssueOutcome::Completed { .. }
    ));
    assert_eq!(dns.route_queries.load(Ordering::SeqCst), 0);
    assert_eq!(dns.writes.load(Ordering::SeqCst), 1);
    assert!(dns.records.lock().unwrap().is_empty());
}

#[tokio::test]
async fn multiple_owners_use_explicit_mapping_or_independent_dns_resolution() {
    let dns = Arc::new(Dns::default());
    let mut solver = solver(dns.clone());
    solver
        .dns_targets
        .insert("example.com".into(), "shared.validation.net.".into());
    solver
        .dns_targets
        .insert("other.net".into(), "shared.validation.net.".into());
    solver
        .dns_targets
        .insert("*.example.com".into(), "shared.validation.net.".into());
    let make = |id: &str, name: &str| ChallengePublication {
        identifier: aster_acme::identifier::Identifier::Dns(
            aster_acme::identifier::DnsIdentifier::new(match id {
                "wildcard" => "*.example.com",
                "two" => "other.net",
                _ => "example.com",
            })
            .unwrap(),
        ),
        publication_id: id.parse().unwrap(),
        requirement: ChallengeMaterial::Dns01(aster_acme::challenge::dns01::Dns01Record {
            record_name: aster_acme::identifier::DnsName::new(name).unwrap(),
            txt_value: format!("value-{id}"),
        }),
        receipt: None,
        plan: None,
    };
    let plans = solver
        .prepare(
            &[
                make("one", "_acme-challenge.example.com"),
                make("wildcard", "_acme-challenge.example.com"),
                make("two", "_acme-challenge.other.net"),
            ],
            &execution(),
        )
        .await
        .unwrap();
    assert_eq!(plans.len(), 3);
    assert!(
        plans
            .iter()
            .all(|plan| plan.plan.name == "shared.validation.net."
                && plan.plan.cname_chain.is_empty())
    );
    assert_eq!(dns.route_queries.load(Ordering::SeqCst), 0);
    solver.dns_targets.remove("example.com");
    let mixed = solver
        .prepare(
            &[
                make("one", "_acme-challenge.example.com"),
                make("wildcard", "_acme-challenge.example.com"),
            ],
            &execution(),
        )
        .await
        .unwrap();
    assert_eq!(mixed[0].plan.name, "delegated.validation.net.");
    assert_ne!(mixed[0].plan.cname_chain, [] as [String; 0]);
    assert_eq!(mixed[1].plan.name, "shared.validation.net.");
    assert_eq!(mixed[1].plan.cname_chain, [] as [String; 0]);
    assert_eq!(dns.route_queries.load(Ordering::SeqCst), 2);
    let plans = solver
        .prepare(
            &[
                make("one", "_acme-challenge.example.com"),
                make("two", "_acme-challenge.other.net"),
            ],
            &execution(),
        )
        .await
        .unwrap();
    assert_eq!(plans[0].plan.name, "delegated.validation.net.");
    assert_eq!(plans[1].plan.name, "shared.validation.net.");
    assert_eq!(dns.route_queries.load(Ordering::SeqCst), 4);
    solver.allowed_zones = vec!["other.example".into()];
    assert!(
        solver
            .prepare(&[make("two", "_acme-challenge.other.net")], &execution())
            .await
            .is_err()
    );
    assert_eq!(dns.route_queries.load(Ordering::SeqCst), 4);
}
