use crate::issuance::tests::*;
use aster_acme_core::issuance::FinalizeState;

#[test]
fn saved_solvers_name_their_provider_profile_and_keep_unknown_values_readable() {
    let config = serde_json::json!({"provider_instance_id": "prod"});
    let saved = SavedSolver::of("dns_provider", &config);
    assert_eq!(
        saved,
        SavedSolver::DnsProvider(Some("prod".parse().unwrap()))
    );
    assert!(saved.uses_profile("prod"));
    assert!(!saved.uses_profile("staging"));
    // A malformed profile name still marks a provider record, referencing nothing.
    for config in [
        serde_json::json!({}),
        serde_json::json!({"provider_instance_id": "CON"}),
        serde_json::json!({"provider_instance_id": 7}),
    ] {
        let saved = SavedSolver::of("dns_provider", &config);
        assert_eq!(saved, SavedSolver::DnsProvider(None));
        assert!(!saved.uses_profile("CON"));
    }
    for id in ["manual_dns", "webroot", "dns_external", "future"] {
        let saved = SavedSolver::of(id, &config);
        assert_eq!(saved, SavedSolver::Other);
        assert!(!saved.uses_profile("prod"));
    }
}

#[tokio::test]
async fn order_inspection_only_observes_and_preserves_pending_publication_state() {
    let fixture = fixture().await;
    mount_flow(&fixture).await;
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let IssueOutcome::ActionRequired { record, .. } = fixture
        .service
        .run(session.as_mut(), &Dns(false), &execution())
        .await
        .unwrap()
    else {
        panic!("expected manual action")
    };
    drop(session);
    let mut session = fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
    let execution = execution();
    let observed = fixture
        .service
        .inspect(session.as_mut(), &execution.context)
        .await
        .unwrap();
    assert_eq!(observed.operation_id, record.operation_id);
    assert_eq!(observed.lifecycle.finalize(), FinalizeState::NotSubmitted);
    for authorization in &observed.authorizations {
        assert_eq!(authorization.acknowledgement, SubmissionState::NotSubmitted);
        assert!(authorization.validation_requirement.is_some());
    }
    assert!(
        !fixture
            .server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path().starts_with("/challenge")
                || request.url.path().starts_with("/finalize"))
    );
}

#[tokio::test]
async fn catalog_ignores_finder_files_at_both_levels_without_hiding_broken_generations() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let catalog = fixture.temp.path().join("certs");
    let generations = fixture.store.slot(&record.name);
    for path in [
        catalog.join(".DS_Store"),
        catalog.join("README.txt"),
        generations.join(".DS_Store"),
        generations.join("notes.txt"),
    ] {
        fs::write(path, b"finder metadata, not a certificate journal").unwrap();
    }
    let records = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].record.operation_id, record.operation_id);
    let opened = fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
    assert_eq!(opened.generation().await.unwrap().record.name, record.name);
    drop(opened);
    let extra = generations.join("x".repeat(43));
    fs::create_dir(&extra).unwrap();
    fs::create_dir(catalog.join("My Notes")).unwrap();
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    atomic_write(&extra.join("operation.toml"), b"broken managed journal").unwrap();
    assert!(fixture.store.query(IssueQuery::default()).await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn catalog_ignores_unmanaged_links_but_rejects_managed_marker_links() {
    use std::os::unix::fs::symlink;
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let target = fixture.temp.path().join("external-file");
    fs::write(&target, b"untouched").unwrap();
    let root_link = fixture.temp.path().join("certs/.DS_Store");
    symlink(&target, &root_link).unwrap();
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    fs::remove_file(&root_link).unwrap();
    let generation_link = fixture.store.slot(&record.name).join(".DS_Store");
    symlink(&target, &generation_link).unwrap();
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    let journal = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name())
        .join("operation.toml");
    fs::remove_file(&journal).unwrap();
    symlink(&target, &journal).unwrap();
    assert!(fixture.store.query(IssueQuery::default()).await.is_err());
    assert_eq!(fs::read(&target).unwrap(), b"untouched");
}
