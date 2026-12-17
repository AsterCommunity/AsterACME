use crate::issuance::tests::*;
use aster_acme::storage::issuance::{CertStoreError, StaleState};

#[cfg(unix)]
#[tokio::test]
async fn in_use_link_atomically_selects_readable_generations_and_preserves_history() {
    use std::os::unix::fs::symlink;
    let fixture = fixture().await;
    let mut ids = Vec::new();
    let mut generations = Vec::new();
    for index in 0..2 {
        let session = match index {
            0 => fixture
                .store
                .create(&request(), &fixture.account)
                .await
                .unwrap(),
            _ => fixture
                .store
                .renew(&request().name, &fixture.account)
                .await
                .unwrap(),
        };
        let mut record = session.record().await.unwrap();
        let slot = fixture.store.slot(&record.name);
        let generation = slot.join(record.generation_name());
        let directory_name = record.generation_name();
        assert_eq!(directory_name.len(), 25);
        assert_eq!(directory_name.as_bytes()[8], b'T');
        assert_eq!(directory_name.as_bytes()[15], b'Z');
        let chain = leaf_for(&generation, &record.identifiers);
        record.phase = IssuancePhase::Completed;
        // Exercise restart after temporary symlink creation but before atomic promotion.
        symlink(
            record.generation_name(),
            slot.join(format!(".in_use-{}", record.operation_id)),
        )
        .unwrap();
        session.complete(&record, chain.as_bytes()).await.unwrap();
        assert_eq!(
            selected_view(&slot),
            PathBuf::from(record.generation_name())
        );
        assert_eq!(
            fs::read_to_string(slot.join("in_use/fullchain.pem")).unwrap(),
            chain
        );
        assert_eq!(
            fs::read(slot.join("in_use/private-key.pem")).unwrap(),
            fs::read(generation.join("private-key.pem")).unwrap()
        );
        ids.push(record.operation_id.clone());
        generations.push(generation);
    }
    assert_ne!(generations[0], generations[1]);
    assert!(generations[0].join("cert.pem").exists());
    let records = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|record| ids.contains(&record.operation_id))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn in_use_promotion_refuses_foreign_targets_and_keeps_user_entries() {
    use std::os::unix::fs::symlink;
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let mut record = session.record().await.unwrap();
    let slot = fixture.store.slot(&record.name);
    let chain = leaf_for(&slot.join(record.generation_name()), &record.identifiers);
    record.phase = IssuancePhase::Completed;
    fs::write(slot.join("in_use"), b"user file").unwrap();
    assert!(session.complete(&record, chain.as_bytes()).await.is_err());
    assert_eq!(fs::read(slot.join("in_use")).unwrap(), b"user file");
    fs::remove_file(slot.join("in_use")).unwrap();
    symlink("../outside", slot.join("in_use")).unwrap();
    assert!(session.complete(&record, chain.as_bytes()).await.is_err());
    assert_eq!(
        fs::read_link(slot.join("in_use")).unwrap(),
        PathBuf::from("../outside")
    );
    fs::remove_file(slot.join("in_use")).unwrap();
    let pending = slot.join(format!(".in_use-{}", record.operation_id));
    fs::write(&pending, b"retain").unwrap();
    assert!(session.complete(&record, chain.as_bytes()).await.is_err());
    assert_eq!(fs::read(&pending).unwrap(), b"retain");
    assert!(selection(&slot).unwrap().cert.in_use.is_none());
}

#[tokio::test]
async fn failed_renewal_cannot_promote_an_old_result_after_in_use_changes() {
    let fixture = fixture().await;
    let first = completed_generation(&fixture).await;
    let RenewalPreparation::Ready(session) = fixture
        .store
        .prepare_renewal(
            &first.name,
            &first.operation_id,
            true,
            None,
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("renewal session expected")
    };
    let mut pending = session.record().await.unwrap();
    drop(session);
    // Simulate an independent replacement already selected by a previous executor.
    let slot = fixture.store.slot(&first.name);
    let mut config = selection(&slot).unwrap();
    config.cert.in_use = None;
    write_selection(&slot, &config).unwrap();
    let session = fixture
        .store
        .open(&pending.name, &pending.operation_id)
        .await
        .unwrap();
    let generation = slot.join(pending.generation_name());
    let chain = leaf_for(&generation, &pending.identifiers);
    pending.phase = IssuancePhase::Completed;
    assert!(session.complete(&pending, chain.as_bytes()).await.is_err());
    assert!(!generation.join("fullchain.pem").exists());
    assert!(selection(&slot).unwrap().cert.in_use.is_none());
}

#[tokio::test]
async fn no_predecessor_generation_cannot_promote_over_a_later_selected_certificate() {
    let fixture = fixture().await;
    let first = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let stale = first.record().await.unwrap();
    drop(first);
    let winner = fixture
        .store
        .renew(&stale.name, &fixture.account)
        .await
        .unwrap();
    let mut record = winner.record().await.unwrap();
    let folder = fixture
        .temp
        .path()
        .join("certs")
        .join(record.name.as_str())
        .join(record.generation_name());
    let leaf = leaf_for(&folder, &record.identifiers);
    record.phase = IssuancePhase::Completed;
    winner.complete(&record, leaf.as_bytes()).await.unwrap();
    drop(winner);
    let first = fixture
        .store
        .open(&stale.name, &stale.operation_id)
        .await
        .unwrap();
    let mut attempted = first.record().await.unwrap();
    let folder = fixture
        .temp
        .path()
        .join("certs")
        .join(attempted.name.as_str())
        .join(attempted.generation_name());
    let leaf = leaf_for(&folder, &attempted.identifiers);
    attempted.phase = IssuancePhase::Completed;
    assert!(matches!(
        first
            .complete(&attempted, leaf.as_bytes())
            .await
            .unwrap_err(),
        IssueError::Store(CertStoreError::Stale {
            state: StaleState::InUse,
            path,
        }) if path.ends_with("cert.toml")
    ));
    assert_eq!(
        selection(&fixture.temp.path().join("certs").join(stale.name.as_str()))
            .unwrap()
            .cert
            .in_use
            .as_deref(),
        Some(record.operation_id.as_str())
    );
}
