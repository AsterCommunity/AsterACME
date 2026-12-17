use crate::issuance::tests::*;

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
                .renew_now(&request().name, &fixture.account)
                .await
                .unwrap(),
        };
        let mut record = session.generation().await.unwrap().record;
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
            .all(|record| ids.contains(&record.record.operation_id))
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
    let mut record = session.generation().await.unwrap().record;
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
    let RenewalPreparation::Ready { session, .. } = fixture
        .store
        .renew(
            &first.name,
            &renewal(&first.operation_id, true, None),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("renewal session expected")
    };
    let mut pending = session.generation().await.unwrap().record;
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

// The API cannot reach this state: a generation without a predecessor is only
// created when the name has no definition yet, under the certificate lease.
// A hand-edited or corrupted cert.toml can still name another generation, and
// promotion must then refuse to overwrite that selection.
#[tokio::test]
async fn no_predecessor_generation_cannot_promote_over_a_corrupted_selection() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let mut pending = session.generation().await.unwrap().record;
    assert!(pending.renewal_of.is_none());
    let slot = fixture.store.slot(&pending.name);
    let mut config = selection(&slot).unwrap();
    let other = "o".repeat(43);
    config.cert.in_use = Some(other.clone());
    write_selection(&slot, &config).unwrap();
    let before = fs::read(slot.join("cert.toml")).unwrap();
    let generation = slot.join(pending.generation_name());
    let chain = leaf_for(&generation, &pending.identifiers);
    pending.phase = IssuancePhase::Completed;
    assert!(matches!(
        session.complete(&pending, chain.as_bytes()).await,
        Err(IssueError::Store(CertStoreError::Stale {
            state: aster_acme::storage::issuance::StaleState::InUse,
            path,
        })) if path.ends_with("cert.toml")
    ));
    assert!(!generation.join("fullchain.pem").exists());
    assert_eq!(fs::read(slot.join("cert.toml")).unwrap(), before);
    assert_eq!(selection(&slot).unwrap().cert.in_use, Some(other));
}
