use crate::issuance::tests::*;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};

#[tokio::test]
async fn certificate_removal_deletes_all_generations_keeps_lock_and_account_without_http() {
    use crate::state_file::tests::file_identity;
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let mut record = session.generation().await.unwrap().record;
    let slot = fixture.store.slot(&record.name);
    let generation = slot.join(record.generation_name());
    let chain = leaf_for(&generation, &record.identifiers);
    record.phase = IssuancePhase::Completed;
    session.complete(&record, chain.as_bytes()).await.unwrap();
    drop(session);
    let other = fixture
        .store
        .renew_now(&request().name, &fixture.account)
        .await
        .unwrap();
    let other_record = other.generation().await.unwrap().record;
    drop(other);
    let lock_path = toml_file::object_lock(
        &fixture.store.root,
        toml_file::ObjectKind::Certificate,
        record.name.as_str(),
    )
    .unwrap();
    let inode = file_identity(&lock_path);
    let account_path = fixture.temp.path().join("accounts/default/account.toml");
    let account_before = fs::read(&account_path).unwrap();
    let removal = fixture
        .store
        .prepare_removal(&record.name, removal::RemovalScope::All)
        .await
        .unwrap();
    assert_eq!(removal.generations(), 2);
    assert_eq!(removal.name(), &record.name);
    removal.remove().await.unwrap();
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        0
    );
    assert!(!generation.exists());
    assert!(!slot.join(other_record.generation_name()).exists());
    assert!(!slot.join("in_use").exists());
    assert!(!slot.join("cert.toml").exists());
    assert!(!slot.join(".removing").exists());
    assert_eq!(file_identity(&lock_path), inode);
    assert_eq!(fs::read(account_path).unwrap(), account_before);
    assert_eq!(fixture.server.received_requests().await.unwrap().len(), 1);
    // Retaining the lock carrier permits a later explicit fresh issuance.
    let new = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    assert_ne!(
        new.generation().await.unwrap().record.operation_id,
        record.operation_id
    );
}

#[cfg(unix)]
#[tokio::test]
async fn certificate_removal_preserves_extra_content_in_place_and_never_follows_unknown_links() {
    use std::os::unix::fs::symlink;
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let slot = fixture.store.slot(&record.name);
    let generation = slot.join(record.generation_name());
    fs::write(slot.join("notes.txt"), "keep root").unwrap();
    fs::write(generation.join("notes.txt"), "keep generation").unwrap();
    fs::create_dir(slot.join("user-data")).unwrap();
    let external = fixture.temp.path().join("external.txt");
    fs::write(&external, "untouched").unwrap();
    symlink(&external, generation.join("user-link")).unwrap();
    fixture
        .store
        .prepare_removal(&record.name, removal::RemovalScope::All)
        .await
        .unwrap()
        .remove()
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(slot.join("notes.txt")).unwrap(),
        "keep root"
    );
    assert_eq!(
        fs::read_to_string(generation.join("notes.txt")).unwrap(),
        "keep generation"
    );
    assert!(slot.join("user-data").is_dir());
    assert_eq!(
        fs::read_link(generation.join("user-link")).unwrap(),
        external
    );
    assert_eq!(fs::read_to_string(external).unwrap(), "untouched");
    assert!(!generation.join("operation.toml").exists());
    assert!(!generation.join("private-key.pk8").exists());
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test]
async fn removal_drop_missing_target_and_lease_exclusion_leave_saved_material_unchanged() {
    let fixture = fixture().await;
    let missing = CertificateName::new("missing.example").unwrap();
    assert!(matches!(
        fixture
            .store
            .prepare_removal(&missing, removal::RemovalScope::All)
            .await
            .err(),
        Some(IssueError::Store(CertStoreError::Missing {
            file: StoreFile::Catalog,
            path,
        })) if path == shown(&fixture, fixture.store.slot(&missing))
    ));
    assert!(!fixture.store.slot(&missing).exists());
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    let key = fs::read(generation.join("private-key.pk8")).unwrap();
    let lock = toml_file::object_lock(
        &fixture.store.root,
        toml_file::ObjectKind::Certificate,
        record.name.as_str(),
    )
    .unwrap();
    let held = || {
        toml_file::round(
            &toml_file::open_lock(&lock).unwrap(),
            toml_file::LockMode::Exclusive,
        )
    };
    // Removal and an open session exclude each other through the certificate
    // lease: removal waits for the session and proceeds once it is dropped.
    assert_eq!(held(), Ok(toml_file::Round::Held));
    let mut pending = Box::pin(
        fixture
            .store
            .prepare_removal(&record.name, removal::RemovalScope::All),
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "removal must wait for the open session"
    );
    drop(session);
    let removal = pending.await.unwrap();
    assert_eq!(held(), Ok(toml_file::Round::Held));
    drop(removal); // Rejected/cancelled confirmation only releases the lease.
    assert_eq!(fs::read(generation.join("private-key.pk8")).unwrap(), key);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn removal_rejects_unsafe_managed_files_links_and_interrupted_markers_before_deleting() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    for case in 0..6 {
        let fixture = fixture().await;
        let session = fixture
            .store
            .create(&request(), &fixture.account)
            .await
            .unwrap();
        let record = session.generation().await.unwrap().record;
        drop(session);
        let slot = fixture.store.slot(&record.name);
        let generation = slot.join(record.generation_name());
        let key = generation.join("private-key.pk8");
        let metadata = fs::read(slot.join("cert.toml")).unwrap();
        let external = fixture.temp.path().join("outside");
        fs::write(&external, "keep").unwrap();
        match case {
            0 => {
                fs::remove_file(&key).unwrap();
                symlink(&external, &key).unwrap();
            }
            1 => fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap(),
            2 => {
                fs::remove_file(&key).unwrap();
                fs::create_dir(&key).unwrap();
            }
            3 => symlink(&external, slot.join("in_use")).unwrap(),
            4 => fs::write(slot.join("in_use"), "user owned").unwrap(),
            5 => fs::create_dir(slot.join(".removing")).unwrap(),
            _ => unreachable!(),
        }
        let error = fixture
            .store
            .prepare_removal(&record.name, removal::RemovalScope::All)
            .await
            .err()
            .unwrap();
        let expected = match case {
            0..=2 => matches!(
                &error,
                IssueError::Store(CertStoreError::Unsafe {
                    file: StoreFile::Artifacts,
                    path,
                }) if *path == shown(&fixture, &key)
            ),
            3 => matches!(
                &error,
                IssueError::Store(CertStoreError::Corrupt {
                    file: StoreFile::View,
                    path,
                    ..
                }) if *path == shown(&fixture, slot.join("in_use"))
            ),
            4 => matches!(
                &error,
                IssueError::Store(CertStoreError::Unsafe {
                    file: StoreFile::View,
                    path,
                }) if *path == shown(&fixture, slot.join("in_use"))
            ),
            _ => matches!(
                &error,
                IssueError::Store(CertStoreError::RemovalIncomplete {
                    path,
                    marker: aster_acme::storage::issuance::RemovalMarker::Other,
                }) if *path == shown(&fixture, slot.join(".removing"))
            ),
        };
        assert!(expected, "case {case}: {error:?}");
        assert_eq!(fs::read(slot.join("cert.toml")).unwrap(), metadata);
        assert_eq!(fs::read_to_string(&external).unwrap(), "keep");
        assert!(generation.join("operation.toml").is_file());
        if case == 5 {
            assert!(
                fixture
                    .store
                    .create(&request(), &fixture.account)
                    .await
                    .is_err()
            );
        }
    }
}

#[tokio::test]
async fn removal_can_delete_corrupt_key_bytes_without_generating_or_decoding_a_key() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    fs::write(
        generation.join("private-key.pk8"),
        b"corrupt but safely owned",
    )
    .unwrap();
    fixture
        .store
        .prepare_removal(&record.name, removal::RemovalScope::All)
        .await
        .unwrap()
        .remove()
        .await
        .unwrap();
    assert!(!generation.exists());
}

#[tokio::test]
async fn removal_cleanup_failure_retains_marker_and_blocks_reusing_leftover_generations() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let slot = fixture.store.slot(&record.name);
    let key = slot.join(record.generation_name()).join("private-key.pk8");
    let removal = fixture
        .store
        .prepare_removal(&record.name, removal::RemovalScope::All)
        .await
        .unwrap();
    // Inject a filesystem change after preflight; deletion must fail without recursion.
    fs::remove_file(&key).unwrap();
    fs::create_dir(&key).unwrap();
    fs::write(key.join("user.txt"), "retain").unwrap();
    assert!(removal.remove().await.is_err());
    assert!(slot.join(".removing").is_file());
    assert_eq!(fs::read_to_string(key.join("user.txt")).unwrap(), "retain");
    assert!(
        fixture
            .store
            .create(&request(), &fixture.account)
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn single_historical_removal_preserves_in_use_unfinished_requests_and_other_links() {
    use removal::RemovalScope;
    use std::os::unix::fs::symlink;
    let fixture = fixture().await;
    let old = completed_generation(&fixture).await;
    let in_use = completed_generation(&fixture).await;
    let pending = fixture
        .store
        .renew_now(&request().name, &fixture.account)
        .await
        .unwrap();
    let pending_record = pending.generation().await.unwrap().record;
    drop(pending);
    let slot = fixture.store.slot(&old.name);
    let in_use_link = selected_view(&slot);
    let config = fs::read(slot.join("cert.toml")).unwrap();
    let in_use_temp = slot.join(format!(".in_use-{}", in_use.operation_id));
    let old_temp = slot.join(format!(".in_use-{}", old.operation_id));
    symlink(in_use.generation_name(), &in_use_temp).unwrap();
    symlink(old.generation_name(), &old_temp).unwrap();
    let removal = fixture
        .store
        .prepare_removal(&old.name, RemovalScope::Operation(old.operation_id.clone()))
        .await
        .unwrap();
    assert_eq!(removal.generations(), 1);
    assert!(!removal.removes_in_use());
    removal.remove().await.unwrap();
    assert!(!slot.join(old.generation_name()).exists());
    assert!(!old_temp.exists());
    assert_eq!(
        fs::read_link(in_use_temp).unwrap(),
        PathBuf::from(in_use.generation_name())
    );
    assert_eq!(selected_view(&slot), in_use_link);
    assert_eq!(fs::read(slot.join("cert.toml")).unwrap(), config);
    let remaining = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(remaining.len(), 2);
    assert!(
        remaining
            .iter()
            .any(|r| r.record.operation_id == in_use.operation_id && r.in_use())
    );
    assert!(
        remaining
            .iter()
            .any(|r| r.record.operation_id == pending_record.operation_id && !r.in_use())
    );
}

#[tokio::test]
async fn removing_in_use_clears_selection_without_promoting_any_historical_version() {
    use removal::RemovalScope;
    let fixture = fixture().await;
    let old = completed_generation(&fixture).await;
    let in_use = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&in_use.name);
    let removal = fixture
        .store
        .prepare_removal(
            &in_use.name,
            RemovalScope::Operation(in_use.operation_id.clone()),
        )
        .await
        .unwrap();
    assert!(removal.removes_in_use());
    removal.remove().await.unwrap();
    assert!(fs::symlink_metadata(slot.join("in_use")).is_err());
    assert!(selection(&slot).unwrap().cert.in_use.is_none());
    assert!(
        slot.join(old.generation_name())
            .join("private-key.pk8")
            .exists()
    );
    assert!(!slot.join(in_use.generation_name()).exists());
    let remaining = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(!remaining[0].in_use());
    fixture
        .store
        .prepare_removal(&old.name, RemovalScope::Operation(old.operation_id.clone()))
        .await
        .unwrap()
        .remove()
        .await
        .unwrap();
    assert!(!slot.join("cert.toml").exists());
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test]
async fn history_cleanup_preserves_in_use_pending_and_is_repeatable_without_side_effects() {
    use removal::RemovalScope;
    let fixture = fixture().await;
    let old = completed_generation(&fixture).await;
    let other_old = completed_generation(&fixture).await;
    let in_use = completed_generation(&fixture).await;
    let session = fixture
        .store
        .renew_now(&request().name, &fixture.account)
        .await
        .unwrap();
    let pending = session.generation().await.unwrap().record;
    drop(session);
    let slot = fixture.store.slot(&in_use.name);
    let config = fs::read(slot.join("cert.toml")).unwrap();
    let in_use_key = fs::read(slot.join(in_use.generation_name()).join("private-key.pk8")).unwrap();
    let removal = fixture
        .store
        .prepare_removal(
            &in_use.name,
            RemovalScope::History {
                keep: NonZeroUsize::MIN,
            },
        )
        .await
        .unwrap();
    assert_eq!(removal.generations(), 2);
    assert!(!removal.removes_in_use());
    removal.remove().await.unwrap();
    for old in [old, other_old] {
        assert!(!slot.join(old.generation_name()).exists());
    }
    assert_eq!(fs::read(slot.join("cert.toml")).unwrap(), config);
    assert_eq!(
        fs::read(slot.join(in_use.generation_name()).join("private-key.pk8")).unwrap(),
        in_use_key
    );
    assert!(
        slot.join(pending.generation_name())
            .join("private-key.pk8")
            .exists()
    );
    let empty = fixture
        .store
        .prepare_removal(
            &in_use.name,
            RemovalScope::History {
                keep: NonZeroUsize::MIN,
            },
        )
        .await
        .unwrap();
    assert_eq!(empty.generations(), 0);
    empty.remove().await.unwrap();
    assert!(!slot.join(".removing").exists());
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn history_without_consistent_in_use_and_unknown_operation_delete_nothing() {
    use removal::RemovalScope;
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let pending = session.generation().await.unwrap().record;
    drop(session);
    assert!(
        fixture
            .store
            .prepare_removal(
                &pending.name,
                RemovalScope::History {
                    keep: NonZeroUsize::MIN
                }
            )
            .await
            .is_err()
    );
    assert!(
        fixture
            .store
            .prepare_removal(&pending.name, RemovalScope::Operation("missing".into()))
            .await
            .is_err()
    );
    let in_use = complete(
        &fixture,
        fixture
            .store
            .open(&pending.name, &pending.operation_id)
            .await
            .unwrap()
            .as_ref(),
    )
    .await;
    // An unfinished renewal is pending beside the selected certificate.
    drop(
        fixture
            .store
            .renew_now(&in_use.name, &fixture.account)
            .await
            .unwrap(),
    );
    let slot = fixture.store.slot(&in_use.name);
    // Unix exposes a link; Windows exposes a complete copied directory.
    // Removing the native view must preserve its backing generation on both.
    publication::NATIVE.remove(&slot.join("in_use")).unwrap();
    #[cfg(unix)]
    {
        // A missing Unix link is repaired from the durable catalog under the
        // lease. That recovery must never select current/pending generations
        // as history just because their public view was temporarily absent.
        let history = fixture
            .store
            .prepare_removal(
                &in_use.name,
                RemovalScope::History {
                    keep: NonZeroUsize::MIN,
                },
            )
            .await
            .unwrap();
        assert_eq!(history.generations(), 0);
        assert!(!history.removes_in_use());
        drop(history);
        assert!(publication::NATIVE.matches(&slot, &in_use).unwrap());
    }
    #[cfg(not(unix))]
    assert!(
        fixture
            .store
            .prepare_removal(
                &in_use.name,
                RemovalScope::History {
                    keep: NonZeroUsize::MIN
                }
            )
            .await
            .is_err()
    );
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(
        slot.join(in_use.generation_name())
            .join("private-key.pk8")
            .exists()
    );
    assert!(!slot.join(".removing").exists());
}

#[tokio::test]
async fn revoked_cleanup_matches_only_confirmed_versions_and_can_clear_revoked_in_use() {
    use aster_acme_core::revocation::RevocationState;
    use removal::RemovalScope;
    let fixture = fixture().await;
    let valid = completed_generation(&fixture).await;
    let uncertain = completed_generation(&fixture).await;
    let revoked = completed_generation(&fixture).await;
    for (record, state) in [
        (&uncertain, RevocationState::Pending),
        (&revoked, RevocationState::Confirmed),
    ] {
        let session = fixture
            .store
            .open(&record.name, &record.operation_id)
            .await
            .unwrap();
        let mut saved = session.generation().await.unwrap().record;
        saved.revocation = crate::issuance::tests::revocation_in(state);
        session.save(&saved).await.unwrap();
    }
    let slot = fixture.store.slot(&revoked.name);
    let cleanup = fixture
        .store
        .prepare_removal(&revoked.name, RemovalScope::Revoked)
        .await
        .unwrap();
    assert_eq!(cleanup.generations(), 1);
    assert!(cleanup.removes_in_use());
    cleanup.remove().await.unwrap();
    assert!(!slot.join(revoked.generation_name()).exists());
    assert!(
        slot.join(uncertain.generation_name())
            .join("private-key.pk8")
            .exists()
    );
    assert!(
        slot.join(valid.generation_name())
            .join("private-key.pk8")
            .exists()
    );
    assert!(selection(&slot).unwrap().cert.in_use.is_none());
    assert!(fs::symlink_metadata(slot.join("in_use")).is_err());
    let no_op = fixture
        .store
        .prepare_removal(&revoked.name, RemovalScope::Revoked)
        .await
        .unwrap();
    assert_eq!(no_op.generations(), 0);
    no_op.remove().await.unwrap();
    assert!(!slot.join(".removing").exists());
}

#[tokio::test]
async fn revoked_cleanup_preserves_unrevoked_in_use_and_incomplete_requests() {
    use aster_acme_core::revocation::RevocationState;
    use removal::RemovalScope;
    let fixture = fixture().await;
    let revoked = completed_generation(&fixture).await;
    let session = fixture
        .store
        .open(&revoked.name, &revoked.operation_id)
        .await
        .unwrap();
    let mut saved = session.generation().await.unwrap().record;
    saved.revocation = crate::issuance::tests::revocation_in(RevocationState::Confirmed);
    session.save(&saved).await.unwrap();
    drop(session);
    let in_use = completed_generation(&fixture).await;
    let session = fixture
        .store
        .renew_now(&request().name, &fixture.account)
        .await
        .unwrap();
    let pending = session.generation().await.unwrap().record;
    drop(session);
    let cleanup = fixture
        .store
        .prepare_removal(&in_use.name, RemovalScope::Revoked)
        .await
        .unwrap();
    assert!(!cleanup.removes_in_use());
    cleanup.remove().await.unwrap();
    let slot = fixture.store.slot(&in_use.name);
    assert_eq!(
        selected_view(&slot),
        PathBuf::from(in_use.generation_name())
    );
    assert!(
        slot.join(pending.generation_name())
            .join("private-key.pk8")
            .exists()
    );
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn complete_removal_cleans_object_directories_and_keeps_shared_lock_inodes_stable() {
    use crate::state_file::tests::file_identity;
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let lock = toml_file::object_lock(
        &fixture.store.root,
        toml_file::ObjectKind::Certificate,
        record.name.as_str(),
    )
    .unwrap();
    let inode = file_identity(&lock);
    fixture
        .store
        .prepare_removal(&record.name, removal::RemovalScope::All)
        .await
        .unwrap()
        .remove()
        .await
        .unwrap();
    assert!(!fixture.store.slot(&record.name).exists());
    assert_eq!(file_identity(&lock), inode);
    drop(
        fixture
            .store
            .create(&request(), &fixture.account)
            .await
            .unwrap(),
    );
    assert_eq!(file_identity(&lock), inode);
}
