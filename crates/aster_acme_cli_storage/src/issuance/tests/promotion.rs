use crate::issuance::promotion::{self, Promotion, PromotionEvent as E};
use crate::issuance::publication::Publication;
use crate::issuance::tests::*;
use crate::state_file::ViewKind;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};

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

#[tokio::test]
async fn forward_promotion_refuses_a_slot_recovery_could_not_verify() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let mut pending = session.generation().await.unwrap().record;
    let slot = fixture.store.slot(&pending.name);
    // A finished, unselected generation stays visible: recovery keeps it and
    // reports Unverified, and a new generation must not overwrite it.
    let visible = copy_generation(&slot, 'a');
    publication::NATIVE.publish(&slot, &visible).unwrap();
    let generation = slot.join(pending.generation_name());
    let chain = leaf_for(&generation, &pending.identifiers);
    pending.phase = IssuancePhase::Completed;
    let error = session
        .complete(&pending, chain.as_bytes())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            IssueError::Store(CertStoreError::Corrupt {
                file: StoreFile::View,
                path,
                detail,
            }) if path == Path::new("certs/example.com/in_use")
                && *detail == "the unselected view does not name an interrupted promotion"
        ),
        "{error:?}"
    );
    assert!(!generation.join("fullchain.pem").exists());
    assert_eq!(
        publication::NATIVE
            .target(&slot.join("in_use"))
            .unwrap()
            .as_deref(),
        Some(visible.generation_name().as_str())
    );
    assert!(selection(&slot).unwrap().cert.in_use.is_none());
}

fn setup_record(record: &mut IssueRecord, chain: &str) {
    record.selected_chain =
        Some(aster_acme::issuance::chain::chain_identity(chain.as_bytes()).unwrap());
    record.renewal =
        Some(aster_acme::renewal::RenewalPlan::from_certificate(chain.as_bytes()).unwrap());
    record.phase = IssuancePhase::Completed;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashPoint {
    Artifacts,
    Journal,
    Publish,
    Catalog,
    Settle,
    Complete,
}

fn run_to_crash(
    fixture: &Fixture,
    record: &mut IssueRecord,
    crash: CrashPoint,
) -> std::path::PathBuf {
    let slot = fixture.store.slot(&record.name);
    let generation = slot.join(record.generation_name());
    let chain = leaf_for(&generation, &record.identifiers);
    let key = fs::read(generation.join("private-key.pk8")).unwrap();
    setup_record(record, &chain);
    let stop_after = match crash {
        CrashPoint::Artifacts => 1,
        CrashPoint::Journal => 2,
        CrashPoint::Publish => 3,
        CrashPoint::Catalog => 4,
        CrashPoint::Settle => 5,
        CrashPoint::Complete => 6,
    };
    let mut state = Promotion::Prepared;
    let (next_state, effects) = promotion::next(state, E::Promote).unwrap();
    state = next_state;
    let mut applied = 0;
    {
        let mut run =
            promotion::PromotionRun::new(&slot, &generation, record, chain.as_bytes(), &key);
        let mut pending = effects;
        loop {
            for effect in pending.drain(..) {
                if applied >= stop_after {
                    return slot;
                }
                run.apply_effect(effect).unwrap();
                applied += 1;
            }
            let (next_state, next_effects) = promotion::next(state, E::Applied).unwrap();
            state = next_state;
            pending = next_effects;
            if applied >= stop_after && applied >= 6 {
                break;
            }
            if pending.is_empty() {
                break;
            }
        }
    }
    slot
}

#[tokio::test]
async fn promotion_crash_at_each_write_step_recovers_catalog_view_and_journal() {
    for crash in [
        CrashPoint::Artifacts,
        CrashPoint::Journal,
        CrashPoint::Publish,
        CrashPoint::Catalog,
        CrashPoint::Settle,
        CrashPoint::Complete,
    ] {
        let fixture = fixture().await;
        let current = completed_generation(&fixture).await;
        let session = fixture
            .store
            .renew_now(&current.name, &fixture.account)
            .await
            .unwrap();
        let mut record = session.generation().await.unwrap().record;
        drop(session);
        let slot = fixture.store.slot(&record.name);
        run_to_crash(&fixture, &mut record, crash);
        let journal_path = slot.join(record.generation_name()).join("operation.toml");
        // Drop all handles and acquire a fresh lease through a public read.
        fixture.store.deployments(&record.name).await.unwrap();
        let selected = selection(&slot).unwrap().cert.in_use;
        let journal = read_journal(&journal_path).unwrap();
        match crash {
            CrashPoint::Artifacts | CrashPoint::Journal | CrashPoint::Publish => {
                assert_eq!(
                    selected.as_deref(),
                    Some(current.operation_id.as_str()),
                    "{crash:?}"
                );
                if crash != CrashPoint::Artifacts {
                    assert_eq!(journal.phase, IssuancePhase::Downloading, "{crash:?}");
                }
                assert!(
                    publication::NATIVE
                        .matches(&slot, &current, &slot.join("in_use"))
                        .unwrap(),
                    "{crash:?}"
                );
            }
            CrashPoint::Catalog | CrashPoint::Settle | CrashPoint::Complete => {
                assert_eq!(
                    selected.as_deref(),
                    Some(record.operation_id.as_str()),
                    "{crash:?}"
                );
                assert_eq!(journal.phase, IssuancePhase::Completed, "{crash:?}");
                assert!(
                    publication::NATIVE
                        .matches(&slot, &journal, &slot.join("in_use"))
                        .unwrap(),
                    "{crash:?}"
                );
            }
        }
    }
}

fn copy_generation(slot: &Path, letter: char) -> IssueRecord {
    let mut record: IssueRecord = serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":letter.to_string().repeat(43),"name":"example.com",
        "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
        "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],
        "phase":"completed","new_order_intent_saved":true,"authorizations":[],"finalize_submitted":"submitted"
    })).unwrap();
    let path = slot.join(record.generation_name());
    fs::create_dir_all(&path).unwrap();
    crate::state_file::prepare_directory(&path).unwrap();
    let material = certificate::generate(&record.identifiers, record.key_algorithm).unwrap();
    for (name, bytes) in [
        ("private-key.pk8", material.key.as_slice()),
        ("request.der", material.csr.as_slice()),
        (
            "material.sha256",
            material_digest(&material.key, &material.csr).as_bytes(),
        ),
    ] {
        atomic_write(&path.join(name), bytes).unwrap();
    }
    let chain = leaf_for(&path, &record.identifiers);
    setup_record(&mut record, &chain);
    promotion::PromotionRun::new(slot, &path, &mut record, chain.as_bytes(), &material.key)
        .apply_effect(promotion::PromotionEffect::WriteArtifacts)
        .unwrap();
    write_journal(&path.join("operation.toml"), &record).unwrap();
    record
}

#[tokio::test]
async fn copy_view_crash_gaps_reconcile_back_to_the_catalog_selection() {
    for gap in 0..3 {
        let temp = tempfile::tempdir().unwrap();
        let slot = temp.path().join("certs/example.com");
        fs::create_dir_all(&slot).unwrap();
        let visible = Publication {
            kind: ViewKind::Copy,
        };
        let first = copy_generation(&slot, 'a');
        let second = copy_generation(&slot, 'b');
        let mut staged = second.clone();
        staged.phase = IssuancePhase::Downloading;
        write_journal(
            &slot.join(second.generation_name()).join("operation.toml"),
            &staged,
        )
        .unwrap();
        visible.publish(&slot, &first).unwrap();
        // Write the catalog selecting `first`, then simulate W3 copy-staging gaps
        // while the new generation's W2 journal is still Downloading.
        let config = format!(
            "# Managed by aster-acme. DO NOT EDIT this file.\nversion = 1\n\n[cert]\nname = \"example.com\"\nidentifiers = [\"example.com\"]\nkey_algorithm = \"ecdsa-p256\"\naccount_name = \"default\"\naccount_id = \"id\"\ndirectory = \"https://ca.example/directory\"\nchallenge = \"dns-01\"\nsolver_id = \"manual_dns\"\nsolver_config = {{}}\nin_use = \"{}\"\n",
            first.operation_id
        );
        atomic_write(&slot.join("cert.toml"), config.as_bytes()).unwrap();
        let stage = slot.join(format!(".in_use-{}", second.operation_id));
        fs::create_dir(&stage).unwrap();
        crate::state_file::prepare_directory(&stage).unwrap();
        atomic_write(
            stage.join(".generation").as_path(),
            second.generation_name().as_bytes(),
        )
        .unwrap();
        for letter in ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"] {
            atomic_write(
                &stage.join(letter),
                &fs::read(slot.join(second.generation_name()).join(letter)).unwrap(),
            )
            .unwrap();
        }
        if gap >= 1 {
            fs::rename(slot.join("in_use"), slot.join(".in_use.previous")).unwrap();
        }
        if gap >= 2 {
            fs::rename(&stage, slot.join("in_use")).unwrap();
        }
        // Reconcile must restore the catalog selection and leave the journal phases as-is.
        promotion::reconcile(&slot, &visible).unwrap();
        assert!(
            visible
                .matches(&slot, &first, &slot.join("in_use"))
                .unwrap(),
            "gap {gap}"
        );
        assert!(!slot.join(".in_use.previous").exists(), "gap {gap}");
        assert_eq!(
            read_journal(&slot.join(first.generation_name()).join("operation.toml"))
                .unwrap()
                .phase,
            IssuancePhase::Completed,
            "gap {gap}"
        );
        assert_eq!(
            read_journal(&slot.join(second.generation_name()).join("operation.toml"))
                .unwrap()
                .phase,
            IssuancePhase::Downloading,
            "gap {gap}"
        );
    }
}

#[tokio::test]
async fn incomplete_selected_backup_is_rejected_before_touching_the_active_copy() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    let second = copy_generation(&slot, 'b');
    visible.publish(&slot, &first).unwrap();
    visible.publish(&slot, &second).unwrap();
    let config = format!(
        "# Managed by aster-acme. DO NOT EDIT this file.\nversion = 1\n\n[cert]\nname = \"example.com\"\nidentifiers = [\"example.com\"]\nkey_algorithm = \"ecdsa-p256\"\naccount_name = \"default\"\naccount_id = \"id\"\ndirectory = \"https://ca.example/directory\"\nchallenge = \"dns-01\"\nsolver_id = \"manual_dns\"\nsolver_config = {{}}\nin_use = \"{}\"\n",
        first.operation_id
    );
    atomic_write(&slot.join("cert.toml"), config.as_bytes()).unwrap();
    // The selected backup lost an artifact to an earlier removal; it must not
    // replace the healthy active view until it is complete again.
    let backup = slot.join(".in_use.previous");
    fs::remove_file(backup.join("fullchain.pem")).unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Unverified { .. }
    ));
    assert!(
        visible
            .matches(&slot, &second, &slot.join("in_use"))
            .unwrap()
    );
    assert!(backup.is_dir());
    atomic_write(
        &backup.join("fullchain.pem"),
        &fs::read(slot.join(first.generation_name()).join("fullchain.pem")).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Settled
    ));
    assert!(
        visible
            .matches(&slot, &first, &slot.join("in_use"))
            .unwrap()
    );
    assert!(!backup.exists());
}

#[tokio::test]
async fn republishing_over_a_wrong_active_settles_the_retained_backup() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    let second = copy_generation(&slot, 'b');
    visible.publish(&slot, &first).unwrap();
    visible.publish(&slot, &second).unwrap();
    fs::remove_dir_all(slot.join(".in_use.previous")).unwrap();
    let config = format!(
        "# Managed by aster-acme. DO NOT EDIT this file.\nversion = 1\n\n[cert]\nname = \"example.com\"\nidentifiers = [\"example.com\"]\nkey_algorithm = \"ecdsa-p256\"\naccount_name = \"default\"\naccount_id = \"id\"\ndirectory = \"https://ca.example/directory\"\nchallenge = \"dns-01\"\nsolver_id = \"manual_dns\"\nsolver_config = {{}}\nin_use = \"{}\"\n",
        first.operation_id
    );
    atomic_write(&slot.join("cert.toml"), config.as_bytes()).unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Settled
    ));
    assert!(
        visible
            .matches(&slot, &first, &slot.join("in_use"))
            .unwrap()
    );
    assert!(!slot.join(".in_use.previous").exists());
    assert!(slot.join(second.generation_name()).is_dir());
}

#[tokio::test]
async fn interrupted_previous_removal_resumes_for_a_matching_partial_copy() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    let second = copy_generation(&slot, 'b');
    visible.publish(&slot, &first).unwrap();
    visible.publish(&slot, &second).unwrap();
    let config = format!(
        "# Managed by aster-acme. DO NOT EDIT this file.\nversion = 1\n\n[cert]\nname = \"example.com\"\nidentifiers = [\"example.com\"]\nkey_algorithm = \"ecdsa-p256\"\naccount_name = \"default\"\naccount_id = \"id\"\ndirectory = \"https://ca.example/directory\"\nchallenge = \"dns-01\"\nsolver_id = \"manual_dns\"\nsolver_config = {{}}\nin_use = \"{}\"\n",
        second.operation_id
    );
    atomic_write(&slot.join("cert.toml"), config.as_bytes()).unwrap();
    // W5 removes the previous copy file by file; the process stopped early.
    fs::remove_file(slot.join(".in_use.previous/fullchain.pem")).unwrap();
    // A remaining file that does not match its generation still blocks removal.
    atomic_write(
        &slot.join(".in_use.previous/cert.pem"),
        b"not the generation",
    )
    .unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Unverified { .. }
    ));
    assert!(slot.join(".in_use.previous").is_dir());
    atomic_write(
        &slot.join(".in_use.previous/cert.pem"),
        &fs::read(slot.join(first.generation_name()).join("cert.pem")).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Settled
    ));
    assert!(!slot.join(".in_use.previous").exists());
    assert!(
        visible
            .matches(&slot, &second, &slot.join("in_use"))
            .unwrap()
    );
}

#[tokio::test]
async fn interrupted_active_removal_resumes_the_selected_backup() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    let second = copy_generation(&slot, 'b');
    visible.publish(&slot, &first).unwrap();
    visible.publish(&slot, &second).unwrap();
    let config = format!(
        "# Managed by aster-acme. DO NOT EDIT this file.\nversion = 1\n\n[cert]\nname = \"example.com\"\nidentifiers = [\"example.com\"]\nkey_algorithm = \"ecdsa-p256\"\naccount_name = \"default\"\naccount_id = \"id\"\ndirectory = \"https://ca.example/directory\"\nchallenge = \"dns-01\"\nsolver_id = \"manual_dns\"\nsolver_config = {{}}\nin_use = \"{}\"\n",
        first.operation_id
    );
    atomic_write(&slot.join("cert.toml"), config.as_bytes()).unwrap();
    // Restore started removing the wrong active copy and stopped mid-way.
    fs::remove_file(slot.join("in_use/fullchain.pem")).unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Settled
    ));
    assert!(!slot.join(".in_use.previous").exists());
    assert!(
        visible
            .matches(&slot, &first, &slot.join("in_use"))
            .unwrap()
    );
    // The partial wrong active is gone with the backup now shown in place.
    assert!(slot.join(second.generation_name()).is_dir());
}

#[tokio::test]
async fn copy_view_missing_active_and_previous_rebuilds_the_catalog_selection() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    let second = copy_generation(&slot, 'b');
    visible.publish(&slot, &first).unwrap();
    let config = format!(
        "# Managed by aster-acme. DO NOT EDIT this file.\nversion = 1\n\n[cert]\nname = \"example.com\"\nidentifiers = [\"example.com\"]\nkey_algorithm = \"ecdsa-p256\"\naccount_name = \"default\"\naccount_id = \"id\"\ndirectory = \"https://ca.example/directory\"\nchallenge = \"dns-01\"\nsolver_id = \"manual_dns\"\nsolver_config = {{}}\nin_use = \"{}\"\n",
        second.operation_id
    );
    atomic_write(&slot.join("cert.toml"), config.as_bytes()).unwrap();
    fs::remove_dir_all(slot.join("in_use")).unwrap();
    promotion::reconcile(&slot, &visible).unwrap();
    assert!(
        visible
            .matches(&slot, &second, &slot.join("in_use"))
            .unwrap()
    );
}

fn write_cert_config(slot: &Path, generation: &IssueRecord) {
    let config = format!(
        "# Managed by aster-acme. DO NOT EDIT this file.\nversion = 1\n\n[cert]\nname = \"example.com\"\nidentifiers = [\"example.com\"]\nkey_algorithm = \"ecdsa-p256\"\naccount_name = \"default\"\naccount_id = \"id\"\ndirectory = \"https://ca.example/directory\"\nchallenge = \"dns-01\"\nsolver_id = \"manual_dns\"\nsolver_config = {{}}\nin_use = \"{}\"\n",
        generation.operation_id
    );
    atomic_write(&slot.join("cert.toml"), config.as_bytes()).unwrap();
}

#[tokio::test]
async fn reconcile_fixture_covers_every_table_row_including_refusal_rows() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let record = copy_generation(&slot, 'a');
    write_cert_config(&slot, &record);
    // c selected, copy active=c, previous retained -> CatalogCommitted -> SettleView -> Completed.
    visible.publish(&slot, &record).unwrap();
    fs::create_dir(slot.join(".in_use.previous")).unwrap();
    crate::state_file::prepare_directory(&slot.join(".in_use.previous")).unwrap();
    // Previous must carry a marker to be recognized as a managed view.
    atomic_write(
        &slot.join(".in_use.previous/.generation"),
        record.generation_name().as_bytes(),
    )
    .unwrap();
    for name in ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"] {
        atomic_write(
            &slot.join(".in_use.previous").join(name),
            &fs::read(slot.join(record.generation_name()).join(name)).unwrap(),
        )
        .unwrap();
    }
    promotion::reconcile(&slot, &visible).unwrap();
    assert!(!slot.join(".in_use.previous").exists());
    assert!(
        visible
            .matches(&slot, &record, &slot.join("in_use"))
            .unwrap()
    );

    // c selected, link missing (copy equivalent active missing, previous missing) already covered.
    // c=None, view shows x. A finished generation is kept, an interrupted one is withdrawn.
    fs::remove_file(slot.join("cert.toml")).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let outcome = promotion::reconcile(&slot, &visible).unwrap();
    assert!(matches!(outcome, promotion::Reconciled::Unverified { .. }));
    assert!(
        visible
            .matches(&slot, &record, &slot.join("in_use"))
            .unwrap()
    );
    let journal = slot.join(record.generation_name()).join("operation.toml");
    let mut interrupted = read_journal(&journal).unwrap();
    interrupted.phase = IssuancePhase::Downloading;
    write_journal(&journal, &interrupted).unwrap();
    promotion::reconcile(&slot, &visible).unwrap();
    assert!(!slot.join("in_use").exists());

    // Refusal row: only previous remains with catalog None -> previous view mismatch.
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let record = copy_generation(&slot, 'a');
    visible.publish(&slot, &record).unwrap();
    fs::rename(slot.join("in_use"), slot.join(".in_use.previous")).unwrap();
    let error = promotion::reconcile(&slot, &visible).unwrap_err();
    assert!(
        matches!(&error, IssueError::Store(CertStoreError::Corrupt { file: StoreFile::View, path, detail }) if path == Path::new("certs/example.com/.in_use.previous") && *detail == "the previous view does not match the selection"),
        "{error:?}"
    );

    // Refusal row: active and previous both differ from the catalog selection -> view swap mismatch.
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    let second = copy_generation(&slot, 'b');
    let third = copy_generation(&slot, 'c');
    visible.publish(&slot, &first).unwrap();
    visible.publish(&slot, &second).unwrap();
    write_cert_config(&slot, &third);
    let error = promotion::reconcile(&slot, &visible).unwrap_err();
    assert!(
        matches!(&error, IssueError::Store(CertStoreError::Corrupt { file: StoreFile::View, path, detail }) if path == Path::new("certs/example.com/.in_use.previous") && *detail == "the view swap does not match the selection"),
        "{error:?}"
    );

    // Incomplete journal phase yields Unverified, not a lease failure, and writes nothing.
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let record = copy_generation(&slot, 'a');
    write_cert_config(&slot, &record);
    visible.publish(&slot, &record).unwrap();
    let journal = slot.join(record.generation_name()).join("operation.toml");
    let mut saved = read_journal(&journal).unwrap();
    saved.phase = IssuancePhase::Finalizing;
    write_journal(&journal, &saved).unwrap();
    let outcome = promotion::reconcile(&slot, &visible).unwrap();
    assert!(
        matches!(&outcome, promotion::Reconciled::Unverified { cause } if matches!(&cause, IssueError::Store(CertStoreError::Corrupt { file: StoreFile::Journal, detail, .. }) if *detail == "catalog selects an incomplete certificate generation")),
        "{outcome:?}"
    );
    assert_eq!(
        read_journal(&journal).unwrap().phase,
        IssuancePhase::Finalizing
    );
}

#[tokio::test]
async fn copy_view_active_mismatch_without_previous_is_rebuilt_from_the_catalog() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    let second = copy_generation(&slot, 'b');
    visible.publish(&slot, &first).unwrap();
    visible.publish(&slot, &second).unwrap();
    // Retain only the wrong active copy and select the other generation.
    fs::remove_dir_all(slot.join(".in_use.previous")).unwrap();
    write_cert_config(&slot, &first);
    promotion::reconcile(&slot, &visible).unwrap();
    assert!(
        visible
            .matches(&slot, &first, &slot.join("in_use"))
            .unwrap()
    );
}

#[tokio::test]
async fn unverified_committed_generation_keeps_lease_usable_and_only_blocks_completed_readers() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let generation = slot.join(current.generation_name());
    let journal = generation.join("operation.toml");
    // Simulate a crash after catalog commit but before the Completed journal write,
    // with a corrupt artifact reserved for verification.
    let mut saved = read_journal(&journal).unwrap();
    saved.phase = IssuancePhase::Downloading;
    write_journal(&journal, &saved).unwrap();
    atomic_write(&generation.join("ca.pem"), b"corrupt chain").unwrap();
    // Removing the certificate or listing deployments still gets the lease.
    let removal = fixture
        .store
        .prepare_removal(
            &current.name,
            removal::RemovalScope::Operation(current.operation_id.clone()),
        )
        .await
        .unwrap();
    removal.remove().await.unwrap();
    let _ = fixture.store.certificate_names().await.unwrap();
}

#[tokio::test]
async fn unverified_committed_generation_blocks_renewal_and_open_without_failing_lease() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let generation = slot.join(current.generation_name());
    let journal = generation.join("operation.toml");
    let mut saved = read_journal(&journal).unwrap();
    saved.phase = IssuancePhase::Downloading;
    write_journal(&journal, &saved).unwrap();
    // The corruption is caught (not silently repaired) by both readers.
    atomic_write(&generation.join("ca.pem"), b"corrupt chain").unwrap();
    let renew_error = fixture
        .store
        .renew_now(&current.name, &fixture.account)
        .await
        .err()
        .expect("renewal must refuse an unverified committed generation");
    assert!(
        matches!(
            renew_error,
            IssueError::Store(CertStoreError::Corrupt {
                file: StoreFile::Artifacts,
                ..
            })
        ),
        "{renew_error:?}"
    );
    let open_error = fixture
        .store
        .open(&current.name, &current.operation_id)
        .await
        .err()
        .expect("opening the generation must refuse it");
    assert!(matches!(
        open_error,
        IssueError::Store(CertStoreError::Corrupt {
            file: StoreFile::Artifacts,
            ..
        })
    ));
    assert_eq!(
        read_journal(&journal).unwrap().phase,
        IssuancePhase::Downloading
    );
}

#[tokio::test]
async fn empty_copy_active_and_previous_directories_are_cleaned_by_reconcile() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    write_cert_config(&slot, &first);
    visible.publish(&slot, &first).unwrap();
    // W5 may delete the marker before crashing, leaving an empty backup directory.
    let previous = slot.join(".in_use.previous");
    fs::create_dir(&previous).unwrap();
    crate::state_file::prepare_directory(&previous).unwrap();
    let outcome = promotion::reconcile(&slot, &visible).unwrap();
    assert!(matches!(outcome, promotion::Reconciled::Settled));
    assert!(!previous.exists());
    assert!(
        visible
            .matches(&slot, &first, &slot.join("in_use"))
            .unwrap()
    );
    // An empty active copy is likewise treated as missing and rebuilt from the catalog.
    fs::remove_dir_all(slot.join("in_use")).unwrap();
    fs::create_dir(slot.join("in_use")).unwrap();
    crate::state_file::prepare_directory(&slot.join("in_use")).unwrap();
    let outcome = promotion::reconcile(&slot, &visible).unwrap();
    assert!(matches!(outcome, promotion::Reconciled::Settled));
    assert!(
        visible
            .matches(&slot, &first, &slot.join("in_use"))
            .unwrap()
    );
    assert!(slot.join("in_use/.generation").is_file());
}

#[tokio::test]
async fn copy_backup_partial_deletion_is_preserved_if_selected_artifacts_are_corrupt() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    let first = copy_generation(&slot, 'a');
    let second = copy_generation(&slot, 'b');
    let mut pending = second.clone();
    pending.phase = IssuancePhase::Downloading;
    write_journal(
        &slot.join(second.generation_name()).join("operation.toml"),
        &pending,
    )
    .unwrap();
    visible.publish(&slot, &second).unwrap();
    write_cert_config(&slot, &second);
    // W5 crashed after deleting some files from the retained previous copy;
    // the remaining files still match the first generation.
    let backup = slot.join(".in_use.previous");
    fs::create_dir(&backup).unwrap();
    crate::state_file::prepare_directory(&backup).unwrap();
    atomic_write(
        backup.join(".generation").as_path(),
        first.generation_name().as_bytes(),
    )
    .unwrap();
    let first_cert = fs::read(slot.join(first.generation_name()).join("cert.pem")).unwrap();
    atomic_write(backup.join("cert.pem").as_path(), &first_cert).unwrap();
    atomic_write(
        &slot.join(second.generation_name()).join("ca.pem"),
        b"corrupt",
    )
    .unwrap();
    let outcome = promotion::reconcile(&slot, &visible).unwrap();
    assert!(backup.exists());
    assert_eq!(fs::read(backup.join("cert.pem")).unwrap(), first_cert);
    let promotion::Reconciled::Unverified { cause } = &outcome else {
        panic!("expected unverified: {outcome:?}");
    };
    assert!(
        matches!(
            cause,
            IssueError::Store(CertStoreError::Corrupt { path, .. })
                if path.ends_with(Path::new(&second.generation_name()).join("ca.pem"))
        ),
        "{cause:?}"
    );
    assert_eq!(
        read_journal(&slot.join(second.generation_name()).join("operation.toml"))
            .unwrap()
            .phase,
        IssuancePhase::Downloading
    );
}

#[tokio::test]
async fn complete_returns_unverified_cause_for_a_corrupt_committed_generation() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let generation = slot.join(current.generation_name());
    let journal = generation.join("operation.toml");
    let session = fixture
        .store
        .open(&current.name, &current.operation_id)
        .await
        .unwrap();
    let mut saved = read_journal(&journal).unwrap();
    saved.phase = IssuancePhase::Downloading;
    write_journal(&journal, &saved).unwrap();
    atomic_write(&generation.join("ca.pem"), b"corrupt chain").unwrap();
    let chain = leaf_for(&generation, &current.identifiers);
    let mut attempted = current.clone();
    attempted.phase = IssuancePhase::Completed;
    let error = session
        .complete(&attempted, chain.as_bytes())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            IssueError::Store(CertStoreError::Corrupt {
                file: StoreFile::Artifacts,
                path,
                detail,
            }) if path.ends_with("ca.pem")
                && *detail == "the artifacts do not match the chain"
        ),
        "{error:?}"
    );
    drop(session);
    assert_eq!(
        read_journal(&journal).unwrap().phase,
        IssuancePhase::Downloading
    );
}

#[tokio::test]
async fn failed_catalog_commit_restores_view_and_returns_the_original_error() {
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
    // Make cert.toml just below its 64 KiB limit so the CommitCatalog write
    // overflows only after adding `in_use`, failing after the view is published.
    let header = "# Managed by aster-acme. DO NOT EDIT this file.\n";
    let mut config = selection(&slot).unwrap();
    config.cert.solver_config = serde_json::json!({"padding": ""});
    let base = header.len() + toml::to_string_pretty(&config).unwrap().len();
    let padding = 64 * 1024 - 10 - base;
    assert!(padding > 100);
    config.cert.solver_config = serde_json::json!({"padding": "x".repeat(padding)});
    write_selection(&slot, &config).unwrap();
    assert_eq!(
        fs::metadata(slot.join("cert.toml")).unwrap().len(),
        (64 * 1024 - 10) as u64
    );
    let error = session
        .complete(&record, chain.as_bytes())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            IssueError::Store(CertStoreError::Corrupt {
                file: StoreFile::Configuration,
                path,
                detail,
            }) if path.ends_with("cert.toml") && *detail == "exceeds its size limit"
        ),
        "{error:?}"
    );
    assert!(
        publication::NATIVE
            .target(&slot.join("in_use"))
            .unwrap()
            .is_none()
    );
    assert_eq!(selection(&slot).unwrap().cert.in_use, None);
    assert_eq!(
        read_journal(&generation.join("operation.toml"))
            .unwrap()
            .phase,
        IssuancePhase::Downloading
    );
}
