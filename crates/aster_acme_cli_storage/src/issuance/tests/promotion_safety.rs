//! Recovery must not discard evidence or release a lock while detached IO runs.
use crate::issuance::tests::*;
use crate::issuance::{promotion, publication::Publication};
use crate::state_file::ViewKind;

#[test]
fn cancelled_reconciliation_keeps_the_lease_until_its_blocking_worker_finishes() {
    use std::future::{Future as _, poll_fn};
    use std::task::Poll;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let store = CliIssueStore::new(temp.path().into());
    let name = CertificateName::new("example.com").unwrap();
    runtime.block_on(async {
        let lease = store.lock(&name).await.unwrap();
        let (started, ready) = std::sync::mpsc::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            resume.recv().unwrap();
        });
        ready.recv().unwrap();
        let mut reconciliation = Box::pin(store.reconcile_lease(&name, Arc::clone(&lease)));
        poll_fn(|cx| {
            assert!(reconciliation.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(reconciliation);
        drop(lease);
        let path = crate::toml_file::object_lock(
            temp.path(),
            crate::toml_file::ObjectKind::Certificate,
            name.as_str(),
        )
        .unwrap();
        let probe = crate::toml_file::open_lock(&path).unwrap();
        assert_eq!(
            crate::toml_file::round(&probe, crate::toml_file::LockMode::Exclusive).unwrap(),
            crate::toml_file::Round::Held
        );
        release.send(()).unwrap();
        blocker.await.unwrap();
        // A job queued after reconciliation completes only after its lease drops.
        tokio::task::spawn_blocking(|| {}).await.unwrap();
        assert_eq!(
            crate::toml_file::round(&probe, crate::toml_file::LockMode::Exclusive).unwrap(),
            crate::toml_file::Round::Acquired
        );
        probe.unlock().unwrap();
    });
}

#[tokio::test]
async fn selected_nonpublication_phases_are_observable_but_not_executable() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let slot = f.store.slot(&current.name);
    let journal = slot.join(current.generation_name()).join("operation.toml");
    for phase in [IssuancePhase::CreatingOrder, IssuancePhase::Finalizing] {
        let mut saved = current.clone();
        saved.phase = phase;
        write_journal(&journal, &saved).unwrap();
        let bytes = fs::read(&journal).unwrap();
        assert!(
            f.store
                .open(&current.name, &current.operation_id)
                .await
                .is_err()
        );
        assert!(f.store.lease(&current.name).await.is_ok());
        assert_eq!(fs::read(&journal).unwrap(), bytes);
    }
}

#[tokio::test]
async fn incomplete_selection_never_rebuilds_a_missing_view() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let slot = f.store.slot(&current.name);
    publication::NATIVE.remove(&slot.join("in_use")).unwrap();
    let mut saved = current.clone();
    saved.phase = IssuancePhase::Finalizing;
    let journal = slot.join(current.generation_name()).join("operation.toml");
    write_journal(&journal, &saved).unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &publication::NATIVE).unwrap(),
        promotion::Reconciled::Unverified { .. }
    ));
    assert!(!slot.join("in_use").exists());
    assert_eq!(
        read_journal(&journal).unwrap().phase,
        IssuancePhase::Finalizing
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unselected_links_are_removed_only_for_valid_interrupted_promotions() {
    let f = fixture().await;
    let completed = completed_generation(&f).await;
    let slot = f.store.slot(&completed.name);
    let active = slot.join("in_use");
    let mut config = selection(&slot).unwrap();
    config.cert.in_use = None;
    write_selection(&slot, &config).unwrap();
    fs::remove_file(&active).unwrap();
    std::os::unix::fs::symlink("notes", &active).unwrap();
    for has_catalog in [true, false] {
        if !has_catalog {
            fs::remove_file(slot.join("cert.toml")).unwrap();
        }
        assert!(matches!(
            promotion::reconcile(&slot, &publication::NATIVE).unwrap(),
            promotion::Reconciled::Unverified { .. }
        ));
        assert_eq!(fs::read_link(&active).unwrap(), Path::new("notes"));
        assert!(f.store.lease(&completed.name).await.is_ok());
    }
    write_selection(&slot, &config).unwrap();
    fs::remove_file(&active).unwrap();
    std::os::unix::fs::symlink(completed.generation_name(), &active).unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &publication::NATIVE).unwrap(),
        promotion::Reconciled::Unverified { .. }
    ));
    let mut pending = completed;
    pending.phase = IssuancePhase::Downloading;
    write_journal(
        &slot.join(pending.generation_name()).join("operation.toml"),
        &pending,
    )
    .unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &publication::NATIVE).unwrap(),
        promotion::Reconciled::Settled
    ));
    assert!(!active.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn renewal_preview_matches_the_generation_observed_with_its_link_view() {
    let f = fixture().await;
    let first = completed_generation(&f).await;
    let second = completed_generation(&f).await;
    let slot = f.store.slot(&first.name);
    assert!(!promotion::view_matches_after_reconcile(&slot, &first, &publication::NATIVE).unwrap());
    assert!(promotion::view_matches_after_reconcile(&slot, &second, &publication::NATIVE).unwrap());
}

#[tokio::test]
async fn corrupt_source_keeps_previous_copy_and_the_downloading_journal() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let slot = f.store.slot(&current.name);
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    publication::NATIVE.remove(&slot.join("in_use")).unwrap();
    visible.publish(&slot, &current).unwrap();
    let previous = slot.join(".in_use.previous");
    fs::rename(slot.join("in_use"), &previous).unwrap();
    fs::create_dir(slot.join("in_use")).unwrap();
    crate::state_file::prepare_directory(&slot.join("in_use")).unwrap();
    // Keep a known-good backup, with only an empty active view and corrupt source.
    let generation = slot.join(current.generation_name());
    let mut saved = current.clone();
    saved.phase = IssuancePhase::Downloading;
    write_journal(&generation.join("operation.toml"), &saved).unwrap();
    atomic_write(&generation.join("ca.pem"), b"corrupt").unwrap();
    let before = fs::read(previous.join("cert.pem")).unwrap();
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Unverified { .. }
    ));
    assert_eq!(fs::read(previous.join("cert.pem")).unwrap(), before);
    assert!(slot.join("in_use").is_dir());
    assert_eq!(
        read_journal(&generation.join("operation.toml"))
            .unwrap()
            .phase,
        IssuancePhase::Downloading
    );
}

#[tokio::test]
async fn failed_catalog_commit_preserves_the_current_view_if_rollback_cannot_be_verified() {
    let f = fixture().await;
    let first = completed_generation(&f).await;
    let second = completed_generation(&f).await;
    let slot = f.store.slot(&first.name);
    let current = slot.join("in_use");
    let mut config = selection(&slot).unwrap();
    config.cert.in_use = Some(first.operation_id.clone());
    write_selection(&slot, &config).unwrap();
    let visible = &publication::NATIVE;
    if visible.kind == ViewKind::Copy {
        visible.remove(&current).unwrap();
        visible.publish(&slot, &first).unwrap();
        visible.publish(&slot, &second).unwrap();
    }
    let generation = slot.join(first.generation_name());
    let corrupt_artifact = if visible.kind == ViewKind::Copy {
        slot.join(".in_use.previous/cert.pem")
    } else {
        generation.join("cert.pem")
    };
    atomic_write(&corrupt_artifact, b"corrupt").unwrap();
    let mut record = first.clone();
    let mut run = promotion::PromotionRun::new(&slot, &generation, &mut record, b"", b"");
    assert!(matches!(
        run.apply_effect(promotion::PromotionEffect::RestoreView),
        Err(IssueError::Store(CertStoreError::Corrupt {
            path,
            ..
        })) if path.ends_with("cert.pem") || path.ends_with(".in_use.previous")
    ));
    assert!(visible.matches(&slot, &second, &current).unwrap());
    assert_eq!(fs::read(corrupt_artifact).unwrap(), b"corrupt");
}

#[tokio::test]
async fn staged_copy_repair_finishes_after_the_old_active_was_moved_away() {
    let f = fixture().await;
    let first = completed_generation(&f).await;
    let second = completed_generation(&f).await;
    let slot = f.store.slot(&first.name);
    publication::NATIVE.remove(&slot.join("in_use")).unwrap();
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    visible.publish(&slot, &first).unwrap();
    // Recovery was rebuilding the selected second generation, and stopped
    // after renaming the wrong active to previous but before installing stage.
    let stage = slot.join(format!(".in_use-{}", second.operation_id));
    fs::create_dir(&stage).unwrap();
    crate::state_file::prepare_directory(&stage).unwrap();
    atomic_write(
        &stage.join(".generation"),
        second.generation_name().as_bytes(),
    )
    .unwrap();
    for name in ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"] {
        atomic_write(
            &stage.join(name),
            &fs::read(slot.join(second.generation_name()).join(name)).unwrap(),
        )
        .unwrap();
    }
    fs::rename(slot.join("in_use"), slot.join(".in_use.previous")).unwrap();
    let extra = stage.join("user.txt");
    fs::write(&extra, b"keep").unwrap();
    assert!(promotion::view_matches_after_reconcile(&slot, &second, &visible).is_err());
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Unverified { .. }
    ));
    assert_eq!(fs::read(&extra).unwrap(), b"keep");
    assert!(slot.join(".in_use.previous").is_dir());
    assert!(!slot.join("in_use").exists());
    fs::remove_file(extra).unwrap();
    assert!(promotion::view_matches_after_reconcile(&slot, &second, &visible).unwrap());
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Settled
    ));
    assert!(
        visible
            .matches(&slot, &second, &slot.join("in_use"))
            .unwrap()
    );
    assert!(!slot.join(".in_use.previous").exists());
    assert!(!stage.exists());
}

#[tokio::test]
async fn copy_preview_requires_the_journal_for_the_view_it_would_replace() {
    let f = fixture().await;
    let previous = completed_generation(&f).await;
    let current = completed_generation(&f).await;
    let slot = f.store.slot(&current.name);
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    publication::NATIVE.remove(&slot.join("in_use")).unwrap();
    visible.publish(&slot, &previous).unwrap();
    let journal = slot.join(previous.generation_name()).join("operation.toml");
    fs::remove_file(&journal).unwrap();
    assert!(promotion::view_matches_after_reconcile(&slot, &current, &visible).is_err());
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Unverified { .. }
    ));
    assert!(
        visible
            .matches(&slot, &previous, &slot.join("in_use"))
            .unwrap()
    );
    write_journal(&journal, &previous).unwrap();
    assert!(promotion::view_matches_after_reconcile(&slot, &current, &visible).unwrap());
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Settled
    ));
    assert!(
        visible
            .matches(&slot, &current, &slot.join("in_use"))
            .unwrap()
    );
    assert!(promotion::view_matches_after_reconcile(&slot, &current, &visible).unwrap());
}

#[tokio::test]
async fn preview_checks_the_previous_copy_it_would_restore() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let slot = f.store.slot(&current.name);
    let visible = Publication {
        kind: ViewKind::Copy,
    };
    publication::NATIVE.remove(&slot.join("in_use")).unwrap();
    visible.publish(&slot, &current).unwrap();
    let previous = slot.join(".in_use.previous");
    fs::rename(slot.join("in_use"), &previous).unwrap();
    atomic_write(&previous.join("cert.pem"), b"corrupt copy").unwrap();
    assert!(promotion::view_matches_after_reconcile(&slot, &current, &visible).is_err());
    assert!(matches!(
        promotion::reconcile(&slot, &visible).unwrap(),
        promotion::Reconciled::Unverified { .. }
    ));
    assert!(!slot.join("in_use").exists());
    assert_eq!(
        fs::read(previous.join("cert.pem")).unwrap(),
        b"corrupt copy"
    );
}
