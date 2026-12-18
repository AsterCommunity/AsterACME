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
