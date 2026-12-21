//! The scheduler, `renew`, the backoff checkpoint and previews decide from one
//! renewal snapshot per certificate.
use crate::issuance::tests::*;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};

fn due_query(now: time::OffsetDateTime) -> IssueQuery {
    IssueQuery {
        in_use: Some(true),
        renewal_due_at: Some(now),
        ..IssueQuery::default()
    }
}

async fn named(fixture: &Fixture, name: &str) -> IssueRecord {
    let mut issue = request();
    issue.name = CertificateName::new(name).unwrap();
    let session = fixture
        .store
        .create(&issue, &fixture.account)
        .await
        .unwrap();
    complete(fixture, session.as_ref()).await
}

// A resumable renewal makes a certificate due before its renewal time. When its
// preparation fails before a generation opens (the local account was removed),
// the failure is checkpointed like any other admitted attempt: the scheduler
// stops selecting it until the backoff elapses, so it is counted once.
#[tokio::test]
async fn a_failed_resumable_renewal_before_renew_at_is_counted_once() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let now = time::OffsetDateTime::now_utc();
    assert!(current.renewal.as_ref().unwrap().renew_at > now);
    drop(
        fixture
            .store
            .renew_now(&current.name, &fixture.account)
            .await
            .unwrap(),
    );
    let selected = fixture.store.query(due_query(now)).await.unwrap();
    assert_eq!(selected.len(), 1);
    let scheduled = renewal(&current.operation_id, false, None);
    let first = fixture
        .store
        .record_renewal_preparation_failure(&selected[0].record, &scheduled, now)
        .await
        .unwrap()
        .expect("the selected attempt's failure is checkpointed");
    assert_eq!(first.failures, 1);
    assert!(
        fixture
            .store
            .query(due_query(now))
            .await
            .unwrap()
            .is_empty()
    );
    // A second failure inside the backoff is not admitted, so it is not counted.
    let saved = fixture
        .store
        .renewal_snapshot(&current.name)
        .await
        .unwrap()
        .generations()
        .iter()
        .find(|generation| generation.in_use())
        .unwrap()
        .record
        .clone();
    assert!(
        fixture
            .store
            .record_renewal_preparation_failure(&saved, &scheduled, now)
            .await
            .unwrap()
            .is_none()
    );
}

// One certificate's unreadable history neither hides it nor stops the others:
// the due query still offers it, `renew` reports its error, and the other
// certificate renews.
#[tokio::test]
async fn an_unreadable_history_fails_only_its_own_certificate() {
    let fixture = fixture().await;
    let broken = named(&fixture, "broken").await;
    let healthy = named(&fixture, "healthy").await;
    let child = fixture
        .store
        .renew_now(&broken.name, &fixture.account)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let journal = fixture
        .store
        .slot(&broken.name)
        .join(child.generation_name())
        .join("operation.toml");
    atomic_write(&journal, b"not a journal").unwrap();
    let later = [&broken, &healthy]
        .iter()
        .map(|record| record.renewal.as_ref().unwrap().renew_at)
        .max()
        .unwrap()
        + time::Duration::seconds(1);
    let mut selected = fixture
        .store
        .query(due_query(later))
        .await
        .unwrap()
        .into_iter()
        .map(|generation| generation.record.operation_id)
        .collect::<Vec<_>>();
    selected.sort();
    let mut expected = vec![broken.operation_id.clone(), healthy.operation_id.clone()];
    expected.sort();
    assert_eq!(selected, expected);
    assert!(matches!(
        fixture.store.renewal_snapshot(&broken.name).await,
        Err(IssueError::Store(CertStoreError::Corrupt {
            file: StoreFile::Journal,
            ..
        }))
    ));
    assert!(matches!(
        fixture
            .store
            .renew(
                &broken.name,
                &renewal(&broken.operation_id, true, None),
                &fixture.account,
            )
            .await,
        Err(IssueError::Store(CertStoreError::Corrupt {
            file: StoreFile::Journal,
            ..
        }))
    ));
    assert!(matches!(
        fixture
            .store
            .renew(
                &healthy.name,
                &renewal(&healthy.operation_id, true, None),
                &fixture.account,
            )
            .await,
        Ok(RenewalPreparation::Ready { .. })
    ));
}

// A crash after the catalog commit leaves in_use at Promoting. `renew`
// finishes that download before admission; the preview verifies it read-only
// and reaches the same decision, and a corrupt download fails both.
#[tokio::test]
async fn the_preview_of_a_committed_download_matches_renew() {
    for (due, corrupt) in [(false, false), (true, false), (true, true)] {
        let fixture = fixture().await;
        let mut committed = completed_generation(&fixture).await;
        let generation = fixture
            .store
            .slot(&committed.name)
            .join(committed.generation_name());
        committed.lifecycle = promoting();
        let now = time::OffsetDateTime::now_utc();
        committed.renewal.as_mut().unwrap().renew_at = if due {
            now - time::Duration::seconds(1)
        } else {
            now + time::Duration::days(1)
        };
        write_journal(&generation.join("operation.toml"), &committed).unwrap();
        if corrupt {
            atomic_write(&generation.join("ca.pem"), b"corrupt chain").unwrap();
        }
        let request = renewal(&committed.operation_id, false, None);
        let preview = fixture
            .store
            .renewal_snapshot(&committed.name)
            .await
            .and_then(|snapshot| snapshot.preview(&request, &fixture.account, now));
        assert!(
            matches!(
                read_journal(&generation.join("operation.toml"))
                    .unwrap()
                    .lifecycle,
                IssueLifecycle::Promoting { .. }
            ),
            "preview must not write the committed journal"
        );
        let renewed = fixture
            .store
            .renew(&committed.name, &request, &fixture.account)
            .await;
        match (preview, renewed) {
            (Ok(RenewalPreview::NotDue), Ok(RenewalPreparation::NotDue(_))) => assert!(!due),
            (Ok(RenewalPreview::Due), Ok(RenewalPreparation::Ready { .. })) => assert!(due),
            (Err(preview), Err(renewed)) => {
                assert!(corrupt);
                for error in [preview, renewed] {
                    assert!(matches!(
                        error,
                        IssueError::Store(CertStoreError::Corrupt {
                            file: StoreFile::Artifacts,
                            ..
                        })
                    ));
                }
            }
            (preview, renewed) => panic!(
                "due={due} corrupt={corrupt}: preview {:?} but renew {:?}",
                preview,
                renewed.map(|_| ())
            ),
        }
    }
}

// A crash between publishing a renewed view and committing the catalog leaves
// `in_use` one generation ahead. Every lease restores the selected view first,
// so `renew` resumes the unfinished renewal; the preview and the due query say so.
#[tokio::test]
async fn the_preview_of_a_view_ahead_of_the_catalog_matches_renew() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let child = fixture
        .store
        .renew_now(&current.name, &fixture.account)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let slot = fixture.store.slot(&current.name);
    for file in ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"] {
        let bytes = std::fs::read(slot.join(current.generation_name()).join(file)).unwrap();
        atomic_write(&slot.join(child.generation_name()).join(file), &bytes).unwrap();
    }
    publication::NATIVE.publish(&slot, &child).unwrap();
    assert!(
        !publication::NATIVE
            .matches(&slot, &current, &slot.join("in_use"))
            .unwrap()
    );

    let now = time::OffsetDateTime::now_utc();
    let request = renewal(&current.operation_id, false, None);
    let snapshot = fixture.store.renewal_snapshot(&current.name).await.unwrap();
    assert!(snapshot.due(now).unwrap());
    assert!(matches!(
        snapshot.preview(&request, &fixture.account, now),
        Ok(RenewalPreview::Due)
    ));
    let RenewalPreparation::Ready { session, .. } = fixture
        .store
        .renew(&current.name, &request, &fixture.account)
        .await
        .unwrap()
    else {
        panic!("the unfinished renewal must resume");
    };
    assert_eq!(
        session.generation().await.unwrap().record.operation_id,
        child.operation_id
    );
    assert!(
        publication::NATIVE
            .matches(&slot, &current, &slot.join("in_use"))
            .unwrap()
    );
}

// A certificate whose snapshot cannot decide due-ness fails only its own
// candidate: the batch due query still offers it for renew to report the error
// and continues with the healthy certificates.
#[tokio::test]
async fn an_inconsistent_view_fails_only_its_own_due_query_candidate() {
    let fixture = fixture().await;
    let broken = named(&fixture, "broken").await;
    let healthy = named(&fixture, "healthy").await;
    let slot = fixture.store.slot(&broken.name);
    let active = slot.join("in_use");
    publication::NATIVE.remove(&active).unwrap();
    match crate::state_file::VIEW_KIND {
        crate::state_file::ViewKind::Link => {
            #[cfg(unix)]
            std::os::unix::fs::symlink("missing-generation", &active).unwrap();
        }
        crate::state_file::ViewKind::Copy => {
            fs::create_dir(&active).unwrap();
            crate::state_file::prepare_directory(&active).unwrap();
            atomic_write(&active.join(".generation"), b"missing-generation").unwrap();
        }
    }
    let later = [&broken, &healthy]
        .iter()
        .map(|record| record.renewal.as_ref().unwrap().renew_at)
        .max()
        .unwrap()
        + time::Duration::seconds(1);
    let mut selected = fixture
        .store
        .query(due_query(later))
        .await
        .unwrap()
        .into_iter()
        .map(|generation| generation.record.operation_id)
        .collect::<Vec<_>>();
    selected.sort();
    let mut expected = vec![broken.operation_id.clone(), healthy.operation_id.clone()];
    expected.sort();
    assert_eq!(selected, expected);
    assert!(matches!(
        fixture
            .store
            .renew(
                &broken.name,
                &renewal(&broken.operation_id, true, None),
                &fixture.account,
            )
            .await,
        Err(IssueError::Store(CertStoreError::Corrupt {
            file: StoreFile::Configuration,
            ..
        }))
    ));
    assert!(matches!(
        fixture
            .store
            .renew(
                &healthy.name,
                &renewal(&healthy.operation_id, true, None),
                &fixture.account,
            )
            .await,
        Ok(RenewalPreparation::Ready { .. })
    ));
}

#[tokio::test]
async fn due_reports_an_inconsistent_view_like_admission() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let active = slot.join("in_use");
    publication::NATIVE.remove(&active).unwrap();
    match crate::state_file::VIEW_KIND {
        crate::state_file::ViewKind::Link => {
            #[cfg(unix)]
            std::os::unix::fs::symlink("missing-generation", &active).unwrap();
        }
        crate::state_file::ViewKind::Copy => {
            fs::create_dir(&active).unwrap();
            crate::state_file::prepare_directory(&active).unwrap();
            atomic_write(&active.join(".generation"), b"missing-generation").unwrap();
        }
    }
    let now = time::OffsetDateTime::now_utc();
    let snapshot = fixture.store.renewal_snapshot(&current.name).await.unwrap();
    let request = renewal(&current.operation_id, false, None);
    let preview_error = snapshot
        .preview(&request, &fixture.account, now)
        .unwrap_err();
    let due_error = snapshot.due(now).unwrap_err();
    assert!(
        matches!(
            &due_error,
            IssueError::Store(CertStoreError::Corrupt { path, detail, .. })
                if path == std::path::Path::new("certs/example.com/cert.toml")
                    && *detail == "the in_use selection is inconsistent"
        ),
        "{due_error:?}"
    );
    assert_eq!(due_error.to_string(), preview_error.to_string());
}

#[tokio::test]
async fn a_selected_download_without_promotion_evidence_is_not_a_committed_snapshot() {
    let fixture = fixture().await;
    let mut record = completed_generation(&fixture).await;
    let path = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name())
        .join("operation.toml");
    record.lifecycle = IssueLifecycle::Downloading {
        order_url: order_url(),
    };
    for version in [1, 2] {
        for missing in ["selected_chain", "renewal"] {
            let mut incomplete = record.clone();
            if missing == "renewal" {
                incomplete.renewal = None;
            } else {
                incomplete.selected_chain = None;
            }
            write_journal(&path, &incomplete).unwrap();
            if version == 1 {
                let mut legacy: toml::Table =
                    std::fs::read_to_string(&path).unwrap().parse().unwrap();
                legacy.insert("version".into(), 1.into());
                let operation = legacy["operation"].as_table_mut().unwrap();
                let lifecycle = operation.remove("lifecycle").unwrap();
                operation.insert("phase".into(), "downloading".into());
                operation.insert("order_url".into(), lifecycle["order_url"].clone());
                operation.insert("new_order_intent_saved".into(), true.into());
                operation.insert("finalize_submitted".into(), "submitted".into());
                atomic_write(&path, toml::to_string(&legacy).unwrap().as_bytes()).unwrap();
            }
            assert!(matches!(
                read_journal(&path).unwrap().lifecycle,
                IssueLifecycle::Downloading { .. }
            ));
            let before = std::fs::read(&path).unwrap();
            let result = fixture.store.renewal_snapshot(&record.name).await;
            assert!(
                matches!(
                    result,
                    Err(IssueError::Store(CertStoreError::Corrupt {
                        file: StoreFile::Journal,
                        detail: "in_use names a generation outside publication",
                        ..
                    }))
                ),
                "selected v{version} download missing {missing}: {result:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }
}
