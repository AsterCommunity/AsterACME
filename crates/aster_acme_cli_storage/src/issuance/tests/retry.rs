//! Metadata-only retry checkpoints protect against stale workers and duplicate accounting.
use crate::issuance::tests::order_url;
use crate::issuance::tests::{completed_generation, fixture, renewal};
use aster_acme::issuance::IssueLifecycle;
use aster_acme::storage::issuance::IssueStore;
use time::OffsetDateTime;

#[tokio::test]
async fn child_submission_evidence_blocks_new_orders_even_without_parent_retry_checkpoint() {
    use aster_acme::issuance::{IssueError, RequestFailure};
    for status in [None, Some(408), Some(429), Some(500)] {
        let f = fixture().await;
        let current = completed_generation(&f).await;
        let child = f.store.renew_now(&current.name, &f.account).await.unwrap();
        let mut pending = child.generation().await.unwrap().record;
        pending.lifecycle = match status {
            None => IssueLifecycle::OrderIntentSaved,
            Some(status) => IssueLifecycle::CreationFailed {
                failure: RequestFailure {
                    status,
                    problem: None,
                    retry_at: Some(OffsetDateTime::now_utc() + time::Duration::hours(1)),
                },
            },
        };
        child.save(&pending).await.unwrap();
        drop(child);
        let error = f
            .store
            .renew(
                &current.name,
                &renewal(&current.operation_id, true, None),
                &f.account,
            )
            .await
            .err()
            .unwrap();
        match status {
            None => assert!(matches!(error, IssueError::CreationUncertain)),
            // 408 and 429 are deferred alike: their CA deadline applies.
            Some(408 | 429) => assert!(matches!(error, IssueError::Transport(_))),
            Some(_) => assert!(matches!(error, IssueError::MutationUncertain(_))),
        }
        assert_eq!(
            f.store
                .query(aster_acme::storage::query::IssueQuery::default())
                .await
                .unwrap()
                .len(),
            2
        );
    }
}

#[tokio::test]
async fn definitive_creation_rejection_keeps_history_and_allows_a_fresh_renewal() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let child = f.store.renew_now(&current.name, &f.account).await.unwrap();
    let mut rejected = child.generation().await.unwrap().record;
    rejected.lifecycle = IssueLifecycle::CreationFailed {
        failure: aster_acme::issuance::RequestFailure {
            status: 400,
            problem: Some(
                serde_json::from_value(
                    serde_json::json!({"type": "urn:ietf:params:acme:error:malformed"}),
                )
                .unwrap(),
            ),
            retry_at: None,
        },
    };
    child.save(&rejected).await.unwrap();
    drop(child);
    let next = f.store.renew_now(&current.name, &f.account).await.unwrap();
    assert_ne!(
        next.generation().await.unwrap().record.operation_id,
        rejected.operation_id
    );
}

#[tokio::test]
async fn preparation_failure_is_compare_and_update_and_never_loads_private_material() {
    let mut f = fixture().await;
    // Both contenders must acquire the lease to test compare-and-update.
    // Durable I/O and worker scheduling on Windows can exceed the shared
    // fixture's 100 ms contention budget; timeout behavior is tested separately.
    f.store = crate::issuance::CliIssueStore::new(f.temp.path().into());
    let current = completed_generation(&f).await;
    let key = f
        .store
        .slot(&current.name)
        .join(current.generation_name())
        .join("private-key.pk8");
    std::fs::write(&key, b"unavailable key").unwrap();
    let now = OffsetDateTime::now_utc();
    let request = renewal(&current.operation_id, true, None);
    let (first, second) = tokio::join!(
        f.store
            .record_renewal_preparation_failure(&current, &request, now),
        f.store
            .record_renewal_preparation_failure(&current, &request, now),
    );
    let results = [first.unwrap(), second.unwrap()];
    assert_eq!(results.iter().filter(|state| state.is_some()).count(), 1);
    let saved = f
        .store
        .observe(&current.name, &current.operation_id)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let retry = saved.renewal_retry.unwrap();
    assert_eq!(retry.failures, 1);
    assert_eq!(retry.retry_at, Some(now + time::Duration::minutes(1)));
    assert_eq!(std::fs::read(&key).unwrap(), b"unavailable key");
}

#[tokio::test]
async fn preparation_failure_waits_for_the_certificate_lease_and_then_counts_once() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let key = f
        .store
        .slot(&current.name)
        .join(current.generation_name())
        .join("private-key.pk8");
    std::fs::write(&key, b"unavailable key").unwrap();
    let session = f
        .store
        .observe(&current.name, &current.operation_id)
        .await
        .unwrap();
    // The open session holds the certificate lease the retry update needs:
    // the update waits and records nothing while it is held.
    let before = session.generation().await.unwrap().record;
    let now = OffsetDateTime::now_utc();
    let request = renewal(&current.operation_id, true, None);
    let mut pending = Box::pin(
        f.store
            .record_renewal_preparation_failure(&current, &request, now),
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "the retry update must wait for the certificate lease"
    );
    let after = session.generation().await.unwrap().record;
    assert_eq!(after.operation_id, before.operation_id);
    assert!(after.renewal_retry.is_none());
    assert_eq!(std::fs::read(&key).unwrap(), b"unavailable key");
    drop(session);

    // Releasing the lease lets the waiting update count the failure once.
    let updated = pending.await.unwrap().unwrap();
    assert_eq!(updated.failures, 1);
}

#[tokio::test]
async fn stale_preparation_failure_does_not_overwrite_a_new_selected_generation() {
    let f = fixture().await;
    let old = completed_generation(&f).await;
    let current = completed_generation(&f).await;
    assert!(
        f.store
            .record_renewal_preparation_failure(
                &old,
                &renewal(&old.operation_id, true, None),
                OffsetDateTime::now_utc()
            )
            .await
            .unwrap()
            .is_none()
    );
    let saved = f
        .store
        .observe(&current.name, &current.operation_id)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap();
    assert!(saved.record.renewal_retry.is_none());
    assert!(saved.in_use());
}

#[tokio::test]
async fn preparation_failure_respects_normal_schedule_backoff_and_ca_deadline() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let now = OffsetDateTime::now_utc();
    assert!(
        f.store
            .record_renewal_preparation_failure(
                &current,
                &renewal(&current.operation_id, false, None),
                now
            )
            .await
            .unwrap()
            .is_none()
    );
    f.store
        .record_renewal_preparation_failure(
            &current,
            &renewal(&current.operation_id, true, None),
            now,
        )
        .await
        .unwrap()
        .unwrap();
    let session = f
        .store
        .observe(&current.name, &current.operation_id)
        .await
        .unwrap();
    let mut saved = session.generation().await.unwrap().record;
    drop(session);
    assert!(
        f.store
            .record_renewal_preparation_failure(
                &saved,
                &renewal(&saved.operation_id, false, None),
                now
            )
            .await
            .unwrap()
            .is_none()
    );
    saved.renewal_retry.as_mut().unwrap().ca_retry_at = Some(now + time::Duration::hours(1));
    let session = f
        .store
        .observe(&saved.name, &saved.operation_id)
        .await
        .unwrap();
    session.save(&saved).await.unwrap();
    drop(session);
    assert!(
        f.store
            .record_renewal_preparation_failure(
                &saved,
                &renewal(&saved.operation_id, true, None),
                now
            )
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn expired_early_renewal_does_not_override_future_renewal_schedule() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let child = f.store.renew_now(&current.name, &f.account).await.unwrap();
    let mut saved = child.generation().await.unwrap().record;
    saved.lifecycle = IssueLifecycle::Authorizing {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order/early")
            .unwrap(),
    };
    saved.order=Some(serde_json::from_value(serde_json::json!({"status":"pending","expires":"2000-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":[],"finalize":"https://ca.example/finalize"})).unwrap());
    child.save(&saved).await.unwrap();
    drop(child);
    let result = f
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, false, None),
            &f.account,
        )
        .await
        .unwrap();
    assert!(matches!(
        result,
        crate::issuance::RenewalPreparation::NotDue(_)
    ));
    assert_eq!(
        f.store
            .query(aster_acme::storage::query::IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn finalize_rejection_retry_after_blocks_new_generation_even_with_now() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let child = f.store.renew_now(&current.name, &f.account).await.unwrap();
    let mut saved = child.generation().await.unwrap().record;
    saved.lifecycle = IssueLifecycle::CsrRejected {
        order_url: order_url(),
        failure: aster_acme::issuance::RequestFailure {
            status: 429,
            problem: None,
            retry_at: Some(OffsetDateTime::now_utc() + time::Duration::hours(1)),
        },
    };
    child.save(&saved).await.unwrap();
    drop(child);
    assert!(matches!(
        f.store
            .renew(
                &current.name,
                &renewal(&current.operation_id, true, None),
                &f.account
            )
            .await,
        Err(aster_acme::issuance::IssueError::Transport(_))
    ));
    assert_eq!(
        f.store
            .query(aster_acme::storage::query::IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn an_unsafe_provider_registry_is_a_storage_failure_that_creates_no_generation() {
    use aster_acme::issuance::IssueError;
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let path = crate::toml_file::object_lock(
        f.temp.path(),
        crate::toml_file::ObjectKind::Provider,
        ".registry",
    )
    .unwrap();
    // Contention maps to LeaseUnavailable(ProviderRegistry) through crate::toml_file::lease_error,
    // covered without waiting in toml_file tests.

    let directory = path.parent().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::write(directory, b"not a directory").unwrap();
    let unsafe_registry = f
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, true, None),
            &f.account,
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(unsafe_registry, IssueError::Store(_)));
    assert_eq!(
        f.store
            .query(aster_acme::storage::query::IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1,
        "the failure must not create a renewal generation"
    );
}

#[tokio::test]
async fn expired_finalize_does_not_bypass_the_journaled_ca_deadline_after_restart() {
    use aster_acme::issuance::{IssueError, PollWaitSource};
    use aster_acme::renewal::admission::AdmissionError;
    let f = fixture().await;
    let selected = completed_generation(&f).await;
    let session = f.store.renew_now(&selected.name, &f.account).await.unwrap();
    let mut child = session.generation().await.unwrap().record;
    child.lifecycle = IssueLifecycle::FinalizeDeferred {
        order_url: order_url(),
    };
    child.order = Some(
        serde_json::from_value(crate::issuance::tests::order(
            &f.server,
            "ready",
            Some("1970-01-01T00:00:00Z"),
        ))
        .unwrap(),
    );
    child.poll_wait_source = Some(PollWaitSource::RetryAfter);
    child.next_poll_at = Some(OffsetDateTime::now_utc() + time::Duration::hours(1));
    session.save(&child).await.unwrap();
    drop(session);
    let result = f.store.renew_now(&selected.name, &f.account).await;
    assert!(matches!(
        result,
        Err(IssueError::RenewalAdmission(AdmissionError::CaBackoff))
    ));
    assert_eq!(
        f.store
            .query(aster_acme::storage::query::IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
}
