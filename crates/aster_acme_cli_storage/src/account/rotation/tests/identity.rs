use crate::account::rotation::tests::{post_count, setup};
use aster_acme::account::{AccountError, AccountService, MismatchKind};
use aster_acme::storage::account::AccountRotationStore;
use aster_acme_core::account::{AccountLifecycle, KeyRotation, KeyRotationPhase};
use std::time::Duration;

#[tokio::test]
async fn offline_commit_checks_snapshot_confirmation_and_staged_thumbprint() {
    let fixture = setup(Duration::from_secs(3)).await;
    let store = fixture.store.as_ref();
    let directory = &fixture.before.directory_url;
    let session = store.rotation(directory).await.unwrap();
    let staged = session.stage(None).await.unwrap();
    let thumbprint = staged.jwk().unwrap().thumbprint().unwrap();
    let proposal = |phase, new_thumbprint| {
        let mut record = fixture.before.clone();
        record.lifecycle = AccountLifecycle::Rotating {
            url: record.lifecycle.url().unwrap().clone(),
            rotation: KeyRotation {
                phase,
                new_thumbprint,
            },
        };
        record
    };
    let pending = proposal(KeyRotationPhase::Pending, thumbprint.clone());
    session.save(&pending).await.unwrap();
    drop(session);
    let finish = async |snapshot: &aster_acme::account::AccountRecord| {
        AccountService::finalize_confirmed_rotation(store, directory, snapshot, None).await
    };
    assert!(
        matches!(
            finish(&pending).await,
            Err(AccountError::IdentityMismatch(MismatchKind::Snapshot))
        ),
        "unconfirmed snapshot"
    );
    assert_eq!(store.metadata().await.unwrap(), Some(pending));
    let wrong = proposal(KeyRotationPhase::Confirmed, "x".repeat(43));
    store.save(&wrong).await.unwrap();
    assert!(
        matches!(
            finish(&wrong).await,
            Err(AccountError::IdentityMismatch(MismatchKind::StagedKey))
        ),
        "journal thumbprint"
    );
    let confirmed = proposal(KeyRotationPhase::Confirmed, thumbprint);
    store.save(&confirmed).await.unwrap();
    assert!(
        matches!(
            finish(&wrong).await,
            Err(AccountError::IdentityMismatch(MismatchKind::Snapshot))
        ),
        "stale confirmation"
    );
    assert_eq!(store.metadata().await.unwrap(), Some(confirmed.clone()));
    let committed = finish(&confirmed).await.unwrap();
    assert_eq!(committed.lifecycle, fixture.before.lifecycle);
    assert_eq!(store.metadata().await.unwrap(), Some(committed));
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        0
    );
}
