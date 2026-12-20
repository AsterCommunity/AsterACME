//! Storage failures are typed where they happen: lease contention, account
//! state, missing selections and unusable lock files each keep their own variant.
use crate::issuance::tests::*;
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile};

#[tokio::test]
async fn inactive_account_is_rejected_before_any_generation_is_written() {
    let fixture = fixture().await;
    let mut account = fixture.account.clone();
    account.lifecycle = aster_acme_core::account::AccountLifecycle::RegistrationPending;
    let error = fixture.store.create(&request(), &account).await.err();
    assert!(
        matches!(
            &error,
            Some(IssueError::Store(CertStoreError::InactiveAccount { account }))
                if *account == request().account_name
        ),
        "{error:?}"
    );
    assert!(
        !fixture
            .store
            .slot(&request().name)
            .join("cert.toml")
            .exists()
    );
}

#[tokio::test]
async fn an_unknown_operation_is_not_found_rather_than_a_storage_fault() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let error = fixture
        .store
        .prepare_removal(
            &record.name,
            removal::RemovalScope::Operation("A".repeat(43)),
        )
        .await
        .err();
    assert!(
        matches!(
            &error,
            Some(IssueError::Store(CertStoreError::NotFound {
                entry: StoreEntry::Request(operation),
                path,
            })) if *operation == "A".repeat(43) && *path == shown(&fixture, fixture.store.slot(&record.name))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_session_holds_the_certificate_lease_and_an_unusable_lock_is_a_store_error() {
    let fixture = fixture().await;
    let held = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    // The session holds the certificate lease; another handle sees it held.
    let lock = toml_file::object_lock(
        &fixture.store.root,
        toml_file::ObjectKind::Certificate,
        request().name.as_str(),
    )
    .unwrap();
    assert_eq!(
        toml_file::round(
            &toml_file::open_lock(&lock).unwrap(),
            toml_file::LockMode::Exclusive
        ),
        Ok(toml_file::Round::Held)
    );
    drop(held);

    // A directory where the lock file belongs cannot be opened as a lock.
    let other = CertificateName::new("blocked.example").unwrap();
    let lock = toml_file::object_lock(
        &fixture.store.root,
        toml_file::ObjectKind::Certificate,
        other.as_str(),
    )
    .unwrap();
    fs::create_dir(&lock).unwrap();
    let mut blocked = request();
    blocked.name = other;
    let error = fixture.store.create(&blocked, &fixture.account).await.err();
    assert!(
        matches!(
            &error,
            Some(IssueError::Store(CertStoreError::Io {
                file: StoreFile::Lock,
                path,
                ..
            })) if *path == shown(&fixture, &lock)
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_saved_chain_that_fails_its_checks_is_corrupt_artifacts() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let mut record = session.generation().await.unwrap().record;
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    let (chain, _) = test_chain(&generation, &record.identifiers, "Saved CA");
    record.phase = IssuancePhase::Completed;
    session.complete(&record, chain.as_bytes()).await.unwrap();
    drop(session);
    atomic_write(
        &generation.join("fullchain.pem"),
        b"not a certificate chain",
    )
    .unwrap();
    let error = fixture
        .store
        .open_revocation(&record.name, &record.operation_id)
        .await
        .err();
    assert!(
        matches!(
            &error,
            Some(IssueError::Store(CertStoreError::Corrupt {
                file: StoreFile::Artifacts,
                path,
                ..
            })) if *path == shown(&fixture, generation.join("fullchain.pem"))
        ),
        "{error:?}"
    );
}
