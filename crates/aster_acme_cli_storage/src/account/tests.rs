//! Local durability, locking, permissions and key identity tests.

use crate::account::*;
use crate::inventory;
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::storage::account::{AccountStoreErrorKind, KeyAccess};
use aster_acme::storage::query::AccountQuery;
use aster_acme_core::account::AccountRecordState;
use std::time::Duration;
use tokio::time::sleep;

#[tokio::test]
async fn account_file_initialization_uses_library_owned_stable_identity() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "work").unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let signer = store
        .signer(&directory, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let record = store.metadata().await.unwrap().unwrap();
    assert_eq!(
        record.account_id,
        aster_acme::account::AccountRecord::stable_id(
            &directory,
            &signer.jwk().unwrap().thumbprint().unwrap(),
        )
    );
}

#[tokio::test]
async fn timestamp_metadata_roundtrips_without_inventing_unknown_values() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "work").unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let mut record = fixture(&directory, &"t".repeat(43));
    let at = time::OffsetDateTime::from_unix_timestamp(123).unwrap();
    record.times.registered_at = Some(at);
    record.times.last_status_at = Some(at);
    write_record(&store.account_slot().join("account.toml"), &record).unwrap();
    let text = fs::read_to_string(store.account_slot().join("account.toml")).unwrap();
    assert!(text.contains("1970-01-01T00:02:03Z"));
    assert!(!text.contains("last_used_at"));
    assert_eq!(
        store
            .load(&directory, &record.key_thumbprint)
            .await
            .unwrap(),
        Some(record.clone())
    );
    assert_eq!(
        inventory::query_accounts(temp.path().into(), AccountQuery::default())
            .await
            .unwrap()[0]
            .times,
        record.times
    );
    atomic_write(
        &store.account_slot().join("account.toml"),
        text.replace("1970-01-01T00:02:03Z", "invalid").as_bytes(),
    )
    .unwrap();
    assert!(
        store
            .load(&directory, &record.key_thumbprint)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn local_removal_is_scoped_and_does_not_require_a_valid_key() {
    let temp = tempfile::tempdir().unwrap();
    let ca = AcmeUrl::new("https://ca.example/directory").unwrap();
    let store = CliAccountStore::open(temp.path(), "personal").unwrap();
    let other = CliAccountStore::open(temp.path(), "work").unwrap();
    store
        .signer(&ca, "personal", KeyAccess::Create(None))
        .await
        .unwrap();
    other
        .signer(&ca, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let untouched = fs::read(other.account_slot().join("account-key.pk8")).unwrap();
    atomic_write(&store.account_slot().join("account-key.pk8"), b"corrupt").unwrap();
    let expected = store.metadata().await.unwrap().unwrap();
    store.remove(&expected).await.unwrap();
    assert!(!store.account_slot().exists());
    assert!(!temp.path().join("accounts/.personal.removing").exists());
    assert_eq!(
        fs::read(other.account_slot().join("account-key.pk8")).unwrap(),
        untouched
    );
    assert!(store.remove(&expected).await.is_err());
    assert_eq!(
        inventory::query_accounts(temp.path().into(), AccountQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn removal_lease_and_cleanup_collision_preserve_account() {
    let temp = tempfile::tempdir().unwrap();
    let ca = AcmeUrl::new("https://ca.example/directory").unwrap();
    let store = CliAccountStore::open(temp.path(), "personal").unwrap();
    let thumb = store
        .signer(&ca, "personal", KeyAccess::Create(None))
        .await
        .unwrap()
        .jwk()
        .unwrap()
        .thumbprint()
        .unwrap();
    let key_path = store.account_slot().join("account-key.pk8");
    let before = fs::read(&key_path).unwrap();
    fs::create_dir(temp.path().join("accounts/.personal.removing")).unwrap();
    let record = store.metadata().await.unwrap().unwrap();
    // While another operation holds the account lease, removal waits and
    // touches nothing.
    let held = store.lock_account(&ca, &thumb).await.unwrap();
    let mut pending = Box::pin(store.remove(&record));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "removal must wait for the account lease"
    );
    assert_eq!(fs::read(&key_path).unwrap(), before);
    drop(held);
    // Once the lease is free, the retained cleanup marker stops removal.
    let error = pending.await.unwrap_err();
    assert_eq!(
        error.kind,
        aster_acme::storage::account::AccountStoreErrorKind::Other,
        "{error:?}"
    );
    assert_eq!(fs::read(key_path).unwrap(), before);
}

#[cfg(unix)]
#[tokio::test]
async fn removal_rejects_key_links_without_touching_the_target() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "personal").unwrap();
    let ca = AcmeUrl::new("https://ca.example/directory").unwrap();
    store
        .signer(&ca, "personal", KeyAccess::Create(None))
        .await
        .unwrap();
    let key_path = store.account_slot().join("account-key.pk8");
    fs::remove_file(&key_path).unwrap();
    let outside = temp.path().join("outside");
    atomic_write(&outside, b"untouched").unwrap();
    symlink(&outside, &key_path).unwrap();
    assert!(
        store
            .remove(&store.metadata().await.unwrap().unwrap())
            .await
            .is_err()
    );
    assert_eq!(fs::read(outside).unwrap(), b"untouched");
    assert!(store.account_slot().join("account.toml").exists());
}

fn fixture(directory: &AcmeUrl, thumbprint: &str) -> AccountRecord {
    AccountRecord {
        key_algorithm: KeyAlgorithm::EcdsaP256,
        user_agent: None,
        times: aster_acme::account::AccountTimes::default(),
        account_id: "a".repeat(43),
        directory_url: directory.clone(),
        key_thumbprint: thumbprint.to_owned(),
        account_url: None,
        contacts: vec![],
        server_contacts: None,
        last_status: None,
        deactivation: aster_acme_core::account::DeactivationState::NotRequested,
        key_rotation: None,
        accepted_terms_url: None,
        preferred_profile: None,
        auto_accept_terms_updates: false,
        state: AccountRecordState::RegistrationPending,
    }
}

#[tokio::test]
async fn listing_is_offline_sorted_filters_uninitialized_and_rejects_corrupt_entries() {
    let temp = tempfile::tempdir().unwrap();
    assert_eq!(
        inventory::query_accounts(temp.path().into(), AccountQuery::default())
            .await
            .unwrap()
            .len(),
        0
    );
    assert!(!temp.path().join("accounts").exists());
    let ca = AcmeUrl::new("https://ca.example/directory").unwrap();
    for name in ["zebra", "alpha"] {
        let store = CliAccountStore::open(temp.path(), name).unwrap();
        let thumb = store
            .signer(&ca, name, KeyAccess::Create(None))
            .await
            .unwrap()
            .jwk()
            .unwrap()
            .thumbprint()
            .unwrap();
        if name == "alpha" {
            let mut record = store.load(&ca, &thumb).await.unwrap().unwrap();
            record.state = AccountRecordState::Registered;
            record.account_url = Some(AcmeUrl::new("https://ca.example/account/1").unwrap());
            store.save(&record).await.unwrap();
        }
    }
    fs::create_dir(temp.path().join("accounts/empty")).unwrap();
    let listed = inventory::query_accounts(temp.path().into(), AccountQuery::default())
        .await
        .unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|account| account.name.as_str())
            .collect::<Vec<_>>(),
        ["alpha", "zebra"]
    );
    assert!(listed[0].usable);
    assert!(!listed[1].usable);
    assert_eq!(listed[0].directory, ca);
    atomic_write(&temp.path().join("accounts/alpha/account.toml"), b"invalid").unwrap();
    assert!(
        inventory::query_accounts(temp.path().into(), AccountQuery::default())
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn listing_ignores_unmanaged_symlink_but_explicit_account_open_rejects_it() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("accounts")).unwrap();
    symlink(outside.path(), temp.path().join("accounts/alias")).unwrap();
    assert_eq!(
        inventory::query_accounts(temp.path().into(), AccountQuery::default())
            .await
            .unwrap()
            .len(),
        0
    );
    let store = CliAccountStore::open(temp.path(), "alias").unwrap();
    assert!(
        store
            .signer(
                &AcmeUrl::new("https://ca.example/directory").unwrap(),
                "alias",
                KeyAccess::Create(None)
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn named_account_is_one_directory_and_missing_identity_or_key_is_an_error() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "personal").unwrap();
    let ca = AcmeUrl::new("https://ca.example/directory").unwrap();
    let key = store
        .signer(&ca, "personal", KeyAccess::Create(None))
        .await
        .unwrap();
    let thumb = key.jwk().unwrap().thumbprint().unwrap();
    let slot = temp.path().join("accounts/personal");
    assert_eq!(store.account_slot(), slot);
    assert!(slot.join("account.toml").is_file());
    assert!(slot.join("account-key.pk8").is_file());
    assert_eq!(
        fs::read_dir(temp.path().join("accounts")).unwrap().count(),
        1
    );
    assert!(!slot.join("initialized").exists());
    let record = fs::read(slot.join("account.toml")).unwrap();
    let private_key = fs::read(slot.join("account-key.pk8")).unwrap();
    fs::remove_file(slot.join("account.toml")).unwrap();
    assert!(
        store
            .signer(&ca, "personal", KeyAccess::Create(None))
            .await
            .is_err()
    );
    assert_eq!(fs::read(slot.join("account-key.pk8")).unwrap(), private_key);
    atomic_write(&slot.join("account.toml"), &record).unwrap();
    fs::remove_file(slot.join("account-key.pk8")).unwrap();
    assert!(
        store
            .signer(&ca, "personal", KeyAccess::Create(None))
            .await
            .is_err()
    );
    assert_eq!(fs::read(slot.join("account.toml")).unwrap(), record);
    atomic_write(
        &slot.join("account-key.pk8"),
        &SoftwareSigningKey::generate(KeyAlgorithm::EcdsaP256)
            .unwrap()
            .to_pkcs8()
            .unwrap(),
    )
    .unwrap();
    assert!(
        store
            .signer(&ca, "personal", KeyAccess::Create(None))
            .await
            .is_err()
    );
    assert!(
        store
            .load(
                &AcmeUrl::new("https://other.example/directory").unwrap(),
                &thumb
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn key_is_durable_and_ca_and_name_scoped_and_recover_never_creates() {
    let temp = tempfile::tempdir().unwrap();
    let directory = AcmeUrl::new("https://staging.example/directory").unwrap();
    let store = CliAccountStore::open(temp.path().join("state"), "default").unwrap();
    assert!(
        store
            .signer(&directory, "default", KeyAccess::Existing)
            .await
            .is_err()
    );
    let key = store
        .signer(&directory, "default", KeyAccess::Create(None))
        .await
        .unwrap();
    let jwk = key.jwk().unwrap();
    let reopened = CliAccountStore::open(temp.path().join("state"), "default").unwrap();
    assert_eq!(
        reopened
            .signer(&directory, "default", KeyAccess::Existing)
            .await
            .unwrap()
            .jwk()
            .unwrap(),
        jwk
    );
    let other_ca = AcmeUrl::new("https://production.example/directory").unwrap();
    assert!(
        store
            .signer(&other_ca, "default", KeyAccess::Create(None))
            .await
            .is_err()
    );
    let other = CliAccountStore::open(temp.path().join("state"), "other").unwrap();
    assert_ne!(
        other
            .signer(&other_ca, "other", KeyAccess::Create(None))
            .await
            .unwrap()
            .jwk()
            .unwrap(),
        jwk
    );
    for name in ["", "../escape", "a/b", "space name", "名字"] {
        assert!(CliAccountStore::open(temp.path().join("state"), name).is_err());
    }
    assert!(CliAccountStore::open(temp.path().join("state"), &"x".repeat(65)).is_err());
    assert!(CliAccountStore::open(temp.path().join("state"), &"x".repeat(64)).is_ok());
}

#[tokio::test]
async fn concurrent_first_key_initialization_reuses_one_identity() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "default").unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let store = store.clone();
        let directory = directory.clone();
        tasks.spawn(async move {
            store
                .signer(&directory, "default", KeyAccess::Create(None))
                .await
                .unwrap()
                .jwk()
                .unwrap()
        });
    }
    let expected = tasks.join_next().await.unwrap().unwrap();
    while let Some(result) = tasks.join_next().await {
        assert_eq!(result.unwrap(), expected);
    }
}

#[tokio::test]
async fn metadata_roundtrips_atomically_and_rejects_corrupt_unknown_and_oversized_data() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "default").unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let thumb = "t".repeat(43);
    assert!(store.load(&directory, &thumb).await.unwrap().is_none());
    let mut record = fixture(&directory, &thumb);
    write_record(&store.account_slot().join("account.toml"), &record).unwrap();
    assert_eq!(
        store.load(&directory, &thumb).await.unwrap(),
        Some(record.clone())
    );
    let legacy = fs::read_to_string(store.account_slot().join("account.toml"))
        .unwrap()
        .replace("auto_accept_terms_updates = false\n", "");
    atomic_write(
        &store.account_slot().join("account.toml"),
        legacy.as_bytes(),
    )
    .unwrap();
    assert!(
        !store
            .load(&directory, &thumb)
            .await
            .unwrap()
            .unwrap()
            .auto_accept_terms_updates
    );
    write_record(&store.account_slot().join("account.toml"), &record).unwrap();
    record.account_url = Some(AcmeUrl::new("https://ca.example/account/1").unwrap());
    record.state = AccountRecordState::Registered;
    store.save(&record).await.unwrap();
    assert_eq!(
        store.load(&directory, &thumb).await.unwrap(),
        Some(record.clone())
    );
    let path = store.account_slot().join("account.toml");
    for bytes in [
        b"invalid".to_vec(),
        toml::to_string(&StoredAccount {
            version: 2,
            account: record,
        })
        .unwrap()
        .into_bytes(),
        vec![0; MAX_ACCOUNT_FILE + 1],
    ] {
        atomic_write(&path, &bytes).unwrap();
        assert!(store.load(&directory, &thumb).await.is_err());
    }
    let malformed = fixture(&directory, "short");
    assert!(store.save(&malformed).await.is_err());
}

#[tokio::test]
async fn locks_are_exclusive_release_and_allow_waiting_contenders() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "default").unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let thumb = "t".repeat(43);
    let held = store.lock_account(&directory, &thumb).await.unwrap();
    let lock_path = store.lock_path().unwrap();
    assert_eq!(
        crate::toml_file::round(
            &crate::toml_file::open_lock(&lock_path).unwrap(),
            crate::toml_file::LockMode::Exclusive
        ),
        Ok(crate::toml_file::Round::Held)
    );
    // Contention through the timeout is a lease wait, an unusable lock a store failure.
    assert_eq!(
        lock_error(crate::toml_file::LockError::Busy).kind,
        AccountStoreErrorKind::LockUnavailable
    );
    assert_eq!(
        lock_error(crate::toml_file::LockError::Io).kind,
        AccountStoreErrorKind::Other
    );
    // A contender waits for the held lease and gets it once it is released.
    let mut contender = Box::pin(store.lock_account(&directory, &thumb));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut contender)
            .await
            .is_err(),
        "a contender must wait for the account lease"
    );
    drop(held);
    let held = contender.await.unwrap();
    drop(held);
    let long_store = CliAccountStore::open(temp.path(), "default").unwrap();
    let held = long_store.lock_account(&directory, &thumb).await.unwrap();
    let handle = tokio::spawn({
        let s = long_store.clone();
        let d = directory.clone();
        let t = thumb.clone();
        async move { s.lock_account(&d, &t).await }
    });
    sleep(Duration::from_millis(50)).await;
    assert!(!handle.is_finished());
    drop(held);
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn malformed_or_lost_private_keys_are_not_silently_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "default").unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    store
        .signer(&directory, "default", KeyAccess::Create(None))
        .await
        .unwrap();
    let path = store.account_slot().join("account-key.pk8");
    atomic_write(&path, b"corrupt").unwrap();
    assert!(
        store
            .signer(&directory, "default", KeyAccess::Create(None))
            .await
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    assert!(
        store
            .signer(&directory, "default", KeyAccess::Create(None))
            .await
            .is_err()
    );
    atomic_write(&path, &vec![0; MAX_KEY_FILE + 1]).unwrap();
    assert!(
        store
            .signer(&directory, "default", KeyAccess::Existing)
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn private_permissions_and_symlink_boundaries_are_enforced() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("state");
    let store = CliAccountStore::open(&root, "default").unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let key = store
        .signer(&directory, "default", KeyAccess::Create(None))
        .await
        .unwrap();
    let path = store.account_slot().join("account-key.pk8");
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        store
            .signer(&directory, "default", KeyAccess::Existing)
            .await
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    let target = temp.path().join("untouched");
    fs::write(&target, b"private target").unwrap();
    symlink(&target, &path).unwrap();
    assert!(
        store
            .signer(&directory, "default", KeyAccess::Create(None))
            .await
            .is_err()
    );
    assert_eq!(fs::read(&target).unwrap(), b"private target");
    let alias = temp.path().join("alias");
    symlink(&root, &alias).unwrap();
    assert!(CliAccountStore::open(alias, "default").is_err());
    assert_eq!(key.jwk().unwrap().thumbprint().unwrap().len(), 43);
}

#[cfg(unix)]
#[test]
fn state_reads_reject_hardlinks_and_enforce_exact_limit() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("private");
    atomic_write(&path, b"1234").unwrap();
    let read = crate::state_file::read_private;
    assert_eq!(read(&path, 4).unwrap(), b"1234");
    assert_eq!(read(&path, 3), Err(FileError::TooLarge));
    let alias = temp.path().join("alias");
    fs::hard_link(&path, &alias).unwrap();
    assert_eq!(read(&path, 4), Err(FileError::Unsafe));
    assert!(crate::account::toml_file::open_lock(&path).is_err());
    let unsafe_dir = temp.path().join("unsafe");
    fs::create_dir(&unsafe_dir).unwrap();
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(CliAccountStore::open(&unsafe_dir, "default").is_err());
}

#[tokio::test]
async fn removal_only_deletes_managed_files_and_retains_user_contents_and_lock() {
    let temp = tempfile::tempdir().unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let store = CliAccountStore::open(temp.path(), "work").unwrap();
    store
        .signer(&directory, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let slot = store.account_slot();
    fs::write(slot.join("notes.txt"), b"user notes").unwrap();
    fs::create_dir(slot.join("backup")).unwrap();
    fs::write(slot.join("backup/own-file"), b"retain").unwrap();
    store
        .remove(&store.metadata().await.unwrap().unwrap())
        .await
        .unwrap();
    assert_eq!(fs::read(slot.join("notes.txt")).unwrap(), b"user notes");
    assert_eq!(fs::read(slot.join("backup/own-file")).unwrap(), b"retain");
    assert!(store.lock_path().unwrap().exists());
    assert!(!slot.join("account.lock").exists());
    assert!(!slot.join("account.toml").exists());
    assert!(!slot.join("account-key.pk8").exists());
    assert!(
        inventory::query_accounts(temp.path().into(), AccountQuery::default())
            .await
            .unwrap()
            .is_empty()
    );
    // The leftover directory is uninitialized, and future explicit registration can
    // use the retained lock without touching user contents.
    store
        .signer(&directory, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    assert_eq!(fs::read(slot.join("notes.txt")).unwrap(), b"user notes");
}

#[tokio::test]
async fn account_removal_leaves_no_empty_object_directory_and_reuses_external_lock_after_recreation()
 {
    use crate::state_file::tests::file_identity;
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "clean").unwrap();
    let ca = AcmeUrl::new("https://ca.example/directory").unwrap();
    store
        .signer(&ca, "clean", KeyAccess::Create(None))
        .await
        .unwrap();
    let lock = store.lock_path().unwrap();
    let inode = file_identity(&lock);
    store
        .remove(&store.metadata().await.unwrap().unwrap())
        .await
        .unwrap();
    assert!(!store.account_slot().exists());
    assert_eq!(file_identity(&lock), inode);
    store
        .signer(&ca, "clean", KeyAccess::Create(None))
        .await
        .unwrap();
    assert_eq!(file_identity(&lock), inode);
    assert!(!store.account_slot().join("account.lock").exists());
}

#[tokio::test]
async fn account_algorithms_survive_restart_and_mismatched_requests_never_replace_keys() {
    use aster_acme::{crypto::key_algorithm::KeyAlgorithm, storage::account::KeyAccess};
    let temp = tempfile::tempdir().unwrap();
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    for algorithm in KeyAlgorithm::ALL.iter().copied() {
        let name = algorithm.as_str();
        let store = CliAccountStore::open(temp.path(), name).unwrap();
        let key = store
            .signer(&directory, name, KeyAccess::Create(Some(algorithm)))
            .await
            .unwrap();
        assert_eq!(key.algorithm(), algorithm);
        let before = fs::read(store.account_slot().join("account-key.pk8")).unwrap();
        let record = store.metadata().await.unwrap().unwrap();
        assert_eq!(record.key_algorithm, algorithm);
        let inventory = inventory::query_accounts(temp.path().into(), AccountQuery::default())
            .await
            .unwrap();
        assert_eq!(
            inventory
                .iter()
                .find(|entry| entry.name == name)
                .unwrap()
                .key_algorithm,
            algorithm
        );
        let restarted = CliAccountStore::open(temp.path(), name).unwrap();
        for access in [
            KeyAccess::Existing,
            KeyAccess::Create(None),
            KeyAccess::Create(Some(algorithm)),
        ] {
            let restored = restarted.signer(&directory, name, access).await.unwrap();
            assert_eq!(restored.algorithm(), algorithm);
            assert_eq!(restored.jwk().unwrap(), key.jwk().unwrap());
        }
        let wrong = match algorithm {
            KeyAlgorithm::EcdsaP256 => KeyAlgorithm::Ed25519,
            _ => KeyAlgorithm::EcdsaP256,
        };
        assert!(
            restarted
                .signer(&directory, name, KeyAccess::Create(Some(wrong)))
                .await
                .is_err()
        );
        assert_eq!(
            fs::read(store.account_slot().join("account-key.pk8")).unwrap(),
            before
        );
        let path = store.account_slot().join("account.toml");
        let metadata = fs::read(&path).unwrap();
        let mut tampered = record.clone();
        tampered.key_algorithm = wrong;
        assert!(store.save(&tampered).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), metadata);
        write_record(&path, &tampered).unwrap();
        assert!(
            restarted
                .signer(&directory, name, KeyAccess::Existing)
                .await
                .is_err()
        );
        assert_eq!(
            fs::read(store.account_slot().join("account-key.pk8")).unwrap(),
            before
        );
        atomic_write(&path, &metadata).unwrap();
    }
}

#[tokio::test]
async fn stale_removal_confirmation_cannot_delete_replaced_identity() {
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "work").unwrap();
    let ca = AcmeUrl::new("https://ca.example/directory").unwrap();
    store
        .signer(&ca, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let old = store.metadata().await.unwrap().unwrap();
    store.remove(&old).await.unwrap();
    store
        .signer(&ca, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let current = store.metadata().await.unwrap().unwrap();
    assert_ne!(current.account_id, old.account_id);
    assert!(
        store
            .remove(&old)
            .await
            .unwrap_err()
            .to_string()
            .contains("changed after confirmation")
    );
    assert_eq!(store.metadata().await.unwrap(), Some(current));
    assert!(store.account_slot().join("account-key.pk8").exists());
}

#[test]
fn cancelled_save_retains_the_operation_lease_until_queued_write_finishes() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let temp = tempfile::tempdir().unwrap();
        let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
        let store = CliAccountStore::open(temp.path(), "work").unwrap();
        store
            .signer(&directory, "work", KeyAccess::Create(None))
            .await
            .unwrap();
        let mut record = store.metadata().await.unwrap().unwrap();
        let lease = store
            .lock_account(&directory, &record.key_thumbprint)
            .await
            .unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            gate.recv().unwrap();
        });
        ready.await.unwrap();
        record.contacts = vec!["mailto:changed@example.com".into()];
        {
            let save = AccountStore::save(&store, &record, &lease);
            tokio::pin!(save);
            tokio::select! {
                result = &mut save => panic!("queued write unexpectedly completed: {result:?}"),
                () = tokio::time::sleep(Duration::from_millis(10)) => {},
            }
        }
        drop(lease);
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(store.lock_path().unwrap())
            .unwrap();
        assert!(handle.try_lock().is_err());
        release.send(()).unwrap();
        blocker.await.unwrap();
        let saved = store.metadata().await.unwrap().unwrap();
        assert_eq!(saved.contacts, record.contacts);
        handle.try_lock().unwrap();
    });
}

#[tokio::test]
async fn protocol_save_cannot_recreate_a_removed_initialized_identity() {
    let temp = tempfile::tempdir().unwrap();
    let ca = AcmeUrl::new("https://ca.example/directory").unwrap();
    let store = CliAccountStore::open(temp.path(), "work").unwrap();
    store
        .signer(&ca, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let record = store.metadata().await.unwrap().unwrap();
    store.remove(&record).await.unwrap();
    assert!(store.save(&record).await.is_err());
    assert!(!store.account_slot().exists());
}
