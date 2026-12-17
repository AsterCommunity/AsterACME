use crate::toml_file::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

#[tokio::test]
async fn updates_fail_atomically_and_wait_for_the_sidecar_lock() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    load_or_create(path.clone(), "version=1\n[config]\n".into())
        .await
        .unwrap();
    let before = fs::read(&path).unwrap();
    assert!(
        update(path.clone(), |_| Err(io::Error::other(
            "injected edit failure"
        )))
        .await
        .is_err()
    );
    assert!(
        update(path.clone(), |_| Ok("x".repeat(65537)))
            .await
            .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    let sidecar = path.with_file_name("config.toml.lock");
    // While another holder has the sidecar lock, an update waits and writes nothing.
    let held = lock(&sidecar, LockMode::Exclusive).unwrap();
    let observed = sidecar.clone();
    let mut pending = Box::pin(update(path.clone(), move |text| {
        // The edit runs while the update itself holds the sidecar lock.
        assert_eq!(
            round(&open_lock(&observed)?, LockMode::Exclusive),
            Ok(Round::Held)
        );
        Ok(format!("# changed\n{text}"))
    }));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "an update must wait for the sidecar lock"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(held);
    pending.await.unwrap();
    assert!(fs::read_to_string(path).unwrap().starts_with("# changed"));
}

#[tokio::test]
async fn initialization_is_private_concurrent_and_preserves_existing_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("nested/state/config.toml");
    let first = "# Keep this comment\ntimeout = 17 # custom\n";
    let second = "timeout = 42\n";
    let (a, b) = tokio::join!(
        load_or_create(path.clone(), first.into()),
        load_or_create(path.clone(), second.into()),
    );
    let bytes = a.unwrap();
    assert_eq!(b.unwrap(), bytes);
    assert!(bytes == first.as_bytes() || bytes == second.as_bytes());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    // Malformed user TOML must not be repaired or replaced by initialization.
    fs::write(&path, "# intentional\ninvalid = [").unwrap();
    let before = fs::read(&path).unwrap();
    assert_eq!(
        load_or_create(path.clone(), second.into()).await.unwrap(),
        before
    );
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[tokio::test]
async fn initialization_waits_for_the_sidecar_lock() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    let sidecar = temp.path().join("config.toml.lock");
    let held = lock(&sidecar, LockMode::Exclusive).unwrap();
    // While another holder has the sidecar lock, initialization waits and creates nothing.
    let mut pending = Box::pin(load_or_create(path.clone(), "timeout=30".into()));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "an initializer must wait for the sidecar lock"
    );
    assert!(!path.exists());
    drop(held);
    assert_eq!(pending.await.unwrap(), b"timeout=30");
    assert_eq!(
        round(&open_lock(&sidecar).unwrap(), LockMode::Exclusive),
        Ok(Round::Acquired)
    );
}

#[tokio::test]
async fn size_limits_and_unsafe_files_fail_without_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    assert!(
        load_or_create(path.clone(), "x".repeat(65537))
            .await
            .is_err()
    );
    fs::write(&path, "x".repeat(65536)).unwrap();
    assert_eq!(
        load_or_create(path.clone(), String::new())
            .await
            .unwrap()
            .len(),
        65536
    );
    fs::write(&path, "x".repeat(65537)).unwrap();
    assert!(load_or_create(path.clone(), String::new()).await.is_err());
    assert_eq!(fs::metadata(&path).unwrap().len(), 65537);
    fs::remove_file(&path).unwrap();
    let target = temp.path().join("target");
    fs::write(&target, "unchanged").unwrap();
    symlink(&target, &path).unwrap();
    assert!(load_or_create(path.clone(), "new".into()).await.is_err());
    fs::remove_file(&path).unwrap();
    fs::hard_link(&target, &path).unwrap();
    assert!(load_or_create(path, "new".into()).await.is_err());
    assert_eq!(fs::read_to_string(target).unwrap(), "unchanged");
}

#[test]
fn one_round_reports_exclusive_and_shared_conflicts_without_waiting() {
    let temp = tempfile::tempdir().unwrap();
    for (held, wanted, expected) in [
        (LockMode::Exclusive, LockMode::Exclusive, Round::Held),
        (LockMode::Exclusive, LockMode::Shared, Round::Held),
        (LockMode::Shared, LockMode::Exclusive, Round::Held),
        (LockMode::Shared, LockMode::Shared, Round::Acquired),
    ] {
        let path = temp.path().join(format!("{held:?}-{wanted:?}.lock"));
        let _lease = lock(&path, held).unwrap();
        assert_eq!(
            round(&open_lock(&path).unwrap(), wanted),
            Ok(expected),
            "{held:?} then {wanted:?}"
        );
    }
}

#[test]
fn contention_is_a_lease_wait_and_an_unusable_lock_a_store_error() {
    use aster_acme::issuance::{IssueError, LeaseKind};
    use aster_acme::storage::issuance::{CertStoreError, StoreFile};
    for kind in [
        LeaseKind::Certificate,
        LeaseKind::Daemon,
        LeaseKind::ProviderRegistry,
        LeaseKind::DeploymentConfiguration,
    ] {
        let lock = Path::new("/data/.locks/certificates/web.lock");
        assert!(matches!(
            lease_error(LockError::Busy, Path::new("/data"), lock, kind),
            IssueError::LeaseUnavailable(actual) if actual == kind
        ));
        assert!(matches!(
            lease_error(LockError::Io, Path::new("/data"), lock, kind),
            IssueError::Store(CertStoreError::Io {
                file: StoreFile::Lock,
                path,
                ..
            }) if path == Path::new(".locks/certificates/web.lock")
        ));
    }
}

#[test]
fn unusable_lock_paths_are_io_failures_not_contention() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("not-a-directory");
    fs::write(&file, "x").unwrap();
    assert_eq!(
        lock(&file.join("child.lock"), LockMode::Exclusive).map(drop),
        Err(LockError::Io)
    );
}
