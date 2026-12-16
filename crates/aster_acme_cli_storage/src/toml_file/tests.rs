use crate::toml_file::*;
use std::path::Path;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

#[tokio::test]
async fn updates_fail_atomically_and_share_the_initialization_lock() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    load_or_create(path.clone(), "version=1\n[config]\n".into())
        .await
        .unwrap();
    let before = fs::read(&path).unwrap();
    assert!(
        update(path.clone(), |_| Err(io::Error::other("injected edit failure")))
            .await
            .is_err()
    );
    assert!(
        update(path.clone(), |_| Ok("x".repeat(65537)))
            .await
            .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    let held = lock(&path.with_file_name("config.toml.lock"), LockMode::Exclusive).unwrap();
    let error = update(path.clone(), |text| Ok(text.into()))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    drop(held);
    update(path.clone(), |text| Ok(format!("# changed\n{text}")))
        .await
        .unwrap();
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
        load_or_create(path.clone(), second.into())
            .await
            .unwrap(),
        before
    );
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[tokio::test]
async fn lock_timeout_is_bounded_and_released_for_the_next_initializer() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    let file = open_lock(&temp.path().join("config.toml.lock")).unwrap();
    file.try_lock().unwrap();
    let start = std::time::Instant::now();
    let error = load_or_create(path.clone(), "timeout=30".into())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= LOCK_TIMEOUT);
    assert!(!path.exists());
    drop(file);
    assert!(
        load_or_create(path, "timeout=30".into())
            .await
            .is_ok()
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
    assert!(
        load_or_create(path.clone(), String::new())
            .await
            .is_err()
    );
    assert_eq!(fs::metadata(&path).unwrap().len(), 65537);
    fs::remove_file(&path).unwrap();
    let target = temp.path().join("target");
    fs::write(&target, "unchanged").unwrap();
    symlink(&target, &path).unwrap();
    assert!(
        load_or_create(path.clone(), "new".into())
            .await
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    fs::hard_link(&target, &path).unwrap();
    assert!(
        load_or_create(path, "new".into())
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(target).unwrap(), "unchanged");
}

/// Hold `held` and try `wanted` from another thread; contention must end as
/// `Busy` only after the whole storage timeout.
fn contend(path: &Path, held: LockMode, wanted: LockMode) -> Result<(), LockError> {
    let _held = lock(path, held).unwrap();
    let path = path.to_path_buf();
    let start = std::time::Instant::now();
    let result = std::thread::spawn(move || lock(&path, wanted).map(drop))
        .join()
        .unwrap();
    if result.is_err() {
        assert!(start.elapsed() >= LOCK_TIMEOUT);
    }
    result
}

#[test]
fn exclusive_and_shared_leases_contend_as_busy_and_readers_share() {
    let temp = tempfile::tempdir().unwrap();
    let cases = [
        (LockMode::Exclusive, LockMode::Exclusive, Err(LockError::Busy)),
        (LockMode::Exclusive, LockMode::Shared, Err(LockError::Busy)),
        (LockMode::Shared, LockMode::Exclusive, Err(LockError::Busy)),
        (LockMode::Shared, LockMode::Shared, Ok(())),
    ];
    // Each contended case waits the full timeout; run them side by side.
    let handles = cases.map(|(held, wanted, expected)| {
        let path = temp.path().join(format!("{held:?}-{wanted:?}.lock"));
        std::thread::spawn(move || {
            assert_eq!(contend(&path, held, wanted), expected, "{held:?} then {wanted:?}");
        })
    });
    for handle in handles {
        handle.join().unwrap();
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
