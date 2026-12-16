use crate::toml_file::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

#[tokio::test]
async fn updates_fail_atomically_and_share_the_initialization_lock() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    load_or_create(
        path.clone(),
        "version=1\n[config]\n".into(),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let before = fs::read(&path).unwrap();
    assert!(
        update(path.clone(), Duration::from_secs(1), |_| Err(
            io::Error::other("injected edit failure")
        ))
        .await
        .is_err()
    );
    assert!(
        update(path.clone(), Duration::from_secs(1), |_| Ok(
            "x".repeat(65537)
        ))
        .await
        .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    let held = lock(
        &path.with_file_name("config.toml.lock"),
        Duration::from_secs(1),
    )
    .unwrap();
    let error = update(path.clone(), Duration::from_millis(20), |text| {
        Ok(text.into())
    })
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    drop(held);
    update(path.clone(), Duration::from_secs(1), |text| {
        Ok(format!("# changed\n{text}"))
    })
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
        load_or_create(path.clone(), first.into(), Duration::from_secs(1)),
        load_or_create(path.clone(), second.into(), Duration::from_secs(1)),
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
        load_or_create(path.clone(), second.into(), Duration::from_secs(1))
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
    let error = load_or_create(path.clone(), "timeout=30".into(), Duration::from_millis(30))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= Duration::from_millis(30));
    assert!(!path.exists());
    drop(file);
    assert!(
        load_or_create(path, "timeout=30".into(), Duration::from_secs(1))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn size_limits_and_unsafe_files_fail_without_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    for timeout in [Duration::ZERO, Duration::from_secs(301)] {
        assert!(
            load_or_create(path.clone(), String::new(), timeout)
                .await
                .is_err()
        );
    }
    assert!(
        load_or_create(path.clone(), "x".repeat(65537), Duration::from_secs(1))
            .await
            .is_err()
    );
    fs::write(&path, "x".repeat(65536)).unwrap();
    assert_eq!(
        load_or_create(path.clone(), String::new(), Duration::from_secs(1))
            .await
            .unwrap()
            .len(),
        65536
    );
    fs::write(&path, "x".repeat(65537)).unwrap();
    assert!(
        load_or_create(path.clone(), String::new(), Duration::from_secs(1))
            .await
            .is_err()
    );
    assert_eq!(fs::metadata(&path).unwrap().len(), 65537);
    fs::remove_file(&path).unwrap();
    let target = temp.path().join("target");
    fs::write(&target, "unchanged").unwrap();
    symlink(&target, &path).unwrap();
    assert!(
        load_or_create(path.clone(), "new".into(), Duration::from_secs(1))
            .await
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    fs::hard_link(&target, &path).unwrap();
    assert!(
        load_or_create(path, "new".into(), Duration::from_secs(1))
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(target).unwrap(), "unchanged");
}
