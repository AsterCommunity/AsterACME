use crate::daemon::DaemonLease;
use crate::toml_file::{LockMode, ObjectKind, Round, object_lock, open_lock, round};

/// One non-waiting look at the daemon lease of `root`.
fn held(root: &std::path::Path) -> Round {
    let path = object_lock(root, ObjectKind::Daemon, "instance").unwrap();
    round(&open_lock(&path).unwrap(), LockMode::Exclusive).unwrap()
}

#[tokio::test]
async fn daemon_lease_is_exclusive_and_released_on_drop() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_path_buf();
    let lease = DaemonLease::acquire(root.clone()).await.unwrap();
    assert_eq!(held(&root), Round::Held);
    // A second daemon waits for the held lease and starts once it is released.
    let mut second = Box::pin(DaemonLease::acquire(root.clone()));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut second)
            .await
            .is_err(),
        "a second daemon must wait for the lease"
    );
    drop(lease);
    assert!(second.await.is_ok());
}

#[tokio::test]
async fn a_second_process_cannot_start_a_resident_daemon_for_the_same_root() {
    const ROOT: &str = "ASTER_ACME_DAEMON_LOCK_TEST_ROOT";
    if let Some(root) = std::env::var_os(ROOT) {
        let root = std::path::PathBuf::from(root);
        assert_eq!(held(&root), Round::Held);
        // This process's daemon cannot start while the parent's runs.
        let mut second = Box::pin(DaemonLease::acquire(root));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut second)
                .await
                .is_err(),
            "a second daemon must wait for the lease"
        );
        // Exiting directly skips the runtime shutdown, which would otherwise
        // wait out the abandoned lease attempt.
        std::process::exit(0);
    }

    let temp = tempfile::tempdir().unwrap();
    let lease = DaemonLease::acquire(temp.path().to_path_buf())
        .await
        .unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "daemon::tests::a_second_process_cannot_start_a_resident_daemon_for_the_same_root",
            "--nocapture",
        ])
        .env(ROOT, temp.path())
        .status()
        .unwrap();
    drop(lease);
    assert!(status.success());
}
