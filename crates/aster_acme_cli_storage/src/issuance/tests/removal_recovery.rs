//! `--all` resumes after interruption; every scope removes store temp files.
use crate::issuance::removal::RemovalScope;
use crate::issuance::tests::*;
use aster_acme::storage::issuance::{CertStoreError, RemovalMarker, StoreFile};
use std::num::NonZeroUsize;
use std::path::Path;

async fn named(f: &Fixture, name: &str, issued: bool) -> IssueRecord {
    let mut req = request();
    req.name = CertificateName::new(name).unwrap();
    let session = f.store.create(&req, &f.account).await.unwrap();
    if issued {
        complete(f, session.as_ref()).await
    } else {
        session.generation().await.unwrap().record
    }
}

async fn versions(f: &Fixture, name: &str, count: usize) -> Vec<IssueRecord> {
    let first = named(f, name, true).await;
    let mut all = vec![first];
    while all.len() < count {
        let session = f.store.renew_now(&all[0].name, &f.account).await.unwrap();
        all.push(complete(f, session.as_ref()).await);
    }
    all
}

fn write_temp(file: &Path, bytes: &[u8]) {
    crate::state_file::atomic_write(file, bytes).unwrap();
}

const UUID_TEMP: &str = ".private-key.pem.3b241101-e2bb-4255-8caf-4136c566a962.tmp";
const BASE64_TEMP: &str = ".cert.pem.AAECAwQFBgcICQoLDA0ODw.tmp";
const USER_TEMP: &str = ".cert.pem.old.tmp";
const SPACED_TEMP: &str = ".cert.pem.invalid nonce 12345678.tmp";
const NON_HEX_UUID_TEMP: &str = ".cert.pem.zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz.tmp";

fn add_temp_files(generation: &Path) {
    write_temp(&generation.join(UUID_TEMP), b"partial");
    write_temp(&generation.join(BASE64_TEMP), b"partial");
    for name in [USER_TEMP, SPACED_TEMP, NON_HEX_UUID_TEMP] {
        fs::write(generation.join(name), b"user file").unwrap();
    }
}

fn assert_temp_removed_but_user_kept(generation: &Path) {
    assert!(!generation.join(UUID_TEMP).exists());
    assert!(!generation.join(BASE64_TEMP).exists());
    for name in [USER_TEMP, SPACED_TEMP, NON_HEX_UUID_TEMP] {
        assert_eq!(fs::read(generation.join(name)).unwrap(), b"user file");
    }
    assert!(!generation.join("operation.toml").exists());
}

async fn assert_other_intact(f: &Fixture, other: &IssueRecord) {
    let remaining = f
        .store
        .query(IssueQuery {
            name: Some(other.name.clone()),
            ..IssueQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(remaining.len(), 1);
    let generation = f.store.slot(&other.name).join(other.generation_name());
    assert!(generation.join("private-key.pk8").is_file());
}

fn assert_incomplete(error: &IssueError, marker: RemovalMarker) {
    assert!(
        matches!(
            error,
            IssueError::Store(CertStoreError::RemovalIncomplete {
                marker: actual,
                ..
            }) if *actual == marker
        ),
        "expected {marker:?} marker failure"
    );
}

#[tokio::test]
async fn operation_and_history_scopes_remove_temporary_files_and_keep_lookalikes() {
    for history in [false, true] {
        let f = fixture().await;
        let all = versions(&f, "history.example", 2).await;
        let old = &all[0];
        let generation = f.store.slot(&old.name).join(old.generation_name());
        add_temp_files(&generation);
        let scope = if history {
            RemovalScope::History {
                keep: NonZeroUsize::MIN,
            }
        } else {
            RemovalScope::Operation(old.operation_id.clone())
        };
        let removal = f.store.prepare_removal(&old.name, scope).await.unwrap();
        assert_eq!(removal.generations(), 1);
        removal.remove().await.unwrap();
        assert_temp_removed_but_user_kept(&generation);
        assert!(
            f.store
                .slot(&old.name)
                .join(all[1].generation_name())
                .join("private-key.pk8")
                .is_file()
        );
    }
}

#[tokio::test]
async fn revoked_and_failed_scopes_remove_temporary_files_and_keep_lookalikes() {
    use aster_acme_core::revocation::RevocationState;
    let f = fixture().await;
    let all = versions(&f, "confirmed.example", 2).await;
    let revoked = &all[0];
    let session = f
        .store
        .open(&revoked.name, &revoked.operation_id)
        .await
        .unwrap();
    let mut saved = session.generation().await.unwrap().record;
    saved.revocation = revocation_in(RevocationState::Confirmed);
    session.save(&saved).await.unwrap();
    drop(session);
    let generation = f.store.slot(&revoked.name).join(revoked.generation_name());
    add_temp_files(&generation);
    let removal = f
        .store
        .prepare_removal(&revoked.name, RemovalScope::Revoked)
        .await
        .unwrap();
    assert_eq!(removal.generations(), 1);
    removal.remove().await.unwrap();
    assert_temp_removed_but_user_kept(&generation);

    let f = fixture().await;
    let current = named(&f, "failed.example", true).await;
    let session = f.store.renew_now(&current.name, &f.account).await.unwrap();
    let mut failed = session.generation().await.unwrap().record;
    failed.lifecycle = IssueLifecycle::CreationFailed {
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
    session.save(&failed).await.unwrap();
    drop(session);
    let generation = f.store.slot(&failed.name).join(failed.generation_name());
    add_temp_files(&generation);
    let removal = f
        .store
        .prepare_removal(&failed.name, RemovalScope::Failed)
        .await
        .unwrap();
    assert_eq!(removal.generations(), 1);
    removal.remove().await.unwrap();
    assert_temp_removed_but_user_kept(&generation);
}

#[tokio::test]
async fn all_scope_removes_temporary_files_and_keeps_lookalikes() {
    let f = fixture().await;
    let target = named(&f, "all.example", true).await;
    let generation = f.store.slot(&target.name).join(target.generation_name());
    add_temp_files(&generation);
    let removal = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    removal.remove().await.unwrap();
    assert_temp_removed_but_user_kept(&generation);
    let slot = f.store.slot(&target.name);
    assert!(!slot.join("cert.toml").exists());
    assert!(!slot.join(".removing").exists());
    assert!(!slot.join(UUID_TEMP).exists());
}

#[tokio::test]
async fn all_removal_resumes_after_file_and_metadata_failures_and_leaves_other_certificates() {
    // A managed file cannot be deleted: the journal stays last in its directory.
    let f = fixture().await;
    let target = named(&f, "target.example", true).await;
    let other = named(&f, "other.example", true).await;
    let slot = f.store.slot(&target.name);
    let generation = slot.join(target.generation_name());
    let removal = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    let key = generation.join("private-key.pk8");
    fs::remove_file(&key).unwrap();
    fs::create_dir(&key).unwrap();
    fs::write(key.join("user.txt"), "keep").unwrap();
    assert!(removal.remove().await.is_err());
    assert!(slot.join(".removing").is_file());
    assert!(slot.join("cert.toml").is_file());
    assert!(generation.join("operation.toml").is_file());
    assert_incomplete(
        &f.store
            .open(&target.name, &target.operation_id)
            .await
            .err()
            .unwrap(),
        RemovalMarker::All,
    );
    assert_other_intact(&f, &other).await;
    fs::remove_dir_all(&key).unwrap();
    let resumed = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    resumed.remove().await.unwrap();
    assert!(!slot.exists());
    assert_other_intact(&f, &other).await;

    // Metadata deletion fails after validation: cert.toml goes last.
    let f = fixture().await;
    let target = named(&f, "target.example", true).await;
    let other = named(&f, "other.example", true).await;
    let slot = f.store.slot(&target.name);
    let config = slot.join("cert.toml");
    let bytes = fs::read(&config).unwrap();
    let removal = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    fs::remove_file(&config).unwrap();
    fs::create_dir(&config).unwrap();
    fs::write(config.join("user.txt"), "keep").unwrap();
    let error = removal.remove().await.unwrap_err();
    assert!(
        matches!(
            &error,
            IssueError::Store(CertStoreError::Unsafe {
                file: StoreFile::Configuration,
                ..
            })
        ),
        "{error:?}"
    );
    assert!(slot.join(".removing").is_file());
    assert_incomplete(
        &f.store
            .open(&target.name, &target.operation_id)
            .await
            .err()
            .unwrap(),
        RemovalMarker::All,
    );
    assert_other_intact(&f, &other).await;
    fs::remove_dir_all(&config).unwrap();
    crate::state_file::atomic_write(&config, &bytes).unwrap();
    let resumed = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    resumed.remove().await.unwrap();
    assert!(!slot.exists());
    assert_other_intact(&f, &other).await;
}

#[cfg(unix)]
#[tokio::test]
async fn all_removal_resumes_after_link_and_directory_failures() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    // Removing the published link fails first.
    let f = fixture().await;
    let target = named(&f, "target.example", true).await;
    let other = named(&f, "other.example", true).await;
    let slot = f.store.slot(&target.name);
    let link = slot.join("in_use");
    let original = fs::read_link(&link).unwrap();
    let removal = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    fs::remove_file(&link).unwrap();
    fs::create_dir(&link).unwrap();
    fs::write(link.join("user.txt"), "keep").unwrap();
    assert!(removal.remove().await.is_err());
    assert!(slot.join(".removing").is_file());
    assert!(slot.join("cert.toml").is_file());
    assert_incomplete(
        &f.store
            .open(&target.name, &target.operation_id)
            .await
            .err()
            .unwrap(),
        RemovalMarker::All,
    );
    assert_other_intact(&f, &other).await;
    fs::remove_dir_all(&link).unwrap();
    symlink(original, &link).unwrap();
    let resumed = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    resumed.remove().await.unwrap();
    assert!(!slot.exists());
    assert_other_intact(&f, &other).await;

    // The emptied certificate directory cannot be removed until the fault clears.
    let f = fixture().await;
    let target = named(&f, "target.example", true).await;
    let other = named(&f, "other.example", true).await;
    let slot = f.store.slot(&target.name);
    let certs = f.temp.path().join("certs");
    let mode = fs::metadata(&certs).unwrap().permissions();
    let removal = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    fs::set_permissions(&certs, fs::Permissions::from_mode(0o500)).unwrap();
    let outcome = removal.remove().await;
    fs::set_permissions(&certs, mode).unwrap();
    let error = match outcome {
        Ok(()) => {
            // root bypasses directory write permissions; the fault could not be injected.
            assert!(!slot.exists());
            return;
        }
        Err(error) => error,
    };
    assert!(
        matches!(
            &error,
            IssueError::Store(CertStoreError::Io { file: StoreFile::Catalog, path, .. })
                if *path == shown(&f, &slot)
        ),
        "{error:?}"
    );
    assert!(slot.exists());
    assert!(!slot.join("cert.toml").exists());
    assert!(!slot.join(".removing").exists());
    assert_other_intact(&f, &other).await;
    let resumed = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    resumed.remove().await.unwrap();
    assert!(!slot.exists());
    assert_other_intact(&f, &other).await;
}

#[tokio::test]
async fn history_rename_failure_can_be_finished_by_rerunning_history() {
    let f = fixture().await;
    let all = versions(&f, "rename.example", 2).await;
    let old = &all[0];
    let slot = f.store.slot(&old.name);
    let occupied = slot.join(".removed").join(old.generation_name());
    fs::create_dir_all(&occupied).unwrap();
    fs::write(occupied.join("user.txt"), "keep").unwrap();
    let history = RemovalScope::History {
        keep: NonZeroUsize::MIN,
    };
    let removal = f
        .store
        .prepare_removal(&old.name, history.clone())
        .await
        .unwrap();
    assert!(removal.remove().await.is_err());
    assert!(
        slot.join(old.generation_name())
            .join("operation.toml")
            .is_file()
    );
    fs::remove_dir_all(&occupied).unwrap();
    let resumed = f.store.prepare_removal(&old.name, history).await.unwrap();
    resumed.remove().await.unwrap();
    assert!(!slot.join(old.generation_name()).exists());
    assert!(
        slot.join(all[1].generation_name())
            .join("private-key.pk8")
            .is_file()
    );
    assert!(!slot.join(".removed").exists());
}

#[tokio::test]
async fn all_resume_ignores_missing_metadata_and_dangling_in_use_generation() {
    // The marker explains the removal even after cert.toml is gone.
    let f = fixture().await;
    let target = named(&f, "missing-config.example", true).await;
    let slot = f.store.slot(&target.name);
    crate::state_file::atomic_write(&slot.join(".removing"), b"all\n").unwrap();
    fs::remove_file(slot.join("cert.toml")).unwrap();
    let resumed = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    resumed.remove().await.unwrap();
    assert!(!slot.exists());

    // cert.toml still names a generation deleted by an earlier interrupted run.
    let f = fixture().await;
    let target = named(&f, "deleted-generation.example", true).await;
    let slot = f.store.slot(&target.name);
    let generation = slot.join(target.generation_name());
    fs::remove_dir_all(&generation).unwrap();
    crate::state_file::atomic_write(&slot.join(".removing"), b"all\n").unwrap();
    assert!(fs::symlink_metadata(slot.join("in_use")).is_ok());
    let resumed = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await
        .unwrap();
    resumed.remove().await.unwrap();
    assert!(!slot.exists());
}

#[tokio::test]
async fn all_refuses_empty_and_foreign_markers_and_other_scopes_refuse_all_marker() {
    let f = fixture().await;
    let target = named(&f, "marker.example", true).await;
    let slot = f.store.slot(&target.name);
    let scopes = || {
        [
            RemovalScope::All,
            RemovalScope::Operation(target.operation_id.clone()),
            RemovalScope::History {
                keep: NonZeroUsize::MIN,
            },
            RemovalScope::Revoked,
            RemovalScope::Failed,
        ]
    };
    // The empty alpha.4 marker directory is refused by every scope.
    fs::create_dir(slot.join(".removing")).unwrap();
    for scope in scopes() {
        assert_incomplete(
            &f.store
                .prepare_removal(&target.name, scope)
                .await
                .err()
                .unwrap(),
            RemovalMarker::Other,
        );
    }
    fs::remove_dir(slot.join(".removing")).unwrap();
    // A marker written by another scope names that scope, not resumable `--all`.
    crate::state_file::atomic_write(&slot.join(".removing"), b"operation\n").unwrap();
    for scope in scopes() {
        assert_incomplete(
            &f.store
                .prepare_removal(&target.name, scope)
                .await
                .err()
                .unwrap(),
            RemovalMarker::Other,
        );
    }
    fs::remove_file(slot.join(".removing")).unwrap();
    // An unfinished `--all` marker is still refused by every other scope.
    crate::state_file::atomic_write(&slot.join(".removing"), b"all\n").unwrap();
    for scope in [
        RemovalScope::Operation(target.operation_id.clone()),
        RemovalScope::History {
            keep: NonZeroUsize::MIN,
        },
        RemovalScope::Revoked,
        RemovalScope::Failed,
    ] {
        assert_incomplete(
            &f.store
                .prepare_removal(&target.name, scope)
                .await
                .err()
                .unwrap(),
            RemovalMarker::All,
        );
    }
    assert!(
        f.store
            .slot(&target.name)
            .join(target.generation_name())
            .join("operation.toml")
            .is_file()
    );
}

#[tokio::test]
async fn missing_catalog_is_not_authority_to_resume_deletion_of_live_generations() {
    let f = fixture().await;
    let target = named(&f, "no-catalog.example", false).await;
    let slot = f.store.slot(&target.name);
    fs::remove_file(slot.join("cert.toml")).unwrap();
    let prepared = f
        .store
        .prepare_removal(&target.name, RemovalScope::All)
        .await;
    assert!(
        matches!(
            prepared,
            Err(IssueError::Store(CertStoreError::Missing {
                file: StoreFile::Configuration,
                ..
            }))
        ),
        "missing catalog is not an all marker"
    );
    assert!(
        slot.join(target.generation_name())
            .join("private-key.pk8")
            .is_file()
    );
    assert!(!slot.join(".removing").exists());
}

#[tokio::test]
async fn resumed_removal_revalidates_the_marker_and_catalog_before_deleting_material() {
    for change in ["lost marker", "replaced catalog"] {
        let f = fixture().await;
        let target = named(&f, "resuming.example", false).await;
        let slot = f.store.slot(&target.name);
        let marker = slot.join(".removing");
        crate::state_file::atomic_write(&marker, b"all\n").unwrap();
        let prepared = f
            .store
            .prepare_removal(&target.name, RemovalScope::All)
            .await
            .unwrap();
        if change == "lost marker" {
            fs::remove_file(&marker).unwrap();
        } else {
            let config = slot.join("cert.toml");
            fs::remove_file(&config).unwrap();
            fs::create_dir(&config).unwrap();
        }
        let result = prepared.remove().await;
        assert!(
            matches!(
                result,
                Err(IssueError::Store(
                    CertStoreError::Unsafe {
                        file: StoreFile::Configuration,
                        ..
                    } | CertStoreError::Io {
                        file: StoreFile::Marker,
                        ..
                    }
                ))
            ),
            "{change}: {result:?}"
        );
        assert!(
            slot.join(target.generation_name())
                .join("private-key.pk8")
                .is_file(),
            "{change}"
        );
    }
}
