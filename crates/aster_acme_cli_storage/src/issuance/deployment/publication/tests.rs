//! Complete-set preparation, failure cleanup and explicit commit/retry boundaries.
use crate::issuance::deployment::publication::*;
use aster_acme::issuance::IssueError;
use aster_acme::storage::issuance::CertStoreError;

/// Unwrap a partial-set failure into its completed paths and the store cause.
fn partial(error: IssueError) -> (Vec<PathBuf>, CertStoreError) {
    let IssueError::Store(CertStoreError::PartialDeployment { completed, cause }) = error else {
        panic!("expected a partial deployment, got {error:?}");
    };
    (completed, *cause)
}

const FILES: [&str; 4] = ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"];

fn artifacts() -> DeploymentArtifacts {
    DeploymentArtifacts {
        pkcs12: None,

        generation: "test".into(),
        fullchain: b"new-chain".to_vec(),
        certificate: b"new-leaf".to_vec(),
        ca_chain: Vec::new(),
        private_key: zeroize::Zeroizing::new(b"new-key".to_vec()),
    }
}

fn old_files(root: &Path) {
    for file in FILES {
        fs::write(root.join(file), b"old").unwrap();
    }
}

fn assert_old(root: &Path) {
    for file in FILES {
        assert_eq!(fs::read(root.join(file)).unwrap(), b"old");
    }
}

/// Find a staged file from the outside: the deploy-prefixed entry in `root`
/// that is the same file as the retained handle.
pub(super) fn staged_path(root: &Path, staged: &File) -> PathBuf {
    let mut matches = fs::read_dir(root).unwrap().filter_map(|entry| {
        let path = entry.unwrap().path();
        let staging = path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".aster-acme-deploy-");
        (staging && crate::state_file::same_file(staged, &File::open(&path).unwrap()).unwrap())
            .then_some(path)
    });
    let path = matches
        .next()
        .expect("staged file is in the destination directory");
    assert!(matches.next().is_none());
    path
}

fn assert_no_temporaries(root: &Path) {
    assert!(fs::read_dir(root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".aster-acme-deploy-")
    }));
}

#[test]
fn preparation_keeps_live_files_unchanged_until_explicit_commit_and_drop_cleans_up() {
    let root = tempfile::tempdir().unwrap();
    old_files(root.path());
    let bytes = artifacts();
    for commit in [false, true] {
        let prepared = PreparedPublication::prepare(
            "web",
            &DeploymentTarget::Directory {
                path: root.path().into(),
            },
            &bytes,
            &DeploymentPermissions::default(),
        )
        .unwrap();
        assert_old(root.path());
        assert_eq!(prepared.files.len(), 4);
        for (file, expected) in prepared.files.iter().zip([
            bytes.fullchain.as_slice(),
            bytes.certificate.as_slice(),
            bytes.ca_chain.as_slice(),
            bytes.private_key.as_slice(),
        ]) {
            let staged = staged_path(root.path(), file.temporary.as_file());
            assert_eq!(fs::read(&staged).unwrap(), expected);
            assert!(fs::symlink_metadata(&staged).unwrap().is_file());
        }
        if commit {
            prepared.commit().unwrap();
            assert_eq!(fs::read(root.path().join("cert.pem")).unwrap(), b"new-leaf");
            assert_eq!(
                fs::read(root.path().join("private-key.pem")).unwrap(),
                b"new-key"
            );
            assert_eq!(fs::read(root.path().join("ca.pem")).unwrap(), b"");
            for file in FILES {
                let metadata = fs::symlink_metadata(root.path().join(file)).unwrap();
                assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            }
        } else {
            drop(prepared);
            assert_old(root.path());
        }
        assert_no_temporaries(root.path());
    }
}

#[test]
fn late_preparation_errors_preserve_live_files_and_clean_all_prepared_files() {
    // Faults are injected after real staging IO, without changing process-wide state.
    for stage in ["stage file", "write file", "set permissions", "sync file"] {
        for existing in [false, true] {
            let root = tempfile::tempdir().unwrap();
            if existing {
                old_files(root.path());
            }
            let files = FILES
                .map(|name| Destination {
                    path: root.path().join(name),
                    contents: b"replacement",
                    mode: None,
                })
                .into();
            let mut calls = 0;
            let result = stage_all("web", files, |file| {
                calls += 1;
                let temporary = stage_file(file)?;
                if calls == 4 {
                    return Err(path_error(
                        aster_acme::storage::issuance::DeploymentStage::Prepare,
                        &file.path,
                        &format_args!("{stage}: injected IO failure"),
                    ));
                }
                Ok(temporary)
            });
            let error = result.err().unwrap();
            assert_eq!(calls, 4);
            let aster_acme::storage::issuance::CertStoreError::Destination {
                path,
                stage: failed,
                ..
            } = error
            else {
                panic!("expected a destination failure, got {error:?}");
            };
            assert_eq!(
                failed,
                aster_acme::storage::issuance::DeploymentStage::Prepare
            );
            assert_eq!(path, root.path().join("private-key.pem"), "{stage}");
            if existing {
                assert_old(root.path());
            } else {
                assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
            }
            assert_no_temporaries(root.path());
        }
    }
}

#[test]
fn a_staging_failure_names_its_destination_once() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("absent/cert.pem");
    let file = Destination {
        path: destination.clone(),
        contents: b"replacement",
        mode: None,
    };
    let error = stage_file(&file).err().unwrap();
    assert!(
        matches!(
            &error,
            CertStoreError::Destination {
                path,
                stage: aster_acme::storage::issuance::DeploymentStage::Prepare,
                ..
            } if *path == destination
        ),
        "{error:?}"
    );
    let shown = destination.display().to_string();
    assert_eq!(error.to_string().matches(&shown).count(), 1, "{error}");
}

#[test]
fn changed_destination_is_rejected_before_committing_any_prepared_file() {
    let root = tempfile::tempdir().unwrap();
    old_files(root.path());
    let prepared = PreparedPublication::prepare(
        "web",
        &DeploymentTarget::Directory {
            path: root.path().into(),
        },
        &artifacts(),
        &DeploymentPermissions::default(),
    )
    .unwrap();
    let blocked = root.path().join("private-key.pem");
    fs::remove_file(&blocked).unwrap();
    fs::create_dir(&blocked).unwrap();
    let error = prepared.commit().unwrap_err().to_string();
    assert!(error.contains("not a regular file"));
    for file in &FILES[..3] {
        assert_eq!(fs::read(root.path().join(file)).unwrap(), b"old");
    }
    assert!(blocked.is_dir());
    assert_no_temporaries(root.path());
}

#[cfg(unix)]
#[test]
fn symlink_created_during_preparation_is_not_replaced_or_followed() {
    let root = tempfile::tempdir().unwrap();
    old_files(root.path());
    let prepared = PreparedPublication::prepare(
        "web",
        &DeploymentTarget::Directory {
            path: root.path().into(),
        },
        &artifacts(),
        &DeploymentPermissions::default(),
    )
    .unwrap();
    let original = root.path().join("user-content");
    fs::write(&original, b"user-content").unwrap();
    let key = root.path().join("private-key.pem");
    fs::remove_file(&key).unwrap();
    std::os::unix::fs::symlink(&original, &key).unwrap();
    assert!(prepared.commit().is_err());
    assert_eq!(fs::read(original).unwrap(), b"user-content");
    assert_eq!(fs::read(root.path().join("fullchain.pem")).unwrap(), b"old");
    assert!(fs::symlink_metadata(key).unwrap().file_type().is_symlink());
    assert_no_temporaries(root.path());
}

#[test]
fn commit_failure_can_leave_a_partial_set_but_releases_staging_and_explicit_retry_repairs_it() {
    let root = tempfile::tempdir().unwrap();
    old_files(root.path());
    let target = DeploymentTarget::Directory {
        path: root.path().into(),
    };
    let prepared = PreparedPublication::prepare(
        "web",
        &target,
        &artifacts(),
        &DeploymentPermissions::default(),
    )
    .unwrap();
    // Remove a later staged file to produce a real persist failure after the first replacement.
    fs::remove_file(staged_path(
        root.path(),
        prepared.files[1].temporary.as_file(),
    ))
    .unwrap();
    let (completed, cause) = partial(prepared.commit().unwrap_err());
    assert_eq!(completed, [root.path().join("fullchain.pem")]);
    assert!(
        matches!(&cause, CertStoreError::Destination { path, stage: DeploymentStage::Replace, .. } if path == &root.path().join("cert.pem")),
        "{cause:?}"
    );
    assert_eq!(
        fs::read(root.path().join("fullchain.pem")).unwrap(),
        b"new-chain"
    );
    for file in &FILES[1..] {
        assert_eq!(fs::read(root.path().join(file)).unwrap(), b"old");
    }
    assert_no_temporaries(root.path());
    PreparedPublication::prepare(
        "web",
        &target,
        &artifacts(),
        &DeploymentPermissions::default(),
    )
    .unwrap()
    .commit()
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("private-key.pem")).unwrap(),
        b"new-key"
    );
    assert_eq!(fs::read(root.path().join("cert.pem")).unwrap(), b"new-leaf");
    assert_no_temporaries(root.path());
}

#[test]
fn post_commit_verification_rejects_changed_missing_and_replaced_files() {
    #[cfg(unix)]
    let faults = vec!["contents", "missing", "identity"];
    #[cfg(not(unix))]
    let faults = vec!["contents", "missing"];
    for fault in faults {
        let root = tempfile::tempdir().unwrap();
        let prepared = PreparedPublication::prepare(
            "web",
            &DeploymentTarget::Directory {
                path: root.path().into(),
            },
            &artifacts(),
            &DeploymentPermissions::default(),
        )
        .unwrap();
        let replacements = std::cell::Cell::new(0);
        let error = prepared
            .commit_observed(|| {
                replacements.set(replacements.get() + 1);
                if replacements.get() == 4 {
                    let path = root.path().join("cert.pem");
                    match fault {
                        "contents" => fs::write(path, b"bad-leaf").unwrap(),
                        "missing" => fs::remove_file(path).unwrap(),
                        _ => {
                            fs::rename(&path, root.path().join("original.pem")).unwrap();
                            fs::write(path, b"new-leaf").unwrap();
                        }
                    }
                }
            })
            .unwrap_err();
        let (_, cause) = partial(error);
        assert!(
            matches!(
                cause,
                CertStoreError::Destination {
                    stage: DeploymentStage::Verify,
                    ..
                }
            ),
            "{cause:?}"
        );
        assert_no_temporaries(root.path());
    }
}

/// A destination replaced by a directory after commit is reported once, at the
/// verification stage, naming the path a single time.
#[test]
fn a_destination_replaced_by_a_directory_fails_verification_naming_it_once() {
    let root = tempfile::tempdir().unwrap();
    let prepared = PreparedPublication::prepare(
        "web",
        &DeploymentTarget::Directory {
            path: root.path().into(),
        },
        &artifacts(),
        &DeploymentPermissions::default(),
    )
    .unwrap();
    let replaced = root.path().join("cert.pem");
    let replacements = std::cell::Cell::new(0);
    let error = prepared
        .commit_observed(|| {
            replacements.set(replacements.get() + 1);
            if replacements.get() == 4 {
                fs::remove_file(&replaced).unwrap();
                fs::create_dir(&replaced).unwrap();
            }
        })
        .unwrap_err();
    let (_, cause) = partial(error);
    let message = cause.to_string();
    assert!(
        matches!(
            &cause,
            CertStoreError::Destination {
                path,
                stage: DeploymentStage::Verify,
                detail,
            } if *path == replaced && detail == "not a regular file"
        ),
        "{cause:?}"
    );
    assert_eq!(
        message.matches(&replaced.display().to_string()).count(),
        1,
        "{message}"
    );
}

#[cfg(unix)]
#[test]
fn post_commit_verification_rejects_permissions_and_link_replacements() {
    use std::os::unix::fs::PermissionsExt as _;
    for link in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let prepared = PreparedPublication::prepare(
            "web",
            &DeploymentTarget::Directory {
                path: root.path().into(),
            },
            &artifacts(),
            &DeploymentPermissions::default(),
        )
        .unwrap();
        let replacements = std::cell::Cell::new(0);
        let error = prepared
            .commit_observed(|| {
                replacements.set(replacements.get() + 1);
                if replacements.get() == 4 {
                    let key = root.path().join("private-key.pem");
                    if link {
                        fs::remove_file(&key).unwrap();
                        std::os::unix::fs::symlink("cert.pem", key).unwrap();
                    } else {
                        fs::set_permissions(key, fs::Permissions::from_mode(0o644)).unwrap();
                    }
                }
            })
            .unwrap_err()
            .to_string();
        assert!(error.contains("verification"), "{error}");
    }
}

#[cfg(unix)]
#[test]
fn configured_permissions_are_applied_to_staged_files_before_commit() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    for modes in [
        (None, None),
        (Some(0o644), Some(0o640)),
        (Some(0), Some(0o600)),
    ] {
        let prepared = PreparedPublication::prepare(
            "web",
            &DeploymentTarget::Directory {
                path: root.path().into(),
            },
            &artifacts(),
            &DeploymentPermissions {
                file_mode: modes.0,
                key_mode: modes.1,
            },
        )
        .unwrap();
        for file in &prepared.files {
            let expected = if file.destination.file_name().unwrap() == "private-key.pem" {
                modes.1
            } else {
                modes.0
            }
            .unwrap_or(0o600);
            assert_eq!(
                file.temporary
                    .as_file()
                    .metadata()
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                expected
            );
        }
        drop(prepared);
        assert_no_temporaries(root.path());
    }
}

#[test]
fn empty_duplicate_relative_destinations_and_invalid_modes_fail_before_staging() {
    let root = tempfile::tempdir().unwrap();
    for paths in [
        Vec::new(),
        vec![root.path().join("same"), root.path().join("same")],
        vec!["relative.pem".into()],
    ] {
        let files = paths
            .into_iter()
            .map(|path| Destination {
                path,
                contents: b"data",
                mode: None,
            })
            .collect();
        assert!(
            stage_all("web", files, |_| panic!(
                "invalid plan must not stage files"
            ))
            .is_err()
        );
    }
    assert!(
        PreparedPublication::prepare(
            "web",
            &DeploymentTarget::Directory {
                path: root.path().into()
            },
            &artifacts(),
            &DeploymentPermissions {
                file_mode: Some(0o1644),
                key_mode: None
            }
        )
        .is_err()
    );
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn renamed_parent_never_redirects_commit_or_cleanup_to_a_replacement() {
    for symlink in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        let moved = root.path().join("moved");
        let unrelated = root.path().join("unrelated");
        fs::create_dir(&target).unwrap();
        fs::create_dir(&unrelated).unwrap();
        old_files(&target);
        old_files(&unrelated);
        let prepared = PreparedPublication::prepare(
            "web",
            &DeploymentTarget::Directory {
                path: target.clone(),
            },
            &artifacts(),
            &DeploymentPermissions::default(),
        )
        .unwrap();
        // Replace the configured name after descriptors and temporary files
        // exist. Neither commit nor Drop may reopen the replacement by path.
        fs::rename(&target, &moved).unwrap();
        if symlink {
            std::os::unix::fs::symlink(&unrelated, &target).unwrap();
        } else {
            fs::create_dir(&target).unwrap();
            old_files(&target);
        }
        assert!(prepared.commit().is_err());
        assert_old(&moved);
        assert_old(&unrelated);
        assert_old(&target);
        assert_no_temporaries(&moved);
        assert_no_temporaries(&target);
        assert_no_temporaries(&unrelated);
    }
}

#[cfg(unix)]
#[test]
fn descriptor_relative_commit_survives_a_rename_after_the_last_path_check() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    let moved = root.path().join("moved");
    fs::create_dir(&target).unwrap();
    let path = target.join("private-key.pem");
    let staged = stage_file(&Destination {
        path: path.clone(),
        contents: b"private",
        mode: None,
    })
    .unwrap();
    staged.inspect(&path).unwrap();
    fs::rename(&target, &moved).unwrap();
    fs::create_dir(&target).unwrap();
    // Invoke the actual rename boundary directly to deterministically inject
    // the race between the final check and renameat; no timing sleeps needed.
    staged.persist(&path).unwrap();
    assert!(!path.exists());
    assert_eq!(fs::read(moved.join("private-key.pem")).unwrap(), b"private");
    assert_no_temporaries(&moved);
    assert_no_temporaries(&target);
}

#[cfg(unix)]
#[test]
fn ancestors_need_search_permission_but_not_directory_read_permission() {
    use std::os::unix::fs::PermissionsExt as _;
    // Restore permissions even on assertion failure, so TempDir can clean up.
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let root = tempfile::tempdir().unwrap();
    let ancestor = root.path().join("search-only");
    let target = ancestor.join("certificates");
    fs::create_dir(&ancestor).unwrap();
    fs::create_dir(&target).unwrap();
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o111)).unwrap();
    let _restore = Restore(ancestor);
    PreparedPublication::prepare(
        "web",
        &DeploymentTarget::Directory {
            path: target.clone(),
        },
        &artifacts(),
        &DeploymentPermissions::default(),
    )
    .unwrap()
    .commit()
    .unwrap();
    assert_eq!(
        fs::read(target.join("private-key.pem")).unwrap(),
        b"new-key"
    );
    assert_no_temporaries(&target);
}

#[cfg(unix)]
#[test]
fn readback_retains_requested_zero_and_write_only_modes() {
    use std::os::unix::fs::PermissionsExt as _;
    for mode in [0, 0o200, 0o600, 0o777] {
        let root = tempfile::tempdir().unwrap();
        PreparedPublication::prepare(
            "web",
            &DeploymentTarget::Directory {
                path: root.path().into(),
            },
            &artifacts(),
            &DeploymentPermissions {
                file_mode: Some(mode),
                key_mode: Some(mode),
            },
        )
        .unwrap()
        .commit()
        .unwrap();
        for file in FILES {
            assert_eq!(
                fs::metadata(root.path().join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                mode
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn post_commit_verification_detects_parent_renames_without_touching_replacement_directory() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    let moved = root.path().join("moved");
    fs::create_dir(&target).unwrap();
    let prepared = PreparedPublication::prepare(
        "web",
        &DeploymentTarget::Directory {
            path: target.clone(),
        },
        &artifacts(),
        &DeploymentPermissions::default(),
    )
    .unwrap();
    let replacements = std::cell::Cell::new(0);
    let error = prepared
        .commit_observed(|| {
            replacements.set(replacements.get() + 1);
            if replacements.get() == 4 {
                fs::rename(&target, &moved).unwrap();
                fs::create_dir(&target).unwrap();
            }
        })
        .unwrap_err();
    let (_, cause) = partial(error);
    assert!(
        matches!(
            &cause,
            CertStoreError::Destination {
                path,
                stage: aster_acme::storage::issuance::DeploymentStage::Verify,
                detail,
            } if path.starts_with(&target) && detail == "the parent directory was replaced"
        ),
        "{cause:?}"
    );
    assert!(fs::read_dir(&target).unwrap().next().is_none());
    assert_eq!(fs::read(moved.join("cert.pem")).unwrap(), b"new-leaf");
}
