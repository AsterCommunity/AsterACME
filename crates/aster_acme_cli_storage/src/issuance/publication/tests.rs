//! Exercise Windows-style complete-copy publication on every test host.
use crate::issuance::publication::*;
use crate::issuance::write_journal;
use crate::state_file::{atomic_write, prepare_directory};

fn generation(slot: &Path, letter: char) -> IssueRecord {
    let record: IssueRecord = serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":letter.to_string().repeat(43),"name":"example.com",
        "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
        "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],
        "phase":"completed","new_order_intent_saved":true,"authorizations":[],"finalize_submitted":"submitted"
    })).unwrap();
    let path = slot.join(record.generation_name());
    fs::create_dir(&path).unwrap();
    prepare_directory(&path).unwrap();
    write_journal(&path.join("operation.toml"), &record).unwrap();
    for name in FILES {
        atomic_write(&path.join(name), format!("{letter}:{name}").as_bytes()).unwrap();
    }
    record
}

#[test]
fn empty_unmarked_copy_staging_and_backup_are_recoverable_but_user_content_is_retained() {
    let temp = tempfile::tempdir().unwrap();
    let publication = Publication {
        kind: ViewKind::Copy,
    };
    let record = generation(temp.path(), 'a');
    let stage = temp.path().join(format!(".in_use-{}", record.operation_id));
    fs::create_dir(&stage).unwrap();
    prepare_directory(&stage).unwrap();
    publication.publish(temp.path(), &record).unwrap();
    let backup = temp.path().join(PREVIOUS);
    fs::create_dir(&backup).unwrap();
    prepare_directory(&backup).unwrap();
    publication
        .restore(temp.path(), Some(&record.generation_name()))
        .unwrap();
    assert!(!backup.exists());
    fs::create_dir(&backup).unwrap();
    prepare_directory(&backup).unwrap();
    fs::write(backup.join("user"), b"retain").unwrap();
    assert!(
        publication
            .restore(temp.path(), Some(&record.generation_name()))
            .is_err()
    );
    assert_eq!(fs::read(backup.join("user")).unwrap(), b"retain");
}

#[cfg(unix)]
#[test]
fn link_recovery_restores_actual_catalog_selection_after_uncommitted_promotion() {
    let temp = tempfile::tempdir().unwrap();
    let publication = Publication {
        kind: ViewKind::Link,
    };
    let first = generation(temp.path(), 'a');
    let second = generation(temp.path(), 'b');
    publication.publish(temp.path(), &first).unwrap();
    publication.publish(temp.path(), &second).unwrap();
    publication
        .restore(temp.path(), Some(&first.generation_name()))
        .unwrap();
    assert!(
        publication
            .matches(temp.path(), &first, &temp.path().join("in_use"))
            .unwrap()
    );
    publication.restore(temp.path(), None).unwrap();
    assert!(!temp.path().join("in_use").exists());
    assert!(temp.path().join(second.generation_name()).is_dir());
}

#[test]
fn copy_publication_switches_complete_sets_and_retains_backup_until_catalog_commit() {
    let temp = tempfile::tempdir().unwrap();
    let publication = Publication {
        kind: ViewKind::Copy,
    };
    let first = generation(temp.path(), 'a');
    let second = generation(temp.path(), 'b');
    publication.publish(temp.path(), &first).unwrap();
    assert!(
        publication
            .matches(temp.path(), &first, &temp.path().join("in_use"))
            .unwrap()
    );
    publication
        .restore(temp.path(), Some(&first.generation_name()))
        .unwrap();
    publication.publish(temp.path(), &second).unwrap();
    assert!(
        publication
            .matches(temp.path(), &second, &temp.path().join("in_use"))
            .unwrap()
    );
    assert!(temp.path().join(PREVIOUS).is_dir());
    publication
        .restore(temp.path(), Some(&second.generation_name()))
        .unwrap();
    assert!(!temp.path().join(PREVIOUS).exists());
    for name in FILES {
        assert_eq!(
            fs::read(temp.path().join("in_use").join(name)).unwrap(),
            format!("b:{name}").as_bytes()
        );
    }
    assert!(!temp.path().join("in_use/operation.toml").exists());
    publication.remove(&temp.path().join("in_use")).unwrap();
    assert!(!temp.path().join("in_use").exists());
    assert!(temp.path().join(first.generation_name()).is_dir());
}

#[test]
fn interrupted_copy_swaps_roll_back_to_catalog_selection_at_each_directory_boundary() {
    for missing_active in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let publication = Publication {
            kind: ViewKind::Copy,
        };
        let first = generation(temp.path(), 'a');
        let second = generation(temp.path(), 'b');
        publication.publish(temp.path(), &first).unwrap();
        if missing_active {
            fs::rename(temp.path().join("in_use"), temp.path().join(PREVIOUS)).unwrap();
        } else {
            publication.publish(temp.path(), &second).unwrap();
        }
        assert!(
            !publication
                .matches(temp.path(), &first, &temp.path().join("in_use"))
                .unwrap()
        );
        publication
            .restore(temp.path(), Some(&first.generation_name()))
            .unwrap();
        assert!(
            publication
                .matches(temp.path(), &first, &temp.path().join("in_use"))
                .unwrap()
        );
        assert!(!temp.path().join(PREVIOUS).exists());
    }
    let temp = tempfile::tempdir().unwrap();
    let publication = Publication {
        kind: ViewKind::Copy,
    };
    let first = generation(temp.path(), 'a');
    publication.publish(temp.path(), &first).unwrap();
    // Without a catalog selection, restoring removes the changed active view.
    atomic_write(&temp.path().join("in_use").join(FILES[0]), b"changed").unwrap();
    publication.restore(temp.path(), None).unwrap();
    assert!(!temp.path().join("in_use").exists());
}

#[test]
fn incomplete_source_or_user_content_never_replaces_the_existing_copy() {
    let temp = tempfile::tempdir().unwrap();
    let publication = Publication {
        kind: ViewKind::Copy,
    };
    let first = generation(temp.path(), 'a');
    let second = generation(temp.path(), 'b');
    publication.publish(temp.path(), &first).unwrap();
    let key = temp
        .path()
        .join(second.generation_name())
        .join("private-key.pem");
    fs::remove_file(&key).unwrap();
    assert!(publication.publish(temp.path(), &second).is_err());
    assert!(
        publication
            .matches(temp.path(), &first, &temp.path().join("in_use"))
            .unwrap()
    );
    atomic_write(&key, b"b:private-key.pem").unwrap();
    fs::write(temp.path().join("in_use/user.txt"), b"keep").unwrap();
    assert!(publication.publish(temp.path(), &second).is_err());
    assert_eq!(
        fs::read(temp.path().join("in_use/user.txt")).unwrap(),
        b"keep"
    );
    assert!(publication.remove(&temp.path().join("in_use")).is_err());
    assert!(
        publication
            .matches(temp.path(), &first, &temp.path().join("in_use"))
            .unwrap()
    );
}

#[test]
fn copy_markers_and_actual_artifacts_are_checked_before_trusting_or_removing_views() {
    let temp = tempfile::tempdir().unwrap();
    let publication = Publication {
        kind: ViewKind::Copy,
    };
    let record = generation(temp.path(), 'a');
    publication.publish(temp.path(), &record).unwrap();
    atomic_write(&temp.path().join("in_use/cert.pem"), b"tampered").unwrap();
    assert!(
        !publication
            .matches(temp.path(), &record, &temp.path().join("in_use"))
            .unwrap()
    );
    atomic_write(&temp.path().join("in_use/.generation"), b"../outside").unwrap();
    assert!(publication.target(&temp.path().join("in_use")).is_err());
    assert!(publication.remove(&temp.path().join("in_use")).is_err());
    assert!(temp.path().join("in_use/private-key.pem").exists());
}

#[test]
fn copy_stage_partial_fixed_files_recover_without_accepting_unknown_entries() {
    for partial in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let record = generation(temp.path(), 'a');
        let stage = temp.path().join(format!(".in_use-{}", record.operation_id));
        fs::create_dir(&stage).unwrap();
        prepare_directory(&stage).unwrap();
        let name = record.generation_name();
        atomic_write(
            &stage.join(MARKER),
            if partial {
                &name.as_bytes()[..3]
            } else {
                name.as_bytes()
            },
        )
        .unwrap();
        atomic_write(&stage.join("cert.pem"), b"partial").unwrap();
        let publication = Publication {
            kind: ViewKind::Copy,
        };
        publication.publish(temp.path(), &record).unwrap();
        assert!(
            publication
                .matches(temp.path(), &record, &temp.path().join("in_use"))
                .unwrap()
        );
        assert!(!stage.exists());
    }
}

/// Every refusal names the file or view that disagrees, relative to the data
/// directory, and leaves it in place.
#[test]
fn copy_views_name_the_marker_or_swap_that_disagrees() {
    use aster_acme::storage::issuance::{CertStoreError, StoreFile};
    let publication = Publication {
        kind: ViewKind::Copy,
    };
    for (case, kind, location, failed) in [
        (
            "stage",
            StoreFile::Marker,
            ".generation",
            "the staging marker names another generation",
        ),
        (
            "marker",
            StoreFile::Marker,
            "in_use",
            "the copy marker is invalid",
        ),
        (
            "backup",
            StoreFile::View,
            PREVIOUS,
            "the previous view does not match the selection",
        ),
        (
            "swap",
            StoreFile::View,
            PREVIOUS,
            "the view swap does not match the selection",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let slot = temp.path().join("certs/example.com");
        fs::create_dir_all(&slot).unwrap();
        let first = generation(&slot, 'a');
        let second = generation(&slot, 'b');
        let third = generation(&slot, 'c');
        let stage = format!(".in_use-{}", second.operation_id);
        publication.publish(&slot, &first).unwrap();
        let location = match case {
            "stage" => Path::new(&stage).join(location),
            _ => PathBuf::from(location),
        };
        let result = match case {
            "stage" => {
                fs::create_dir(slot.join(&stage)).unwrap();
                prepare_directory(&slot.join(&stage)).unwrap();
                let marker = first.generation_name();
                atomic_write(&slot.join(&location), marker.as_bytes()).unwrap();
                publication.publish(&slot, &second)
            }
            "marker" => {
                atomic_write(&slot.join("in_use/.generation"), b"\xff").unwrap();
                publication.target(&slot.join("in_use")).map(drop)
            }
            "backup" => {
                fs::rename(slot.join("in_use"), slot.join(PREVIOUS)).unwrap();
                publication.restore(&slot, Some(&third.generation_name()))
            }
            _ => {
                publication.publish(&slot, &second).unwrap();
                publication.restore(&slot, Some(&third.generation_name()))
            }
        };
        let error = result.unwrap_err();
        assert!(
            matches!(
                &error,
                IssueError::Store(CertStoreError::Corrupt { file, path, detail })
                    if *file == kind
                        && *path == Path::new("certs/example.com").join(&location)
                        && *detail == failed
            ),
            "{case}: {error:?}"
        );
        assert!(slot.join(&location).exists(), "{case}");
    }
}

#[test]
fn a_copy_is_not_published_over_an_unfinished_swap() {
    use aster_acme::storage::issuance::{CertStoreError, StoreFile};
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("certs/example.com");
    fs::create_dir_all(&slot).unwrap();
    let publication = Publication {
        kind: ViewKind::Copy,
    };
    let [first, second, third] = ['a', 'b', 'c'].map(|letter| generation(&slot, letter));
    publication.publish(&slot, &first).unwrap();
    publication.publish(&slot, &second).unwrap();
    let error = publication.publish(&slot, &third).unwrap_err();
    assert!(
        matches!(
            &error,
            IssueError::Store(CertStoreError::Io {
                file: StoreFile::View,
                path,
                ..
            }) if *path == Path::new("certs/example.com").join(PREVIOUS)
        ),
        "{error:?}"
    );
    assert!(
        publication
            .matches(&slot, &second, &slot.join("in_use"))
            .unwrap()
    );
}
