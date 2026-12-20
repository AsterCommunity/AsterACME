//! Damaged, misplaced or concurrently changed state is reported where it is:
//! each case is triggered through the store and asserts the variant and its
//! location. `detail` only tells apart checks that share both.
use crate::issuance::tests::*;
#[cfg(unix)]
use aster_acme::storage::issuance::DeploymentStage;
use aster_acme::storage::issuance::{CertStoreError, StoreEntry, StoreFile};

fn store_error<T>(result: Result<T, IssueError>) -> CertStoreError {
    match result.err() {
        Some(IssueError::Store(error)) => error,
        other => panic!("expected a certificate store failure, got {other:?}"),
    }
}

/// File kind, data-directory-relative path and failed check of a corruption.
fn corruption<T>(result: Result<T, IssueError>) -> (StoreFile, PathBuf, &'static str) {
    match store_error(result) {
        CertStoreError::Corrupt { file, path, detail } => (file, path, detail),
        other => panic!("expected corrupt state, got {other:?}"),
    }
}

#[tokio::test]
async fn listing_names_the_damaged_certificate_configuration() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let config = fixture.store.slot(&current.name).join("cert.toml");
    let saved = fs::read_to_string(&config).unwrap();
    let renamed = saved.replacen("name = \"example.com\"", "name = \"other.example\"", 1);
    let future = saved.replacen("version = 1", "version = 2", 1);
    assert!(renamed != saved && future != saved);
    for (bytes, detail) in [
        (
            [saved.as_bytes(), b"# \xff\n"].concat(),
            "the configuration is invalid",
        ),
        (future.into_bytes(), "unsupported version"),
        (
            saved.replacen(&current.operation_id, "bad", 1).into_bytes(),
            "the in_use operation ID is invalid",
        ),
        (
            format!("{saved}#{}", "x".repeat(64 * 1024)).into_bytes(),
            "exceeds its size limit",
        ),
        (
            renamed.into_bytes(),
            "the saved name does not match its directory",
        ),
    ] {
        fs::write(&config, bytes).unwrap();
        assert_eq!(
            corruption(fixture.store.query(IssueQuery::default()).await),
            (StoreFile::Configuration, shown(&fixture, &config), detail)
        );
    }
}

#[tokio::test]
async fn listing_names_the_damaged_journal() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let journal = fixture
        .store
        .slot(&current.name)
        .join(current.generation_name())
        .join("operation.toml");
    let saved = fs::read_to_string(&journal).unwrap();
    let order = saved.replacen("version = 2\n", "version = 2\norder_json = \"{\"\n", 1);
    assert_ne!(order, saved);
    for (bytes, detail) in [
        ([saved.as_bytes(), b"# \xff\n"].concat(), "not UTF-8"),
        (order.into_bytes(), "the order snapshot cannot be parsed"),
    ] {
        fs::write(&journal, bytes).unwrap();
        assert_eq!(
            corruption(fixture.store.query(IssueQuery::default()).await),
            (StoreFile::Journal, shown(&fixture, &journal), detail)
        );
    }
}

/// Listing and removal scan generations separately; both refuse a directory
/// that holds another generation's journal.
#[tokio::test]
async fn listing_and_removal_refuse_misplaced_and_duplicated_generations() {
    for duplicated in [false, true] {
        let fixture = fixture().await;
        let old = completed_generation(&fixture).await;
        let current = completed_generation(&fixture).await;
        let slot = fixture.store.slot(&current.name);
        let original = slot.join(old.generation_name());
        let (file, paths, detail) = if duplicated {
            let mut copy = old.clone();
            copy.created_at -= time::Duration::days(1);
            let copied = slot.join(copy.generation_name());
            write_journal(&copied.join("operation.toml"), &copy).unwrap();
            // The second directory the scan reaches is named; its order is the
            // filesystem's.
            (
                StoreFile::Generation,
                [original, copied],
                "two generations share one operation ID",
            )
        } else {
            let moved = slot.join("moved");
            fs::rename(&original, &moved).unwrap();
            (
                StoreFile::Journal,
                [moved.join("operation.toml"), moved.join("operation.toml")],
                "the generation does not match the certificate definition",
            )
        };
        let paths = paths.map(|path| shown(&fixture, path));
        for (entry, found) in [
            (
                "list",
                corruption(fixture.store.query(IssueQuery::default()).await),
            ),
            (
                "remove",
                corruption(
                    fixture
                        .store
                        .prepare_removal(&current.name, removal::RemovalScope::All)
                        .await,
                ),
            ),
        ] {
            assert_eq!((found.0, found.2), (file, detail), "{entry}");
            assert!(paths.contains(&found.1), "{entry}: {found:?}");
        }
    }
}

/// A view or staging link naming the wrong generation is reported, not followed.
#[cfg(unix)]
#[tokio::test]
async fn links_to_the_wrong_generation_are_refused_where_they_are() {
    use std::os::unix::{ffi::OsStrExt as _, fs::symlink};
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let view = slot.join("in_use");
    // A copy of the generation under another name still holds its journal.
    let alias = slot.join("alias");
    fs::create_dir(&alias).unwrap();
    fs::copy(
        slot.join(current.generation_name()).join("operation.toml"),
        alias.join("operation.toml"),
    )
    .unwrap();
    for (target, path, detail) in [
        (
            std::ffi::OsStr::new("alias"),
            &alias,
            "the view does not match its generation",
        ),
        (
            std::ffi::OsStr::from_bytes(b"generation-\xff"),
            &view,
            "the view target is invalid",
        ),
    ] {
        fs::remove_file(&view).unwrap();
        symlink(target, &view).unwrap();
        assert_eq!(
            corruption(
                fixture
                    .store
                    .open(&current.name, &current.operation_id)
                    .await
            ),
            (StoreFile::View, shown(&fixture, path), detail)
        );
    }
    fs::remove_file(&view).unwrap();
    fs::remove_dir_all(&alias).unwrap();

    let session = fixture
        .store
        .renew_now(&current.name, &fixture.account)
        .await
        .unwrap();
    let mut pending = session.generation().await.unwrap().record;
    let stage = slot.join(format!(".in_use-{}", pending.operation_id));
    symlink(current.generation_name(), &stage).unwrap();
    let chain = leaf_for(&slot.join(pending.generation_name()), &pending.identifiers);
    pending.lifecycle = promoting();
    assert_eq!(
        corruption(session.complete(&pending, chain.as_bytes()).await),
        (
            StoreFile::Marker,
            shown(&fixture, &stage),
            "the staging marker names another generation"
        )
    );
    drop(session);
    assert_eq!(
        corruption(
            fixture
                .store
                .prepare_removal(&current.name, removal::RemovalScope::All)
                .await
        ),
        (
            StoreFile::View,
            shown(&fixture, &stage),
            "the view does not point to a managed generation"
        )
    );
    assert_eq!(
        fs::read_link(&stage).unwrap(),
        PathBuf::from(current.generation_name())
    );
}

#[tokio::test]
async fn an_unfinished_in_use_generation_is_not_treated_as_issued() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let generation = slot.join(current.generation_name());
    let journal = generation.join("operation.toml");
    let mut saved = read_journal(&journal).unwrap();
    saved.lifecycle = IssueLifecycle::FinalizeSubmitted {
        order_url: order_url(),
    };
    write_journal(&journal, &saved).unwrap();
    let inconsistent = (
        StoreFile::Configuration,
        shown(&fixture, slot.join("cert.toml")),
        "the in_use selection is inconsistent",
    );
    assert_eq!(
        corruption(
            fixture
                .store
                .prepare_removal(
                    &current.name,
                    removal::RemovalScope::History {
                        keep: NonZeroUsize::MIN
                    }
                )
                .await
        ),
        inconsistent
    );
    assert_eq!(
        corruption(
            fixture
                .store
                .renew_now(&current.name, &fixture.account)
                .await
        ),
        inconsistent
    );
    assert_eq!(
        corruption(
            fixture
                .store
                .open(&current.name, &current.operation_id)
                .await
        ),
        (
            StoreFile::Journal,
            shown(&fixture, &journal),
            "catalog selects an incomplete certificate generation"
        )
    );
}

#[tokio::test]
async fn saved_artifacts_must_agree_with_their_journal() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let generation = fixture
        .store
        .slot(&current.name)
        .join(current.generation_name());
    let chain = generation.join("fullchain.pem");
    let journal = generation.join("operation.toml");
    let issued = fs::read(&chain).unwrap();
    // Valid for the same key and names, but not the certificate that was issued.
    fs::write(&chain, leaf_for(&generation, &current.identifiers)).unwrap();
    assert_eq!(
        corruption(
            fixture
                .store
                .open(&current.name, &current.operation_id)
                .await
        ),
        (
            StoreFile::Artifacts,
            shown(&fixture, &chain),
            "the chain does not match the journal"
        )
    );
    fs::write(&chain, issued).unwrap();
    let mut saved = read_journal(&journal).unwrap();
    saved.renewal.as_mut().unwrap().not_after += time::Duration::seconds(1);
    write_journal(&journal, &saved).unwrap();
    assert_eq!(
        corruption(
            fixture
                .store
                .open(&current.name, &current.operation_id)
                .await
        ),
        (
            StoreFile::Journal,
            shown(&fixture, &journal),
            "the renewal plan is inconsistent"
        )
    );
}

/// Editing `cert.toml` cannot change what its generations were issued for. A
/// generation whose final journal write is still missing is checked first.
#[tokio::test]
async fn renewal_refuses_a_definition_edited_after_issuance() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let journal = slot.join(current.generation_name()).join("operation.toml");
    let mut config = selection(&slot).unwrap();
    config.cert.profile = Some("edited".into());
    write_selection(&slot, &config).unwrap();
    for (lifecycle, file, path, detail) in [
        (
            IssueLifecycle::Completed {
                order_url: order_url(),
            },
            StoreFile::Configuration,
            slot.join("cert.toml"),
            "saved generations do not match the certificate definition",
        ),
        (
            promoting(),
            StoreFile::Journal,
            journal.clone(),
            "the committed generation does not match its journal",
        ),
    ] {
        let mut saved = read_journal(&journal).unwrap();
        saved.lifecycle = lifecycle;
        write_journal(&journal, &saved).unwrap();
        assert_eq!(
            corruption(
                fixture
                    .store
                    .renew_now(&current.name, &fixture.account)
                    .await
            ),
            (file, shown(&fixture, path), detail)
        );
    }
}

#[tokio::test]
async fn a_chain_that_disagrees_with_its_request_is_not_promoted() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    let slot = fixture.store.slot(&record.name);
    let generation = slot.join(record.generation_name());
    let chain = leaf_for(&generation, &record.identifiers);
    let other = leaf_for(&generation, &record.identifiers);
    let mut reselected = record.clone();
    reselected.lifecycle = promoting();
    reselected.selected_chain =
        Some(aster_acme::issuance::chain::chain_identity(other.as_bytes()).unwrap());
    let mut already_completed = record.clone();
    already_completed.lifecycle = IssueLifecycle::Completed {
        order_url: order_url(),
    };
    for (attempt, detail) in [
        (
            already_completed,
            "an incomplete generation cannot be promoted",
        ),
        (
            reselected,
            "the selected chain does not match the certificate",
        ),
        (record, "an incomplete generation cannot be promoted"),
    ] {
        assert_eq!(
            corruption(session.complete(&attempt, chain.as_bytes()).await),
            (
                StoreFile::Journal,
                shown(&fixture, generation.join("operation.toml")),
                detail
            )
        );
    }
    assert!(!generation.join("fullchain.pem").exists());
    assert_eq!(selection(&slot).unwrap().cert.in_use, None);
}

#[tokio::test]
async fn a_directory_in_place_of_a_managed_file_is_reported_and_kept() {
    let fixture = fixture().await;
    let config = fixture.store.slot(&request().name).join("cert.toml");
    fs::create_dir_all(&config).unwrap();
    let error = store_error(fixture.store.create(&request(), &fixture.account).await);
    assert!(
        matches!(
            &error,
            CertStoreError::Unsafe {
                file: StoreFile::Configuration,
                path,
            } if *path == shown(&fixture, &config)
        ),
        "{error:?}"
    );
    assert!(config.is_dir());
    fs::remove_dir(&config).unwrap();

    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    let journal = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name())
        .join("operation.toml");
    fs::remove_file(&journal).unwrap();
    fs::create_dir(&journal).unwrap();
    let error = store_error(session.save(&record).await);
    assert!(
        matches!(
            &error,
            CertStoreError::Unsafe {
                file: StoreFile::Journal,
                path,
            } if *path == shown(&fixture, &journal)
        ),
        "{error:?}"
    );
    assert!(journal.is_dir());
}

#[cfg(unix)]
#[tokio::test]
async fn listing_a_data_directory_that_is_a_file_names_the_catalog() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("data");
    fs::write(&file, b"not a directory").unwrap();
    let error = store_error(CliIssueStore::new(file).query(IssueQuery::default()).await);
    assert!(
        matches!(
            &error,
            CertStoreError::Io {
                file: StoreFile::Catalog,
                path,
                ..
            } if *path == Path::new("certs")
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn renewal_under_an_unusable_account_names_the_saved_account() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let mut account = fixture.account.clone();
    account.lifecycle = aster_acme_core::account::AccountLifecycle::RegistrationPending;
    let error = store_error(fixture.store.renew_now(&current.name, &account).await);
    assert!(
        matches!(
            &error,
            CertStoreError::InactiveAccount { account } if *account == current.account_name
        ),
        "{error:?}"
    );
}

/// Files can change while a prepared removal waits for confirmation.
#[tokio::test]
async fn removal_names_the_managed_file_that_changed_before_confirmation() {
    for marker in [true, false] {
        let fixture = fixture().await;
        let current = completed_generation(&fixture).await;
        let slot = fixture.store.slot(&current.name);
        let removal = fixture
            .store
            .prepare_removal(&current.name, removal::RemovalScope::All)
            .await
            .unwrap();
        let (kind, changed) = if marker {
            fs::create_dir(slot.join(".removing")).unwrap();
            (StoreFile::Marker, slot.join(".removing"))
        } else {
            fs::remove_file(slot.join("cert.toml")).unwrap();
            (StoreFile::Configuration, slot.join("cert.toml"))
        };
        let error = store_error(removal.remove().await);
        assert!(
            matches!(
                &error,
                CertStoreError::Io { file, path, .. }
                    if *file == kind && *path == shown(&fixture, &changed)
            ),
            "{error:?}"
        );
        // Neither failure deletes certificate material.
        if marker {
            assert!(slot.join(".removing").is_dir());
        } else {
            assert!(slot.join(".removing").is_file());
        }
        assert!(
            slot.join(current.generation_name())
                .join("private-key.pk8")
                .is_file()
        );
    }
}

fn files(certificate: PathBuf) -> DeploymentTarget {
    DeploymentTarget::Files {
        certificate: Some(certificate),
        private_key: None,
        ca_chain: None,
        fullchain: None,
        pkcs12: None,
        pkcs12_password_env: None,
        pkcs12_password_file: None,
    }
}

async fn add(
    fixture: &Fixture,
    name: &CertificateName,
    target: DeploymentTarget,
) -> Result<DeploymentBinding, IssueError> {
    fixture
        .store
        .add_deployment(
            name,
            DeploymentDefinition {
                permissions: DeploymentPermissions::default(),
                name: Some("service".into()),
                target,
                reload_command: vec![],
                timeout_seconds: 1,
                max_retries: 0,
            },
        )
        .await
}

/// Unusable destinations are refused by the path the operator configured.
#[cfg(unix)]
#[tokio::test]
async fn unresolvable_deployment_paths_are_named_as_configured() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let outside = tempfile::tempdir().unwrap();
    let directory = outside.path().join("tls");
    fs::create_dir(&directory).unwrap();
    let nameless = directory.join("..");
    let absent = outside.path().join("absent/..");
    let mut bundle = files(directory.join("leaf.pem"));
    if let DeploymentTarget::Files {
        pkcs12,
        pkcs12_password_file,
        ..
    } = &mut bundle
    {
        *pkcs12 = Some(directory.join("bundle.p12"));
        *pkcs12_password_file = Some(absent.clone());
    }
    for (target, configured, failed) in [
        (files(nameless.clone()), nameless, "names no file"),
        (bundle, absent, "invalid PKCS#12 password file path"),
    ] {
        let error = store_error(add(&fixture, &current.name, target).await);
        assert!(
            matches!(
                &error,
                CertStoreError::Destination {
                    path,
                    stage: DeploymentStage::Prepare,
                    detail,
                } if *path == configured && detail == failed
            ),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn one_file_configured_under_two_spellings_is_an_invalid_deployment() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let outside = tempfile::tempdir().unwrap();
    fs::create_dir(outside.path().join("tls")).unwrap();
    let first = outside.path().join("tls/leaf.pem");
    let second = outside.path().join("tls/../tls/leaf.pem");
    let mut target = files(first.clone());
    if let DeploymentTarget::Files { private_key, .. } = &mut target {
        *private_key = Some(second.clone());
    }
    let error = store_error(add(&fixture, &current.name, target).await);
    let CertStoreError::InvalidDeployment { deployment, detail } = &error else {
        panic!("expected an invalid deployment, got {error:?}");
    };
    assert_eq!(deployment, "service");
    for path in [first, second] {
        assert!(detail.contains(&path.display().to_string()), "{detail}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn publishing_names_the_destination_it_cannot_inspect() {
    let outside = tempfile::tempdir().unwrap();
    let directory = outside.path().join("tls");
    // Longer than any supported file name, so only the lookup fails.
    let overlong = outside.path().join("x".repeat(300));
    for (target, configured, step) in [
        (
            DeploymentTarget::Directory {
                path: directory.clone(),
            },
            &directory,
            "inspect target directory: ",
        ),
        (files(overlong.clone()), &overlong, "inspect destination: "),
    ] {
        fs::create_dir(&directory).unwrap();
        let fixture = fixture().await;
        let current = completed_generation(&fixture).await;
        add(&fixture, &current.name, target).await.unwrap();
        let session = fixture
            .store
            .open_deployment(&current.name, "service", None)
            .await
            .unwrap();
        fs::remove_dir(&directory).unwrap();
        let error = store_error(session.publish().await);
        assert!(
            matches!(
                &error,
                CertStoreError::Destination {
                    path,
                    stage: DeploymentStage::Prepare,
                    detail,
                } if path == configured && detail.starts_with(step)
            ),
            "{error:?}"
        );
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Another user who can write a directory can replace the files in it. The
/// directory is named, not the private file inside, for reads and for writes.
#[cfg(unix)]
#[tokio::test]
async fn a_directory_others_can_write_is_unsafe_and_named_itself() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    let slot = fixture.store.slot(&record.name);
    let generation = slot.join(record.generation_name());

    set_mode(&generation, 0o777);
    let written = store_error(session.save(&record).await);
    drop(session);
    let read = store_error(fixture.store.query(IssueQuery::default()).await);
    set_mode(&generation, 0o700);
    set_mode(&slot, 0o777);
    let configuration = store_error(fixture.store.query(IssueQuery::default()).await);
    for (error, kind, directory) in [
        (written, StoreFile::Generation, &generation),
        (read, StoreFile::Generation, &generation),
        (configuration, StoreFile::Catalog, &slot),
    ] {
        assert!(
            matches!(
                &error,
                CertStoreError::Unsafe { file, path }
                    if *file == kind && *path == shown(&fixture, directory)
            ),
            "{error:?}"
        );
    }
}

/// A directory with safe ownership and mode that still cannot be opened is an
/// I/O failure of the file inside, not an unsafe directory.
#[cfg(unix)]
#[tokio::test]
async fn a_private_directory_that_cannot_be_opened_is_an_io_failure() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    let journal = generation.join("operation.toml");

    // Owned by this user and closed to others, but the directory cannot be opened.
    set_mode(&generation, 0o300);
    let written = store_error(session.save(&record).await);
    drop(session);
    let read = store_error(fixture.store.query(IssueQuery::default()).await);
    set_mode(&generation, 0o700);
    for error in [written, read] {
        assert!(
            matches!(
                &error,
                CertStoreError::Io { file: StoreFile::Journal, path, .. }
                    if *path == shown(&fixture, &journal)
            ),
            "{error:?}"
        );
    }
}

/// A file whose presence cannot be decided is named by its own kind.
#[cfg(unix)]
#[tokio::test]
async fn a_file_that_cannot_be_inspected_is_named_by_its_kind() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let generation = slot.join(current.generation_name());
    // Without search permission the entries inside cannot be inspected.
    set_mode(&generation, 0o600);
    let journal = store_error(fixture.store.query(IssueQuery::default()).await);
    set_mode(&generation, 0o700);
    set_mode(&slot, 0o600);
    let configuration = store_error(fixture.store.query(IssueQuery::default()).await);
    set_mode(&slot, 0o700);
    for (error, kind, entry) in [
        (
            journal,
            StoreFile::Journal,
            generation.join("operation.toml"),
        ),
        (
            configuration,
            StoreFile::Configuration,
            slot.join("cert.toml"),
        ),
    ] {
        assert!(
            matches!(
                &error,
                CertStoreError::Io { file, path, .. }
                    if *file == kind && *path == shown(&fixture, &entry)
            ),
            "{error:?}"
        );
    }
}

/// An ID no request can have is an unknown request, as it is in a query.
#[tokio::test]
async fn opening_an_invalid_operation_id_is_an_unknown_request() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let error = store_error(fixture.store.open(&current.name, "bad\n").await);
    assert!(
        matches!(
            &error,
            CertStoreError::NotFound { entry: StoreEntry::Request(id), path }
                if id == "bad\\n" && *path == shown(&fixture, fixture.store.slot(&current.name))
        ),
        "{error:?}"
    );
}
