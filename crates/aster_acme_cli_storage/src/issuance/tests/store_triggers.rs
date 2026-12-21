//! Each store failure is triggered through the store itself and names where it
//! happened: the variant and its location are asserted, never its wording.
use crate::issuance::tests::*;
use aster_acme::storage::issuance::{
    CertStoreError, StaleState, StoreEntry, StoreFile, StoreLimit,
};
use aster_acme::storage::revocation::RevocationSession as _;

fn store_error(error: Option<IssueError>) -> CertStoreError {
    match error {
        Some(IssueError::Store(error)) => error,
        other => panic!("expected a certificate store failure, got {other:?}"),
    }
}

#[tokio::test]
async fn an_in_use_generation_missing_on_disk_is_missing_not_unselected() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let generation = slot.join(current.generation_name());
    fs::rename(&generation, fixture.temp.path().join("moved-away")).unwrap();
    // The preview reads without a lease, so no recovery reports the gap before it.
    let snapshot = fixture.store.renewal_snapshot(&current.name).await.unwrap();
    for error in [
        snapshot
            .preview(
                &renewal(&current.operation_id, true, None),
                &fixture.account,
                time::OffsetDateTime::now_utc(),
            )
            .err(),
        snapshot.due(time::OffsetDateTime::now_utc()).err(),
        fixture
            .store
            .query(IssueQuery {
                in_use: Some(true),
                renewal_due_at: Some(time::OffsetDateTime::now_utc()),
                ..IssueQuery::default()
            })
            .await
            .err(),
        fixture
            .store
            .renew_now(&current.name, &fixture.account)
            .await
            .err(),
        fixture
            .store
            .query(IssueQuery {
                view: aster_acme::storage::query::IssueView::Managed,
                ..IssueQuery::default()
            })
            .await
            .err(),
    ] {
        let error = store_error(error);
        assert!(
            matches!(
                &error,
                CertStoreError::InUseMissing { path, operation }
                    if *path == shown(&fixture, slot.join("cert.toml"))
                        && *operation == current.operation_id
            ),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn a_manifest_that_disagrees_with_the_key_and_csr_is_corrupt() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let manifest = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name())
        .join("material.sha256");
    atomic_write(&manifest, b"tampered").unwrap();
    let error = store_error(
        fixture
            .store
            .open(&record.name, &record.operation_id)
            .await
            .err(),
    );
    assert!(
        matches!(
            &error,
            CertStoreError::Corrupt {
                file: StoreFile::Manifest,
                path,
                ..
            } if *path == shown(&fixture, &manifest)
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_renewal_under_another_account_url_is_a_corrupt_journal() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let mut account = fixture.account.clone();
    account.lifecycle = aster_acme_core::account::AccountLifecycle::Active {
        url: AcmeUrl::new("https://ca.example/acct/other").unwrap(),
    };
    let error = store_error(fixture.store.renew_now(&current.name, &account).await.err());
    let journal = fixture
        .store
        .slot(&current.name)
        .join(current.generation_name())
        .join("operation.toml");
    assert!(
        matches!(
            &error,
            CertStoreError::Corrupt {
                file: StoreFile::Journal,
                path,
                ..
            } if *path == shown(&fixture, &journal)
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_definition_saved_under_another_name_is_a_corrupt_configuration() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let mut config = selection(&slot).unwrap();
    config.cert.name = CertificateName::new("other.example").unwrap();
    write_selection(&slot, &config).unwrap();
    let error = store_error(
        fixture
            .store
            .prepare_removal(&current.name, removal::RemovalScope::All)
            .await
            .err(),
    );
    assert!(
        matches!(
            &error,
            CertStoreError::Corrupt {
                file: StoreFile::Configuration,
                path,
                ..
            } if *path == shown(&fixture, slot.join("cert.toml"))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_unfinished_in_use_version_is_not_deployable() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let journal = slot.join(current.generation_name()).join("operation.toml");
    let mut saved = read_journal(&journal).unwrap();
    saved.lifecycle = IssueLifecycle::FinalizeSubmitted {
        order_url: order_url(),
    };
    write_journal(&journal, &saved).unwrap();
    let target = fixture.temp.path().join("deployment");
    fs::create_dir(&target).unwrap();
    let error = store_error(
        fixture
            .store
            .add_deployment(
                &current.name,
                DeploymentDefinition {
                    permissions: DeploymentPermissions::default(),
                    name: Some("service".into()),
                    target: DeploymentTarget::Directory { path: target },
                    reload_command: vec![],
                    timeout_seconds: 1,
                    max_retries: 0,
                },
            )
            .await
            .err(),
    );
    assert!(
        matches!(&error, CertStoreError::NotDeployable { path } if *path == shown(&fixture, &slot)),
        "{error:?}"
    );
}

#[tokio::test]
async fn retained_generations_accept_1024_and_reject_1025() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    // One current plus 1022 historical records leaves exactly one room below
    // the 1024-generation limit; the next renewal reaches the limit.
    for index in 1..1023 {
        let mut copy = current.clone();
        copy.operation_id = new_operation_id().unwrap();
        copy.created_at = current.created_at - time::Duration::seconds(index);
        write_journal(
            &slot.join(copy.generation_name()).join("operation.toml"),
            &copy,
        )
        .unwrap();
    }
    let session = fixture
        .store
        .renew_now(&current.name, &fixture.account)
        .await
        .unwrap();
    complete(&fixture, session.as_ref()).await;
    drop(session);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1024
    );
    let error = store_error(
        fixture
            .store
            .renew_now(&current.name, &fixture.account)
            .await
            .err(),
    );
    assert!(
        matches!(
            &error,
            CertStoreError::Limit {
                limit: StoreLimit::Generations,
                path,
            } if *path == shown(&fixture, &slot)
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn bindings_are_bounded_per_certificate() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let target = fixture.temp.path().join("deployment");
    fs::create_dir(&target).unwrap();
    let target_for = |name: &str| {
        let path = target.join(name);
        fs::create_dir_all(&path).unwrap();
        path
    };
    let definition = |name: &str| DeploymentDefinition {
        permissions: DeploymentPermissions::default(),
        name: Some(name.into()),
        target: DeploymentTarget::Directory {
            path: target_for(name),
        },
        reload_command: vec![],
        timeout_seconds: 1,
        max_retries: 0,
    };
    let binding = fixture
        .store
        .add_deployment(&current.name, definition("service-0"))
        .await
        .unwrap();
    let slot = fixture.store.slot(&current.name);
    let mut config = selection(&slot).unwrap();
    for index in 1..31 {
        let mut copy = binding.clone();
        copy.id = format!("service-{index}");
        copy.target = DeploymentTarget::Directory {
            path: target_for(&copy.id),
        };
        config.cert.deployments.push(copy);
    }
    write_selection(&slot, &config).unwrap();
    let accepted = fixture
        .store
        .add_deployment(&current.name, definition("service-31"))
        .await
        .unwrap();
    assert_eq!(accepted.id, "service-31");
    assert_eq!(
        fixture
            .store
            .deployments(&current.name)
            .await
            .unwrap()
            .len(),
        32
    );
    let error = store_error(
        fixture
            .store
            .add_deployment(&current.name, definition("service-32"))
            .await
            .err(),
    );
    assert!(
        matches!(
            &error,
            CertStoreError::Limit {
                limit: StoreLimit::Deployments,
                path,
            } if *path == shown(&fixture, slot.join("cert.toml"))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_catalog_scan_accepts_1024_and_rejects_1025() {
    let fixture = fixture().await;
    let catalog = fixture.temp.path().join("certs");
    for index in 0..1024 {
        fs::create_dir_all(catalog.join(format!("entry-{index}"))).unwrap();
    }
    assert!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .is_empty()
    );
    fs::create_dir_all(catalog.join("entry-1024")).unwrap();
    let error = store_error(fixture.store.query(IssueQuery::default()).await.err());
    assert!(
        matches!(
            &error,
            CertStoreError::Limit {
                limit: StoreLimit::Scan,
                path,
            } if *path == shown(&fixture, &catalog)
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn unknown_deployments_and_an_absent_in_use_are_not_found_where_they_were_looked_up() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let slot = fixture.store.slot(&record.name);
    let error = store_error(
        fixture
            .store
            .remove_deployment(&record.name, "absent")
            .await
            .err(),
    );
    assert!(
        matches!(
            &error,
            CertStoreError::NotFound {
                entry: StoreEntry::Deployment(name),
                path,
            } if name == "absent" && *path == shown(&fixture, slot.join("cert.toml"))
        ),
        "{error:?}"
    );
    let error = store_error(
        fixture
            .store
            .prepare_removal(
                &record.name,
                removal::RemovalScope::History {
                    keep: NonZeroUsize::MIN,
                },
            )
            .await
            .err(),
    );
    assert!(
        matches!(
            &error,
            CertStoreError::NotFound {
                entry: StoreEntry::InUse,
                path,
            } if *path == shown(&fixture, slot.join("cert.toml"))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_renewal_failure_is_not_recorded_on_a_replaced_predecessor() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let session = fixture
        .store
        .renew_now(&current.name, &fixture.account)
        .await
        .unwrap();
    let slot = fixture.store.slot(&current.name);
    let mut config = selection(&slot).unwrap();
    config.cert.in_use = None;
    write_selection(&slot, &config).unwrap();
    let error = session
        .record_renewal_failure(aster_acme::renewal::admission::RenewalFailure {
            occurred_at: time::OffsetDateTime::now_utc(),
            ca_retry_at: None,
            blocked_reason: None,
        })
        .await
        .err();
    let error = store_error(error);
    assert!(
        matches!(
            &error,
            CertStoreError::Stale {
                state: StaleState::RenewalPredecessor,
                path,
            } if *path == shown(&fixture, slot.join("cert.toml"))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_revocation_checkpoint_is_not_saved_for_a_replaced_certificate() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let revocation = fixture
        .store
        .open_revocation(&current.name, &current.operation_id)
        .await
        .unwrap();
    let generation = fixture
        .store
        .slot(&current.name)
        .join(current.generation_name());
    let replacement = leaf_for(&generation, &current.identifiers);
    atomic_write(&generation.join("fullchain.pem"), replacement.as_bytes()).unwrap();
    let checkpoint = revocation.revocation().await.unwrap();
    let error = store_error(revocation.save_revocation(&checkpoint).await.err());
    assert!(
        matches!(
            &error,
            CertStoreError::Stale {
                state: StaleState::RevocationTarget,
                path,
            } if *path == shown(&fixture, generation.join("fullchain.pem"))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_unavailable_pkcs12_password_names_the_deployment() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let bundle = fixture.temp.path().join("bundle.p12");
    fixture
        .store
        .add_deployment(
            &current.name,
            DeploymentDefinition {
                permissions: DeploymentPermissions::default(),
                name: Some("bundle".into()),
                target: DeploymentTarget::Files {
                    certificate: None,
                    private_key: None,
                    ca_chain: None,
                    fullchain: None,
                    pkcs12: Some(bundle),
                    pkcs12_password_env: Some("ASTER_ACME_TEST_ABSENT_P12_71C2".into()),
                    pkcs12_password_file: None,
                },
                reload_command: vec![],
                timeout_seconds: 1,
                max_retries: 0,
            },
        )
        .await
        .unwrap();
    let error = store_error(
        fixture
            .store
            .open_deployment(&current.name, "bundle", None)
            .await
            .err(),
    );
    assert!(
        matches!(
            &error,
            CertStoreError::Pkcs12Password { deployment, .. } if deployment == "bundle"
        ),
        "{error:?}"
    );
}

/// Conflicts are decided on resolved paths. A destination written as a path
/// inside the data directory is named relative to it, any other as configured,
/// so the resolved data directory never appears in the message.
#[cfg(unix)]
#[tokio::test]
async fn a_destination_inside_the_data_directory_never_shows_the_resolved_directory() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let outside = tempfile::tempdir().unwrap();
    let alias = outside.path().join("alias");
    std::os::unix::fs::symlink(fixture.temp.path(), &alias).unwrap();
    let resolved = fs::canonicalize(fixture.temp.path()).unwrap();
    let through_alias = alias.join("certs/managed.pem");
    for (configured, named) in [
        (through_alias.clone(), through_alias),
        (
            resolved.join("certs/managed.pem"),
            PathBuf::from("certs/managed.pem"),
        ),
    ] {
        let error = store_error(
            fixture
                .store
                .add_deployment(
                    &current.name,
                    DeploymentDefinition {
                        permissions: DeploymentPermissions::default(),
                        name: Some("inside".into()),
                        target: DeploymentTarget::Files {
                            certificate: Some(configured),
                            private_key: None,
                            ca_chain: None,
                            fullchain: None,
                            pkcs12: None,
                            pkcs12_password_env: None,
                            pkcs12_password_file: None,
                        },
                        reload_command: vec![],
                        timeout_seconds: 1,
                        max_retries: 0,
                    },
                )
                .await
                .err(),
        );
        let CertStoreError::InvalidDeployment { deployment, detail } = &error else {
            panic!("expected an invalid deployment, got {error:?}");
        };
        assert_eq!(deployment, "inside");
        assert!(
            detail.contains(&format!("destination {} overlaps", named.display())),
            "{detail}"
        );
        assert!(
            !detail.contains(&resolved.display().to_string()),
            "{detail}"
        );
    }
}
