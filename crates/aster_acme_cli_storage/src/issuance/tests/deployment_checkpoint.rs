//! Library-computed retry state is persisted only if the leased snapshot is unchanged.
use crate::issuance::tests::{completed_generation, fixture};
use crate::issuance::{
    DeploymentDefinition, DeploymentPatch, DeploymentPermissions, DeploymentTarget, selection,
    write_selection,
};
use aster_acme::deployment::{DeploymentEvent, DeploymentPhase, ReloadPlan};
use aster_acme::issuance::IssueError;
use aster_acme::storage::issuance::{CertStoreError, DeploymentStage, StaleState};
use std::num::NonZeroU8;
use std::path::Path;
use time::OffsetDateTime;

/// A concurrent change is reported as stale state at the certificate's
/// `cert.toml`, named relative to the data directory.
fn stale<T: std::fmt::Debug>(
    result: Result<T, IssueError>,
    expected: StaleState,
    slot: &Path,
) -> bool {
    let name = slot.file_name().unwrap();
    matches!(
        result,
        Err(IssueError::Store(CertStoreError::Stale { state, path }))
            if state == expected && path == Path::new("certs").join(name).join("cert.toml")
    )
}

#[tokio::test]
async fn session_events_cannot_override_the_bound_generation_or_reload_configuration() {
    for has_reload in [false, true] {
        let f = fixture().await;
        let current = completed_generation(&f).await;
        let target = f.temp.path().join("deployed");
        std::fs::create_dir(&target).unwrap();
        let binding = f
            .store
            .add_deployment(
                &current.name,
                DeploymentDefinition {
                    permissions: DeploymentPermissions::default(),
                    name: Some("service".into()),
                    target: DeploymentTarget::Directory { path: target },
                    reload_command: if has_reload {
                        vec!["unused-reload".into()]
                    } else {
                        vec![]
                    },
                    timeout_seconds: 1,
                    max_retries: 0,
                },
            )
            .await
            .unwrap();
        let mut session = f
            .store
            .open_deployment(&current.name, &binding.id, None)
            .await
            .unwrap();
        let slot = f.store.slot(&current.name);
        let before = std::fs::read(slot.join("cert.toml")).unwrap();
        for event in [
            DeploymentEvent::PublishStarted {
                generation: "another-generation".into(),
            },
            DeploymentEvent::Queued {
                generation: "another-generation".into(),
            },
        ] {
            assert!(stale(session.apply(event).await, StaleState::InUse, &slot));
            assert_eq!(session.definition(), &binding);
            assert_eq!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
        }
        session
            .apply(DeploymentEvent::PublishStarted {
                generation: current.generation_name(),
            })
            .await
            .unwrap();
        let before = std::fs::read(slot.join("cert.toml")).unwrap();
        let wrong_plan = if has_reload {
            ReloadPlan::Absent
        } else {
            ReloadPlan::Configured
        };
        assert!(matches!(
            session
                .apply(DeploymentEvent::Published { reload: wrong_plan })
                .await,
            Err(IssueError::Deployment(
                aster_acme::deployment::DeploymentRefusal::Unexpected
            ))
        ));
        assert_eq!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
        let correct_plan = if has_reload {
            ReloadPlan::Configured
        } else {
            ReloadPlan::Absent
        };
        session
            .apply(DeploymentEvent::Published {
                reload: correct_plan,
            })
            .await
            .unwrap();
        assert_eq!(
            session.definition().checkpoint.phase,
            if has_reload {
                DeploymentPhase::PublicationComplete
            } else {
                DeploymentPhase::Deployed
            }
        );
    }
}

#[tokio::test]
async fn apply_updates_reject_changed_binding_and_selection_without_overwriting_disk() {
    for retry_event in [false, true] {
        for changed_selection in [false, true] {
            let f = fixture().await;
            let current = completed_generation(&f).await;
            let target = f.temp.path().join("deployment");
            std::fs::create_dir(&target).unwrap();
            let binding = f
                .store
                .add_deployment(
                    &current.name,
                    DeploymentDefinition {
                        permissions: DeploymentPermissions::default(),
                        name: Some("service".into()),
                        target: DeploymentTarget::Directory { path: target },
                        reload_command: vec!["unused-reload".into()],
                        timeout_seconds: 1,
                        max_retries: 0,
                    },
                )
                .await
                .unwrap();
            let mut session = f
                .store
                .open_deployment(&current.name, &binding.id, None)
                .await
                .unwrap();
            session
                .apply(DeploymentEvent::PublishStarted {
                    generation: current.generation_name(),
                })
                .await
                .unwrap();
            session
                .apply(DeploymentEvent::Published {
                    reload: ReloadPlan::Configured,
                })
                .await
                .unwrap();
            let slot = f.store.slot(&current.name);
            let mut config = selection(&slot).unwrap();
            let expected = if changed_selection {
                config.cert.in_use = None;
                StaleState::InUse
            } else {
                config.cert.deployments[0].checkpoint.last_error = Some("new observation".into());
                StaleState::DeploymentCheckpoint
            };
            write_selection(&slot, &config).unwrap();
            let before = std::fs::read(slot.join("cert.toml")).unwrap();
            let result = if retry_event {
                session
                    .apply(DeploymentEvent::ReloadDeferred {
                        error: "deferred".into(),
                        at: OffsetDateTime::now_utc(),
                    })
                    .await
            } else {
                // Session is Published, so a PublishStarted is an illegal
                // transition before persistence; use a legal Published-phase event.
                session
                    .apply(DeploymentEvent::ReloadStarted {
                        attempt: NonZeroU8::new(1).unwrap(),
                    })
                    .await
            };
            assert!(stale(result, expected, &slot), "{expected:?}");
            assert_eq!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
        }
    }
}

#[tokio::test]
async fn a_binding_removed_during_execution_is_stale_and_not_recreated() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let target = f.temp.path().join("deployment");
    std::fs::create_dir(&target).unwrap();
    let binding = f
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
        .unwrap();
    let mut session = f
        .store
        .open_deployment(&current.name, &binding.id, None)
        .await
        .unwrap();
    let slot = f.store.slot(&current.name);
    let mut config = selection(&slot).unwrap();
    config.cert.deployments.clear();
    write_selection(&slot, &config).unwrap();
    let result = session
        .apply(DeploymentEvent::PublishStarted {
            generation: current.generation_name(),
        })
        .await;
    assert!(stale(result, StaleState::DeploymentBinding, &slot));
    assert_eq!(selection(&slot).unwrap().cert.deployments, Vec::new());
}

#[tokio::test]
async fn session_attempts_always_name_the_session_generation_not_a_stale_one() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let target = f.temp.path().join("deployment");
    std::fs::create_dir(&target).unwrap();
    let binding = f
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
        .unwrap();
    let slot = f.store.slot(&current.name);
    let mut config = selection(&slot).unwrap();
    config.cert.deployments[0].checkpoint.generation = Some("previous-generation".into());
    config.cert.deployments[0].checkpoint.phase = DeploymentPhase::ReloadFailed;
    write_selection(&slot, &config).unwrap();
    let mut session = f
        .store
        .open_deployment(&current.name, &binding.id, None)
        .await
        .unwrap();
    let before = std::fs::read(slot.join("cert.toml")).unwrap();
    // The session's own generation is used for the new attempt; the old
    // generation is not left in place to receive current-generation failures.
    session
        .apply(DeploymentEvent::PublishStarted {
            generation: current.generation_name(),
        })
        .await
        .unwrap();
    assert_eq!(
        session.definition().checkpoint.generation.as_deref(),
        Some(current.generation_name().as_str())
    );
    assert_eq!(
        session.definition().checkpoint.phase,
        DeploymentPhase::Publishing
    );
    assert_ne!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
}

#[tokio::test]
async fn queueing_an_already_deployed_generation_is_idempotent() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let target = f.temp.path().join("deployment");
    std::fs::create_dir(&target).unwrap();
    let binding = f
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
        .unwrap();
    let slot = f.store.slot(&current.name);
    let mut config = selection(&slot).unwrap();
    config.cert.deployments[0].checkpoint.generation = Some(current.generation_name());
    config.cert.deployments[0].checkpoint.phase = DeploymentPhase::Deployed;
    write_selection(&slot, &config).unwrap();
    let before = std::fs::read(slot.join("cert.toml")).unwrap();
    let mut session = f
        .store
        .open_deployment(&current.name, &binding.id, None)
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::Queued {
            generation: current.generation_name(),
        })
        .await
        .unwrap();
    assert!(session.definition().checkpoint.is_deployed());
    assert_eq!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
    drop(session);
    let queued = f
        .store
        .queue_deployment(&current.name, &binding.id, &current.generation_name())
        .await
        .unwrap();
    assert!(queued.checkpoint.is_deployed());
    assert_eq!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
}

#[tokio::test]
async fn queueing_rejects_stale_generation_missing_binding_and_uncertain_reload_without_writes() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let target = f.temp.path().join("deployment");
    std::fs::create_dir(&target).unwrap();
    f.store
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
        .unwrap();
    let slot = f.store.slot(&current.name);
    let before = std::fs::read(slot.join("cert.toml")).unwrap();
    for (id, generation) in [
        ("service", "stale"),
        ("missing", current.generation_name().as_str()),
    ] {
        assert!(
            f.store
                .queue_deployment(&current.name, id, generation)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
    }
    let mut config = selection(&slot).unwrap();
    config.cert.deployments[0].checkpoint.phase = DeploymentPhase::ReloadUncertain;
    config.cert.deployments[0].checkpoint.generation = Some(current.generation_name());
    write_selection(&slot, &config).unwrap();
    let before = std::fs::read(slot.join("cert.toml")).unwrap();
    assert!(matches!(
        f.store
            .queue_deployment(&current.name, "service", &current.generation_name())
            .await,
        Err(IssueError::Deployment(
            aster_acme::deployment::DeploymentRefusal::UncertainReload
        ))
    ));
    assert_eq!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
}

#[tokio::test]
async fn unavailable_existing_destination_blocks_configuration_and_execution_until_repaired() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let existing = f.temp.path().join("existing");
    let available = f.temp.path().join("available");
    std::fs::create_dir(&existing).unwrap();
    std::fs::create_dir(&available).unwrap();
    let definition = |name: &str, path: std::path::PathBuf| DeploymentDefinition {
        permissions: DeploymentPermissions::default(),
        name: Some(name.into()),
        target: DeploymentTarget::Directory { path },
        reload_command: vec![],
        timeout_seconds: 1,
        max_retries: 0,
    };
    f.store
        .add_deployment(&current.name, definition("existing", existing.clone()))
        .await
        .unwrap();
    std::fs::remove_dir(&existing).unwrap();
    let slot = f.store.slot(&current.name);
    let before = std::fs::read(slot.join("cert.toml")).unwrap();
    let error = f
        .store
        .add_deployment(&current.name, definition("new", available.clone()))
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            IssueError::Store(CertStoreError::Destination {
                path,
                stage: DeploymentStage::Prepare,
                ..
            }) if *path == existing
        ),
        "{error:?}"
    );
    assert_eq!(std::fs::read(slot.join("cert.toml")).unwrap(), before);
    assert!(std::fs::read_dir(&available).unwrap().next().is_none());
    std::fs::create_dir(&existing).unwrap();
    f.store
        .add_deployment(&current.name, definition("new", available.clone()))
        .await
        .unwrap();
    std::fs::remove_dir(&existing).unwrap();
    assert!(matches!(
        f.store
            .open_deployment(&current.name, "new", None)
            .await
            .err(),
        Some(IssueError::Store(CertStoreError::Destination {
            path,
            stage: DeploymentStage::Prepare,
            ..
        })) if path == existing
    ));
    assert!(std::fs::read_dir(&available).unwrap().next().is_none());
    std::fs::create_dir(&existing).unwrap();
    let session = f
        .store
        .open_deployment(&current.name, "new", None)
        .await
        .unwrap();
    session.publish().await.unwrap();
    assert!(available.join("cert.pem").is_file());
}

#[cfg(unix)]
#[tokio::test]
async fn canonical_ancestor_alias_cannot_claim_an_existing_deployment() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let target = f.temp.path().join("destination");
    let alias = f.temp.path().join("alias");
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    for (index, path) in [target, alias].into_iter().enumerate() {
        let result = f
            .store
            .add_deployment(
                &current.name,
                DeploymentDefinition {
                    permissions: DeploymentPermissions::default(),
                    name: Some(format!("service-{index}")),
                    target: DeploymentTarget::Directory { path },
                    reload_command: vec![],
                    timeout_seconds: 1,
                    max_retries: 0,
                },
            )
            .await;
        if index == 0 {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(
                matches!(
                    &error,
                    IssueError::Store(CertStoreError::InvalidDeployment { deployment, detail })
                        if deployment == "service-1"
                            && detail.contains("deployment 'service-0'")
                ),
                "{error:?}"
            );
        }
    }
}

/// Poll `operation` while the deployment configuration lease is held elsewhere:
/// it must not finish.
async fn assert_waits<T>(operation: &mut (impl Future<Output = T> + Unpin), what: &str) {
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), operation)
            .await
            .is_err(),
        "{what} must wait for the deployment configuration lease"
    );
}

#[tokio::test]
async fn adding_updating_and_running_deployments_wait_for_the_configuration_lease() {
    let f = fixture().await;
    let name = completed_generation(&f).await.name;
    let cert_toml = f.store.slot(&name).join("cert.toml");
    let definition = |id: &str| {
        let path = f.temp.path().join(id);
        std::fs::create_dir(&path).unwrap();
        DeploymentDefinition {
            permissions: DeploymentPermissions::default(),
            name: Some(id.into()),
            target: DeploymentTarget::Directory { path },
            reload_command: vec![],
            timeout_seconds: 1,
            max_retries: 0,
        }
    };
    f.store
        .add_deployment(&name, definition("first"))
        .await
        .unwrap();
    let lock = f.store.root.join(".locks/deployment-config.lock");
    let occupy = || crate::toml_file::lock(&lock, crate::toml_file::LockMode::Shared).unwrap();

    // Held shared: the operations still wait, because they take it exclusively.
    let before = std::fs::read(&cert_toml).unwrap();
    let held = occupy();
    let mut add = Box::pin(f.store.add_deployment(&name, definition("second")));
    assert_waits(&mut add, "adding a deployment").await;
    assert_eq!(std::fs::read(&cert_toml).unwrap(), before);
    drop(held);
    assert_eq!(add.await.unwrap().id, "second");

    let before = std::fs::read(&cert_toml).unwrap();
    let held = occupy();
    let patch = DeploymentPatch {
        timeout_seconds: Some(7),
        ..DeploymentPatch::default()
    };
    let mut update = Box::pin(f.store.update_deployment(&name, "first", patch));
    assert_waits(&mut update, "updating a deployment").await;
    assert_eq!(std::fs::read(&cert_toml).unwrap(), before);
    drop(held);
    assert_eq!(update.await.unwrap().timeout_seconds, 7);

    let held = occupy();
    let mut open = Box::pin(f.store.open_deployment(&name, "first", None));
    assert_waits(&mut open, "running a deployment").await;
    drop(held);
    open.await.unwrap();
}
