//! Binding inventory: add, list, show, remove, naming and selection.

use crate::commands::cert::deployment::tests::*;

#[tokio::test]
async fn list_and_remove_bindings_work_after_revocation_or_loss_of_current_version() {
    use aster_acme_core::revocation::RevocationState;
    for state in [
        Some(RevocationState::Pending),
        Some(RevocationState::Confirmed),
        None,
    ] {
        let fixture = Fixture::new().await;
        let target = fixture.add("nginx", child_command("success"), 0).await;
        let original = run_one(
            &fixture.store,
            &fixture.name,
            "nginx",
            aster_acme::deployment::DeploymentIntent::Explicit,
            None,
            &unbounded(),
            Some(&crate::common::session::OutputSession::new(true)),
        )
        .await
        .unwrap()
        .binding;
        let current = fixture
            .store
            .query(IssueQuery {
                name: Some(fixture.name.clone()),
                in_use: Some(true),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .remove(0);
        if let Some(state) = state {
            let session = fixture
                .store
                .open(&current.record.name, &current.record.operation_id)
                .await
                .unwrap();
            let mut record = session.generation().await.unwrap().record;
            record.revocation = crate::commands::cert::render::tests::revocation_in(state);
            session.save(&record).await.unwrap();
        } else {
            let path = fixture.temp.path().join("certs/web/cert.toml");
            let text = std::fs::read_to_string(&path).unwrap();
            let cleared = text
                .lines()
                .filter(|line| !line.starts_with("in_use = "))
                .collect::<Vec<_>>()
                .join("\n");
            std::fs::write(path, cleared).unwrap();
        }
        let published = std::fs::read(target.join("private-key.pem")).unwrap();
        assert!(manage_binding(&fixture, &["run"]).await.is_err());
        assert!(
            manage_binding(&fixture, &["run", "-n", "nginx"])
                .await
                .is_err()
        );
        let report = manage_binding(&fixture, &["list"]).await.unwrap();
        let crate::commands::cert::report::CertificateReport::Deployment(report) = report else {
            panic!("expected deployment report");
        };
        assert_eq!(report.entries, [original]);
        assert!(!report.attempted);
        manage_binding(&fixture, &["remove", "-n", "nginx"])
            .await
            .unwrap();
        assert_eq!(fixture.store.deployments(&fixture.name).await.unwrap(), []);
        assert_eq!(
            std::fs::read(target.join("private-key.pem")).unwrap(),
            published
        );
    }
}

#[tokio::test]
async fn deploy_entry_uses_shared_selection_for_missing_name_and_lists_explicit_targets() {
    use clap::Parser as _;
    let fixture = Fixture::new().await;
    for named in [false, true] {
        let mut words = vec![
            "aster-acme",
            "cert",
            "deploy",
            "list",
            "--json",
            "--data-dir",
        ];
        let root = fixture.temp.path().to_str().unwrap();
        words.push(root);
        if named {
            words.push("web");
        }
        let parsed = crate::app::Args::try_parse_from(words).unwrap();
        let crate::app::Command::Cert {
            command: crate::commands::cert::args::CertCommand::Deploy(args),
        } = parsed.command
        else {
            panic!("expected deploy");
        };
        let cli = crate::common::context::CommandContext::new(true);
        let result = execute(args, &cli, tokio_util::sync::CancellationToken::new()).await;
        if named {
            let crate::commands::cert::report::CertificateReport::Deployment(report) =
                result.unwrap()
            else {
                panic!("expected report");
            };
            assert_eq!(report.name, "web");
            assert_eq!(report.entries, []);
            assert!(!report.attempted);
        } else {
            let error = result.err().unwrap().to_string();
            assert!(error.contains("interactive terminal to select a certificate"));
        }
    }
}

#[tokio::test]
async fn deployment_session_holds_the_certificate_lease_and_releases_after_drop() {
    let fixture = Fixture::new().await;
    fixture.add("nginx", child_command("success"), 0).await;
    let session = fixture
        .store
        .open_deployment(&fixture.name, "nginx", None)
        .await
        .unwrap();
    let definition = fixture.temp.path().join("certs/web/cert.toml");
    let before = std::fs::read(&definition).unwrap();
    // Removing the binding waits for the open session and changes nothing meanwhile.
    let mut removal = Box::pin(fixture.store.remove_deployment(&fixture.name, "nginx"));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut removal)
            .await
            .is_err(),
        "a removal must wait for the open deployment session"
    );
    assert_eq!(std::fs::read(&definition).unwrap(), before);
    drop(session);
    removal.await.unwrap();
    assert_eq!(fixture.store.deployments(&fixture.name).await.unwrap(), []);
}

#[test]
fn deployment_selection_is_exact_and_empty_inventory_is_explicit() {
    let entries = vec![DeploymentBinding {
        permissions: aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
        id: "nginx".into(),
        target: DeploymentTarget::Directory {
            path: PathBuf::from("/tmp"),
        },
        reload_command: vec!["true".into()],
        timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
        max_retries: DEFAULT_RETRIES,
        checkpoint: aster_acme::deployment::DeploymentCheckpoint {
            generation: None,
            pending_generation: None,
            phase: DeploymentPhase::Configured,
            attempts: 0,
            backoff: aster_acme_core::retry::Backoff::default(),
            last_error: None,
        },
    }];
    assert_eq!(
        select_targets(entries.clone(), Some("nginx"))
            .unwrap()
            .len(),
        1
    );
    assert!(select_targets(entries, Some("Nginx")).is_err());
    assert_eq!(select_targets(Vec::new(), None).unwrap(), []);
}

#[tokio::test]
async fn storage_rechecks_revocation_before_opening_or_adding_deployment() {
    let fixture = Fixture::new().await;
    fixture.add("nginx", child_command("success"), 0).await;
    let current = fixture
        .store
        .query(IssueQuery {
            name: Some(fixture.name.clone()),
            in_use: Some(true),
            ..IssueQuery::default()
        })
        .await
        .unwrap()
        .remove(0);
    let session = fixture
        .store
        .open(&current.record.name, &current.record.operation_id)
        .await
        .unwrap();
    let mut saved = session.generation().await.unwrap().record;
    saved.revocation = crate::commands::cert::render::tests::revocation_in(
        aster_acme_core::revocation::RevocationState::Confirmed,
    );
    session.save(&saved).await.unwrap();
    drop(session);
    assert!(
        fixture
            .store
            .open_deployment(&fixture.name, "nginx", None)
            .await
            .is_err()
    );
    let mut binding = fixture.status("nginx").await;
    binding.id = "second".into();
    assert!(
        fixture
            .store
            .add_deployment(&fixture.name, as_definition(binding))
            .await
            .is_err()
    );
    assert_eq!(
        fixture
            .store
            .deployments(&fixture.name)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn cli_subcommands_add_run_all_or_one_list_and_remove_without_reissuing() {
    let fixture = Fixture::new().await;
    let command = shlex::try_join(child_command("success").iter().map(String::as_str)).unwrap();
    let original = fixture.store.query(IssueQuery::default()).await.unwrap()[0]
        .record
        .operation_id
        .clone();
    for id in ["nginx", "service"] {
        let target = fixture.temp.path().join(format!("{id} with spaces"));
        std::fs::create_dir(&target).unwrap();
        let report = manage_binding(
            &fixture,
            &[
                "add",
                "-n",
                id,
                "--target",
                target.to_str().unwrap(),
                "--reload-cmd",
                &command,
                "--reload-timeout",
                "1",
                "--max-retries",
                "0",
            ],
        )
        .await
        .unwrap();
        assert!(matches!(
            report.exit_status(),
            crate::common::session::ExitStatus::Success
        ));
        let saved = fixture.status(id).await;
        assert_eq!(saved.checkpoint.phase, DeploymentPhase::Deployed);
        assert_eq!(saved.timeout_seconds, 1);
        assert_eq!(saved.max_retries, 0);
        assert!(target.join("private-key.pem").is_file());
    }
    for (arguments, count) in [
        (vec!["run"], 2),
        (vec!["run", "-n", "nginx"], 1),
        (vec!["list"], 2),
    ] {
        let crate::commands::cert::report::CertificateReport::Deployment(report) =
            manage_binding(&fixture, &arguments).await.unwrap()
        else {
            panic!("expected deployment report");
        };
        assert_eq!(report.entries.len(), count);
        assert_eq!(report.attempted, arguments[0] == "run");
        assert!(
            report
                .entries
                .iter()
                .all(|entry| entry.checkpoint.phase == DeploymentPhase::Deployed)
        );
    }
    assert!(
        manage_binding(&fixture, &["run", "-n", "missing"])
            .await
            .is_err()
    );
    manage_binding(&fixture, &["remove", "-n", "nginx"])
        .await
        .unwrap();
    assert_eq!(
        fixture
            .store
            .deployments(&fixture.name)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        fixture
            .temp
            .path()
            .join("nginx with spaces/private-key.pem")
            .exists()
    );
    let records = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].record.operation_id, original);
}

#[tokio::test]
async fn automation_generates_add_name_but_requires_explicit_remove_name() {
    let fixture = Fixture::new().await;
    let report = manage_binding(
        &fixture,
        &["add", "--target", fixture.temp.path().to_str().unwrap()],
    )
    .await
    .unwrap();
    let crate::commands::cert::report::CertificateReport::Deployment(report) = report else {
        panic!("expected deployment report");
    };
    assert!(report.entries[0].id.starts_with("deploy-"));
    let error = manage_binding(&fixture, &["remove"]).await.err().unwrap();
    assert!(error.to_string().contains("Specify a deployment name"));
    assert_eq!(
        fixture
            .store
            .deployments(&fixture.name)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn query_counts_bindings_per_certificate_without_persisting_inventory_snapshots() {
    let fixture = Fixture::new().await;
    for (id, count) in [(Some("nginx"), 0), (Some("service"), 1), (None, 2)] {
        for view in [IssueView::All, IssueView::Managed] {
            let records = fixture
                .store
                .query(IssueQuery {
                    name: Some(fixture.name.clone()),
                    view,
                    ..IssueQuery::default()
                })
                .await
                .unwrap();
            assert!(records.iter().all(|record| record.deployments == count));
            for generation in records {
                assert!(
                    serde_json::to_value(&generation.record)
                        .unwrap()
                        .get("deployment_count")
                        .is_none()
                );
            }
        }
        if let Some(id) = id {
            fixture.add(id, child_command("success"), 0).await;
        }
    }
    let renewed = fixture.complete(true).await;
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
    fixture
        .store
        .remove_deployment(&fixture.name, "nginx")
        .await
        .unwrap();
    assert!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .iter()
            .all(|record| record.deployments == 1)
    );
    fixture
        .store
        .remove_deployment(&fixture.name, "service")
        .await
        .unwrap();
    let session = fixture
        .store
        .open(&fixture.name, &renewed.operation_id)
        .await
        .unwrap();
    assert_eq!(session.generation().await.unwrap().deployments, 0);
    let journal = fixture
        .temp
        .path()
        .join("certs/web")
        .join(renewed.generation_name())
        .join("operation.toml");
    assert!(
        !std::fs::read_to_string(journal)
            .unwrap()
            .contains("deployment_count")
    );
}

#[tokio::test]
async fn remove_returns_only_the_removed_identity_for_last_or_remaining_bindings() {
    let fixture = Fixture::new().await;
    for id in ["nginx", "service"] {
        fixture.add(id, child_command("success"), 0).await;
    }
    for id in ["nginx", "service"] {
        let report = manage_binding(&fixture, &["remove", "-n", id])
            .await
            .unwrap();
        assert!(matches!(
            report.exit_status(),
            crate::common::session::ExitStatus::Success
        ));
        let human = crate::commands::cert::render::render(
            &report,
            crate::common::session::Format::plain(false),
        )
        .unwrap();
        assert_eq!(human, format!("[DONE] Deployment '{id}' removed."));
        assert!(!human.contains("Tips:"));
        assert!(!human.contains("Local deployments"));
        let json: serde_json::Value = serde_json::from_str(
            &crate::commands::cert::render::render(
                &report,
                crate::common::session::Format::plain(true),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(json["status"], "removed");
        assert_eq!(json["certificate"], "web");
        assert_eq!(json["deployment"], id);
        assert!(json.get("deployments").is_none());
        assert!(
            manage_binding(&fixture, &["remove", "-n", id])
                .await
                .is_err()
        );
    }
    assert_eq!(fixture.store.deployments(&fixture.name).await.unwrap(), []);
}

#[tokio::test]
async fn generated_names_are_persisted_unique_under_concurrency_and_bounded_by_inventory_limit() {
    let fixture = Fixture::new().await;
    let store = CliIssueStore::new(fixture.temp.path().into());
    let first_target = fixture.temp.path().join("auto-first");
    let second_target = fixture.temp.path().join("auto-second");
    std::fs::create_dir(&first_target).unwrap();
    std::fs::create_dir(&second_target).unwrap();
    let definition = DeploymentDefinition {
        permissions: aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
        name: None,
        target: DeploymentTarget::Directory { path: first_target },
        reload_command: Vec::new(),
        timeout_seconds: 30,
        max_retries: 3,
    };
    let mut other = definition.clone();
    other.target = DeploymentTarget::Directory {
        path: second_target,
    };
    let (first, second) = tokio::join!(
        store.add_deployment(&fixture.name, definition.clone()),
        store.add_deployment(&fixture.name, other)
    );
    let first = first.unwrap();
    let second = second.unwrap();
    assert_ne!(first.id, second.id);
    assert!(first.id.starts_with("deploy-"));
    assert!(second.id.starts_with("deploy-"));
    let reopened = CliIssueStore::new(fixture.temp.path().into());
    let reopened = reopened.deployments(&fixture.name).await.unwrap();
    assert_eq!(reopened.len(), 2);
    assert!(reopened.contains(&first));
    assert!(reopened.contains(&second));
    for index in 2..32 {
        let target = fixture.temp.path().join(format!("auto-{index}"));
        std::fs::create_dir(&target).unwrap();
        let mut next = definition.clone();
        next.target = DeploymentTarget::Directory { path: target };
        store.add_deployment(&fixture.name, next).await.unwrap();
    }
    assert!(
        store
            .add_deployment(&fixture.name, definition)
            .await
            .is_err()
    );
    assert_eq!(store.deployments(&fixture.name).await.unwrap().len(), 32);
}

#[tokio::test]
async fn show_exact_binding_is_offline_reads_config_without_private_keys_and_never_reloads() {
    let fixture = Fixture::new().await;
    fixture.add("nginx", child_command("failure"), 2).await;
    fixture.add("other", child_command("timeout"), 0).await;
    let current = fixture
        .store
        .query(IssueQuery {
            in_use: Some(true),
            ..IssueQuery::default()
        })
        .await
        .unwrap()
        .remove(0);
    let root = fixture.temp.path().join("certs/web");
    let generation = root.join(current.record.generation_name());
    std::fs::remove_file(generation.join("private-key.pk8")).unwrap();
    let before = std::fs::read(root.join("cert.toml")).unwrap();
    let journal = std::fs::read(generation.join("operation.toml")).unwrap();
    let report = manage_binding(&fixture, &["show", "nginx"]).await.unwrap();
    assert!(matches!(
        report.exit_status(),
        crate::common::session::ExitStatus::Success
    ));
    let crate::commands::cert::report::CertificateReport::DeploymentDetails { name, binding } =
        &report
    else {
        panic!("expected details");
    };
    assert_eq!(name, "web");
    assert_eq!(binding.id, "nginx");
    assert_eq!(binding.reload_command, child_command("failure"));
    assert_eq!(binding.checkpoint.attempts, 0);
    assert_eq!(binding.checkpoint.phase, DeploymentPhase::Configured);
    let json: serde_json::Value = serde_json::from_str(
        &crate::commands::cert::render::render(
            &report,
            crate::common::session::Format::plain(true),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(json["deployment"]["max_retries"], 2);
    assert_eq!(json["deployment"]["timeout_seconds"], 1);
    assert!(!fixture.temp.path().join("nginx/fullchain.pem").exists());
    assert!(
        manage_binding(&fixture, &["show", "missing"])
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("not found")
    );
    assert!(
        manage_binding(&fixture, &["show"])
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("cert deploy show CERT_NAME DEPLOY_NAME")
    );
    assert_eq!(std::fs::read(root.join("cert.toml")).unwrap(), before);
    assert_eq!(
        std::fs::read(generation.join("operation.toml")).unwrap(),
        journal
    );
}

#[tokio::test]
async fn show_works_for_revocation_pending_revoked_and_missing_current_version() {
    use aster_acme_core::revocation::RevocationState;
    for state in [
        Some(RevocationState::Pending),
        Some(RevocationState::Confirmed),
        None,
    ] {
        let fixture = Fixture::new().await;
        fixture.add("nginx", child_command("failure"), 0).await;
        let original = fixture.status("nginx").await;
        let current = fixture
            .store
            .query(IssueQuery {
                in_use: Some(true),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .remove(0);
        if let Some(state) = state {
            let session = fixture
                .store
                .open(&current.record.name, &current.record.operation_id)
                .await
                .unwrap();
            let mut record = session.generation().await.unwrap().record;
            record.revocation = crate::commands::cert::render::tests::revocation_in(state);
            session.save(&record).await.unwrap();
        } else {
            let path = fixture.temp.path().join("certs/web/cert.toml");
            let text = std::fs::read_to_string(&path).unwrap();
            let cleared = text
                .lines()
                .filter(|line| !line.starts_with("in_use = "))
                .collect::<Vec<_>>()
                .join("\n");
            std::fs::write(path, cleared).unwrap();
        }
        let crate::commands::cert::report::CertificateReport::DeploymentDetails { binding, .. } =
            manage_binding(&fixture, &["show", "nginx"]).await.unwrap()
        else {
            panic!("expected details");
        };
        assert_eq!(*binding, original);
        assert!(!fixture.temp.path().join("nginx/fullchain.pem").exists());
    }
}

#[tokio::test]
async fn bare_show_in_json_requires_certificate_and_missing_deployments_never_guess() {
    use clap::Parser as _;
    let fixture = Fixture::new().await;
    let root = fixture.temp.path().to_str().unwrap();
    let parsed = crate::app::Args::try_parse_from([
        "aster-acme",
        "cert",
        "deploy",
        "show",
        "--json",
        "--data-dir",
        root,
    ])
    .unwrap();
    let crate::app::Command::Cert {
        command: crate::commands::cert::args::CertCommand::Deploy(args),
    } = parsed.command
    else {
        panic!("expected show");
    };
    assert!(
        execute(
            args,
            &crate::common::context::CommandContext::new(true),
            tokio_util::sync::CancellationToken::new()
        )
        .await
        .err()
        .unwrap()
        .to_string()
        .contains("Specify a certificate")
    );
    assert!(manage_binding(&fixture, &["show"]).await.is_err());
    assert!(
        manage_binding(&fixture, &["show", "missing"])
            .await
            .is_err()
    );
    assert_eq!(fixture.store.deployments(&fixture.name).await.unwrap(), []);
}

#[test]
fn bare_deployment_filename_resolves_against_current_directory() {
    assert_eq!(
        canonical_file_path(Path::new("cert.pem")).unwrap(),
        std::env::current_dir()
            .unwrap()
            .canonicalize()
            .unwrap()
            .join("cert.pem")
    );
}
