//! Failure isolation, configuration patches, permission policy and destination ownership.

use crate::commands::cert::deployment::publication::run_target;
use crate::commands::cert::deployment::tests::run_one;
use crate::commands::cert::deployment::tests::unbounded;
use crate::commands::cert::deployment::{automatic::after_issuance, event};
use crate::commands::cert::{
    deployment::tests::{Fixture, assert_descendant_exited, child_command, manage_binding},
    report::{CertificateReport, CertificateResult},
};
use crate::common::output::MessageKind;
use aster_acme::issuance::IssueOutcome;
use aster_acme::{
    deployment::DeploymentPhase,
    issuance::CertificateName,
    storage::{issuance::IssueStore as _, query::IssueQuery},
};
use aster_acme_cli_storage::issuance::{
    CliIssueStore, DeploymentDefinition, DeploymentPatch, DeploymentPermissions, DeploymentTarget,
};
use std::time::Duration;

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Exercise complete publication and reload ordering in one lifecycle"
)]
async fn reload_observes_complete_files_and_failed_publication_never_reloads() {
    let fixture = Fixture::new().await;
    let target = fixture.temp.path().join("verify");
    fixture
        .add(
            "verify",
            child_command(&format!("verify-publication:{}", target.display())),
            0,
        )
        .await;
    let initial_generation = fixture.generation().await;
    let initial_folder = fixture
        .temp
        .path()
        .join("certs/web")
        .join(&initial_generation);
    for name in ["cert.pem", "fullchain.pem", "ca.pem", "private-key.pem"] {
        std::fs::copy(
            initial_folder.join(name),
            target.join(format!("expected-{name}")),
        )
        .unwrap();
    }
    let original = run_one(
        &fixture.store,
        &fixture.name,
        "verify",
        aster_acme::deployment::DeploymentIntent::Explicit,
        None,
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await
    .unwrap();
    assert_eq!(original.binding.checkpoint.phase, DeploymentPhase::Deployed);
    let previous_files = ["cert.pem", "fullchain.pem", "ca.pem", "private-key.pem"]
        .map(|name| std::fs::read(target.join(name)).unwrap());
    let renewal = fixture.complete(true).await;
    let next_generation = renewal.generation_name();
    let generation_path = fixture.temp.path().join("certs/web").join(&next_generation);
    for name in ["cert.pem", "fullchain.pem", "ca.pem", "private-key.pem"] {
        std::fs::copy(
            generation_path.join(name),
            target.join(format!("expected-{name}")),
        )
        .unwrap();
    }
    let observed = target.join("reload-observed");
    std::fs::remove_file(&observed).unwrap();
    // The last file is invalid after the renewal generation has been selected.
    std::fs::remove_file(target.join("private-key.pem")).unwrap();
    std::fs::create_dir(target.join("private-key.pem")).unwrap();
    let context = aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(
            std::time::Instant::now() + Duration::from_secs(10),
        ),
    };
    let (failed, events) = after_issuance(
        &fixture.store,
        &fixture.name,
        &next_generation,
        &context,
        &crate::common::session::OutputSession::new(true),
    )
    .await;
    assert_eq!(failed[0].checkpoint.phase, DeploymentPhase::PublishFailed);
    assert_eq!(failed[0].checkpoint.attempts, 0);
    assert!(!observed.exists());
    for (name, previous) in ["cert.pem", "fullchain.pem", "ca.pem", "private-key.pem"]
        .into_iter()
        .zip(previous_files)
    {
        if name == "private-key.pem" {
            assert!(target.join(name).is_dir());
        } else {
            assert_eq!(std::fs::read(target.join(name)).unwrap(), previous);
        }
    }
    assert!(
        !events
            .iter()
            .any(|event| event.message.contains("reload succeeded"))
    );
    assert_eq!(
        fixture.status("verify").await.checkpoint.phase,
        DeploymentPhase::PublishFailed
    );
    std::fs::remove_dir(target.join("private-key.pem")).unwrap();
    let (recovered, _) = after_issuance(
        &fixture.store,
        &fixture.name,
        &next_generation,
        &context,
        &crate::common::session::OutputSession::new(true),
    )
    .await;
    assert_eq!(
        recovered[0].checkpoint.phase,
        DeploymentPhase::PublishFailed
    );
    assert!(
        !observed.exists(),
        "automatic deployment must honor its saved backoff"
    );
    let recovered = run_one(
        &fixture.store,
        &fixture.name,
        "verify",
        aster_acme::deployment::DeploymentIntent::Explicit,
        None,
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await
    .unwrap();
    assert_eq!(
        recovered.binding.checkpoint.phase,
        DeploymentPhase::Deployed
    );
    assert_eq!(std::fs::read(observed).unwrap(), b"complete set");
}

#[tokio::test]
async fn unverifiable_ownership_keeps_history_and_reports_each_target_until_directory_is_restored()
{
    let fixture = Fixture::new().await;
    let first = fixture.add("first", Vec::new(), 0).await;
    fixture.add("second", child_command("success"), 0).await;
    manage_binding(&fixture, &["run"]).await.unwrap();
    std::fs::rename(&first, first.with_extension("unavailable")).unwrap();
    let report = manage_binding(&fixture, &["run"]).await.unwrap();
    assert!(matches!(
        report.exit_status(),
        crate::common::session::ExitStatus::Failed
    ));
    let json: serde_json::Value = serde_json::from_str(
        &crate::commands::cert::render::render(
            &report,
            crate::common::session::Format::plain(true),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(json["deployments"][0]["phase"], "deployed");
    assert!(
        json["deployments"][0]["execution_error"]
            .as_str()
            .unwrap()
            .contains("cannot resolve the directory")
    );
    let second = json["deployments"][1]["execution_error"].as_str().unwrap();
    assert!(
        second.contains("cannot resolve the directory")
            && second.contains(first.file_name().unwrap().to_str().unwrap()),
        "{second}"
    );
    assert_eq!(json["deployments"][1]["phase"], "deployed");
    let human = crate::commands::cert::render::render(
        &report,
        crate::common::session::Format::plain(false),
    )
    .unwrap();
    assert!(human.contains("execution failed"));
    assert_eq!(
        fixture.status("first").await.checkpoint.phase,
        DeploymentPhase::Deployed
    );
    assert!(!json["events"].as_array().unwrap().iter().any(|event| {
        event["message"]
            .as_str()
            .unwrap()
            .contains("reload succeeded")
    }));
    std::fs::rename(first.with_extension("unavailable"), &first).unwrap();
    let repaired = manage_binding(&fixture, &["run"]).await.unwrap();
    let json: serde_json::Value = serde_json::from_str(
        &crate::commands::cert::render::render(
            &repaired,
            crate::common::session::Format::plain(true),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(json["events"].as_array().unwrap().iter().any(|event| {
        event["deployment"] == "second"
            && event["message"]
                .as_str()
                .unwrap()
                .contains("reload succeeded")
    }));
}

#[cfg(unix)]
#[tokio::test]
async fn destination_ownership_resolves_ancestor_aliases_and_managed_state_paths() {
    let fixture = Fixture::new().await;
    let target = fixture.add("first", Vec::new(), 0).await;
    let alias = fixture.temp.path().join("alias");
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    for path in [
        alias.join("cert.pem"),
        target.join("../first/cert.pem"),
        fixture.temp.path().join("config.toml"),
    ] {
        let result = fixture
            .store
            .add_deployment(
                &fixture.name,
                DeploymentDefinition {
                    name: Some("collision".into()),
                    target: DeploymentTarget::Files {
                        pkcs12: None,
                        pkcs12_password_env: None,
                        pkcs12_password_file: None,

                        certificate: Some(path),
                        private_key: None,
                        ca_chain: None,
                        fullchain: None,
                    },
                    reload_command: Vec::new(),
                    timeout_seconds: 30,
                    max_retries: 0,
                    permissions: DeploymentPermissions::default(),
                },
            )
            .await;
        assert!(result.is_err());
    }
    assert_eq!(
        fixture
            .store
            .deployments(&fixture.name)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(!target.join("cert.pem").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn permission_updates_are_saved_without_execution_and_defaults_remain_private() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new().await;
    let target = fixture.add("first", Vec::new(), 0).await;
    manage_binding(&fixture, &["run"]).await.unwrap();
    assert_eq!(
        std::fs::metadata(target.join("private-key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    manage_binding(
        &fixture,
        &[
            "update",
            "-n",
            "first",
            "--file-mode",
            "0644",
            "--key-mode",
            "0640",
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::metadata(target.join("private-key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let report = manage_binding(&fixture, &["show", "first"]).await.unwrap();
    let text = crate::commands::cert::render::render(
        &report,
        crate::common::session::Format::plain(false),
    )
    .unwrap();
    assert!(text.contains("0644") && text.contains("0640"));
    manage_binding(&fixture, &["run"]).await.unwrap();
    assert_eq!(
        std::fs::metadata(target.join("private-key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(
        std::fs::metadata(target.join("cert.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    let prior = fixture.status("first").await;
    assert!(
        fixture
            .store
            .update_deployment(
                &fixture.name,
                "first",
                DeploymentPatch {
                    permissions: DeploymentPermissions {
                        file_mode: Some(0o1644),
                        key_mode: None
                    },
                    ..DeploymentPatch::default()
                }
            )
            .await
            .is_err()
    );
    assert_eq!(fixture.status("first").await, prior);
}

#[tokio::test]
async fn stale_success_is_never_reported_for_failed_run_and_other_targets_continue() {
    let fixture = Fixture::new().await;
    let first = fixture.add("first", child_command("success"), 0).await;
    fixture.add("second", child_command("success"), 0).await;
    manage_binding(&fixture, &["run"]).await.unwrap();
    std::fs::remove_file(first.join("fullchain.pem")).unwrap();
    std::fs::create_dir(first.join("fullchain.pem")).unwrap();
    let report = manage_binding(&fixture, &["run"]).await.unwrap();
    assert!(matches!(
        report.exit_status(),
        crate::common::session::ExitStatus::Failed
    ));
    let CertificateReport::Deployment(report) = report else {
        panic!("expected deployment");
    };
    assert_eq!(
        report.entries[0].checkpoint.phase,
        DeploymentPhase::PublishFailed
    );
    assert!(
        report.entries[0]
            .checkpoint
            .last_error
            .as_deref()
            .unwrap()
            .contains("fullchain.pem")
    );
    assert_eq!(
        report.entries[1].checkpoint.phase,
        DeploymentPhase::Deployed
    );
    assert!(
        report
            .events
            .iter()
            .any(|event| event.kind == MessageKind::Error)
    );
}

#[tokio::test]
async fn inventory_errors_and_old_deployed_states_make_single_and_batch_reports_fail() {
    let fixture = Fixture::new().await;
    fixture.add("first", child_command("success"), 0).await;
    manage_binding(&fixture, &["run"]).await.unwrap();
    let current = fixture
        .store
        .query(IssueQuery {
            in_use: Some(true),
            ..IssueQuery::default()
        })
        .await
        .unwrap()
        .remove(0);
    let folder = fixture
        .temp
        .path()
        .join("certs/web")
        .join(current.record.generation_name());
    std::fs::remove_file(folder.join("private-key.pk8")).unwrap();
    let bindings = fixture.store.deployments(&fixture.name).await.unwrap();
    let execution = run_target(
        &fixture.store,
        &fixture.name,
        &bindings[0],
        aster_acme::deployment::DeploymentIntent::Explicit,
        None,
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await;
    assert_eq!(
        execution.binding.checkpoint.phase,
        DeploymentPhase::Deployed
    );
    assert!(
        execution
            .events
            .iter()
            .any(|event| event.kind == MessageKind::Error)
    );
    // No bindings can be read: the absence of entries must not turn the warning into success.
    std::fs::write(fixture.temp.path().join("certs/web/cert.toml"), "corrupt").unwrap();
    let (deployments, deployment_events) = after_issuance(
        &fixture.store,
        &fixture.name,
        &current.record.generation_name(),
        &aster_acme::solver::ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(
                std::time::Instant::now() + Duration::from_secs(30),
            ),
        },
        &crate::common::session::OutputSession::new(true),
    )
    .await;
    assert_eq!(deployments, []);
    let result = CertificateResult::Issued {
        outcome: IssueOutcome::Completed {
            record: Box::new(current.record),
            cleanup: Vec::new(),
        },
        deployments,
        deployment_events,
    };
    let report = CertificateReport::Result {
        result,
        data_dir: fixture.temp.path().into(),
    };
    assert!(matches!(
        report.exit_status(),
        crate::common::session::ExitStatus::Failed
    ));
    let json =
        crate::commands::cert::render::render(&report, crate::common::session::Format::plain(true))
            .unwrap();
    assert!(json.contains("deployment inventory could not be read"));
    assert!(json.contains("\"level\": \"error\""));
}

#[tokio::test]
async fn reload_output_is_returned_in_json_and_does_not_pollute_stdout_with_human_logs() {
    let fixture = Fixture::new().await;
    fixture
        .add("output", child_command("output-failure"), 0)
        .await;
    let report = manage_binding(&fixture, &["run"]).await.unwrap();
    assert!(matches!(
        report.exit_status(),
        crate::common::session::ExitStatus::Failed
    ));
    let json =
        crate::commands::cert::render::render(&report, crate::common::session::Format::plain(true))
            .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(json.contains("failure stdout"));
    assert!(json.contains("failure stderr"));
    assert!(
        parsed["deployments"][0]["last_error"]
            .as_str()
            .unwrap()
            .contains('7')
    );
    assert!(
        parsed["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event.get("level").is_some())
    );
}

#[tokio::test]
async fn updates_patch_only_requested_fields_never_execute_and_failed_updates_keep_old_config() {
    let fixture = Fixture::new().await;
    let target = fixture.add("nginx", child_command("failure"), 0).await;
    let report = manage_binding(
        &fixture,
        &[
            "update",
            "-n",
            "nginx",
            "--clear-reload",
            "--reload-timeout",
            "12",
            "--max-retries",
            "4",
        ],
    )
    .await
    .unwrap();
    assert!(matches!(
        report,
        CertificateReport::DeploymentUpdated { .. }
    ));
    let saved = fixture.status("nginx").await;
    assert_eq!(saved.reload_command, [] as [&str; 0]);
    assert_eq!(saved.timeout_seconds, 12);
    assert_eq!(saved.max_retries, 4);
    assert!(!target.join("cert.pem").exists());
    manage_binding(&fixture, &["run", "-n", "nginx"])
        .await
        .unwrap();
    assert!(target.join("cert.pem").exists());
    let next = fixture.temp.path().join("new-target");
    std::fs::create_dir(&next).unwrap();
    manage_binding(
        &fixture,
        &["update", "-n", "nginx", "--target", next.to_str().unwrap()],
    )
    .await
    .unwrap();
    let saved = fixture.status("nginx").await;
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::Configured);
    assert_eq!(saved.timeout_seconds, 12);
    assert_eq!(saved.checkpoint.generation, None);
    assert!(!next.join("cert.pem").exists());
    assert!(
        manage_binding(&fixture, &["update", "-n", "missing", "--clear-reload"])
            .await
            .is_err()
    );
    assert!(
        manage_binding(
            &fixture,
            &["update", "-n", "nginx", "--target", "nonexistent-directory"]
        )
        .await
        .is_err()
    );
    assert_eq!(fixture.status("nginx").await, saved);
}

#[cfg(unix)]
#[tokio::test]
async fn unix_modes_are_applied_and_retained_on_renewal_without_changing_the_parent() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new().await;
    let target = fixture.temp.path().join("modes");
    std::fs::create_dir(&target).unwrap();
    let parent_mode = std::fs::metadata(&target).unwrap().permissions().mode();
    manage_binding(
        &fixture,
        &[
            "add",
            "-n",
            "modes",
            "--target",
            target.to_str().unwrap(),
            "--file-mode",
            "0644",
            "--key-mode",
            "0640",
        ],
    )
    .await
    .unwrap();
    for renewed in [false, true] {
        if renewed {
            fixture.complete(true).await;
            fixture.automatic(&fixture.store).await;
        }
        for (file, mode) in [
            ("cert.pem", 0o644),
            ("ca.pem", 0o644),
            ("fullchain.pem", 0o644),
            ("private-key.pem", 0o640),
        ] {
            assert_eq!(
                std::fs::metadata(target.join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                mode
            );
        }
    }
    assert_eq!(
        std::fs::metadata(target).unwrap().permissions().mode(),
        parent_mode
    );
}

#[tokio::test]
async fn path_ownership_rejects_conflicts_within_and_across_certificates_before_writes() {
    let mut fixture = Fixture::new().await;
    let target = fixture.add("nginx", Vec::new(), 0).await;
    assert!(
        manage_binding(
            &fixture,
            &[
                "add",
                "-n",
                "overlap",
                "--fullchain-path",
                target.join("fullchain.pem").to_str().unwrap()
            ]
        )
        .await
        .is_err()
    );
    let original_name = fixture.name.clone();
    fixture.name = CertificateName::new("second-cert").unwrap();
    fixture.complete(false).await;
    let definition = DeploymentDefinition {
        name: Some("other".into()),
        permissions: DeploymentPermissions::default(),
        target: DeploymentTarget::Directory {
            path: target.clone(),
        },
        reload_command: Vec::new(),
        timeout_seconds: 30,
        max_retries: 0,
    };
    assert!(
        fixture
            .store
            .add_deployment(&fixture.name, definition.clone())
            .await
            .is_err()
    );
    let second = fixture.add("other", Vec::new(), 0).await;
    let patch = DeploymentPatch {
        target: Some(DeploymentTarget::Directory {
            path: target.clone(),
        }),
        ..DeploymentPatch::default()
    };
    assert!(
        fixture
            .store
            .update_deployment(&fixture.name, "other", patch)
            .await
            .is_err()
    );
    assert!(!target.join("cert.pem").exists());
    assert!(!second.join("cert.pem").exists());
    assert_eq!(
        fixture
            .store
            .deployments(&original_name)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn concurrent_target_claims_allow_only_one_binding_and_failed_claim_keeps_inventory_intact() {
    let fixture = Fixture::new().await;
    let target = fixture.temp.path().join("shared");
    std::fs::create_dir(&target).unwrap();
    let definition = DeploymentDefinition {
        name: None,
        permissions: DeploymentPermissions::default(),
        target: DeploymentTarget::Directory { path: target },
        reload_command: Vec::new(),
        timeout_seconds: 30,
        max_retries: 0,
    };
    let store = CliIssueStore::new(fixture.temp.path().into());
    let (left, right) = tokio::join!(
        store.add_deployment(&fixture.name, definition.clone()),
        store.add_deployment(&fixture.name, definition)
    );
    assert_eq!(usize::from(left.is_ok()) + usize::from(right.is_ok()), 1);
    assert_eq!(store.deployments(&fixture.name).await.unwrap().len(), 1);
}

#[cfg(not(unix))]
#[tokio::test]
async fn explicit_unix_modes_fail_before_configuration_or_file_changes_on_other_platforms() {
    let fixture = Fixture::new().await;
    let target = fixture.temp.path().join("modes");
    std::fs::create_dir(&target).unwrap();
    let error = manage_binding(
        &fixture,
        &[
            "add",
            "-n",
            "modes",
            "--target",
            target.to_str().unwrap(),
            "--key-mode",
            "0640",
        ],
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("unsupported on this platform"));
    assert_eq!(fixture.store.deployments(&fixture.name).await.unwrap(), []);
    assert_eq!(std::fs::read_dir(target).unwrap().count(), 0);
}

#[tokio::test]
async fn deployment_result_events_make_batch_summary_fail_even_when_inventory_is_empty() {
    use crate::commands::cert::report::{RenewalBatch, RenewalEntry, RenewalResult};
    let fixture = Fixture::new().await;
    let current = fixture
        .store
        .query(IssueQuery {
            in_use: Some(true),
            ..IssueQuery::default()
        })
        .await
        .unwrap()
        .remove(0);
    let result = CertificateResult::Issued {
        outcome: IssueOutcome::Completed {
            record: Box::new(current.record),
            cleanup: Vec::new(),
        },
        deployments: Vec::new(),
        deployment_events: vec![event(
            MessageKind::Error,
            "deployment inventory read failed",
        )],
    };
    let report = RenewalBatch {
        entries: vec![RenewalEntry {
            name: "web".into(),
            result: RenewalResult::Outcome(result),
        }],
        cancelled: false,
    };
    assert_eq!(report.summary().failed, 1);
    assert_eq!(report.summary().completed, 0);
    let report = CertificateReport::Batch {
        report,
        data_dir: fixture.temp.path().into(),
    };
    assert!(matches!(
        report.exit_status(),
        crate::common::session::ExitStatus::Failed
    ));
    let json =
        crate::commands::cert::render::render(&report, crate::common::session::Format::plain(true))
            .unwrap();
    assert!(json.contains("deployment inventory read failed"));
}

#[tokio::test]
async fn automatic_deployment_inherits_cancellation_and_deadline_without_publication() {
    let fixture = Fixture::new().await;
    let target = fixture.add("pending", Vec::new(), 0).await;
    for cancelled in [false, true] {
        let context = aster_acme::solver::ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(
                std::time::Instant::now()
                    + if cancelled {
                        Duration::from_secs(30)
                    } else {
                        Duration::ZERO
                    },
            ),
        };
        if cancelled {
            context.cancellation.cancel();
        }
        let (_, events) = after_issuance(
            &fixture.store,
            &fixture.name,
            "generation",
            &context,
            &crate::common::session::OutputSession::new(true),
        )
        .await;
        assert!(events.iter().any(|event| event.kind == MessageKind::Error));
        assert!(!target.join("private-key.pem").exists());
        assert_eq!(
            fixture.status("pending").await.checkpoint.phase,
            DeploymentPhase::Configured
        );
    }
}

#[tokio::test]
async fn automatic_cancellation_after_child_start_reaps_descendants_and_saves_uncertainty() {
    let fixture = Fixture::new().await;
    let generation = fixture.generation().await;
    let heartbeat = fixture.temp.path().join("reload-heartbeat");
    fixture
        .add(
            "slow",
            child_command(&format!("tree:{}", heartbeat.display())),
            0,
        )
        .await;
    fixture
        .store
        .update_deployment(
            &fixture.name,
            "slow",
            DeploymentPatch {
                timeout_seconds: Some(30),
                ..DeploymentPatch::default()
            },
        )
        .await
        .unwrap();
    let context = aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(
            std::time::Instant::now() + Duration::from_secs(30),
        ),
    };
    let output = crate::common::session::OutputSession::new(true);
    let mut running = Box::pin(after_issuance(
        &fixture.store,
        &fixture.name,
        &generation,
        &context,
        &output,
    ));
    tokio::select! {
        _ = &mut running => panic!("deployment ended before descendant started"),
        () = async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !heartbeat.exists() { tokio::time::sleep(Duration::from_millis(10)).await; }
            }).await.unwrap();
        } => {},
    }
    context.cancellation.cancel();
    let (_, events) = tokio::time::timeout(Duration::from_secs(3), running)
        .await
        .unwrap();
    assert!(events.iter().any(|event| {
        crate::commands::cert::deployment::tests::cancellation_or_darwin_cleanup(&event.message)
    }));
    let saved = fixture.status("slow").await;
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::ReloadUncertain);
    assert_eq!(saved.checkpoint.attempts, 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_descendant_exited(&heartbeat).await;
    let stopped = std::fs::read(&heartbeat).unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(std::fs::read(heartbeat).unwrap(), stopped);
}
