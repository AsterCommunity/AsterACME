//! Publication runs: generations, artifact subsets and reload outcomes.

use crate::commands::cert::deployment::tests::*;

#[tokio::test]
async fn deploy_and_renewal_publish_current_generation_skip_completed_and_keep_bindings() {
    let fixture = Fixture::new().await;
    let generation = fixture.generation().await;
    let target = fixture.add("nginx", child_command("success"), 0).await;
    let first = run_one(
        &fixture.store,
        &fixture.name,
        "nginx",
        DeploymentIntent::AfterIssuance {
            generation: &generation,
        },
        Some(&fixture.progress),
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await
    .unwrap();
    assert_eq!(first.binding.checkpoint.phase, DeploymentPhase::Deployed);
    let initial = std::fs::read(target.join("private-key.pem")).unwrap();
    std::fs::write(target.join("cert.pem"), b"sentinel").unwrap();
    let repeated = fixture.automatic(&fixture.store).await;
    assert_eq!(repeated.as_slice(), std::slice::from_ref(&first.binding));
    assert_eq!(std::fs::read(target.join("cert.pem")).unwrap(), b"sentinel");
    let renewal = fixture.complete(true).await;
    let renewed = fixture.automatic(&fixture.store).await;
    assert_eq!(renewed.len(), 1);
    assert_eq!(renewed[0].checkpoint.phase, DeploymentPhase::Deployed);
    assert_eq!(
        renewed[0].checkpoint.generation.as_deref(),
        Some(renewal.generation_name().as_str())
    );
    assert_ne!(
        renewed[0].checkpoint.generation,
        first.binding.checkpoint.generation
    );
    assert_ne!(
        std::fs::read(target.join("private-key.pem")).unwrap(),
        initial
    );
    let source = fixture
        .temp
        .path()
        .join("certs/web")
        .join(renewal.generation_name());
    for filename in ["cert.pem", "fullchain.pem", "ca.pem", "private-key.pem"] {
        assert_eq!(
            std::fs::read(target.join(filename)).unwrap(),
            std::fs::read(source.join(filename)).unwrap()
        );
    }
}

#[tokio::test]
async fn publish_failure_schedules_one_retry_and_emits_its_event_once() {
    let fixture = Fixture::new().await;
    let generation = fixture.generation().await;
    let target = fixture.add("blocked", child_command("success"), 0).await;
    std::fs::create_dir(target.join("fullchain.pem")).unwrap();
    let mut events = Vec::new();
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "blocked", None)
        .await
        .unwrap();
    crate::commands::cert::deployment::publication::prepare_publication(
        &mut session,
        &generation,
        &unbounded(),
    )
    .await
    .unwrap();
    let outcome = crate::commands::cert::deployment::publication::publish_and_finish(
        &mut session,
        &fixture.name,
        &mut events,
        Some(&fixture.progress),
        &unbounded(),
        aster_acme_cli_storage::issuance::DeploymentSession::publish,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.binding.checkpoint.phase,
        DeploymentPhase::PublishFailed
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event
                .message
                .starts_with("Automatic deployment retry scheduled at"))
            .count(),
        1
    );
}

#[tokio::test]
async fn reload_failures_are_bounded_and_other_targets_continue() {
    let fixture = Fixture::new().await;
    fixture.add("bad", child_command("failure"), 2).await;
    fixture.add("good", child_command("success"), 0).await;
    let results = fixture.automatic(&fixture.store).await;
    assert_eq!(results[0].checkpoint.phase, DeploymentPhase::ReloadFailed);
    assert_eq!(results[0].checkpoint.attempts, 3);
    assert_eq!(results[1].checkpoint.phase, DeploymentPhase::Deployed);
    assert_eq!(results[1].checkpoint.attempts, 1);
    assert!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .iter()
            .any(|r| r.in_use() && !r.record.unfinished())
    );
}

#[tokio::test]
async fn timeout_is_uncertain_survives_reopen_and_is_not_automatically_replayed() {
    let fixture = Fixture::new().await;
    let generation = fixture.generation().await;
    let target = fixture.add("slow", child_command("timeout"), 3).await;
    assert_ne!(
        run_one(
            &fixture.store,
            &fixture.name,
            "slow",
            DeploymentIntent::AfterIssuance {
                generation: &generation
            },
            Some(&fixture.progress),
            &unbounded(),
            Some(&crate::common::session::OutputSession::new(true))
        )
        .await
        .unwrap()
        .binding
        .checkpoint
        .phase,
        DeploymentPhase::Deployed
    );
    let saved = fixture.status("slow").await;
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::ReloadUncertain);
    assert_eq!(saved.checkpoint.attempts, 1);
    std::fs::write(target.join("cert.pem"), b"unchanged").unwrap();
    let reopened = CliIssueStore::new(fixture.temp.path().into());
    let result = fixture.automatic(&reopened).await;
    assert_eq!(result, [saved]);
    assert_eq!(
        std::fs::read(target.join("cert.pem")).unwrap(),
        b"unchanged"
    );
}

#[tokio::test]
async fn cancelling_reload_preserves_intent_releases_lease_and_prevents_automatic_replay() {
    let fixture = Fixture::new().await;
    let generation = fixture.generation().await;
    fixture.add("slow", child_command("timeout"), 0).await;
    let catalog = fixture.temp.path().join("certs/web/cert.toml");
    {
        let output = crate::common::session::OutputSession::new(true);
        let context = unbounded();
        let execution = run_one(
            &fixture.store,
            &fixture.name,
            "slow",
            DeploymentIntent::AfterIssuance {
                generation: &generation,
            },
            Some(&fixture.progress),
            &context,
            Some(&output),
        );
        tokio::pin!(execution);
        tokio::select! {
            result = &mut execution => {
                let _ = result;
                panic!("reload finished before cancellation")
            }
            () = async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let text = std::fs::read_to_string(&catalog).unwrap();
                        if text.contains("phase = \"reloading\"") { break; }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.unwrap();
            } => {},
        }
    }
    let saved = fixture.status("slow").await;
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::Reloading);
    assert_eq!(saved.checkpoint.attempts, 1);
    assert_eq!(fixture.automatic(&fixture.store).await, [saved]);
}

#[tokio::test]
async fn publication_failure_does_not_run_reload_and_missing_program_is_saved() {
    let fixture = Fixture::new().await;
    let target = fixture.add("badpath", child_command("success"), 0).await;
    std::fs::create_dir(target.join("fullchain.pem")).unwrap();
    assert_ne!(
        run_one(
            &fixture.store,
            &fixture.name,
            "badpath",
            aster_acme::deployment::DeploymentIntent::Explicit,
            Some(&fixture.progress),
            &unbounded(),
            Some(&crate::common::session::OutputSession::new(true))
        )
        .await
        .unwrap()
        .binding
        .checkpoint
        .phase,
        DeploymentPhase::Deployed
    );
    let entry = fixture.status("badpath").await;
    assert_eq!(entry.checkpoint.phase, DeploymentPhase::PublishFailed);
    assert_eq!(entry.checkpoint.attempts, 0);
    fixture
        .add(
            "missing",
            vec![
                fixture
                    .temp
                    .path()
                    .join("nonexistent-program")
                    .to_string_lossy()
                    .into_owned(),
            ],
            0,
        )
        .await;
    assert_ne!(
        run_one(
            &fixture.store,
            &fixture.name,
            "missing",
            aster_acme::deployment::DeploymentIntent::Explicit,
            Some(&fixture.progress),
            &unbounded(),
            Some(&crate::common::session::OutputSession::new(true))
        )
        .await
        .unwrap()
        .binding
        .checkpoint
        .phase,
        DeploymentPhase::Deployed
    );
    let entry = fixture.status("missing").await;
    assert_eq!(entry.checkpoint.phase, DeploymentPhase::ReloadFailed);
    assert_eq!(entry.checkpoint.attempts, 1);
}

#[test]
fn reload_command_uses_shell_quoting_only_for_argv_and_rejects_bad_bounds() {
    assert_eq!(
        parse_command("systemctl restart nginx").unwrap(),
        ["systemctl", "restart", "nginx"]
    );
    assert_eq!(
        parse_command("/usr/bin/env SERVICE='nginx web' restart").unwrap(),
        ["/usr/bin/env", "SERVICE=nginx web", "restart"]
    );
    assert_eq!(
        parse_command("printf '%s' 'a | b'").unwrap(),
        ["printf", "%s", "a | b"]
    );
    assert!(parse_command("").is_err());
    assert!(parse_command("systemctl 'restart").is_err());
    assert!(parse_command(&format!("program {}", "x".repeat(4097))).is_err());
    assert!(parse_command(&format!("program{}", " arg".repeat(64))).is_err());
}

#[tokio::test]
async fn optional_reload_publishes_and_renews_without_any_process_attempt() {
    let fixture = Fixture::new().await;
    let target = fixture.temp.path().join("publication only");
    std::fs::create_dir(&target).unwrap();
    let report = manage_binding(
        &fixture,
        &["add", "-n", "files", "--target", target.to_str().unwrap()],
    )
    .await
    .unwrap();
    assert!(matches!(
        report.exit_status(),
        crate::common::session::ExitStatus::Success
    ));
    let saved = fixture.status("files").await;
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::Deployed);
    assert_eq!(saved.checkpoint.attempts, 0);
    assert_eq!(saved.reload_command, [] as [&str; 0]);
    let old_key = std::fs::read(target.join("private-key.pem")).unwrap();
    let renewal = fixture.complete(true).await;
    let (bindings, events) = after_issuance(
        &fixture.store,
        &fixture.name,
        &renewal.generation_name(),
        &aster_acme::solver::ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(
                std::time::Instant::now() + Duration::from_secs(30),
            ),
        },
        &crate::common::session::OutputSession::new(true),
    )
    .await;
    assert_eq!(bindings[0].checkpoint.phase, DeploymentPhase::Deployed);
    assert_eq!(bindings[0].checkpoint.attempts, 0);
    assert!(
        events
            .iter()
            .any(|event| event.message.contains("no reload command configured"))
    );
    assert!(
        !events
            .iter()
            .any(|event| event.message.contains("reload succeeded"))
    );
    assert_ne!(
        std::fs::read(target.join("private-key.pem")).unwrap(),
        old_key
    );
}

#[tokio::test]
async fn scripts_can_publish_exact_paths_without_reload_but_cannot_omit_destinations() {
    let fixture = Fixture::new().await;
    let root = fixture.temp.path();
    let error = manage_binding(&fixture, &["add", "-n", "missing-target"])
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("--target"));
    assert_eq!(fixture.store.deployments(&fixture.name).await.unwrap(), []);
    let cert = root.join("leaf.pem");
    let key = root.join("key.pem");
    manage_binding(
        &fixture,
        &[
            "add",
            "-n",
            "files",
            "--cert-path",
            cert.to_str().unwrap(),
            "--key-path",
            key.to_str().unwrap(),
        ],
    )
    .await
    .unwrap();
    assert!(cert.is_file());
    assert!(key.is_file());
    assert_eq!(fixture.status("files").await.checkpoint.attempts, 0);
    for command in ["", "'unbalanced"] {
        assert!(
            manage_binding(
                &fixture,
                &[
                    "add",
                    "-n",
                    "invalid",
                    "--target",
                    root.to_str().unwrap(),
                    "--reload-cmd",
                    command
                ]
            )
            .await
            .is_err()
        );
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
}

#[tokio::test]
async fn every_nonempty_exact_artifact_subset_publishes_only_selected_files_and_renews() {
    let fixture = Fixture::new().await;
    let artifacts = [
        ("--cert-path", "cert.pem"),
        ("--key-path", "private-key.pem"),
        ("--ca-path", "ca.pem"),
        ("--fullchain-path", "fullchain.pem"),
    ];
    for mask in 1_u32..16 {
        let root = fixture.temp.path().join(format!("subset-{mask}"));
        std::fs::create_dir(&root).unwrap();
        let mut words = vec!["add".to_owned(), "-n".into(), format!("subset-{mask}")];
        for (bit, (flag, file)) in artifacts.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                words.extend([
                    (*flag).into(),
                    root.join(file).to_string_lossy().into_owned(),
                ]);
            }
        }
        let refs = words.iter().map(String::as_str).collect::<Vec<_>>();
        let report = manage_binding(&fixture, &refs).await.unwrap();
        assert!(matches!(
            report.exit_status(),
            crate::common::session::ExitStatus::Success
        ));
        assert_eq!(
            std::fs::read_dir(root).unwrap().count(),
            usize::try_from(mask.count_ones()).unwrap()
        );
    }
    for renewal in [false, true] {
        if renewal {
            fixture.complete(true).await;
            fixture.automatic(&fixture.store).await;
        }
        let current = fixture
            .store
            .query(IssueQuery {
                in_use: Some(true),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .remove(0);
        let source = fixture
            .temp
            .path()
            .join("certs/web")
            .join(current.record.generation_name());
        for mask in 1_u32..16 {
            let root = fixture.temp.path().join(format!("subset-{mask}"));
            for (bit, (_, file)) in artifacts.iter().enumerate() {
                if mask & (1 << bit) != 0 {
                    assert_eq!(
                        std::fs::read(root.join(file)).unwrap(),
                        std::fs::read(source.join(file)).unwrap(),
                        "mask={mask}, artifact={file}, renewal={renewal}"
                    );
                } else {
                    assert!(!root.join(file).exists());
                }
            }
        }
    }
    assert!(
        fixture
            .store
            .deployments(&fixture.name)
            .await
            .unwrap()
            .iter()
            .all(|binding| binding.checkpoint.attempts == 0)
    );
}
