//! Cancellation boundaries and uncertain reload outcomes use real checkpoints.
use aster_acme::deployment::{DeploymentEvent, ReloadPlan};
use std::num::NonZeroU8;

use crate::commands::cert::deployment::publication::{
    finish_publication, prepare_publication, publish_and_finish,
};
use crate::commands::cert::deployment::reload_state::{
    finish_reload_attempt, settle_reload_attempt,
};
use crate::commands::cert::deployment::tests::{run_one, unbounded};
use crate::commands::cert::deployment::{
    automatic::{after_issuance, retry_due},
    command::execute,
    reload,
};
use crate::commands::cert::{
    deployment::tests::{Fixture, assert_descendant_exited, child_command},
    report::CertificateReport,
};
use aster_acme::{deployment::DeploymentPhase, storage::issuance::IssueStore as _};
use std::time::Duration;

#[tokio::test]
async fn started_reload_wait_failure_is_uncertain_and_never_authorizes_automatic_replay() {
    let fixture = Fixture::new().await;
    fixture.add("unobserved", child_command("success"), 3).await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "unobserved", None)
        .await
        .unwrap();
    session
        .apply(aster_acme::deployment::DeploymentEvent::PublishStarted {
            generation: session.artifacts().generation.clone(),
        })
        .await
        .unwrap();
    session.publish().await.unwrap();
    session
        .apply(aster_acme::deployment::DeploymentEvent::Published {
            reload: aster_acme::deployment::ReloadPlan::Configured,
        })
        .await
        .unwrap();
    let binding = session.definition().clone();
    session
        .apply(aster_acme::deployment::DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(1).unwrap(),
        })
        .await
        .unwrap();
    // OS wait failures are rare and platform-specific. Inject the result at
    // the classification boundary while exercising real checkpoint persistence.
    let result = finish_reload_attempt(
        &mut session,
        &binding,
        1,
        reload::ReloadResult {
            status: Err(std::io::Error::other("injected wait failure after spawn")),
            timed_out: false,
            started: true,
        },
        &mut Vec::new(),
        None,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(
        session.definition().checkpoint.phase,
        DeploymentPhase::ReloadUncertain
    );
    assert_eq!(session.definition().checkpoint.attempts, 1);
    drop(session);
    let skipped = fixture.automatic(&fixture.store).await;
    assert_eq!(
        skipped[0].checkpoint.phase,
        DeploymentPhase::ReloadUncertain
    );
    assert_eq!(skipped[0].checkpoint.attempts, 1);
    assert!(
        skipped[0]
            .checkpoint
            .last_error
            .as_ref()
            .unwrap()
            .contains("injected wait failure")
    );
    let explicit = run_one(
        &fixture.store,
        &fixture.name,
        "unobserved",
        aster_acme::deployment::DeploymentIntent::Explicit,
        None,
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await
    .unwrap();
    assert_eq!(explicit.binding.checkpoint.phase, DeploymentPhase::Deployed);
}

#[tokio::test]
async fn reload_start_failure_remains_retryable_and_successful_exit_is_confirmed() {
    let fixture = Fixture::new().await;
    fixture
        .add("start-failed", child_command("success"), 3)
        .await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "start-failed", None)
        .await
        .unwrap();
    let binding = session.definition().clone();
    session
        .apply(aster_acme::deployment::DeploymentEvent::PublishStarted {
            generation: session.artifacts().generation.clone(),
        })
        .await
        .unwrap();
    session
        .apply(aster_acme::deployment::DeploymentEvent::Published {
            reload: aster_acme::deployment::ReloadPlan::Configured,
        })
        .await
        .unwrap();
    session
        .apply(aster_acme::deployment::DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(1).unwrap(),
        })
        .await
        .unwrap();
    let retry = finish_reload_attempt(
        &mut session,
        &binding,
        1,
        reload::ReloadResult {
            status: Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing program",
            )),
            timed_out: false,
            started: false,
        },
        &mut Vec::new(),
        None,
    )
    .await
    .unwrap();
    assert!(!retry);
    assert_eq!(
        session.definition().checkpoint.phase,
        DeploymentPhase::ReloadFailed
    );
}

#[tokio::test]
async fn spawn_failure_records_the_host_diagnostic_prefix() {
    let fixture = Fixture::new().await;
    fixture.add("spawn", child_command("success"), 3).await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "spawn", None)
        .await
        .unwrap();
    let generation = session.artifacts().generation.clone();
    session
        .apply(DeploymentEvent::PublishStarted { generation })
        .await
        .unwrap();
    session.publish().await.unwrap();
    session
        .apply(DeploymentEvent::Published {
            reload: ReloadPlan::Configured,
        })
        .await
        .unwrap();
    let execution = unbounded();
    session
        .apply(DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(1).unwrap(),
        })
        .await
        .unwrap();
    let result = reload::ReloadResult {
        status: Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "missing program",
        )),
        timed_out: false,
        started: false,
    };
    assert!(
        !settle_reload_attempt(&mut session, 1, result, &mut Vec::new(), None, &execution)
            .await
            .unwrap()
    );
    assert_eq!(
        session.definition().checkpoint.last_error.as_deref(),
        Some("reload command could not start: missing program")
    );
}

#[tokio::test]
async fn manual_cancellation_after_publication_retains_files_and_skips_reload() {
    let fixture = Fixture::new().await;
    let target = fixture.add("cancelled", child_command("success"), 0).await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "cancelled", None)
        .await
        .unwrap();
    session
        .apply(aster_acme::deployment::DeploymentEvent::PublishStarted {
            generation: session.artifacts().generation.clone(),
        })
        .await
        .unwrap();
    let execution = aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::Unbounded,
    };
    session.publish().await.unwrap();
    execution.cancellation.cancel();
    let outcome = finish_publication(
        &mut session,
        &fixture.name,
        &mut Vec::new(),
        None,
        &execution,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.binding.checkpoint.phase,
        DeploymentPhase::PublicationComplete
    );
    assert_eq!(outcome.binding.checkpoint.attempts, 0);
    assert!(target.join("private-key.pem").is_file());
    drop(session);
    assert_eq!(
        fixture.status("cancelled").await.checkpoint.phase,
        DeploymentPhase::PublicationComplete
    );
}

#[tokio::test]
async fn manual_cancel_before_start_does_not_publish_or_reload() {
    let fixture = Fixture::new().await;
    let target = fixture
        .add("cancel-before", child_command("success"), 0)
        .await;
    let execution = aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::Unbounded,
    };
    execution.cancellation.cancel();
    assert!(
        run_one(
            &fixture.store,
            &fixture.name,
            "cancel-before",
            aster_acme::deployment::DeploymentIntent::Explicit,
            None,
            &execution,
            Some(&crate::common::session::OutputSession::new(true))
        )
        .await
        .is_err()
    );
    assert!(!target.join("private-key.pem").exists());
    assert_eq!(
        fixture.status("cancel-before").await.checkpoint.phase,
        DeploymentPhase::Configured
    );
}

#[tokio::test]
async fn cancelled_publication_intent_restores_old_generation_and_complete_retry_checkpoint() {
    for phase in [
        DeploymentPhase::Configured,
        DeploymentPhase::Deployed,
        DeploymentPhase::ReloadFailed,
    ] {
        let fixture = Fixture::new().await;
        let target = fixture.add("rollback", child_command("success"), 0).await;
        let mut session = fixture
            .store
            .open_deployment(&fixture.name, "rollback", None)
            .await
            .unwrap();
        if phase != DeploymentPhase::Configured {
            set_previous_phase(&mut session, phase).await;
        }
        let previous = session.definition().clone();
        let published = std::fs::read(target.join("fullchain.pem")).ok();
        drop(session);
        let renewed = fixture.complete(true).await;
        let mut session = fixture
            .store
            .open_deployment(&fixture.name, "rollback", None)
            .await
            .unwrap();
        assert_ne!(
            previous.checkpoint.generation.as_deref(),
            Some(session.artifacts().generation.as_str())
        );
        let execution = aster_acme::solver::ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::Unbounded,
        };
        // prepare_publication records Publishing before rechecking cancellation,
        // reproducing a signal arriving during the intent write without timing races.
        execution.cancellation.cancel();
        let generation = session.artifacts().generation.clone();
        assert!(
            prepare_publication(&mut session, &generation, &execution)
                .await
                .is_err()
        );
        assert_eq!(session.definition(), &previous, "{phase:?}");
        assert_eq!(std::fs::read(target.join("fullchain.pem")).ok(), published);
        drop(session);
        assert_eq!(fixture.status("rollback").await, previous);
        let deployed = fixture.automatic(&fixture.store).await;
        assert_eq!(deployed[0].checkpoint.phase, DeploymentPhase::Deployed);
        assert_eq!(
            deployed[0].checkpoint.generation.as_deref(),
            Some(renewed.generation_name().as_str())
        );
        let generation = fixture
            .temp
            .path()
            .join("certs/web")
            .join(renewed.generation_name());
        assert_eq!(
            std::fs::read(target.join("fullchain.pem")).unwrap(),
            std::fs::read(generation.join("fullchain.pem")).unwrap()
        );
    }
}

async fn set_previous_phase(
    session: &mut aster_acme_cli_storage::issuance::DeploymentSession,
    phase: DeploymentPhase,
) {
    let generation = session.artifacts().generation.clone();
    session
        .apply(DeploymentEvent::PublishStarted { generation })
        .await
        .unwrap();
    session.publish().await.unwrap();
    session
        .apply(DeploymentEvent::Published {
            reload: ReloadPlan::Configured,
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(1).unwrap(),
        })
        .await
        .unwrap();
    if phase == DeploymentPhase::Deployed {
        session
            .apply(DeploymentEvent::ReloadSucceeded)
            .await
            .unwrap();
    } else {
        session
            .apply(DeploymentEvent::ReloadSpawnFailed {
                error: "old-generation reload failed".into(),
            })
            .await
            .unwrap();
        session
            .apply(DeploymentEvent::GaveUp {
                at: time::OffsetDateTime::now_utc(),
                error: "failed".into(),
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn cancelled_new_generation_is_queued_for_daemon_deployment() {
    let fixture = Fixture::new().await;
    let target = fixture.add("queued", Vec::new(), 0).await;
    let previous = fixture.automatic(&fixture.store).await.remove(0);
    assert_eq!(previous.checkpoint.phase, DeploymentPhase::Deployed);
    let old_generation = previous.checkpoint.generation.clone().unwrap();
    let renewed = fixture.complete(true).await;
    let generation = renewed.generation_name();
    assert_ne!(generation, old_generation);

    let cancellation = tokio_util::sync::CancellationToken::new();
    cancellation.cancel();
    let (entries, _) = after_issuance(
        &fixture.store,
        &fixture.name,
        &generation,
        &aster_acme::solver::ExecutionContext {
            cancellation: cancellation.clone(),
            deadline: aster_acme::solver::Deadline::At(
                std::time::Instant::now() + Duration::from_secs(30),
            ),
        },
        &crate::common::session::OutputSession::new(true),
    )
    .await;
    assert_eq!(
        entries[0].checkpoint.generation.as_deref(),
        Some(old_generation.as_str())
    );
    assert_eq!(entries[0].checkpoint.phase, DeploymentPhase::Deployed);
    assert_eq!(
        entries[0].checkpoint.pending_generation.as_deref(),
        Some(generation.as_str())
    );
    assert_eq!(
        std::fs::read(target.join("fullchain.pem")).unwrap(),
        std::fs::read(
            fixture
                .temp
                .path()
                .join("certs/web")
                .join(old_generation)
                .join("fullchain.pem")
        )
        .unwrap()
    );

    let previous = entries[0].clone();
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "queued", None)
        .await
        .unwrap();
    let publication_execution = aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::Unbounded,
    };
    publication_execution.cancellation.cancel();
    let generation = session.artifacts().generation.clone();
    assert!(
        prepare_publication(&mut session, &generation, &publication_execution)
            .await
            .is_err()
    );
    assert_eq!(session.definition(), &previous);
    drop(session);
    assert_eq!(fixture.status("queued").await, previous);

    let retried = retry_due(
        &fixture.store,
        Duration::from_secs(30),
        &tokio_util::sync::CancellationToken::new(),
        &crate::common::context::CommandContext::new(true),
        fixture
            .store
            .query(aster_acme::storage::query::IssueQuery {
                view: aster_acme::storage::query::IssueView::Managed,
                in_use: Some(true),
                ..aster_acme::storage::query::IssueQuery::default()
            })
            .await
            .unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(retried.len(), 1);
    let saved = fixture.status("queued").await;
    assert_eq!(
        saved.checkpoint.generation.as_deref(),
        Some(generation.as_str())
    );
    assert_eq!(saved.checkpoint.pending_generation, None);
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::Deployed);
    let generation_path = fixture.temp.path().join("certs/web").join(generation);
    assert_eq!(
        std::fs::read(target.join("fullchain.pem")).unwrap(),
        std::fs::read(generation_path.join("fullchain.pem")).unwrap()
    );
}

#[tokio::test]
async fn cancelled_publish_intent_restores_the_previous_checkpoint_and_pending_generation() {
    let fixture = Fixture::new().await;
    fixture.add("checkpoint", Vec::new(), 0).await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "checkpoint", None)
        .await
        .unwrap();
    let pending_generation = session.artifacts().generation.clone();
    session
        .apply(aster_acme::deployment::DeploymentEvent::Queued {
            generation: pending_generation.clone(),
        })
        .await
        .unwrap();
    let snapshot = session.definition().clone();
    session
        .apply(aster_acme::deployment::DeploymentEvent::PublishStarted {
            generation: session.artifacts().generation.clone(),
        })
        .await
        .unwrap();
    let publishing = session.definition().clone();
    assert_ne!(publishing, snapshot);
    session
        .apply(aster_acme::deployment::DeploymentEvent::NotStarted)
        .await
        .unwrap();
    assert_eq!(session.definition(), &snapshot);
    drop(session);
    assert_eq!(fixture.status("checkpoint").await, snapshot);
}

#[tokio::test]
async fn manual_cancellation_during_publication_waits_for_completion_and_saves_outcome() {
    for fails in [false, true] {
        let fixture = Fixture::new().await;
        let target = fixture.add("publishing", child_command("success"), 0).await;
        let mut session = fixture
            .store
            .open_deployment(&fixture.name, "publishing", None)
            .await
            .unwrap();
        session
            .apply(aster_acme::deployment::DeploymentEvent::PublishStarted {
                generation: session.artifacts().generation.clone(),
            })
            .await
            .unwrap();
        let execution = aster_acme::solver::ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::Unbounded,
        };
        let entered = tokio::sync::Notify::new();
        let release = tokio::sync::Notify::new();
        let mut events = Vec::new();
        {
            let publication = publish_and_finish(
                &mut session,
                &fixture.name,
                &mut events,
                None,
                &execution,
                async |session: &aster_acme_cli_storage::issuance::DeploymentSession| {
                    entered.notify_one();
                    release.notified().await;
                    if fails {
                        return Err(aster_acme::issuance::IssueError::InvalidInput(
                            "injected publication failure",
                        ));
                    }
                    session.publish().await
                },
            );
            tokio::pin!(publication);
            tokio::select! {
                result = &mut publication => panic!("publication finished before release: {}", result.is_ok()),
                () = entered.notified() => {},
            }
            execution.cancellation.cancel();
            // Cancellation cannot discard the in-flight operation. The result
            // must remain pending until its publication outcome is available.
            assert!(
                tokio::time::timeout(Duration::from_millis(30), &mut publication)
                    .await
                    .is_err()
            );
            release.notify_one();
            let outcome = publication.await.unwrap();
            assert_eq!(
                outcome.binding.checkpoint.phase,
                if fails {
                    DeploymentPhase::PublishFailed
                } else {
                    DeploymentPhase::PublicationComplete
                }
            );
            assert_eq!(outcome.binding.checkpoint.attempts, 0);
        }
        drop(session);
        assert_eq!(
            fixture.status("publishing").await.checkpoint.phase,
            if fails {
                DeploymentPhase::PublishFailed
            } else {
                DeploymentPhase::PublicationComplete
            }
        );
        assert_eq!(target.join("private-key.pem").exists(), !fails);
    }
}

#[tokio::test]
async fn manual_add_and_run_propagate_cancellation_to_reload_and_preserve_the_checkpoint() {
    use clap::Parser as _;
    for action in ["add", "run"] {
        let fixture = Fixture::new().await;
        let heartbeat = fixture.temp.path().join("manual-heartbeat");
        let command = child_command(&format!("tree-wait-inherited:{}", heartbeat.display()));
        let target = if action == "run" {
            fixture.add("manual", command.clone(), 3).await
        } else {
            let target = fixture.temp.path().join("manual");
            std::fs::create_dir(&target).unwrap();
            target
        };
        let mut words = vec![
            "aster-acme".to_owned(),
            "cert".into(),
            "deploy".into(),
            action.into(),
            "web".into(),
            "--json".into(),
            "--data-dir".into(),
            fixture.temp.path().to_str().unwrap().into(),
        ];
        if action == "add" {
            words.extend([
                "-n".into(),
                "manual".into(),
                "--target".into(),
                target.to_str().unwrap().into(),
                "--reload-cmd".into(),
                shlex::try_join(command.iter().map(String::as_str)).unwrap(),
                "--reload-timeout".into(),
                "30".into(),
            ]);
        }
        if action == "run" {
            fixture.add("zzz-skipped", Vec::new(), 0).await;
        }
        let parsed = crate::app::Args::try_parse_from(words).unwrap();
        let crate::app::Command::Cert {
            command: crate::commands::cert::args::CertCommand::Deploy(args),
        } = parsed.command
        else {
            panic!("expected deployment");
        };
        let execution = aster_acme::solver::ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::Unbounded,
        };
        let cli = crate::common::context::CommandContext::new(true);
        let running = execute(args, &cli, execution.cancellation.clone());
        tokio::pin!(running);
        tokio::select! {
            result = &mut running => panic!("command exited before cancellation: {}", result.is_ok()),
            () = async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !heartbeat.exists() { tokio::time::sleep(Duration::from_millis(10)).await; }
                }).await.unwrap();
            } => {},
        }
        execution.cancellation.cancel();
        let result = tokio::time::timeout(Duration::from_secs(3), running)
            .await
            .unwrap()
            .unwrap();
        assert_cancelled_report(&result);
        if action == "run" {
            let CertificateReport::Deployment(report) = &result else {
                panic!("missing report");
            };
            assert_eq!(report.entries.len(), 2);
            assert_eq!(
                report.entries[1].checkpoint.phase,
                DeploymentPhase::Configured
            );
            assert!(
                !fixture
                    .temp
                    .path()
                    .join("zzz-skipped/private-key.pem")
                    .exists()
            );
        }
        assert!(target.join("private-key.pem").exists());
        let saved = fixture.status("manual").await;
        assert_eq!(saved.checkpoint.phase, DeploymentPhase::ReloadUncertain);
        assert_eq!(saved.checkpoint.attempts, 1);
        assert_descendant_exited(&heartbeat).await;
    }
}

fn assert_cancelled_report(result: &CertificateReport) {
    assert_eq!(
        result.exit_status(),
        crate::common::session::ExitStatus::Failed
    );
    let text =
        crate::commands::cert::render::render(result, crate::common::session::Format::plain(true))
            .unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["deployments"][0]["phase"], "reload_uncertain");
    assert!(
        json["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["deployment"] == "manual")
    );
    assert!(
        json["events"].as_array().unwrap().iter().any(|event| {
            event["message"].as_str().is_some_and(
                crate::commands::cert::deployment::tests::cancellation_or_darwin_cleanup,
            )
        }),
        "the event message should identify cancellation (or the macOS cleanup diagnostic)"
    );
    let CertificateReport::Deployment(report) = result else {
        panic!("missing deployment report");
    };
    assert_eq!(
        report.entries[0].checkpoint.phase,
        DeploymentPhase::ReloadUncertain
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "each barrier and earlier outcome is exercised in one deterministic sequence"
)]
async fn cancellation_after_reload_intent_does_not_invent_a_process_or_erase_prior_state() {
    for phase in [
        DeploymentPhase::PublicationComplete,
        DeploymentPhase::ReloadUncertain,
        DeploymentPhase::ReloadFailed,
    ] {
        let fixture = Fixture::new().await;
        let heartbeat = fixture.temp.path().join("must-not-start");
        fixture
            .add(
                "intent",
                child_command(&format!("heartbeat:{}", heartbeat.display())),
                3,
            )
            .await;
        let mut session = fixture
            .store
            .open_deployment(&fixture.name, "intent", None)
            .await
            .unwrap();
        let generation = session.artifacts().generation.clone();
        session
            .apply(DeploymentEvent::PublishStarted {
                generation: generation.clone(),
            })
            .await
            .unwrap();
        session.publish().await.unwrap();
        session
            .apply(DeploymentEvent::Published {
                reload: ReloadPlan::Configured,
            })
            .await
            .unwrap();
        if phase != DeploymentPhase::PublicationComplete {
            session
                .apply(DeploymentEvent::ReloadStarted {
                    attempt: NonZeroU8::new(1).unwrap(),
                })
                .await
                .unwrap();
            if phase == DeploymentPhase::ReloadUncertain {
                session
                    .apply(DeploymentEvent::ReloadUnobservable {
                        error: "previous outcome".into(),
                    })
                    .await
                    .unwrap();
            } else {
                session
                    .apply(DeploymentEvent::ReloadFailed {
                        error: "previous outcome".into(),
                    })
                    .await
                    .unwrap();
            }
        }
        let previous = session.definition().clone();
        let execution = aster_acme::solver::ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::Unbounded,
        };
        execution.cancellation.cancel();
        if phase == DeploymentPhase::ReloadUncertain {
            // The barrier refuses a new reload intent outright instead of
            // overwriting the uncertain outcome with an unobservable attempt.
            assert!(matches!(
                session
                    .apply(DeploymentEvent::ReloadStarted {
                        attempt: NonZeroU8::new(1).unwrap()
                    })
                    .await,
                Err(aster_acme::issuance::IssueError::Deployment(
                    aster_acme::deployment::DeploymentRefusal::Unexpected
                ))
            ));
            assert_eq!(session.definition(), &previous);
            continue;
        }
        // Deterministically cancel at the exact point reached when a signal
        // arrives during the awaited intent write, before reload::run is polled.
        let attempt = if phase == DeploymentPhase::ReloadFailed {
            previous.checkpoint.attempts + 1
        } else {
            1
        };
        session
            .apply(DeploymentEvent::ReloadStarted {
                attempt: NonZeroU8::new(attempt).unwrap(),
            })
            .await
            .unwrap();
        let mut events = Vec::new();
        let result = reload::run(
            &previous.reload_command,
            Duration::from_secs(30),
            "intent",
            attempt,
            &mut events,
            None,
            &execution,
        )
        .await;
        assert!(!result.started);
        assert!(!result.timed_out);
        assert!(
            settle_reload_attempt(&mut session, attempt, result, &mut events, None, &execution)
                .await
                .is_err()
        );
        let after = session.definition();
        if phase == DeploymentPhase::ReloadFailed {
            // A cancelled later attempt returns to the failed checkpoint and
            // records the backoff of the attempt that already failed.
            assert_eq!(after.checkpoint.phase, DeploymentPhase::ReloadFailed);
            assert_eq!(after.checkpoint.attempts, previous.checkpoint.attempts);
            assert_eq!(
                after.checkpoint.backoff.failures,
                previous.checkpoint.backoff.failures + 1
            );
            assert!(after.checkpoint.backoff.retry_at.is_some());
            assert!(events.iter().any(|event| {
                event
                    .message
                    .contains("Automatic deployment retry scheduled")
            }));
        } else {
            assert_eq!(after, &previous);
        }
        let saved = after.clone();
        assert!(!heartbeat.with_extension("alive").exists());
        assert!(
            !events
                .iter()
                .any(|event| event.message.contains("tree was terminated"))
        );
        drop(session);
        assert_eq!(fixture.status("intent").await, saved);
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "each barrier and publication stage is exercised in one deterministic sequence"
)]
async fn explicit_retry_retains_uncertainty_through_publication_and_cancellation() {
    for original in [DeploymentPhase::ReloadUncertain, DeploymentPhase::Reloading] {
        for stage in [
            "before-publication",
            "publication-failed",
            "after-publication",
        ] {
            let fixture = Fixture::new().await;
            fixture.add("retry", child_command("success"), 3).await;
            let mut session = fixture
                .store
                .open_deployment(&fixture.name, "retry", None)
                .await
                .unwrap();
            let generation = session.artifacts().generation.clone();
            session
                .apply(DeploymentEvent::PublishStarted {
                    generation: generation.clone(),
                })
                .await
                .unwrap();
            session
                .apply(DeploymentEvent::Published {
                    reload: ReloadPlan::Configured,
                })
                .await
                .unwrap();
            session
                .apply(DeploymentEvent::ReloadStarted {
                    attempt: NonZeroU8::new(1).unwrap(),
                })
                .await
                .unwrap();
            if original == DeploymentPhase::ReloadUncertain {
                session
                    .apply(DeploymentEvent::ReloadUnobservable {
                        error: "old reload unconfirmed".into(),
                    })
                    .await
                    .unwrap();
            }
            // Both barriers must be durable: reopen through the lease sees the
            // persisted Reloading or ReloadUncertain phase, not a transient value.
            assert_eq!(session.definition().checkpoint.phase, original);
            drop(session);
            assert_eq!(fixture.status("retry").await.checkpoint.phase, original);
            let mut session = fixture
                .store
                .open_deployment(&fixture.name, "retry", None)
                .await
                .unwrap();
            let previous = session.definition().clone();
            let execution = aster_acme::solver::ExecutionContext {
                cancellation: tokio_util::sync::CancellationToken::new(),
                deadline: aster_acme::solver::Deadline::Unbounded,
            };
            if stage == "before-publication" {
                execution.cancellation.cancel();
            }
            let generation = session.artifacts().generation.clone();
            let prepared = prepare_publication(&mut session, &generation, &execution).await;
            assert_eq!(session.definition(), &previous);
            if stage == "before-publication" {
                assert!(prepared.is_err());
            } else {
                prepared.unwrap();
                execution.cancellation.cancel();
                if stage == "publication-failed" {
                    publish_and_finish(
                        &mut session,
                        &fixture.name,
                        &mut Vec::new(),
                        None,
                        &execution,
                        async |_| {
                            Err(aster_acme::issuance::IssueError::InvalidInput(
                                "injected failure",
                            ))
                        },
                    )
                    .await
                    .unwrap();
                } else {
                    session.publish().await.unwrap();
                    assert!(
                        finish_publication(
                            &mut session,
                            &fixture.name,
                            &mut Vec::new(),
                            None,
                            &execution
                        )
                        .await
                        .is_err()
                    );
                }
            }
            assert_eq!(session.definition(), &previous);
            drop(session);
            let automatic = fixture.automatic(&fixture.store).await;
            assert_eq!(automatic[0], previous);
            let explicit = run_one(
                &fixture.store,
                &fixture.name,
                "retry",
                aster_acme::deployment::DeploymentIntent::Explicit,
                None,
                &unbounded(),
                Some(&crate::common::session::OutputSession::new(true)),
            )
            .await
            .unwrap();
            assert_eq!(explicit.binding.checkpoint.phase, DeploymentPhase::Deployed);
        }
    }
}
