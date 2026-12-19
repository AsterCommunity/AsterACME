//! Daemon and explicit retries; automatic admission is rechecked after acquiring a
//! process-shared certificate lease.

use crate::commands::cert::deployment::publication::run_target;
use crate::commands::cert::deployment::tests::*;
use crate::commands::cert::deployment::tests::{apply, publish_failed, publishing};
use aster_acme::deployment::{DeploymentIntent, DeploymentPhase};
use aster_acme_cli_storage::issuance::{CliIssueStore, DeploymentBinding, DeploymentPatch};
use std::num::NonZeroU8;
use std::{fs, path::Path, time::Duration};

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one test covers stale snapshots, all barrier phases and the generation guard"
)]
async fn stale_daemon_snapshot_cannot_bypass_changed_retry_uncertainty_or_generation() {
    let fixture = Fixture::new().await;
    let target = fixture.add("retry", Vec::new(), 0).await;
    let generation = fixture.generation().await;
    fixture
        .store
        .update_deployment(
            &fixture.name,
            "retry",
            DeploymentPatch {
                reload_command: Some(vec!["unused-reload".into()]),
                ..DeploymentPatch::default()
            },
        )
        .await
        .unwrap();
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "retry", None)
        .await
        .unwrap();
    apply(&mut session, publishing(&generation)).await.unwrap();
    // Both failures are old enough that their retry deadline has passed, so
    // only the changed snapshot can keep the daemon from replaying them.
    let due = time::OffsetDateTime::now_utc() - time::Duration::minutes(30);
    apply(&mut session, publish_failed("original", due))
        .await
        .unwrap();
    let snapshot = session.definition().clone();
    apply(&mut session, publishing(&generation)).await.unwrap();
    apply(&mut session, publish_failed("new failure", due))
        .await
        .unwrap();
    let future = session.definition().clone();
    drop(session);
    assert_skipped(&fixture, &generation, &snapshot).await;
    assert_eq!(fixture.status("retry").await, future);
    assert!(!target.join("cert.pem").exists());

    for phase in [
        DeploymentPhase::ReloadUncertain,
        DeploymentPhase::Reloading,
        DeploymentPhase::Deployed,
    ] {
        let mut session = fixture
            .store
            .open_deployment(&fixture.name, "retry", None)
            .await
            .unwrap();
        apply(&mut session, publishing(&generation)).await.unwrap();
        apply(
            &mut session,
            aster_acme::deployment::DeploymentEvent::Published {
                reload: aster_acme::deployment::ReloadPlan::Configured,
            },
        )
        .await
        .unwrap();
        apply(
            &mut session,
            aster_acme::deployment::DeploymentEvent::ReloadStarted {
                attempt: NonZeroU8::new(1).unwrap(),
            },
        )
        .await
        .unwrap();
        match phase {
            DeploymentPhase::ReloadUncertain => apply(
                &mut session,
                aster_acme::deployment::DeploymentEvent::ReloadUnobservable {
                    error: "injected reload uncertainty".into(),
                },
            )
            .await
            .unwrap(),
            DeploymentPhase::Deployed => apply(
                &mut session,
                aster_acme::deployment::DeploymentEvent::ReloadSucceeded,
            )
            .await
            .unwrap(),
            _ => {}
        }
        assert_eq!(session.definition().checkpoint.phase, phase);
        drop(session);
        assert_skipped(&fixture, &generation, &snapshot).await;
    }
    fixture
        .store
        .update_deployment(
            &fixture.name,
            "retry",
            DeploymentPatch {
                timeout_seconds: Some(2),
                ..DeploymentPatch::default()
            },
        )
        .await
        .unwrap();
    assert_skipped(&fixture, &generation, &snapshot).await;
    fixture.complete(true).await;
    let automatic = run_target(
        &fixture.store,
        &fixture.name,
        &snapshot,
        DeploymentIntent::AfterIssuance {
            generation: &generation,
        },
        None,
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await;
    assert!(
        !automatic.attempted,
        "an old issuance result cannot deploy a newer generation"
    );
    assert_skipped(&fixture, &generation, &snapshot).await;
    assert!(!target.join("cert.pem").exists());
}

async fn assert_skipped(fixture: &Fixture, generation: &str, snapshot: &DeploymentBinding) {
    let execution = run_target(
        &fixture.store,
        &fixture.name,
        snapshot,
        DeploymentIntent::Retry { generation },
        None,
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await;
    assert!(!execution.attempted);
    assert!(
        execution.events.is_empty(),
        "a stale automatic snapshot is skipped, not failed"
    );
}

#[test]
#[ignore = "subprocess reload counter helper"]
fn reload_counter_child() {
    use std::io::Write;
    let counter = std::env::args().next_back().unwrap();
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&counter)
        .unwrap();
    writeln!(file, "reload").unwrap();
    file.flush().unwrap();
    let gate = Path::new(&counter).parent().unwrap().join("hold-reload");
    while gate.exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::process::exit(7);
}

#[tokio::test]
#[ignore = "subprocess daemon deployment retry helper"]
async fn deployment_retry_child() {
    let Ok(root) = std::env::var("ASTER_DEPLOY_RETRY_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let snapshot: DeploymentBinding =
        serde_json::from_slice(&fs::read(root.join("snapshot.json")).unwrap()).unwrap();
    let generation = snapshot.checkpoint.generation.clone().unwrap();
    let store = CliIssueStore::new(root.clone());
    let name = aster_acme::issuance::CertificateName::new("web").unwrap();
    let role = std::env::var("ASTER_DEPLOY_RETRY_ROLE").unwrap();
    fs::write(root.join(format!("ready-{role}")), b"ready").unwrap();
    wait_for(&root.join("start-retry")).await;
    let intent = if role == "manual" {
        DeploymentIntent::Explicit
    } else {
        DeploymentIntent::Retry {
            generation: &generation,
        }
    };
    let execution = run_target(
        &store,
        &name,
        &snapshot,
        intent,
        None,
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await;
    fs::write(
        root.join(format!("result-{role}")),
        execution.attempted.to_string(),
    )
    .unwrap();
}

async fn wait_for(path: &Path) {
    tokio::time::timeout(Duration::from_secs(15), async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

fn spawn_retry_worker(root: &Path, role: &str) -> std::process::Child {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "commands::cert::deployment::tests::retry::deployment_retry_child",
            "--ignored",
            "--nocapture",
        ])
        .env("ASTER_DEPLOY_RETRY_ROOT", root)
        .env("ASTER_DEPLOY_RETRY_ROLE", role)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap()
}

async fn finish_worker(child: std::process::Child) {
    let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn prepare_retry(fixture: &Fixture) {
    let root = fixture.temp.path();
    let command = vec![
        std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        "--exact".into(),
        "commands::cert::deployment::tests::retry::reload_counter_child".into(),
        "--ignored".into(),
        "--nocapture".into(),
        root.join("reload-count").to_string_lossy().into_owned(),
    ];
    fixture.add("retry", command, 0).await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "retry", None)
        .await
        .unwrap();
    reload_failed(
        &mut session,
        &fixture.generation().await,
        1,
        "previous failure",
    )
    .await;
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::GaveUp {
            at: time::OffsetDateTime::now_utc() - time::Duration::minutes(30),
            error: "failed".into(),
        },
    )
    .await
    .unwrap();
    fs::write(
        root.join("snapshot.json"),
        serde_json::to_vec(session.definition()).unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn daemon_waiting_on_manual_deploy_observes_failure_or_uncertainty_without_replaying() {
    for timeout in [false, true] {
        let fixture = Fixture::new().await;
        prepare_retry(&fixture).await;
        let root = fixture.temp.path();
        fs::write(root.join("hold-reload"), b"hold").unwrap();
        fs::write(root.join("start-retry"), b"start").unwrap();
        let manual = spawn_retry_worker(root, "manual");
        wait_for(&root.join("reload-count")).await;
        let daemon = spawn_retry_worker(root, "daemon");
        wait_for(&root.join("ready-daemon")).await;
        if !timeout {
            fs::remove_file(root.join("hold-reload")).unwrap();
        }
        finish_worker(manual).await;
        finish_worker(daemon).await;
        assert_eq!(
            fs::read_to_string(root.join("reload-count")).unwrap(),
            "reload\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("result-manual")).unwrap(),
            "true"
        );
        assert_eq!(
            fs::read_to_string(root.join("result-daemon")).unwrap(),
            "false"
        );
        assert_eq!(
            fixture.status("retry").await.checkpoint.phase,
            if timeout {
                DeploymentPhase::ReloadUncertain
            } else {
                DeploymentPhase::ReloadFailed
            }
        );
    }
}

#[tokio::test]
async fn two_daemons_only_reload_once_and_the_waiter_observes_the_new_backoff() {
    let fixture = Fixture::new().await;
    prepare_retry(&fixture).await;
    let root = fixture.temp.path();
    let mut children = Vec::new();
    for role in ["first", "second"] {
        children.push(spawn_retry_worker(root, role));
    }
    wait_for(&root.join("ready-first")).await;
    wait_for(&root.join("ready-second")).await;
    fs::write(root.join("start-retry"), b"go").unwrap();
    for child in children {
        finish_worker(child).await;
    }
    let attempted = ["first", "second"]
        .iter()
        .filter(|role| fs::read_to_string(root.join(format!("result-{role}"))).unwrap() == "true")
        .count();
    assert_eq!(attempted, 1);
    assert_eq!(
        fs::read_to_string(root.join("reload-count")).unwrap(),
        "reload\n"
    );
    let saved = fixture.status("retry").await;
    assert_eq!(saved.checkpoint.backoff.failures, 2);
    assert!(
        saved
            .checkpoint
            .backoff
            .retry_at
            .is_some_and(|at| at > time::OffsetDateTime::now_utc())
    );
}

#[tokio::test]
async fn daemon_retries_only_due_known_deployment_failures_and_reschedules_them() {
    let (fixture, now, generation, binding, first) = scheduled_failure().await;

    let cancellation = tokio_util::sync::CancellationToken::new();
    let idle = retry_due(
        &fixture.store,
        Duration::from_secs(5),
        &cancellation,
        &crate::common::context::CommandContext::new(true),
        managed_candidates(&fixture.store).await,
        Vec::new(),
    )
    .await;
    assert!(idle.is_empty(), "future retry must not execute early");

    let mut session = fixture
        .store
        .open_deployment(&fixture.name, &binding.id, None)
        .await
        .unwrap();
    reload_failed(&mut session, &generation, 1, "injected reload failure").await;
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::GaveUp {
            at: now - time::Duration::minutes(30),
            error: "failed".into(),
        },
    )
    .await
    .unwrap();
    drop(session);

    let attempted = retry_due(
        &fixture.store,
        Duration::from_secs(5),
        &cancellation,
        &crate::common::context::CommandContext::new(true),
        managed_candidates(&fixture.store).await,
        Vec::new(),
    )
    .await;
    assert_eq!(attempted.len(), 1);
    assert!(attempted[0].has_failures());
    let saved = fixture.status("scheduled-failure").await;
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::ReloadFailed);
    assert_eq!(saved.checkpoint.backoff.failures, 3);
    assert!(
        saved
            .checkpoint
            .backoff
            .retry_at
            .is_some_and(|retry_at| retry_at > now)
    );
    assert!(
        first
            .checkpoint
            .backoff
            .retry_at
            .is_some_and(|retry_at| retry_at > now)
    );
}

async fn scheduled_failure() -> (
    Fixture,
    time::OffsetDateTime,
    String,
    DeploymentBinding,
    DeploymentBinding,
) {
    let fixture = Fixture::new().await;
    fixture
        .add("scheduled-failure", child_command("failure"), 0)
        .await;
    let binding = fixture.status("scheduled-failure").await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, &binding.id, None)
        .await
        .unwrap();
    let now = time::OffsetDateTime::now_utc();
    let generation = fixture.generation().await;
    apply(&mut session, publishing(&generation)).await.unwrap();
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::Published {
            reload: aster_acme::deployment::ReloadPlan::Configured,
        },
    )
    .await
    .unwrap();
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(1).unwrap(),
        },
    )
    .await
    .unwrap();
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::ReloadFailed {
            error: "injected reload failure".into(),
        },
    )
    .await
    .unwrap();
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::GaveUp {
            at: now,
            error: "failed".into(),
        },
    )
    .await
    .unwrap();
    let first = session.definition().clone();
    drop(session);
    (fixture, now, generation, binding, first)
}

#[tokio::test]
async fn daemon_never_replays_uncertain_reload_and_recovers_interrupted_publication() {
    let fixture = Fixture::new().await;
    fixture.add("uncertain", child_command("success"), 0).await;
    let binding = fixture.status("uncertain").await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, &binding.id, None)
        .await
        .unwrap();
    apply(&mut session, publishing(&fixture.generation().await))
        .await
        .unwrap();
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::Published {
            reload: aster_acme::deployment::ReloadPlan::Configured,
        },
    )
    .await
    .unwrap();
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(1).unwrap(),
        },
    )
    .await
    .unwrap();
    apply(
        &mut session,
        aster_acme::deployment::DeploymentEvent::ReloadUnobservable {
            error: "reload result unknown".into(),
        },
    )
    .await
    .unwrap();
    drop(session);

    fixture
        .add("publication-crash", child_command("success"), 0)
        .await;
    let binding = fixture.status("publication-crash").await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, &binding.id, None)
        .await
        .unwrap();
    apply(&mut session, publishing(&fixture.generation().await))
        .await
        .unwrap();
    drop(session);

    let recovered = retry_due(
        &fixture.store,
        Duration::from_secs(5),
        &tokio_util::sync::CancellationToken::new(),
        &crate::common::context::CommandContext::new(true),
        managed_candidates(&fixture.store).await,
        Vec::new(),
    )
    .await;
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        fixture.status("publication-crash").await.checkpoint.phase,
        DeploymentPhase::Deployed
    );
    assert_eq!(
        fixture.status("uncertain").await.checkpoint.phase,
        DeploymentPhase::ReloadUncertain
    );
}

#[tokio::test]
async fn explicit_retry_recovers_failed_publication_and_binding_validation_is_durable() {
    let fixture = Fixture::new().await;
    let generation = fixture.generation().await;
    let target = fixture.add("nginx", child_command("success"), 0).await;
    let definition = fixture.status("nginx").await;
    assert!(
        fixture
            .store
            .add_deployment(&fixture.name, as_definition(definition))
            .await
            .is_err()
    );
    std::fs::create_dir(target.join("fullchain.pem")).unwrap();
    assert_eq!(
        run_one(
            &fixture.store,
            &fixture.name,
            "nginx",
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
        DeploymentPhase::PublishFailed
    );
    std::fs::remove_dir(target.join("fullchain.pem")).unwrap();
    let recovered = run_one(
        &fixture.store,
        &fixture.name,
        "nginx",
        aster_acme::deployment::DeploymentIntent::Explicit,
        Some(&fixture.progress),
        &unbounded(),
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await
    .unwrap();
    assert_eq!(
        recovered.binding.checkpoint.phase,
        DeploymentPhase::Deployed
    );
    assert_eq!(recovered.binding.checkpoint.attempts, 1);
    assert_eq!(recovered.binding.checkpoint.last_error, None);
    fixture
        .store
        .remove_deployment(&fixture.name, "nginx")
        .await
        .unwrap();
    assert!(target.join("private-key.pem").exists());
    assert!(
        fixture
            .store
            .remove_deployment(&fixture.name, "nginx")
            .await
            .is_err()
    );
}
