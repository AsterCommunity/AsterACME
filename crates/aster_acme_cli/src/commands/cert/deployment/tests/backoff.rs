//! Retry settlement after a failed reload.
use crate::commands::cert::deployment::reload_state::record_reload_failure;
use crate::commands::cert::deployment::tests::{Fixture, child_command, run_one};
use aster_acme::deployment::DeploymentIntent;
use aster_acme::deployment::DeploymentPhase;

#[tokio::test]
async fn reload_failure_during_backoff_is_checkpointed_before_deadline_return() {
    let fixture = Fixture::new().await;
    fixture.add("backoff", child_command("failure"), 3).await;
    let generation = fixture.generation().await;
    let mut failed = fixture
        .store
        .open_deployment(&fixture.name, "backoff", None)
        .await
        .unwrap();
    crate::commands::cert::deployment::tests::reload_failed(
        &mut failed,
        &generation,
        1,
        "previous failure",
    )
    .await;
    let retry_snapshot = failed.definition().clone();
    drop(failed);
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "backoff", None)
        .await
        .unwrap();
    crate::commands::cert::deployment::tests::reload_failed(
        &mut session,
        &generation,
        1,
        "previous failure",
    )
    .await;
    let mut events = Vec::new();
    record_reload_failure(&mut session, &mut events, None)
        .await
        .unwrap();
    drop(session);
    let saved = fixture.status("backoff").await;
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::ReloadFailed);
    assert_eq!(
        saved.checkpoint.attempts,
        retry_snapshot.checkpoint.attempts
    );
    assert_eq!(
        saved.checkpoint.backoff.failures,
        retry_snapshot.checkpoint.backoff.failures + 1
    );
    assert!(
        saved
            .checkpoint
            .backoff
            .retry_at
            .is_some_and(|retry_at| retry_at > time::OffsetDateTime::now_utc())
    );
}

#[tokio::test]
async fn automatic_reload_failure_uses_the_real_retry_entry_before_deadline_stop() {
    let fixture = Fixture::new().await;
    fixture.add("entry", child_command("failure"), 0).await;
    let generation = fixture.generation().await;
    let execution = aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        ),
    };
    let result = run_one(
        &fixture.store,
        &fixture.name,
        "entry",
        DeploymentIntent::AfterIssuance {
            generation: &generation,
        },
        Some(&fixture.progress),
        &execution,
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await
    .unwrap();
    assert_eq!(
        result.binding.checkpoint.phase,
        aster_acme::deployment::DeploymentPhase::ReloadFailed
    );
    assert_eq!(result.binding.checkpoint.attempts, 1);
    assert_eq!(result.binding.checkpoint.backoff.failures, 1);
    assert!(result.binding.checkpoint.backoff.retry_at.is_some());
}

#[tokio::test]
async fn deadline_after_a_failed_reload_records_the_retry_before_returning() {
    let fixture = Fixture::new().await;
    fixture.add("deadline", child_command("failure"), 3).await;
    let generation = fixture.generation().await;
    let execution = aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(
            std::time::Instant::now() + std::time::Duration::from_millis(300),
        ),
    };
    let result = run_one(
        &fixture.store,
        &fixture.name,
        "deadline",
        DeploymentIntent::AfterIssuance {
            generation: &generation,
        },
        Some(&fixture.progress),
        &execution,
        Some(&crate::common::session::OutputSession::new(true)),
    )
    .await
    .unwrap();
    assert_eq!(
        result.binding.checkpoint.phase,
        aster_acme::deployment::DeploymentPhase::ReloadFailed
    );
    assert!(result.binding.checkpoint.attempts >= 1);
    assert!(result.binding.checkpoint.backoff.failures >= 1);
    assert!(result.binding.checkpoint.backoff.retry_at.is_some());
}
