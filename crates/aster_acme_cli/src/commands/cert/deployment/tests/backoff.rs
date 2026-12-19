//! Retry settlement after a failed reload.
use crate::commands::cert::deployment::reload;
use crate::commands::cert::deployment::reload_state::{
    record_reload_failure, settle_reload_attempt,
};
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
async fn cancellation_before_a_later_reload_attempt_still_records_the_backoff() {
    let fixture = Fixture::new().await;
    fixture
        .add("cancelled-retry", child_command("failure"), 3)
        .await;
    let generation = fixture.generation().await;
    let mut session = fixture
        .store
        .open_deployment(&fixture.name, "cancelled-retry", None)
        .await
        .unwrap();
    crate::commands::cert::deployment::tests::reload_failed(
        &mut session,
        &generation,
        1,
        "previous failure",
    )
    .await;
    let before = session.definition().checkpoint.clone();
    session
        .apply(aster_acme::deployment::DeploymentEvent::ReloadStarted {
            attempt: std::num::NonZeroU8::new(2).unwrap(),
        })
        .await
        .unwrap();
    let execution = aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::Unbounded,
    };
    execution.cancellation.cancel();
    let mut events = Vec::new();
    let result = reload::ReloadResult {
        status: Err(std::io::Error::other("cancelled before start")),
        timed_out: false,
        started: false,
    };
    assert!(
        settle_reload_attempt(&mut session, 2, result, &mut events, None, &execution)
            .await
            .is_err()
    );
    let after = session.definition().checkpoint.clone();
    assert_eq!(after.phase, DeploymentPhase::ReloadFailed);
    assert_eq!(after.backoff.failures, before.backoff.failures + 1);
    assert!(after.backoff.retry_at.is_some());
    assert!(events.iter().any(|event| {
        event
            .message
            .contains("Automatic deployment retry scheduled")
    }));
}
