//! Retry settlement after a failed reload.
use crate::commands::cert::deployment::reload_state::record_reload_failure;
use crate::commands::cert::deployment::tests::{Fixture, child_command};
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
