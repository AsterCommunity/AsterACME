//! Cancellation and deadline races shared by every bounded library call.
use crate::solver::{Deadline, ExecutionContext, SolverError};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

fn context(deadline: Duration) -> ExecutionContext {
    ExecutionContext {
        cancellation: CancellationToken::new(),
        deadline: Deadline::At(Instant::now() + deadline),
    }
}

#[tokio::test]
async fn completed_future_returns_its_output() {
    let execution = context(Duration::from_secs(60));
    assert_eq!(execution.run(async { 7 }).await.unwrap(), 7);
}

#[tokio::test]
async fn cancellation_before_start_skips_the_future() {
    let execution = context(Duration::from_secs(60));
    execution.cancellation.cancel();
    let polled = std::sync::atomic::AtomicBool::new(false);
    let result = execution
        .run(async { polled.store(true, std::sync::atomic::Ordering::SeqCst) })
        .await;
    assert!(matches!(result, Err(SolverError::Cancelled)));
    assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn cancellation_interrupts_a_pending_future() {
    let execution = context(Duration::from_secs(60));
    let token = execution.cancellation.clone();
    let result = execution
        .run(async move {
            token.cancel();
            std::future::pending::<()>().await;
        })
        .await;
    assert!(matches!(result, Err(SolverError::Cancelled)));
}

#[tokio::test]
async fn deadline_interrupts_a_pending_future() {
    let execution = context(Duration::from_millis(20));
    let result = execution.run(std::future::pending::<()>()).await;
    assert!(matches!(result, Err(SolverError::DeadlineExceeded)));
}

#[tokio::test]
async fn expired_deadline_skips_the_future() {
    let execution = ExecutionContext {
        cancellation: CancellationToken::new(),
        deadline: Deadline::At(Instant::now()),
    };
    let result = execution.run(async {}).await;
    assert!(matches!(result, Err(SolverError::DeadlineExceeded)));
}

#[test]
fn deadline_expires_at_its_instant_and_unbounded_never_does() {
    let now = Instant::now();
    let later = now + Duration::from_secs(60);
    assert!(!Deadline::At(later).expired(now));
    assert!(Deadline::At(now).expired(now));
    assert!(Deadline::At(now).expired(later));
    assert!(!Deadline::Unbounded.expired(later));
    assert_eq!(Deadline::At(now).at_most(later), now);
    assert_eq!(Deadline::At(later).at_most(now), now);
    assert_eq!(Deadline::Unbounded.at_most(later), later);
}

// Manual deployment runs unbounded: only cancellation may end the wait.
#[tokio::test]
async fn unbounded_execution_is_stopped_only_by_cancellation() {
    assert!(
        tokio::time::timeout(Duration::from_millis(50), Deadline::Unbounded.reached())
            .await
            .is_err()
    );
    let execution = ExecutionContext {
        cancellation: CancellationToken::new(),
        deadline: Deadline::Unbounded,
    };
    let token = execution.cancellation.clone();
    let result = execution
        .run(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            token.cancel();
            std::future::pending::<()>().await;
        })
        .await;
    assert!(matches!(result, Err(SolverError::Cancelled)));
}
