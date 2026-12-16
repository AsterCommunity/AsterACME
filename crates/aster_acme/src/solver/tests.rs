//! Cancellation and deadline races shared by every bounded library call.
use crate::solver::{ExecutionContext, SolverError};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

fn context(deadline: Duration) -> ExecutionContext {
    ExecutionContext {
        cancellation: CancellationToken::new(),
        deadline: Instant::now() + deadline,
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
        deadline: Instant::now(),
    };
    let result = execution.run(async {}).await;
    assert!(matches!(result, Err(SolverError::DeadlineExceeded)));
}
