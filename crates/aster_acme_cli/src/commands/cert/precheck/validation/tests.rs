use crate::commands::cert::precheck::validation::*;
use crate::commands::cert::validation::tests::publications;
use std::time::{Duration, Instant};

struct Ready;
#[async_trait]
impl ChallengeSolver for Ready {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Http01
    }
    async fn ready(
        &self,
        _: &[aster_acme::solver::ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        Ok(PublicationReport::new(ReadyOutcome::Ready))
    }
}

// HTTP-01 material always names port 80 of the identifier, so this check
// cannot reach a loopback fixture; `Runner` budgets and HTTP matching are
// covered in the library with injected checks and direct URLs.
#[tokio::test]
async fn unconfirmed_http_files_warn_within_the_five_second_budget_without_failing() {
    let (output, _, diagnostics) = crate::common::session::tests::session(false);
    let checked = Checked {
        inner: Box::new(Ready),
        pool: HttpPool::default(),
        progress: Arc::new(Progress::new(output)),
    };
    let context = ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(15)),
    };
    let requirements = [crate::commands::cert::validation::tests::http01(
        "precheck.invalid",
        crate::commands::cert::validation::tests::HTTP_TOKEN,
    )];
    let started = Instant::now();
    checked
        .wait_ready(&publications(&requirements), &context)
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(8));
    assert_eq!(Runner::default().timeout(), Duration::from_secs(5));
    assert!(diagnostics.text().contains("up to 5 seconds"));
    assert!(diagnostics.text().contains("could not be confirmed"));
    assert!(!diagnostics.text().contains("HTTP files match locally"));
}

#[tokio::test]
async fn operation_deadline_and_cancellation_still_override_precheck_budget() {
    let checked = Checked {
        inner: Box::new(Ready),
        pool: HttpPool::default(),
        progress: Arc::new(Progress::new(crate::common::session::OutputSession::new(
            true,
        ))),
    };
    for cancelled in [false, true] {
        let context = ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(
                Instant::now()
                    + if cancelled {
                        Duration::from_secs(10)
                    } else {
                        Duration::ZERO
                    },
            ),
        };
        if cancelled {
            context.cancellation.cancel();
        }
        assert!(matches!(
            (
                cancelled,
                checked.wait_ready(&publications(&[]), &context).await
            ),
            (true, Err(IssueError::Cancelled)) | (false, Err(IssueError::TimedOut))
        ));
    }
}
