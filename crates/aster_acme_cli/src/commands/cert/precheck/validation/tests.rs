use crate::commands::cert::precheck::validation::*;
use crate::commands::cert::validation::tests::publications;
use aster_acme::issuance::ValidationRequirement;
use std::time::{Duration, Instant};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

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
    ) -> Result<aster_acme::solver::ReadyResult, IssueError> {
        Ok(aster_acme::solver::ReadyResult {
            ready: true,
            ..Default::default()
        })
    }
}

#[tokio::test]
async fn five_second_precheck_accepts_response_after_old_two_second_limit() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/challenge"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(2200))
                .set_body_string("token.thumb"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let (output, _, diagnostics) = crate::common::session::tests::session(false);
    let checked = Checked {
        inner: Box::new(Ready),
        pool: HttpPool::default(),
        progress: Arc::new(Progress::new(output)),
    };
    let context = ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: Instant::now() + Duration::from_secs(10),
    };
    let requirements = [ValidationRequirement::Http01 {
        url: format!("{}/challenge", server.uri()),
        path: "/challenge".into(),
        content: "token.thumb".into(),
    }];
    checked
        .wait_ready(&publications(&requirements), &context)
        .await
        .unwrap();
    assert_eq!(Runner::default().timeout(), Duration::from_secs(5));
    assert!(diagnostics.text().contains("up to 5 seconds"));
    assert!(diagnostics.text().contains("HTTP files match locally"));
    assert!(!diagnostics.text().contains("could not be confirmed"));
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
            deadline: Instant::now()
                + if cancelled {
                    Duration::from_secs(10)
                } else {
                    Duration::ZERO
                },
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

#[tokio::test]
async fn fixed_five_second_limit_warns_but_shorter_operation_deadline_interrupts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(10))
                .set_body_string("token.thumb"),
        )
        .mount(&server)
        .await;
    let requirements = [ValidationRequirement::Http01 {
        url: server.uri(),
        path: "/".into(),
        content: "token.thumb".into(),
    }];
    for operation_budget in [Duration::from_secs(15), Duration::from_millis(100)] {
        let (output, _, diagnostics) = crate::common::session::tests::session(false);
        let progress = Arc::new(Progress::new(output));
        let checked = Checked {
            inner: Box::new(Ready),
            pool: HttpPool::default(),
            progress,
        };
        let context = ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: Instant::now() + operation_budget,
        };
        let started = Instant::now();
        let result = checked
            .wait_ready(&publications(&requirements), &context)
            .await;
        if operation_budget > Runner::default().timeout() {
            result.unwrap();
            assert!(started.elapsed() >= Runner::default().timeout());
            assert!(started.elapsed() < Duration::from_secs(8));
            assert!(diagnostics.text().contains("could not be confirmed"));
        } else {
            assert!(matches!(result, Err(IssueError::TimedOut)));
            assert!(started.elapsed() < Duration::from_secs(2));
        }
    }
}
