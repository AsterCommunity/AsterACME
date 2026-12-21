//! Reconcile the CA's answer before another mutation, including after reopening a journal.
use crate::issuance::removal::RemovalScope;
use crate::issuance::tests::*;
use aster_acme::issuance::{IssueStatus, TerminalReason};
use aster_acme::transport::TransportError;
use aster_acme_protocol::problem::ProblemKind;
use time::OffsetDateTime;

#[tokio::test]
async fn deferred_finalize_repolls_and_retries_the_original_csr_once() {
    for status in [429, 408] {
        let f = fixture().await;
        let stage = mount_flow(&f).await;
        stage.store(2, Ordering::SeqCst);
        let mut session = f.store.create(&request(), &f.account).await.unwrap();
        let initial = session.generation().await.unwrap().record;
        let generation = f.store.slot(&initial.name).join(initial.generation_name());
        let csr = fs::read(generation.join("request.der")).unwrap();
        let chain = leaf_for(&generation, &initial.identifiers);
        Mock::given(method("POST"))
            .and(path("/certificate"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(chain, "application/pem-certificate-chain"),
            )
            .mount(&f.server)
            .await;
        let valid = order(&f.server, "valid", Some("2099-01-01T00:00:00Z"));
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sent = attempts.clone();
        Mock::given(method("POST"))
            .and(path("/finalize/custom"))
            .respond_with(move |_: &wiremock::Request| {
                let mut times = sent.lock().unwrap();
                times.push(Instant::now());
                if times.len() == 1 {
                    let response = ResponseTemplate::new(status)
                        .insert_header("Retry-After", "1")
                        .insert_header("Replay-Nonce", "deferred");
                    if status == 429 {
                        response.set_body_json(serde_json::json!({"type":ProblemKind::RateLimited}))
                    } else {
                        response
                    }
                } else {
                    stage.store(3, Ordering::SeqCst);
                    ResponseTemplate::new(200)
                        .insert_header("Replay-Nonce", "accepted")
                        .set_body_json(valid.clone())
                }
            })
            .mount(&f.server)
            .await;
        let controls = IssueExecution {
            max_polls: 3,
            ..execution()
        };
        let outcome = f.service.run(session.as_mut(), &Dns(true), &controls).await;
        let requests = f.server.received_requests().await.unwrap();
        let sequence = requests
            .iter()
            .map(|r| r.url.path())
            .filter(|p| matches!(*p, "/order/custom" | "/finalize/custom"))
            .collect::<Vec<_>>();
        assert_eq!(
            sequence,
            [
                "/order/custom",
                "/finalize/custom",
                "/order/custom",
                "/finalize/custom",
                "/order/custom"
            ],
            "HTTP {status}"
        );
        assert!(matches!(outcome.unwrap(), IssueOutcome::Completed { .. }));
        for request in requests
            .iter()
            .filter(|r| r.url.path() == "/finalize/custom")
        {
            let jws: FlattenedJws = serde_json::from_slice(&request.body).unwrap();
            let payload: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jws.payload).unwrap()).unwrap();
            assert_eq!(
                URL_SAFE_NO_PAD
                    .decode(payload["csr"].as_str().unwrap())
                    .unwrap(),
                csr
            );
        }
        let times = attempts.lock().unwrap();
        assert!(
            times[1].duration_since(times[0]) >= Duration::from_secs(1),
            "ignored Retry-After"
        );
    }
}

#[tokio::test]
async fn bad_nonce_without_replacement_releases_renewal_and_allows_failed_cleanup() {
    let f = fixture().await;
    let current = completed_generation(&f).await;
    let mut session = f.store.renew_now(&current.name, &f.account).await.unwrap();
    // RFC 8555 §6.5: only the rejection's own Replay-Nonce may be used for a retry.
    let problem = serde_json::json!({
        "type": ProblemKind::BadNonce, "detail": "stale nonce", "extension": "kept"
    });
    Mock::given(method("POST"))
        .and(path("/vendor/create"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("Retry-After", "0")
                .set_body_json(problem),
        )
        .expect(1)
        .mount(&f.server)
        .await;
    let result = f
        .service
        .run(session.as_mut(), &Dns(true), &execution())
        .await;
    let Err(IssueError::Transport(TransportError::RetryPreparation { rejection, source })) = result
    else {
        panic!("expected the CA refusal and the replacement failure");
    };
    assert!(rejection.is_problem(&ProblemKind::BadNonce));
    assert!(matches!(*source, TransportError::MissingNonce));
    let child = session.generation().await.unwrap().record;
    drop(session);
    let mut reopened = f
        .store
        .open(&child.name, &child.operation_id)
        .await
        .unwrap();
    let saved = reopened.generation().await.unwrap().record;
    let now = OffsetDateTime::now_utc();
    let IssueLifecycle::CreationFailed { failure } = &saved.lifecycle else {
        panic!("badNonce rejection was lost on restart")
    };
    assert_eq!(failure.status, 400);
    let problem = failure.problem.as_ref().unwrap();
    assert_eq!(problem.kind, ProblemKind::BadNonce);
    assert_eq!(problem.detail.as_deref(), Some("stale nonce"));
    assert_eq!(problem.extensions["extension"], "kept");
    assert!(matches!(
        saved.status(now),
        IssueStatus::Terminal(TerminalReason::CreationRefused(_))
    ));
    let evidence = saved.renewal_failure(now).unwrap();
    assert_eq!(evidence.blocked_reason, None);
    assert!(evidence.ca_retry_at.is_some_and(|at| at <= now));
    let backoff = reopened.record_renewal_failure(evidence).await.unwrap();
    assert_eq!(backoff.blocked_reason, None);
    assert!(backoff.retry_at.is_some_and(|at| at > now));
    let resumed = f
        .service
        .run(reopened.as_mut(), &Dns(true), &execution())
        .await;
    assert!(
        matches!(resumed, Err(IssueError::Transport(TransportError::Problem {
        status: 400, problem, ..
    })) if problem.kind == ProblemKind::BadNonce)
    );
    drop(reopened);
    let next = f.store.renew_now(&current.name, &f.account).await.unwrap();
    let fresh = next.generation().await.unwrap().record;
    assert_ne!(fresh.operation_id, child.operation_id);
    assert!(matches!(fresh.lifecycle, IssueLifecycle::Planned));
    drop(next);
    let removal = f
        .store
        .prepare_removal(&current.name, RemovalScope::Failed)
        .await
        .unwrap();
    assert_eq!(removal.generations(), 1);
    assert_eq!(removal.records()[0].operation_id, child.operation_id);
    assert!(!removal.removes_in_use());
    removal.remove().await.unwrap();
    let requests = f.server.received_requests().await.unwrap();
    assert_eq!(
        requests.iter().filter(|r| r.url.path() == "/nonce").count(),
        1
    );
}

async fn defer_once(f: &Fixture, status: u16) -> (IssueRecord, Arc<AtomicUsize>) {
    let stage = mount_flow(f).await;
    stage.store(2, Ordering::SeqCst);
    Mock::given(method("POST"))
        .and(path("/finalize/custom"))
        .respond_with(ResponseTemplate::new(status).insert_header("Retry-After", "0"))
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&f.server)
        .await;
    let mut session = f.store.create(&request(), &f.account).await.unwrap();
    let controls = IssueExecution {
        max_polls: 1,
        ..execution()
    };
    let result = f.service.run(session.as_mut(), &Dns(true), &controls).await;
    assert!(matches!(
        result,
        Err(IssueError::PollLimit {
            completed: 1,
            limit: 1
        })
    ));
    let saved = session.generation().await.unwrap().record;
    assert_eq!(
        saved.order.as_ref().unwrap().status,
        aster_acme_core::protocol::OrderStatus::Ready
    );
    (saved, stage)
}

#[tokio::test]
async fn reopened_deferral_downloads_a_valid_order_without_replaying_finalize() {
    let f = fixture().await;
    let (saved, stage) = defer_once(&f, 408).await;
    stage.store(3, Ordering::SeqCst);
    let generation = f.store.slot(&saved.name).join(saved.generation_name());
    let chain = leaf_for(&generation, &saved.identifiers);
    Mock::given(method("POST"))
        .and(path("/certificate"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(chain, "application/pem-certificate-chain"),
        )
        .expect(1)
        .mount(&f.server)
        .await;
    let mut session = f
        .store
        .open(&saved.name, &saved.operation_id)
        .await
        .unwrap();
    let outcome = f
        .service
        .run(session.as_mut(), &Dns(true), &execution())
        .await
        .unwrap();
    assert!(matches!(outcome, IssueOutcome::Completed { .. }));
    let requests = f.server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == "/finalize/custom")
            .count(),
        1
    );
}

#[tokio::test]
async fn refusing_a_retry_after_restart_does_not_settle_the_deferred_attempt() {
    let f = fixture().await;
    let (saved, _) = defer_once(&f, 429).await;
    Mock::given(method("POST"))
        .and(path("/finalize/custom"))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(serde_json::json!({"type": ProblemKind::OrderNotReady})),
        )
        .expect(1)
        .mount(&f.server)
        .await;
    let mut session = f
        .store
        .open(&saved.name, &saved.operation_id)
        .await
        .unwrap();
    let controls = IssueExecution {
        max_polls: 1,
        ..execution()
    };
    let outcome = f.service.run(session.as_mut(), &Dns(true), &controls).await;
    assert!(matches!(
        outcome,
        Err(IssueError::PollLimit {
            completed: 1,
            limit: 1
        })
    ));
    let record = session.generation().await.unwrap().record;
    let expiry = record.order.as_ref().unwrap().expires.unwrap();
    assert!(
        !record.failed_unresumable(expiry),
        "refusing the retry cannot settle the first POST"
    );
    assert!(!record.publication_cleanup_eligible(expiry));
}

async fn expired_deferral(f: &Fixture, status: u16) -> IssueRecord {
    let (mut saved, _) = defer_once(f, status).await;
    let session = f
        .store
        .open(&saved.name, &saved.operation_id)
        .await
        .unwrap();
    // Move the saved observation behind the current clock without another CA observation.
    saved.order.as_mut().unwrap().expires = Some(OffsetDateTime::UNIX_EPOCH);
    session.save(&saved).await.unwrap();
    saved
}

#[tokio::test]
async fn expired_order_after_a_deferred_finalize_keeps_the_request_and_its_material() {
    let f = fixture().await;
    let saved = expired_deferral(&f, 429).await;
    let generation = f.store.slot(&saved.name).join(saved.generation_name());
    let files = ["operation.toml", "request.der", "private-key.pk8"];
    let before = files.map(|file| fs::read(generation.join(file)).unwrap());
    let reopened = f
        .store
        .open(&saved.name, &saved.operation_id)
        .await
        .unwrap();
    let observed = reopened.generation().await.unwrap().record;
    assert!(observed.expired(OffsetDateTime::now_utc()));
    drop(reopened);
    let requests_before = ca_requests(&f).await;
    let removal = f
        .store
        .prepare_removal(&saved.name, RemovalScope::Failed)
        .await
        .unwrap();
    assert_eq!(
        removal.generations(),
        0,
        "expiry alone must not authorize deletion after a finalize deferral"
    );
    removal.remove().await.unwrap();
    assert_eq!(
        files.map(|file| fs::read(generation.join(file)).unwrap()),
        before
    );
    assert_eq!(ca_requests(&f).await, requests_before);

    let results = f
        .store
        .query(IssueQuery {
            failed_at: Some(OffsetDateTime::now_utc()),
            ..IssueQuery::default()
        })
        .await
        .unwrap();
    assert!(
        results.is_empty(),
        "offline failed selection must also retain the request"
    );
}

#[tokio::test]
async fn expired_order_after_a_deferred_finalize_does_not_authorize_publication_cleanup() {
    let f = fixture().await;
    let saved = expired_deferral(&f, 408).await;
    let session = f
        .store
        .open(&saved.name, &saved.operation_id)
        .await
        .unwrap();
    let result = aster_acme::issuance::publication::cleanup(
        session.as_ref(),
        &Dns(true),
        &execution().context,
    )
    .await;
    assert!(
        matches!(
            result,
            Err(IssueError::InvalidInput(
                "cleanup requires a terminal CA outcome and the saved solver"
            ))
        ),
        "expiry alone must not authorize cleanup after a finalize deferral"
    );
}
