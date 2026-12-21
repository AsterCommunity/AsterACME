use crate::issuance::workflow::tests::*;

#[tokio::test]
async fn discovers_then_drives_protocol_and_always_shuts_down_without_recreating_on_resume() {
    let mut f = Fixture::new().await;
    let solver = Solver::default();
    assert!(matches!(
        f.workflow()
            .run(f.identity(), &mut f.session, &solver, &execution(), None)
            .await
            .unwrap(),
        IssueOutcome::ActionRequired { .. }
    ));
    assert_eq!(
        f.observer.stages.lock().unwrap().as_slice(),
        ["discovering", "discovered", "new-order"]
    );
    assert_eq!(solver.0.load(Ordering::SeqCst), 1);
    let before = f.session.generation().await.unwrap().record;
    assert!(before.lifecycle.order_url().is_some());
    assert!(matches!(
        f.workflow()
            .run(f.identity(), &mut f.session, &solver, &execution(), None)
            .await
            .unwrap(),
        IssueOutcome::ActionRequired { .. }
    ));
    assert_eq!(f.count("/create").await, 1);
    assert_eq!(solver.0.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn finalize_download_and_complete_follow_the_real_http_transport() {
    let mut f = Fixture::new().await;
    mount_complete_ca(&f).await;
    // Clear the fixture's undiue plan so this case exercises the real ARI query.
    f.session.0.lock().unwrap().renewal = None;
    let solver = Solver(AtomicUsize::new(0), true);
    let workflow = f.workflow();
    let identity = f.identity();
    let mut context = execution();
    context.context.deadline =
        crate::solver::Deadline::At(Instant::now() + Duration::from_secs(30));
    let cancellation = context.context.cancellation.clone();
    let server = &f.server;
    let session = &mut f.session;
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let task = workflow.run(identity, session, &solver, &context, None);
        tokio::pin!(task);
        tokio::select! {
            result = &mut task => panic!("workflow returned before ARI cancellation: {:?}", result.err()),
            () = cancel_when_ari_is_requested(server, cancellation) => {
                tokio::time::timeout(Duration::from_secs(1), task)
                    .await
                    .expect("workflow must stop promptly after cancellation")
            }
        }
    })
    .await
    .expect("test must finish before the operation deadline");
    assert!(
        result.is_ok(),
        "{:?}; requests: {:?}",
        result.as_ref().err(),
        f.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| (request.method.clone(), request.url.path().to_owned()))
            .collect::<Vec<_>>()
    );
    let IssueOutcome::Completed { record, .. } = result.unwrap() else {
        panic!("workflow did not complete after recording the advisory cancellation");
    };
    // The promoted chain is the validated response body, not raw wire bytes.
    assert_eq!(
        f.session.1.lock().unwrap().as_deref(),
        Some(f.issued_chain.as_slice())
    );
    assert!(record.selected_chain.is_some());
    assert_eq!(
        f.observer
            .stages
            .lock()
            .unwrap()
            .iter()
            .filter(|stage| **stage == "saved")
            .count(),
        1
    );
    assert_eq!(f.count("/finalize").await, 1);
    assert_eq!(f.count("/certificate").await, 1);
    assert_eq!(f.count("/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE").await, 1);
    let persisted = f.session.generation().await.unwrap().record;
    let returned_next_check_at = record.renewal.as_ref().unwrap().next_check_at;
    let persisted_next_check_at = persisted.renewal.as_ref().unwrap().next_check_at;
    assert!(persisted_next_check_at.is_some());
    assert_eq!(returned_next_check_at, persisted_next_check_at);
    assert_eq!(solver.0.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn uncertain_creation_fails_offline_and_cancelled_expired_inputs_never_discover() {
    for mode in ["uncertain", "cancelled", "expired"] {
        let mut f = Fixture::new().await;
        let solver = Solver::default();
        let mut limits = execution();
        if mode == "uncertain" {
            f.session.0.lock().unwrap().lifecycle =
                crate::issuance::IssueLifecycle::OrderIntentSaved;
        }
        if mode == "cancelled" {
            limits.context.cancellation.cancel();
        }
        if mode == "expired" {
            limits.context.deadline = crate::solver::Deadline::At(Instant::now());
        }
        assert!(
            f.workflow()
                .run(f.identity(), &mut f.session, &solver, &limits, None)
                .await
                .is_err()
        );
        assert_eq!(f.count("/directory").await, 0);
        assert_eq!(solver.0.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn inspect_honors_caller_cancellation_and_deadline_without_mutations() {
    use crate::issuance::service::IssueService;
    use aster_acme_protocol::url::AcmeUrl;

    for mode in ["cancelled", "expired", "timeout", "during_query"] {
        let mut f = Fixture::new().await;
        let client = HttpPool::default()
            .discover(
                f.identity.account.directory_url.clone(),
                TransportOptions {
                    allow_loopback_http: true,
                    ..TransportOptions::default()
                },
            )
            .await
            .unwrap();
        let service = IssueService::new(Arc::new(client), f.identity()).unwrap();
        f.session.0.lock().unwrap().lifecycle = crate::issuance::IssueLifecycle::Authorizing {
            order_url: AcmeUrl::new(&format!("{}/order", f.server.uri())).unwrap(),
        };
        let before = serde_json::to_value(f.session.generation().await.unwrap().record).unwrap();
        let mut scope = execution().context;
        match mode {
            "cancelled" => scope.cancellation.cancel(),
            "expired" => scope.deadline = crate::solver::Deadline::At(Instant::now()),
            "timeout" | "during_query" => {
                let token = scope.cancellation.clone();
                Mock::given(method("POST"))
                    .and(path("/order"))
                    .respond_with(move |_: &wiremock::Request| {
                        if mode == "during_query" {
                            token.cancel();
                        }
                        ResponseTemplate::new(200).set_delay(Duration::from_secs(2))
                    })
                    .with_priority(1)
                    .mount(&f.server)
                    .await;
                if mode == "timeout" {
                    scope.deadline =
                        crate::solver::Deadline::At(Instant::now() + Duration::from_millis(100));
                }
            }
            _ => unreachable!(),
        }
        let result = service.inspect(&mut f.session, &scope).await;
        assert!(matches!(
            (mode, result),
            ("cancelled" | "during_query", Err(IssueError::Cancelled))
                | ("expired" | "timeout", Err(IssueError::TimedOut))
        ));
        if mode == "timeout" {
            // Wall-clock expiry may happen before dispatch on a loaded host.
            assert!(f.count("/order").await <= 1);
        } else {
            assert_eq!(f.count("/order").await, usize::from(mode == "during_query"));
        }
        assert_eq!(f.count("/create").await, 0);
        assert_eq!(f.count("/finalize").await, 0);
        assert_eq!(
            serde_json::to_value(f.session.generation().await.unwrap().record).unwrap(),
            before
        );
    }
}

#[tokio::test]
async fn inspect_returns_cancellation_during_ari_query() {
    use crate::{
        issuance::service::IssueService,
        renewal::{RenewalPlan, RenewalSource},
    };
    use aster_acme_protocol::url::AcmeUrl;

    let mut f = Fixture::new().await;
    let url = |suffix: &str| format!("{}{suffix}", f.server.uri());
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "newNonce":url("/nonce"),"newAccount":url("/account"),"newOrder":url("/create"),
            "keyChange":url("/key-change"),"renewalInfo":url("/ari")
        })))
        .with_priority(1)
        .mount(&f.server)
        .await;
    let now = time::OffsetDateTime::now_utc();
    {
        let mut record = f.session.generation().await.unwrap().record;
        record.lifecycle = crate::issuance::IssueLifecycle::Completed {
            order_url: AcmeUrl::new(&url("/order")).unwrap(),
        };
        record.renewal = Some(RenewalPlan {
            certificate_id: Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".into()),
            not_before: now - time::Duration::days(30),
            not_after: now + time::Duration::days(60),
            renew_at: now - time::Duration::seconds(1),
            source: RenewalSource::Fallback,
            suggested_window: None,
            explanation_url: None,
            last_checked_at: None,
            next_check_at: None,
            last_query_failed: false,
        });
        f.session.save(&record).await.unwrap();
    }
    Mock::given(method("POST"))
        .and(path("/order"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status":"valid","expires":"2099-01-01T00:00:00Z",
            "identifiers":[{"type":"dns","value":"example.com"}],
            "authorizations":[],"finalize":url("/finalize"),"certificate":url("/certificate")
        })))
        .with_priority(1)
        .mount(&f.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&f.server)
        .await;
    let client = HttpPool::default()
        .discover(
            f.identity.account.directory_url.clone(),
            TransportOptions {
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        )
        .await
        .unwrap();
    let service = IssueService::new(Arc::new(client), f.identity()).unwrap();
    let context = execution().context;
    let cancellation = context.cancellation.clone();
    let server = &f.server;
    let session = &mut f.session;
    let (result, ()) = tokio::join!(service.inspect(session, &context), async move {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if server
                    .received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .any(|request| request.url.path().starts_with("/ari/"))
                {
                    cancellation.cancel();
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    });
    assert!(matches!(result, Err(IssueError::Cancelled)));
    assert_eq!(f.count("/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE").await, 1);
    assert_eq!(f.count("/create").await, 0);
    assert_eq!(f.count("/finalize").await, 0);
}

#[tokio::test]
async fn expired_pending_order_can_cleanup_publication_before_finalize_was_submitted() {
    let fixture = Fixture::new().await;
    let mut record = fixture.session.generation().await.unwrap().record;
    record.lifecycle = crate::issuance::IssueLifecycle::Authorizing {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    record.order = Some(
        serde_json::from_value(serde_json::json!({
            "status":"pending",
            "expires":"2000-01-01T00:00:00Z",
            "identifiers":[{"type":"dns","value":"example.com"}],
            "authorizations":[format!("{}/auth", fixture.server.uri())],
            "finalize":format!("{}/finalize", fixture.server.uri())
        }))
        .unwrap(),
    );
    record.authorizations = serde_json::from_value(serde_json::json!([{
        "url":format!("{}/auth", fixture.server.uri()),
        "resource":{"identifier":{"type":"dns","value":"example.com"},"status":"pending","challenges":[]},
        "challenge_url":null,
        "validation_requirement":{"method":"dns-01","name":"_acme-challenge.example.com","value":"expected"},
        "publication":{"state":"planned","id":"publication-1"},
        "acknowledgement":"not_submitted"
    }]))
    .unwrap();
    fixture.session.save(&record).await.unwrap();
    let result = crate::issuance::publication::cleanup(
        &fixture.session,
        &Solver::default(),
        &execution().context,
    )
    .await;
    assert!(
        result.is_ok(),
        "expired pending order cleanup was rejected: {result:?}"
    );
}
#[tokio::test]
async fn discovery_failure_and_deadline_keep_checkpoint_and_shutdown() {
    for status in [500, 200] {
        let mut f = Fixture::new().await;
        let solver = Solver::default();
        let before = serde_json::to_value(f.session.generation().await.unwrap().record).unwrap();
        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(ResponseTemplate::new(status).set_delay(if status == 200 {
                Duration::from_secs(1)
            } else {
                Duration::ZERO
            }))
            .with_priority(1)
            .mount(&f.server)
            .await;
        let mut limits = execution();
        if status == 200 {
            limits.context.deadline =
                crate::solver::Deadline::At(Instant::now() + Duration::from_millis(30));
        }
        assert!(
            f.workflow()
                .run(f.identity(), &mut f.session, &solver, &limits, None)
                .await
                .is_err()
        );
        assert_eq!(f.count("/create").await, 0);
        assert_eq!(
            serde_json::to_value(f.session.generation().await.unwrap().record).unwrap(),
            before
        );
        assert_eq!(solver.0.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn cancellation_during_discovery_stops_without_submitting_order_and_releases_solver() {
    let mut f = Fixture::new().await;
    let solver = Solver::default();
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
        .with_priority(1)
        .mount(&f.server)
        .await;
    let workflow = f.workflow();
    let identity = f.identity();
    let execution = execution();
    let server = &f.server;
    let mut running = Box::pin(workflow.run(identity, &mut f.session, &solver, &execution, None));
    tokio::select! {
        _ = &mut running => panic!("discovery exited before cancellation"),
        () = async {
            tokio::time::timeout(Duration::from_secs(3), async {
                while server.received_requests().await.unwrap().is_empty() { tokio::time::sleep(Duration::from_millis(10)).await; }
            }).await.unwrap();
        } => {},
    }
    execution.context.cancellation.cancel();
    assert!(matches!(running.await, Err(IssueError::Cancelled)));
    assert_eq!(solver.0.load(Ordering::SeqCst), 1);
    assert_eq!(f.count("/create").await, 0);
}

/// A DNS publication solver that reports readiness without provider receipts.
struct ReceiptlessDns;

#[async_trait]
impl ChallengeSolver for ReceiptlessDns {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Dns01
    }
    fn dns_publication(&self) -> Option<&dyn crate::solver::DnsPublication> {
        Some(self)
    }
    async fn ready(
        &self,
        _: &[crate::solver::ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        Ok(PublicationReport::new(ReadyOutcome::Ready))
    }
}

#[async_trait]
impl crate::solver::DnsPublication for ReceiptlessDns {
    async fn prepare(
        &self,
        _: &[crate::solver::ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<Vec<crate::solver::PublicationPlanUpdate>, IssueError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn dns_publication_without_receipts_is_never_acknowledged() {
    let mut f = Fixture::new().await;
    let result = f
        .workflow()
        .run(
            f.identity(),
            &mut f.session,
            &ReceiptlessDns,
            &execution(),
            None,
        )
        .await;
    assert!(
        matches!(
            result,
            Err(IssueError::SolverContract(
                "publication did not return all required receipts"
            ))
        ),
        "{:?}",
        result.err()
    );
    assert!(
        f.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| !request.url.path().contains("challenge"))
    );
}

/// A solver for another method than the saved request's.
struct WrongMethod;

#[async_trait]
impl ChallengeSolver for WrongMethod {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Http01
    }
    async fn ready(
        &self,
        _: &[crate::solver::ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        Ok(PublicationReport::new(ReadyOutcome::Ready))
    }
}

#[tokio::test]
async fn a_solver_for_another_method_is_rejected_before_discovery() {
    let mut f = Fixture::new().await;
    let result = f
        .workflow()
        .run(
            f.identity(),
            &mut f.session,
            &WrongMethod,
            &execution(),
            None,
        )
        .await;
    assert!(
        matches!(result, Err(IssueError::SolverContract(_))),
        "{:?}",
        result.err()
    );
    assert!(f.server.received_requests().await.unwrap().is_empty());
}

/// A manual solver (no DNS publication) that reports a provider deadline or,
/// against its contract, a DNS receipt.
struct ManualWithDeadline {
    calls: AtomicUsize,
    retry_at: Option<time::OffsetDateTime>,
    receipt: bool,
}

#[async_trait]
impl ChallengeSolver for ManualWithDeadline {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Dns01
    }
    async fn ready(
        &self,
        publications: &[crate::solver::ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut report = PublicationReport::new(ReadyOutcome::ActionRequired);
        report.retry_at = self.retry_at;
        if self.receipt {
            report.receipts = publications
                .iter()
                .map(|publication| crate::solver::PublicationReceiptUpdate {
                    publication_id: publication.publication_id.clone(),
                    receipt: aster_acme_dns::PublicationReceipt {
                        record_id: "record-1".into(),
                        effective_ttl_seconds: None,
                        ownership: aster_acme_dns::RecordOwnership::Created,
                    },
                })
                .collect();
        }
        Ok(report)
    }
}

#[tokio::test]
async fn a_saved_provider_deadline_stops_any_solver_before_it_publishes_again() {
    let mut f = Fixture::new().await;
    let solver = ManualWithDeadline {
        calls: AtomicUsize::new(0),
        retry_at: Some(time::OffsetDateTime::now_utc() + time::Duration::hours(1)),
        receipt: false,
    };
    let first = f
        .workflow()
        .run(f.identity(), &mut f.session, &solver, &execution(), None)
        .await;
    assert!(
        matches!(first, Ok(IssueOutcome::ActionRequired { .. })),
        "{:?}",
        first.as_ref().err()
    );
    let second = f
        .workflow()
        .run(f.identity(), &mut f.session, &solver, &execution(), None)
        .await;
    assert!(
        matches!(second, Err(IssueError::DnsRetryAt(_))),
        "{:?}",
        second.as_ref().err()
    );
    assert_eq!(solver.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn receipts_from_a_solver_without_dns_publication_are_refused() {
    let mut f = Fixture::new().await;
    let solver = ManualWithDeadline {
        calls: AtomicUsize::new(0),
        retry_at: None,
        receipt: true,
    };
    let result = f
        .workflow()
        .run(f.identity(), &mut f.session, &solver, &execution(), None)
        .await;
    assert!(
        matches!(
            result,
            Err(IssueError::SolverContract(
                "only a DNS publication solver may return receipts"
            ))
        ),
        "{:?}",
        result.err()
    );
}

// The certificate is committed before the renewal plan is refreshed; a failed
// plan save, even with a failed read-back, must not turn that issuance into a
// failure.
#[tokio::test]
async fn a_failed_renewal_plan_save_after_commit_keeps_the_issuance_completed() {
    for failure in [1, 2] {
        let mut f = Fixture::new().await;
        mount_complete_ca(&f).await;
        f.session.0.lock().unwrap().renewal = None;
        f.session.4.store(failure, Ordering::SeqCst);
        let solver = Solver(AtomicUsize::new(0), true);
        let workflow = f.workflow();
        let identity = f.identity();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            workflow.run(identity, &mut f.session, &solver, &execution(), None),
        )
        .await
        .expect("the workflow must not wait on ARI after a failed save");
        assert!(
            matches!(result, Ok(IssueOutcome::Completed { .. })),
            "{failure}: {:?}",
            result.as_ref().err()
        );
        assert_eq!(
            f.session.1.lock().unwrap().as_deref(),
            Some(f.issued_chain.as_slice())
        );
        assert_eq!(f.count("/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE").await, 0);
    }
}
