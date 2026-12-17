//! HTTP-01 over manual publication and the standalone listener.

use crate::commands::cert::test_support::RenewNow as _;
use crate::commands::cert::validation::tests::flow::*;

#[tokio::test]
async fn manual_http_yields_public_file_material_then_resumes_without_another_order() {
    let mut fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    let outcome = fixture.run(true).await.unwrap();
    let IssueOutcome::ActionRequired { record: _, records } = outcome else {
        panic!("expected manual work");
    };
    assert_eq!(fixture.count("/http-challenge").await, 0);
    assert_eq!(
        records,
        vec![ChallengeMaterial::Http01(
            aster_acme::challenge::http01::Http01Response::derive(
                &fixture.identifier,
                &aster_acme::challenge::ChallengeToken::new(TOKEN).unwrap(),
                &fixture.account.key_thumbprint,
            )
            .unwrap()
        )]
    );
    fixture.reopen().await;
    let outcome = fixture.run(true).await.unwrap();
    let IssueOutcome::Completed { cleanup, .. } = outcome else {
        panic!("expected completion");
    };
    assert_eq!(cleanup, records);
    assert_eq!(fixture.count("/orders/create").await, 1);
    assert_eq!(fixture.count("/http-challenge").await, 1);
    assert_eq!(fixture.count("/wrong-dns").await, 0);
}

async fn validate_standalone_over_http(
    server: &MockServer,
    address: std::net::SocketAddr,
    host: &str,
    expected: &str,
    state: &AtomicUsize,
    acknowledged: &AtomicUsize,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // A mock CA only advances after fetching the exact challenge over a
    // real socket, including during an already-acknowledged resume.
    tokio::time::timeout(Duration::from_secs(8), async {
        while acknowledged.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let mut stream = loop {
            match tokio::net::TcpStream::connect(address).await {
                Ok(stream) => break stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(1)).await,
            }
        };
        stream
            .write_all(
                format!("GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: {host}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.ends_with(&expected));
        state.store(1, Ordering::SeqCst);
        loop {
            if server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| request.url.path() == "/finalize")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        state.store(2, Ordering::SeqCst);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn standalone_serves_real_http_and_resumes_acknowledged_challenges_without_replay() {
    for resume in [false, true] {
        let mut fixture = Fixture::new(ValidationMethod::Standalone).await;
        let record = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let config: StandaloneConfig =
            serde_json::from_value(record.solver_config.clone()).unwrap();
        let address = config.listen_address;
        let (state, acknowledged) = fixture.mount_standalone_ca(0).await;

        let controls = IssueExecution {
            max_polls: if resume { 1 } else { 30 },
            context: ExecutionContext {
                deadline: aster_acme::solver::Deadline::At(
                    Instant::now() + Duration::from_secs(60),
                ),
                ..execution()
            },
            poll_interval: Duration::from_millis(1),
        };
        if resume {
            let solver = adapter(&record, false, false, progress()).unwrap();
            assert!(matches!(
                fixture
                    .service
                    .run(
                        fixture.session.as_mut().unwrap().as_mut(),
                        solver.as_ref(),
                        &controls
                    )
                    .await,
                Err(IssueError::PollLimit { .. })
            ));
            assert_eq!(acknowledged.load(Ordering::SeqCst), 1);
            let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
            drop(rebound);
            fixture.reopen().await;
        }
        let saved = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let solver = adapter(&saved, false, false, progress()).unwrap();
        let controls = IssueExecution {
            max_polls: 30,
            ..controls
        };
        let expected = format!("{TOKEN}.{}", fixture.account.key_thumbprint);
        let server = &fixture.server;
        let validate = validate_standalone_over_http(
            server,
            address,
            "example.com",
            &expected,
            &state,
            &acknowledged,
        );
        let (outcome, ()) = tokio::join!(
            fixture.service.run(
                fixture.session.as_mut().unwrap().as_mut(),
                solver.as_ref(),
                &controls
            ),
            validate
        );
        let IssueOutcome::Completed {
            record: completed,
            cleanup,
        } = outcome.unwrap()
        else {
            panic!("expected certificate");
        };
        assert_eq!(cleanup, Vec::<ChallengeMaterial>::new());
        assert_eq!(completed.solver_config, record.solver_config);
        assert_eq!(fixture.count("/orders/create").await, 1);
        assert_eq!(fixture.count("/http-challenge").await, 1);
        assert_eq!(fixture.count("/finalize").await, 1);
        let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
        drop(rebound);
        // Renewal retains the selected local endpoint and protocol implementation.
        drop(fixture.session.take());
        let renewed = fixture
            .store
            .renew_now(&completed.name, &fixture.account)
            .await
            .unwrap();
        let renewal = renewed.generation().await.unwrap().record;
        assert_eq!(renewal.solver_id, "standalone");
        assert_eq!(renewal.solver_config, completed.solver_config);
    }
}

#[tokio::test]
async fn standalone_ip_identifier_completes_loopback_issuance_and_resumes_without_replay() {
    for resume in [false, true] {
        let mut fixture = Fixture::for_identifier(
            ValidationMethod::Standalone,
            Identifier::Ip(aster_acme::identifier::IpIdentifier::new("127.0.0.1").unwrap()),
            None,
        )
        .await;
        let record = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let config: StandaloneConfig =
            serde_json::from_value(record.solver_config.clone()).unwrap();
        let address = config.listen_address;
        let (state, acknowledged) = fixture.mount_standalone_ca(0).await;

        let controls = IssueExecution {
            max_polls: if resume { 1 } else { 30 },
            context: ExecutionContext {
                deadline: aster_acme::solver::Deadline::At(
                    Instant::now() + Duration::from_secs(60),
                ),
                ..execution()
            },
            poll_interval: Duration::from_millis(1),
        };
        if resume {
            let solver = adapter(&record, false, false, progress()).unwrap();
            assert!(matches!(
                fixture
                    .service
                    .run(
                        fixture.session.as_mut().unwrap().as_mut(),
                        solver.as_ref(),
                        &controls
                    )
                    .await,
                Err(IssueError::PollLimit { .. })
            ));
            assert_eq!(acknowledged.load(Ordering::SeqCst), 1);
            let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
            drop(rebound);
            fixture.reopen().await;
        }
        let saved = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let solver = adapter(&saved, false, false, progress()).unwrap();
        let controls = IssueExecution {
            max_polls: 30,
            ..controls
        };
        let expected = format!("{TOKEN}.{}", fixture.account.key_thumbprint);
        let server = &fixture.server;
        let validate = validate_standalone_over_http(
            server,
            address,
            "127.0.0.1",
            &expected,
            &state,
            &acknowledged,
        );
        let (outcome, ()) = tokio::join!(
            fixture.service.run(
                fixture.session.as_mut().unwrap().as_mut(),
                solver.as_ref(),
                &controls
            ),
            validate
        );
        let IssueOutcome::Completed {
            record: completed,
            cleanup,
        } = outcome.unwrap()
        else {
            panic!("expected certificate");
        };
        assert_eq!(cleanup, Vec::<ChallengeMaterial>::new());
        assert_eq!(fixture.count("/orders/create").await, 1);
        assert_eq!(fixture.count("/http-challenge").await, 1);
        assert_eq!(fixture.count("/finalize").await, 1);
        assert_ip_order_wire_kind(&fixture, "127.0.0.1").await;
        let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
        drop(rebound);
        drop(fixture.session.take());
        let renewed = fixture
            .store
            .renew_now(&completed.name, &fixture.account)
            .await
            .unwrap();
        let renewal = renewed.generation().await.unwrap().record;
        assert_eq!(renewal.solver_id, "standalone");
        assert_eq!(
            renewal
                .identifiers
                .first()
                .and_then(Identifier::as_ip)
                .map(aster_acme::identifier::IpIdentifier::value),
            Some("127.0.0.1".into())
        );
    }
}

async fn wait_standalone_publication(address: std::net::SocketAddr, acknowledged: &AtomicUsize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while acknowledged.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        loop {
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

async fn assert_standalone_released(
    fixture: &Fixture,
    address: std::net::SocketAddr,
    operation_id: &str,
) {
    assert!(tokio::net::TcpListener::bind(address).await.is_ok());
    assert_eq!(fixture.count("/orders/create").await, 1);
    assert_eq!(fixture.count("/http-challenge").await, 1);
    assert_eq!(fixture.count("/finalize").await, 0);
    assert_eq!(
        fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record
            .operation_id,
        operation_id
    );
    assert!(
        fixture
            .generation
            .lock()
            .unwrap()
            .join("private-key.pk8")
            .is_file()
    );
    assert!(
        fixture
            .generation
            .lock()
            .unwrap()
            .join("request.der")
            .is_file()
    );
}

#[tokio::test]
async fn standalone_releases_listener_on_cancellation_timeout_and_invalid_order() {
    for mode in ["cancel", "timeout", "invalid"] {
        let mut fixture = Fixture::new(ValidationMethod::Standalone).await;
        let record = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let config: StandaloneConfig = serde_json::from_value(record.solver_config).unwrap();
        let (_state, acknowledged) = fixture
            .mount_standalone_ca(if mode == "invalid" { 0 } else { 30 })
            .await;
        if mode == "invalid" {
            fixture
                .invalidate_standalone_after_ack(acknowledged.clone())
                .await;
        }
        let saved = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let solver = adapter(&saved, false, false, progress()).unwrap();
        let mut controls = IssueExecution {
            max_polls: 30,
            context: ExecutionContext {
                deadline: aster_acme::solver::Deadline::At(
                    Instant::now() + Duration::from_secs(10),
                ),
                ..execution()
            },
            poll_interval: Duration::from_millis(1),
        };
        if mode == "timeout" {
            // Establish the CA submission first; a short initialization budget
            // would test CPU/filesystem scheduling instead of listener expiry.
            controls.max_polls = 1;
            assert!(matches!(
                fixture
                    .service
                    .run(
                        fixture.session.as_mut().unwrap().as_mut(),
                        solver.as_ref(),
                        &controls
                    )
                    .await,
                Err(IssueError::PollLimit { .. })
            ));
            controls.max_polls = 30;
            controls.context.deadline =
                aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(2));
        }
        let observe = async {
            wait_standalone_publication(config.listen_address, &acknowledged).await;
            if mode == "cancel" {
                controls.context.cancellation.cancel();
            }
        };
        let (result, ()) = tokio::join!(
            fixture.service.run(
                fixture.session.as_mut().unwrap().as_mut(),
                solver.as_ref(),
                &controls
            ),
            observe
        );
        if mode == "invalid" {
            let Err(IssueError::InvalidOrder {
                problem: Some(problem),
            }) = result
            else {
                panic!("expected original CA error");
            };
            assert_eq!(problem.detail.as_deref(), Some("HTTP validation failed"));
        } else {
            assert!(matches!(
                (mode, result),
                ("cancel", Err(IssueError::Cancelled)) | ("timeout", Err(IssueError::TimedOut))
            ));
        }
        assert_standalone_released(&fixture, config.listen_address, &saved.operation_id).await;
    }
}
