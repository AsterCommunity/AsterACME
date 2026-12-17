//! TLS-ALPN-01 through the real listener, including IP identifiers.

use crate::commands::cert::test_support::RenewNow as _;
use crate::commands::cert::validation::tests::flow::*;

async fn await_tls_alpn_validation<Fut>(
    address: std::net::SocketAddr,
    digest: [u8; 32],
    stage: Arc<AtomicUsize>,
    verify: impl Fn(std::net::SocketAddr, [u8; 32]) -> Fut,
) where
    Fut: std::future::Future<Output = Result<(), String>>,
{
    tokio::time::timeout(Duration::from_secs(8), async {
        while stage.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        loop {
            match verify(address, digest).await {
                Ok(()) => {
                    stage.store(2, Ordering::SeqCst);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_alpn_completes_acme_order_and_resumes_without_reacknowledging() {
    for resume in [false, true] {
        let mut fixture = Fixture::new(ValidationMethod::TlsAlpn).await;
        let original = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let config: StandaloneConfig =
            serde_json::from_value(original.solver_config.clone()).unwrap();
        let address = config.listen_address;
        let token = ChallengeToken::new(TOKEN).unwrap();
        let material =
            TlsAlpn01Response::derive(&fixture.identifier, &token, &fixture.account.key_thumbprint)
                .unwrap();
        let authorization_digest = material.authorization_digest;

        if resume {
            let saved = fixture
                .session
                .as_ref()
                .unwrap()
                .generation()
                .await
                .unwrap()
                .record;
            let solver = adapter(&saved, false, false, progress()).unwrap();
            assert!(matches!(
                fixture
                    .service
                    .run(
                        fixture.session.as_mut().unwrap().as_mut(),
                        solver.as_ref(),
                        &IssueExecution {
                            max_polls: 1,
                            context: ExecutionContext {
                                deadline: aster_acme::solver::Deadline::At(
                                    Instant::now() + Duration::from_secs(10)
                                ),
                                ..execution()
                            },
                            poll_interval: Duration::from_millis(1)
                        }
                    )
                    .await,
                Err(IssueError::PollLimit { .. })
            ));
            assert_eq!(fixture.count("/tls-challenge").await, 1);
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
        let stage = fixture.stage.clone();
        let controls = IssueExecution {
            max_polls: 30,
            context: ExecutionContext {
                deadline: aster_acme::solver::Deadline::At(
                    Instant::now() + Duration::from_secs(10),
                ),
                ..execution()
            },
            poll_interval: Duration::from_millis(1),
        };
        let service = fixture.service.run(
            fixture.session.as_mut().unwrap().as_mut(),
            solver.as_ref(),
            &controls,
        );
        let validate =
            await_tls_alpn_validation(address, authorization_digest, stage, |address, digest| {
                crate::commands::cert::validation::tls_alpn::tests::verify_challenge_certificate(
                    address,
                    "example.com",
                    digest,
                )
            });
        let (outcome, ()) = tokio::join!(service, validate);
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => panic!(
                "TLS issuance failed at remote stage {}: {error}",
                fixture.stage.load(Ordering::SeqCst)
            ),
        };
        let IssueOutcome::Completed { record, cleanup } = outcome else {
            panic!("expected completed TLS-ALPN order");
        };
        assert_eq!(cleanup, Vec::<ChallengeMaterial>::new());
        assert_eq!(record.solver_id, "tls_alpn");
        assert_eq!(record.solver_config, original.solver_config);
        assert_eq!(fixture.count("/orders/create").await, 1);
        assert_eq!(fixture.count("/tls-challenge").await, 1);
        assert_eq!(fixture.count("/finalize").await, 1);
        let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
        drop(rebound);
        drop(fixture.session.take());
        let renewal = fixture
            .store
            .renew_now(&record.name, &fixture.account)
            .await
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        assert_eq!(renewal.solver_id, "tls_alpn");
        assert_eq!(renewal.solver_config, record.solver_config);
    }
}

#[tokio::test]
async fn tls_alpn_ip_identifier_completes_loopback_issuance_with_reverse_name_sni() {
    for resume in [false, true] {
        let mut fixture = Fixture::for_identifier(
            ValidationMethod::TlsAlpn,
            Identifier::Ip(aster_acme::identifier::IpIdentifier::new("127.0.0.1").unwrap()),
            None,
        )
        .await;
        let original = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let config: StandaloneConfig =
            serde_json::from_value(original.solver_config.clone()).unwrap();
        let address = config.listen_address;
        let token = ChallengeToken::new(TOKEN).unwrap();
        let material =
            TlsAlpn01Response::derive(&fixture.identifier, &token, &fixture.account.key_thumbprint)
                .unwrap();
        let authorization_digest = material.authorization_digest;

        if resume {
            let saved = fixture
                .session
                .as_ref()
                .unwrap()
                .generation()
                .await
                .unwrap()
                .record;
            let solver = adapter(&saved, false, false, progress()).unwrap();
            assert!(matches!(
                fixture
                    .service
                    .run(
                        fixture.session.as_mut().unwrap().as_mut(),
                        solver.as_ref(),
                        &IssueExecution {
                            max_polls: 1,
                            context: ExecutionContext {
                                deadline: aster_acme::solver::Deadline::At(
                                    Instant::now() + Duration::from_secs(10)
                                ),
                                ..execution()
                            },
                            poll_interval: Duration::from_millis(1)
                        }
                    )
                    .await,
                Err(IssueError::PollLimit { .. })
            ));
            assert_eq!(fixture.count("/tls-challenge").await, 1);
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
        let stage = fixture.stage.clone();
        let controls = IssueExecution {
            max_polls: 30,
            context: ExecutionContext {
                deadline: aster_acme::solver::Deadline::At(
                    Instant::now() + Duration::from_secs(10),
                ),
                ..execution()
            },
            poll_interval: Duration::from_millis(1),
        };
        let service = fixture.service.run(
            fixture.session.as_mut().unwrap().as_mut(),
            solver.as_ref(),
            &controls,
        );
        let validate =
            await_tls_alpn_validation(address, authorization_digest, stage, |address, digest| {
                crate::commands::cert::validation::tls_alpn::tests::verify_ip_challenge_certificate(
                    address,
                    "127.0.0.1",
                    digest,
                )
            });
        let (outcome, ()) = tokio::join!(service, validate);
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => panic!(
                "IP TLS issuance failed at remote stage {}: {error}",
                fixture.stage.load(Ordering::SeqCst)
            ),
        };
        let IssueOutcome::Completed { record, cleanup } = outcome else {
            panic!("expected completed IP TLS-ALPN order");
        };
        assert_eq!(cleanup, Vec::<ChallengeMaterial>::new());
        assert_eq!(fixture.count("/orders/create").await, 1);
        assert_eq!(fixture.count("/tls-challenge").await, 1);
        assert_eq!(fixture.count("/finalize").await, 1);
        assert_ip_order_wire_kind(&fixture, "127.0.0.1").await;
        let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
        drop(rebound);
        drop(fixture.session.take());
        let renewal = fixture
            .store
            .renew_now(&record.name, &fixture.account)
            .await
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        assert_eq!(renewal.solver_id, "tls_alpn");
        assert_eq!(renewal.solver_config, record.solver_config);
    }
}
