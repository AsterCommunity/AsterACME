//! Webroot publication, owned-file cleanup and cancellation.

use crate::commands::cert::test_support::RenewNow as _;
use crate::commands::cert::validation::tests::flow::*;

#[tokio::test]
async fn webroot_issues_without_prompt_cleans_only_owned_files_and_preserves_definition_for_renewal()
 {
    let mut fixture = Fixture::new(ValidationMethod::Webroot).await;
    let outcome = fixture.run(false).await.unwrap();
    let IssueOutcome::Completed { record, cleanup } = outcome else {
        panic!("expected completion");
    };
    assert_eq!(cleanup, Vec::<ChallengeMaterial>::new());
    assert!(
        record
            .authorizations
            .iter()
            .all(|auth| !auth.cleanup_pending)
    );
    assert!(
        !fixture
            .temp
            .path()
            .join(format!("www/.well-known/acme-challenge/{TOKEN}"))
            .exists()
    );
    let name = record.name.clone();
    let expected = record.solver_config.clone();
    // Release the lease and create a fresh renewal generation from the saved definition.
    drop(fixture.session.take());
    let session = fixture
        .store
        .renew_now(&name, &fixture.account)
        .await
        .unwrap();
    let renewal = session.generation().await.unwrap().record;
    assert_eq!(renewal.challenge, ChallengeKind::Http01);
    assert_eq!(renewal.solver_id, "webroot");
    assert_eq!(renewal.solver_config, expected);
    assert!(renewal.renewal_of.is_some());
    *fixture.generation.lock().unwrap() = fixture
        .temp
        .path()
        .join("certs/web")
        .join(renewal.generation_name());
    fixture.session = Some(session);
    let outcome = fixture.run(false).await.unwrap();
    assert!(matches!(outcome, IssueOutcome::Completed { .. }));
    assert_eq!(fixture.count("/orders/create").await, 2);
    assert_eq!(fixture.count("/http-challenge").await, 2);
}

#[tokio::test]
async fn webroot_cleanup_failure_preserves_issued_artifacts_and_durable_cleanup_instructions() {
    let mut fixture = Fixture::new(ValidationMethod::Webroot).await;
    fixture.publication_fault.store(1, Ordering::SeqCst);
    let outcome = fixture.run(false).await.unwrap();
    let IssueOutcome::Completed { record, cleanup } = outcome else {
        panic!("expected issued certificate");
    };
    assert_eq!(cleanup.len(), 1);
    assert!(record.authorizations[0].cleanup_pending);
    assert!(
        fixture
            .temp
            .path()
            .join("certs/web/in_use/fullchain.pem")
            .is_file()
    );
    assert_eq!(
        std::fs::read(
            fixture
                .temp
                .path()
                .join(format!("www/.well-known/acme-challenge/{TOKEN}"))
        )
        .unwrap(),
        b"changed by user"
    );
    let saved = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert!(saved.authorizations[0].cleanup_pending && !saved.unfinished());
    fixture.reopen().await;
    assert!(matches!(
        fixture.run(false).await.unwrap(),
        IssueOutcome::Completed { .. }
    ));
    assert_eq!(fixture.count("/orders/create").await, 1);
}

#[tokio::test]
async fn cancellation_after_webroot_publication_keeps_owned_files_and_resumes_without_new_order() {
    let mut fixture = Fixture::new(ValidationMethod::Webroot).await;
    let record = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let solver = CancelAfterPublication(adapter(&record, false, false, progress()).unwrap());
    let context = IssueExecution {
        max_polls: 30,
        context: ExecutionContext {
            deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(10)),
            ..execution()
        },
        poll_interval: Duration::from_millis(1),
    };
    assert!(matches!(
        fixture
            .service
            .run(
                fixture.session.as_mut().unwrap().as_mut(),
                &solver,
                &context
            )
            .await,
        Err(IssueError::Cancelled)
    ));
    assert_eq!(fixture.count("/http-challenge").await, 0);
    assert!(
        fixture
            .temp
            .path()
            .join(format!("www/.well-known/acme-challenge/{TOKEN}"))
            .is_file()
    );
    fixture.reopen().await;
    assert!(matches!(
        fixture.run(false).await.unwrap(),
        IssueOutcome::Completed { .. }
    ));
    assert_eq!(fixture.count("/orders/create").await, 1);
    assert!(
        !fixture
            .temp
            .path()
            .join(format!("www/.well-known/acme-challenge/{TOKEN}"))
            .exists()
    );
}

#[tokio::test]
async fn invalid_webroot_order_cleans_only_owned_unchanged_files_and_preserves_ca_problem() {
    for scenario in ["owned", "borrowed", "changed", "replaced"] {
        let mut fixture = Fixture::new(ValidationMethod::Webroot).await;
        let target = fixture
            .temp
            .path()
            .join(format!("www/.well-known/acme-challenge/{TOKEN}"));
        if scenario == "borrowed" {
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(
                &target,
                format!("{TOKEN}.{}", fixture.account.key_thumbprint),
            )
            .unwrap();
        }
        let key_path = fixture.generation.lock().unwrap().join("private-key.pk8");
        let key_before = std::fs::read(&key_path).unwrap();
        fixture.publish_then_cancel().await;
        assert!(
            target.is_file(),
            "cancellation must retain published material"
        );
        if scenario == "changed" {
            std::fs::write(&target, b"user changed content").unwrap();
        }
        if scenario == "replaced" {
            let content = std::fs::read(&target).unwrap();
            std::fs::remove_file(&target).unwrap();
            std::fs::write(&target, content).unwrap();
        }
        let public_before = std::fs::read(&target).unwrap();
        fixture.reopen().await;
        Mock::given(method("POST")).and(path("/order/1"))
            .respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce", "invalid").set_body_json(serde_json::json!({
                "status":"invalid","expires":"2099-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],
                "authorizations":[format!("{}/authorize",fixture.server.uri())],"finalize":format!("{}/finalize",fixture.server.uri()),
                "error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"HTTP validation returned 418"}
            }))).with_priority(1).mount(&fixture.server).await;
        let error = fixture.run(false).await.err().unwrap();
        let IssueError::InvalidOrder {
            problem: Some(problem),
        } = error
        else {
            panic!("expected original invalid order problem");
        };
        assert_eq!(
            problem.detail.as_deref(),
            Some("HTTP validation returned 418")
        );
        let saved = fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        assert!(!saved.resume_candidate());
        assert_eq!(
            saved.authorizations[0].cleanup_pending,
            scenario == "changed"
        );
        if scenario == "owned" {
            assert!(!target.exists());
        } else {
            assert_eq!(std::fs::read(&target).unwrap(), public_before, "{scenario}");
        }
        let receipts = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".aster-acme-")
            })
            .count();
        assert_eq!(receipts, usize::from(scenario == "changed"));
        assert_eq!(std::fs::read(&key_path).unwrap(), key_before);
        assert!(
            fixture
                .generation
                .lock()
                .unwrap()
                .join("request.der")
                .is_file()
        );
        assert_eq!(fixture.count("/orders/create").await, 1);
        assert_eq!(fixture.count("/http-challenge").await, 0);
    }
}
