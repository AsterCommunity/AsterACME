//! Invalid challenges and orders, poll budgets and recovery candidates.

use crate::commands::cert::validation::tests::flow::*;

#[tokio::test]
async fn malformed_unoffered_and_expired_http_challenges_never_publish_files_or_acknowledge() {
    for case in 0..4 {
        let mut fixture = Fixture::new(ValidationMethod::Webroot).await;
        let mut challenge = serde_json::json!({"type":"http-01","url":format!("{}/http-challenge",fixture.server.uri()),"status":"pending","token":TOKEN});
        let mut expires = "2099-01-01T00:00:00Z";
        match case {
            0 => challenge["token"] = serde_json::Value::Null,
            1 => challenge["token"] = serde_json::json!("../../invalid"),
            2 => challenge["type"] = serde_json::json!("dns-01"),
            3 => expires = "2000-01-01T00:00:00Z",
            _ => panic!("unknown case"),
        }
        Mock::given(method("POST")).and(path("/authorize")).respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce","malformed").set_body_json(serde_json::json!({"identifier":{"type":"dns","value":"example.com"},"status":"pending","expires":expires,"challenges":[challenge]}))).with_priority(1).mount(&fixture.server).await;
        assert!(fixture.run(false).await.is_err(), "case {case}");
        assert_eq!(fixture.count("/http-challenge").await, 0);
        assert!(!fixture.temp.path().join("www/.well-known").exists());
        assert_eq!(fixture.count("/orders/create").await, 1);
    }
}

#[tokio::test]
async fn expired_invalid_or_csr_rejected_requests_are_not_automatic_recovery_candidates() {
    let fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    let record = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    let request = IssueRequest {
        chain_selection: None,
        name: record.name.clone(),
        identifiers: record.identifiers.clone(),
        profile: None,
        key_algorithm: record.key_algorithm,
        account_name: record.account_name.clone(),
        challenge: record.challenge,
        solver_id: record.solver_id.clone(),
        solver_config: record.solver_config.clone(),
    };
    let now = time::OffsetDateTime::now_utc();
    for case in 0..3 {
        let mut other = record.clone();
        if case == 0 {
            other.finalize_rejection = Some(serde_json::from_value(serde_json::json!({"status":400,"retry_at":null,"problem":{"type":"urn:ietf:params:acme:error:badCSR","detail":"rejected","instance":null}})).unwrap());
        } else {
            other.order = Some(serde_json::from_value(serde_json::json!({"status":if case == 1 { "invalid" } else { "pending" },"expires":"2000-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":[],"finalize":"https://ca.example/finalize"})).unwrap());
        }
        assert!(!other.matches_unfinished_request(&request, &fixture.account, now));
    }
}

#[tokio::test]
async fn poll_budget_is_exact_preserves_checkpoint_and_resume_does_not_create_another_order() {
    let mut fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    assert!(matches!(
        fixture.run(true).await.unwrap(),
        IssueOutcome::ActionRequired { .. }
    ));
    // Keep the order pending regardless of successful challenge acknowledgement.
    Mock::given(method("POST")).and(path("/order/1")).respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce","pending").insert_header("Retry-After","0").set_body_json(serde_json::json!({"status":"pending","expires":"2099-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":[format!("{}/authorize",fixture.server.uri())],"finalize":format!("{}/finalize",fixture.server.uri())}))).with_priority(1).mount(&fixture.server).await;
    let before = fixture.count("/order/1").await;
    let solver = adapter(
        &fixture
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record,
        false,
        true,
        progress(),
    )
    .unwrap();
    let execution = IssueExecution {
        max_polls: 2,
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
                solver.as_ref(),
                &execution
            )
            .await,
        Err(IssueError::PollLimit {
            completed: 2,
            limit: 2
        })
    ));
    assert_eq!(fixture.count("/order/1").await - before, 2);
    assert_eq!(fixture.count("/orders/create").await, 1);
    let record = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert_eq!(
        record.poll_wait_source,
        Some(aster_acme::issuance::PollWaitSource::RetryAfter)
    );
    fixture.reopen().await;
    for invalid in [0, 1001] {
        let execution = IssueExecution {
            max_polls: invalid,
            context: crate::commands::cert::validation::tests::execution(),
            poll_interval: Duration::from_millis(1),
        };
        assert!(
            fixture
                .service
                .run(
                    fixture.session.as_mut().unwrap().as_mut(),
                    solver.as_ref(),
                    &execution
                )
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn invalid_order_problem_is_saved_and_recovery_fails_offline_without_more_requests() {
    let mut fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    assert!(matches!(
        fixture.run(true).await.unwrap(),
        IssueOutcome::ActionRequired { .. }
    ));
    Mock::given(method("POST")).and(path("/order/1")).respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce","invalid").set_body_json(serde_json::json!({
        "status":"invalid","expires":"2099-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],
        "authorizations":[format!("{}/authorize",fixture.server.uri())],"finalize":format!("{}/finalize",fixture.server.uri()),
        "error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"HTTP validation returned 404 for example.com"}
    }))).with_priority(1).mount(&fixture.server).await;
    let error = fixture.run(true).await.err().unwrap();
    assert!(matches!(
        error,
        IssueError::InvalidOrder { problem: Some(_) }
    ));
    let record = fixture
        .session
        .as_ref()
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert!(!record.resume_candidate());
    assert_eq!(
        record.failure_problem().unwrap().detail.as_deref(),
        Some("HTTP validation returned 404 for example.com")
    );
    let before = fixture.server.received_requests().await.unwrap().len();
    assert!(matches!(
        record.check_recovery(time::OffsetDateTime::now_utc()),
        Err(IssueError::InvalidOrder { .. })
    ));
    assert!(matches!(
        fixture.run(true).await,
        Err(IssueError::InvalidOrder { .. })
    ));
    assert_eq!(
        fixture.server.received_requests().await.unwrap().len(),
        before
    );
}

#[tokio::test]
async fn invalid_order_without_top_level_error_preserves_challenge_problem() {
    let mut fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    assert!(matches!(
        fixture.run(true).await.unwrap(),
        IssueOutcome::ActionRequired { .. }
    ));
    Mock::given(method("POST")).and(path("/order/1")).respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce","invalid").set_body_json(serde_json::json!({
        "status":"invalid","expires":"2099-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":[format!("{}/authorize",fixture.server.uri())],"finalize":format!("{}/finalize",fixture.server.uri())
    }))).with_priority(1).mount(&fixture.server).await;
    Mock::given(method("POST")).and(path("/authorize")).respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce","invalid_auth").set_body_json(serde_json::json!({
        "identifier":{"type":"dns","value":"example.com"},"status":"invalid","expires":"2099-01-01T00:00:00Z","challenges":[{"type":"http-01","url":format!("{}/http-challenge",fixture.server.uri()),"status":"invalid","token":TOKEN,
        "error":{"type":"urn:ietf:params:acme:error:connection","detail":"Connection refused at port 80"}}]
    }))).with_priority(1).mount(&fixture.server).await;
    let error = fixture.run(true).await.err().unwrap();
    let IssueError::InvalidOrder {
        problem: Some(problem),
    } = error
    else {
        panic!("expected enriched invalid problem");
    };
    assert_eq!(
        problem.detail.as_deref(),
        Some("Connection refused at port 80")
    );
    assert_eq!(fixture.count("/http-challenge").await, 0);
}
