//! Saved definitions: profiles, solver configuration and similar-order matching.

use crate::commands::cert::validation::tests::flow::*;

#[tokio::test]
async fn selected_profile_flows_through_new_order_and_is_fixed_for_resume() {
    for resume in [false, true] {
        let mut fixture = Fixture::for_identifier(
            ValidationMethod::Webroot,
            Identifier::Dns(DnsIdentifier::new("example.com").unwrap()),
            Some("shortlived"),
        )
        .await;
        if resume {
            // A mid-flight restart keeps the saved selection without replaying newOrder.
            let saved = fixture.saved().await;
            assert_eq!(saved.profile.as_deref(), Some("shortlived"));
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
            assert_eq!(fixture.count("/orders/create").await, 1);
            fixture.reopen().await;
        }
        let outcome = fixture.run(true).await.unwrap();
        let IssueOutcome::Completed { record, .. } = outcome else {
            panic!("expected completed profile order");
        };
        assert_eq!(record.profile.as_deref(), Some("shortlived"));
        // Draft-ietf-acme-profiles §4: the newOrder payload carries the
        // singular profile field with the advertised name.
        let created = fixture
            .server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|request| request.url.path() == "/orders/create")
            .expect("newOrder request captured");
        let jws: FlattenedJws = serde_json::from_slice(&created.body).unwrap();
        let payload: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jws.payload).unwrap()).unwrap();
        assert_eq!(payload["profile"], serde_json::json!("shortlived"));
        assert_eq!(fixture.count("/orders/create").await, 1);
    }
}

#[tokio::test]
async fn unadvertised_profiles_fail_before_any_order_or_side_effect() {
    let mut fixture = Fixture::for_identifier(
        ValidationMethod::Webroot,
        Identifier::Dns(DnsIdentifier::new("example.com").unwrap()),
        Some("classic-premium"),
    )
    .await;
    let saved = fixture.saved().await;
    let solver = adapter(&saved, false, true, progress()).unwrap();
    let Err(error) = fixture
        .service
        .run(
            fixture.session.as_mut().unwrap().as_mut(),
            solver.as_ref(),
            &IssueExecution {
                max_polls: 30,
                context: ExecutionContext {
                    deadline: aster_acme::solver::Deadline::At(
                        Instant::now() + Duration::from_secs(10),
                    ),
                    ..execution()
                },
                poll_interval: Duration::from_millis(1),
            },
        )
        .await
    else {
        panic!("unadvertised profile must fail before issuance");
    };
    let text = error.to_string();
    assert!(text.contains("classic-premium"), "{text}");
    assert!(text.contains("classic, shortlived"), "{text}");
    assert_eq!(fixture.count("/orders/create").await, 0);
    assert_eq!(fixture.count("/http-challenge").await, 0);
}

#[tokio::test]
async fn mismatched_solver_fails_before_any_order_or_acknowledgement() {
    let mut fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    let context = IssueExecution {
        max_polls: 30,
        context: ExecutionContext {
            deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(10)),
            ..execution()
        },

        poll_interval: Duration::from_millis(1),
    };
    assert!(
        fixture
            .service
            .run(
                fixture.session.as_mut().unwrap().as_mut(),
                &crate::commands::cert::validation::manual::Manual {
                    reusable: Vec::new(),
                    method: ChallengeKind::Dns01,
                    saved: false,
                    interactive: false,
                    yes: false,
                    progress: progress(),
                    prompt: std::sync::Mutex::new(None),
                },
                &context
            )
            .await
            .is_err()
    );
    assert_eq!(fixture.count("/orders/create").await, 0);
}

#[tokio::test]
async fn saved_http_token_changes_are_rejected_before_publication_or_acknowledgement() {
    let mut fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    let outcome = fixture.run(true).await.unwrap();
    let IssueOutcome::ActionRequired { record, .. } = outcome else {
        panic!("expected pending");
    };
    let key = std::fs::read(fixture.generation.lock().unwrap().join("private-key.pk8")).unwrap();
    fixture.reopen().await;
    Mock::given(method("POST")).and(path("/authorize")).respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce","changed").set_body_json(serde_json::json!({
        "identifier":{"type":"dns","value":"example.com"},"status":"pending","expires":"2099-01-01T00:00:00Z",
        "challenges":[{"type":"http-01","url":format!("{}/http-challenge",fixture.server.uri()),"status":"pending","token":"different-opaque-token-long-enough"}]
    }))).with_priority(1).mount(&fixture.server).await;
    assert!(matches!(
        fixture.run(true).await,
        Err(IssueError::InvalidInput("saved challenge material changed"))
    ));
    assert_eq!(fixture.count("/orders/create").await, 1);
    assert_eq!(fixture.count("/http-challenge").await, 0);
    assert_eq!(
        std::fs::read(fixture.generation.lock().unwrap().join("private-key.pk8")).unwrap(),
        key
    );
    let saved = fixture.saved().await;
    assert_eq!(
        saved.authorizations[0].validation_requirement,
        record.authorizations[0].validation_requirement
    );
}

#[tokio::test]
async fn saved_method_and_implementation_configuration_cannot_be_changed_on_open_or_save() {
    use aster_acme::storage::issuance::{CertStoreError, StoreFile};
    for change_configuration in [false, true] {
        let mut fixture = Fixture::new(ValidationMethod::Webroot).await;
        let mut record = fixture.saved().await;
        if change_configuration {
            record.solver_config = configuration(ValidationMethod::ManualHttp, None, None).unwrap();
        } else {
            record.challenge = ChallengeKind::Dns01;
        }
        let path = fixture.generation.lock().unwrap().join("operation.toml");
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(matches!(
            fixture.session.as_ref().unwrap().save(&record).await,
            Err(IssueError::Store(CertStoreError::Corrupt {
                file: StoreFile::Journal,
                detail: "the saved issuance identity changed",
                ..
            }))
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        drop(fixture.session.take());
        // Alter one field of the actual journal. A decoder error is not evidence
        // that the certificate definition check ran.
        let mut journal: toml::Table = before.parse().unwrap();
        assert_eq!(journal["version"].as_integer(), Some(2));
        let operation = journal["operation"].as_table_mut().unwrap();
        if change_configuration {
            operation.insert(
                "solver_config".into(),
                toml::Value::try_from(&record.solver_config).unwrap(),
            );
        } else {
            operation.insert(
                "challenge".into(),
                toml::Value::try_from(record.challenge).unwrap(),
            );
        }
        std::fs::write(&path, toml::to_string(&journal).unwrap()).unwrap();
        assert!(matches!(
            fixture.store.open(&record.name, &record.operation_id).await,
            Err(IssueError::Store(CertStoreError::Corrupt {
                file: StoreFile::Journal,
                detail: "the journal does not match its path",
                ..
            }))
        ));
        assert_eq!(fixture.count("/orders/create").await, 0);
    }
}

#[tokio::test]
async fn similarity_requires_a_complete_resumable_definition_and_ignores_domain_order() {
    let fixture = Fixture::new(ValidationMethod::Webroot).await;
    let mut record = fixture.saved().await;
    record.identifiers.push(Identifier::Dns(
        DnsIdentifier::new("www.example.com").unwrap(),
    ));
    let mut request = IssueRequest {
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
    request.identifiers.reverse();
    let now = time::OffsetDateTime::now_utc();
    assert!(record.matches_unfinished_request(&request, &fixture.account, now));
    for case in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11] {
        let mut other = record.clone();
        match case {
            0 => other.account_id = "replaced".into(),
            1 => other.account_name = "other".into(),
            2 => other.account_url = AcmeUrl::new("https://other.example/account").unwrap(),
            3 => other.directory = AcmeUrl::new("https://other.example/directory").unwrap(),
            4 => other.challenge = ChallengeKind::Dns01,
            5 => other.solver_id = "manual_http".into(),
            6 => {
                other.solver_config =
                    configuration(ValidationMethod::ManualHttp, None, None).unwrap();
            }
            7 => other.key_algorithm = aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP384,
            8 => other.identifiers.pop().map(|_| ()).unwrap(),
            9 => {
                other.lifecycle = aster_acme::issuance::IssueLifecycle::Completed {
                    order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order")
                        .unwrap(),
                }
            }
            11 => {
                other.revocation = crate::commands::cert::render::tests::revocation_in(
                    aster_acme_core::revocation::RevocationState::Pending,
                );
            }
            _ => panic!("unknown test case"),
        }
        assert!(
            !other.matches_unfinished_request(&request, &fixture.account, now),
            "case {case}"
        );
    }
}

#[tokio::test]
async fn similar_order_decision_does_not_allocate_a_key_or_contact_a_ca() {
    let mut fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    let outcome = fixture.run(true).await.unwrap();
    let IssueOutcome::ActionRequired { record, .. } = outcome else {
        panic!("expected pending");
    };
    let before = std::fs::read(fixture.generation.lock().unwrap().join("private-key.pk8")).unwrap();
    let requests = fixture.server.received_requests().await.unwrap().len();
    let output = crate::common::session::OutputSession::new(true);
    assert!(crate::commands::cert::similar::choose(vec![*record.clone()], false, &output).is_err());
    let selected = crate::commands::cert::similar::choose(vec![*record], true, &output)
        .unwrap()
        .unwrap();
    assert_eq!(selected.challenge, ChallengeKind::Http01);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        fixture.server.received_requests().await.unwrap().len(),
        requests
    );
    assert_eq!(
        std::fs::read(fixture.generation.lock().unwrap().join("private-key.pk8")).unwrap(),
        before
    );
}

#[tokio::test]
async fn matching_includes_every_unfinished_phase_but_unconfirmed_creation_never_reposts() {
    use aster_acme::issuance::IssueLifecycle as L;
    let mut fixture = Fixture::new(ValidationMethod::ManualHttp).await;
    let mut record = fixture.saved().await;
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
    let order_url = AcmeUrl::new("https://ca.example/order").unwrap();
    for phase in [
        L::Planned,
        L::OrderIntentSaved,
        L::Authorizing {
            order_url: order_url.clone(),
        },
        L::AwaitingOrderReady {
            order_url: order_url.clone(),
        },
        L::FinalizeDeferred {
            order_url: order_url.clone(),
        },
        L::FinalizeSubmitted {
            order_url: order_url.clone(),
        },
        L::AwaitingCertificate {
            order_url: order_url.clone(),
        },
        L::Downloading {
            order_url: order_url.clone(),
        },
        L::Promoting { order_url },
    ] {
        record.lifecycle = phase.clone();
        assert!(
            record.matches_unfinished_request(
                &request,
                &fixture.account,
                time::OffsetDateTime::now_utc()
            ),
            "{phase:?}"
        );
    }
    record.lifecycle = L::OrderIntentSaved;
    fixture
        .session
        .as_ref()
        .unwrap()
        .save(&record)
        .await
        .unwrap();
    assert!(record.matches_unfinished_request(
        &request,
        &fixture.account,
        time::OffsetDateTime::now_utc()
    ));
    fixture.reopen().await;
    assert!(matches!(
        fixture.run(true).await,
        Err(IssueError::CreationUncertain)
    ));
    assert_eq!(fixture.count("/orders/create").await, 0);
    assert!(
        fixture
            .generation
            .lock()
            .unwrap()
            .join("private-key.pk8")
            .exists()
    );
}
