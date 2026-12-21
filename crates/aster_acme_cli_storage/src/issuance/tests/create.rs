use crate::issuance::tests::*;

#[tokio::test]
async fn unknown_creation_outcome_is_never_reposted_and_material_survives() {
    let fixture = fixture().await;
    Mock::given(method("POST"))
        .and(path("/vendor/create"))
        .respond_with(ResponseTemplate::new(201).set_delay(Duration::from_secs(3)))
        .expect(1)
        .mount(&fixture.server)
        .await;
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let initial = session.generation().await.unwrap().record;
    let mut execution = execution();
    execution.context.deadline =
        aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(1));
    assert!(
        fixture
            .service
            .run(session.as_mut(), &Dns(false), &execution)
            .await
            .is_err()
    );
    drop(session);
    let mut session = fixture
        .store
        .open(&initial.name, &initial.operation_id)
        .await
        .unwrap();
    assert!(matches!(
        fixture
            .service
            .run(
                session.as_mut(),
                &Dns(false),
                &crate::issuance::tests::execution()
            )
            .await,
        Err(IssueError::CreationUncertain)
    ));
    assert!(session.csr().await.is_ok());
}

#[tokio::test]
async fn names_generations_locks_and_material_tampering_have_explicit_boundaries() {
    for value in ["", "..", "../escape", "a/b", "A.com", "*.a.*", "a\\b"] {
        assert!(CertificateName::new(value).is_err());
    }
    let fixture = fixture().await;
    let first = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = first.generation().await.unwrap().record;
    // An open session holds the certificate lease for its whole lifetime.
    let lock = toml_file::object_lock(
        &fixture.store.root,
        toml_file::ObjectKind::Certificate,
        record.name.as_str(),
    )
    .unwrap();
    // Exclusive: even a shared reader cannot take it.
    assert_eq!(
        toml_file::round(
            &toml_file::open_lock(&lock).unwrap(),
            toml_file::LockMode::Shared
        ),
        Ok(toml_file::Round::Held)
    );
    // A renewal waits for the open session's lease and proceeds once it is dropped.
    complete(&fixture, first.as_ref()).await;
    let name = request().name;
    let mut renewal = Box::pin(fixture.store.renew_now(&name, &fixture.account));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut renewal)
            .await
            .is_err(),
        "a renewal must wait for the open session"
    );
    drop(first);
    let second = renewal.await.unwrap();
    assert_ne!(
        record.operation_id,
        second.generation().await.unwrap().record.operation_id
    );
    drop(second);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
    let path = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name())
        .join("request.der");
    atomic_write(&path, b"changed").unwrap();
    assert!(
        fixture
            .store
            .open(&record.name, &record.operation_id)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn malformed_order_and_wrong_identifier_keep_location_but_never_notify_challenges() {
    for case in 0..4 {
        let fixture = fixture().await;
        let mut body = order(&fixture.server, "pending", Some("2099-01-01T00:00:00Z"));
        match case {
            0 => body["expires"] = serde_json::Value::Null,
            1 => body["identifiers"][0]["value"] = serde_json::json!("attacker.example"),
            2 => {
                body["authorizations"] = serde_json::json!([
                    format!("{}/auth/0", fixture.server.uri()),
                    format!("{}/auth/0", fixture.server.uri())
                ]);
            }
            3 => body["expires"] = serde_json::json!("not-rfc3339"),
            _ => unreachable!(),
        }
        mount_creation(&fixture, body).await;
        let mut session = fixture
            .store
            .create(&request(), &fixture.account)
            .await
            .unwrap();
        assert!(
            fixture
                .service
                .run(session.as_mut(), &Dns(true), &execution())
                .await
                .is_err()
        );
        let saved = fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .remove(0);
        assert!(saved.record.lifecycle.order_url().is_some());
        assert!(matches!(
            saved.record.lifecycle,
            IssueLifecycle::Authorizing { .. }
        ));
        assert!(
            !fixture
                .server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| request.url.path().starts_with("/challenge"))
        );
    }
}

#[tokio::test]
async fn expired_authorization_stops_before_dns_publication_or_notification() {
    let fixture = fixture().await;
    mount_flow(&fixture).await;
    let url = format!("{}/challenge/0", fixture.server.uri());
    Mock::given(method("POST")).and(path("/auth/0")).respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce","expired_auth").set_body_json(serde_json::json!({"identifier":{"type":"dns","value":"example.com"},"status":"pending","expires":"2000-01-01T00:00:00Z","challenges":[{"type":"dns-01","url":url,"status":"pending","token":"long-enough-opaque-token-0"}]}))).with_priority(1).mount(&fixture.server).await;
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    assert!(matches!(
        fixture
            .service
            .run(session.as_mut(), &Dns(true), &execution())
            .await,
        Err(IssueError::Expired)
    ));
    assert!(
        !fixture
            .server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path().starts_with("/challenge"))
    );
}

#[tokio::test]
async fn bad_nonce_resigns_the_same_new_order_without_creating_a_second_generation() {
    let fixture = fixture().await;
    Mock::given(method("POST"))
        .and(path("/vendor/create"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("Replay-Nonce", "replacement")
                .set_body_json(serde_json::json!({"type":"urn:ietf:params:acme:error:badNonce"})),
        )
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&fixture.server)
        .await;
    mount_flow(&fixture).await;
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    assert!(matches!(
        fixture
            .service
            .run(session.as_mut(), &Dns(false), &execution())
            .await
            .unwrap(),
        IssueOutcome::ActionRequired { .. }
    ));
    let requests = fixture.server.received_requests().await.unwrap();
    let posts = requests
        .iter()
        .filter(|request| request.url.path() == "/vendor/create")
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 2);
    let first: FlattenedJws = serde_json::from_slice(&posts[0].body).unwrap();
    let second: FlattenedJws = serde_json::from_slice(&posts[1].body).unwrap();
    assert_eq!(first.payload, second.payload);
    assert_ne!(first.signature, second.signature);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn selected_dns01_requires_its_own_valid_token_even_when_extensions_are_ignored() {
    for token in [
        None,
        Some(serde_json::Value::Null),
        Some(serde_json::json!(17)),
        Some(serde_json::json!("short")),
        Some(serde_json::json!("not-a-valid-token-with-padding=")),
    ] {
        let fixture = fixture().await;
        mount_flow(&fixture).await;
        let mut resource = serde_json::json!({"identifier":{"type":"dns","value":"example.com"},"status":"pending","expires":"2099-01-01T00:00:00Z","challenges":[
            {"type":"dns-persist-01","url":format!("{}/persist",fixture.server.uri()),"status":"pending","issuer-domain-names":["letsencrypt.org"]},
            {"type":"dns-01","url":format!("{}/challenge/0",fixture.server.uri()),"status":"pending"}
        ]});
        if let Some(token) = token {
            resource["challenges"][1]["token"] = token;
        }
        Mock::given(method("POST"))
            .and(path("/auth/0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Replay-Nonce", "malformed_selected")
                    .set_body_json(resource),
            )
            .with_priority(1)
            .mount(&fixture.server)
            .await;
        let mut session = fixture
            .store
            .create(&request(), &fixture.account)
            .await
            .unwrap();
        assert!(
            fixture
                .service
                .run(session.as_mut(), &Dns(true), &execution())
                .await
                .is_err()
        );
        assert!(
            !fixture
                .server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| request.url.path().starts_with("/challenge")
                    || request.url.path() == "/persist")
        );
    }
}

#[derive(Default)]
struct Events(std::sync::Mutex<Vec<aster_acme::issuance::progress::IssueEvent>>);
impl aster_acme::issuance::progress::IssueObserver for Events {
    fn observe(&self, event: &aster_acme::issuance::progress::IssueEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}
impl aster_acme::issuance::workflow::WorkflowObserver for Events {}

#[tokio::test]
async fn issuance_reports_typed_progress_in_order_without_private_or_txt_material() {
    use aster_acme::issuance::progress::IssueEvent;
    let mut fixture = fixture().await;
    mount_flow(&fixture).await;
    let events = Arc::new(Events::default());
    fixture.service = Arc::new(
        Arc::try_unwrap(fixture.service)
            .ok()
            .unwrap()
            .with_observer(events.clone()),
    );
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let IssueOutcome::ActionRequired { records, .. } = fixture
        .service
        .run(session.as_mut(), &Dns(false), &execution())
        .await
        .unwrap()
    else {
        panic!("expected publication action");
    };
    let observed = events.0.lock().unwrap();
    assert!(matches!(observed[0], IssueEvent::CreatingOrder { .. }));
    assert!(matches!(observed[1], IssueEvent::OrderCreated { .. }));
    assert!(observed.iter().any(|event| matches!(
        event,
        IssueEvent::OrderObserved {
            status: aster_acme_core::protocol::OrderStatus::Pending
        }
    )));
    assert!(matches!(
        observed.last().unwrap(),
        IssueEvent::PublicationRequired { count: 2, .. }
    ));
    let formatted = format!("{observed:?}");
    for requirement in records {
        if let ChallengeMaterial::Dns01(record) = requirement {
            assert!(!formatted.contains(&record.txt_value));
        }
    }
    assert!(!observed.iter().any(|event| matches!(
        event,
        IssueEvent::ValidationSubmitted { .. }
            | IssueEvent::Finalizing
            | IssueEvent::CertificateSaved { .. }
    )));
}

#[tokio::test]
async fn new_managed_name_is_exclusive_and_duplicate_new_issue_preserves_definition_and_keys() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    let slot = fixture.store.slot(&record.name);
    let key_path = slot.join(record.generation_name()).join("private-key.pk8");
    let key = fs::read(&key_path).unwrap();
    let definition = fs::read(slot.join("cert.toml")).unwrap();
    drop(session);
    assert!(
        matches!(fixture.store.create(&request(),&fixture.account).await,Err(IssueError::NameAlreadyExists(name)) if name==record.name)
    );
    assert_eq!(fs::read(slot.join("cert.toml")).unwrap(), definition);
    assert_eq!(fs::read(&key_path).unwrap(), key);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    let mut other = request();
    other.name = CertificateName::new("example.com-other").unwrap();
    fixture
        .store
        .create(&other, &fixture.account)
        .await
        .unwrap();
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn concurrent_new_issue_claims_exactly_one_managed_name_under_the_certificate_lock() {
    let fixture = fixture().await;
    let store = Arc::new(CliIssueStore::new(fixture.temp.path().into()));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let store = store.clone();
        let account = fixture.account.clone();
        handles.push(tokio::spawn(async move {
            match store.create(&request(), &account).await {
                Ok(session) => {
                    let record = session.generation().await.unwrap().record;
                    drop(session);
                    Ok(record.operation_id)
                }
                Err(error) => Err(error),
            }
        }));
    }
    let mut created = 0;
    let mut collisions = 0;
    for handle in handles {
        match handle.await.unwrap() {
            Ok(_) => created += 1,
            Err(IssueError::NameAlreadyExists(_)) => collisions += 1,
            Err(error) => panic!("unexpected allocation error: {error}"),
        }
    }
    assert_eq!((created, collisions), (1, 1));
    assert_eq!(store.query(IssueQuery::default()).await.unwrap().len(), 1);
}
