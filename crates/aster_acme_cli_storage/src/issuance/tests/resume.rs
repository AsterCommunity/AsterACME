use crate::issuance::tests::*;

#[tokio::test]
async fn order_and_authorization_extension_nulls_roundtrip_through_journal() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let mut record = session.generation().await.unwrap().record;
    record.order = Some(
        serde_json::from_value(serde_json::json!({
            "status":"pending",
            "identifiers":[{"type":"dns","value":"example.com"}],
            "authorizations":[],
            "finalize":"https://ca.example/finalize",
            "futureExtension":{"nullable":null,"values":[null,true,{"nested":null}]}
        }))
        .unwrap(),
    );
    record.authorizations = vec![
        serde_json::from_value(serde_json::json!({
            "url":"https://ca.example/auth/1",
            "resource":{
                "identifier":{"type":"dns","value":"example.com"},
                "status":"pending",
                "wildcard":false,
                "challenges":[{
                    "type":"dns-01",
                    "url":"https://ca.example/challenge/1",
                    "status":"pending",
                    "token":"saved-token",
                    "x-ca-challenge":[null]
                }],
                "x-ca-evidence":[null]
            },
            "cleanup_pending":false,
            "acknowledgement":"not_submitted"
        }))
        .unwrap(),
    ];
    session.save(&record).await.unwrap();
    drop(session);

    let restored = fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert_eq!(
        serde_json::to_value(&restored.order).unwrap(),
        serde_json::to_value(&record.order).unwrap(),
    );
    assert_eq!(
        serde_json::to_value(&restored.authorizations).unwrap(),
        serde_json::to_value(&record.authorizations).unwrap(),
    );

    // Version-one journals written before JSON snapshots stored authorization
    // objects inline. Keep reading that layout when the snapshot is absent.
    let mut legacy = restored;
    legacy.order = None;
    legacy.authorizations[0].resource.challenges.clear();
    legacy.authorizations[0]
        .resource
        .extensions
        .insert("x-ca-evidence".into(), serde_json::json!(["legacy"]));
    let legacy_text = toml::to_string_pretty(&Journal {
        version: JOURNAL_VERSION,
        operation: &legacy,
        order_json: None,
        authorizations_json: None,
    })
    .unwrap();
    let legacy_path = fixture
        .temp
        .path()
        .join("certs/example.com")
        .join(legacy.generation_name())
        .join("operation.toml");
    std::fs::write(&legacy_path, legacy_text).unwrap();
    assert_eq!(
        read_journal(&legacy_path).unwrap().authorizations[0]
            .resource
            .extensions["x-ca-evidence"],
        serde_json::json!(["legacy"])
    );

    let too_many = serde_json::to_string(&vec![legacy.authorizations[0].clone(); 101]).unwrap();
    for encoded in ["invalid JSON".to_owned(), "{}".to_owned(), too_many] {
        let text = toml::to_string_pretty(&Journal {
            version: JOURNAL_VERSION,
            operation: &legacy,
            order_json: None,
            authorizations_json: Some(encoded),
        })
        .unwrap();
        std::fs::write(&legacy_path, &text).unwrap();
        assert!(read_journal(&legacy_path).is_err());
        assert_eq!(std::fs::read_to_string(&legacy_path).unwrap(), text);
    }
}

#[tokio::test]
async fn manual_dns_yields_then_resumes_to_validated_certificate_without_recreating_order() {
    let fixture = fixture().await;
    let stage = mount_flow(&fixture).await;
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let initial = session.generation().await.unwrap().record;
    let outcome = fixture
        .service
        .run(session.as_mut(), &Dns(false), &execution())
        .await
        .unwrap();
    let IssueOutcome::ActionRequired { record, records } = outcome else {
        panic!("expected manual action")
    };
    assert_eq!(records.len(), 2);
    assert_eq!(stage.load(Ordering::SeqCst), 0);
    let generation = fixture
        .store
        .slot(&initial.name)
        .join(initial.generation_name());
    assert_current_journal_schema(&generation, true, true);
    let key_before = fs::read(generation.join("private-key.pk8")).unwrap();
    let csr_before = fs::read(generation.join("request.der")).unwrap();
    let chain = leaf_for(&generation, &initial.identifiers);
    Mock::given(method("POST"))
        .and(path("/certificate"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "certificate")
                .insert_header("Content-Type", "application/pem-certificate-chain")
                .set_body_raw(chain.clone(), "application/pem-certificate-chain"),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    let valid = order(&fixture.server, "valid", Some("2099-01-01T00:00:00Z"));
    let observed = stage.clone();
    let expected_csr = csr_before.clone();
    Mock::given(method("POST"))
        .and(path("/finalize/custom"))
        .respond_with(move |request: &wiremock::Request| {
            let outer: FlattenedJws = serde_json::from_slice(&request.body).unwrap();
            let payload: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(outer.payload).unwrap()).unwrap();
            assert_eq!(
                URL_SAFE_NO_PAD
                    .decode(payload["csr"].as_str().unwrap())
                    .unwrap(),
                expected_csr
            );
            observed.store(3, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "finalized")
                .insert_header("Retry-After", "0")
                .set_body_json(valid.clone())
        })
        .expect(1)
        .mount(&fixture.server)
        .await;
    drop(session);
    let restarted = CliIssueStore::new(fixture.temp.path().into());
    let mut session = restarted
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
    let outcome = fixture
        .service
        .run(session.as_mut(), &Dns(true), &execution())
        .await
        .unwrap();
    assert!(matches!(outcome, IssueOutcome::Completed { .. }));
    assert_eq!(
        fs::read(generation.join("private-key.pk8")).unwrap(),
        key_before
    );
    assert_eq!(
        fs::read(generation.join("request.der")).unwrap(),
        csr_before
    );
    assert_eq!(
        fs::read_to_string(generation.join("fullchain.pem")).unwrap(),
        chain
    );
    assert_current_journal_schema(&generation, true, true);
    assert_eq!(
        selection(&fixture.store.slot(&initial.name))
            .unwrap()
            .cert
            .in_use,
        Some(initial.operation_id)
    );
    let saved = restarted.query(IssueQuery::default()).await.unwrap();
    assert_eq!(saved.len(), 1);
    assert!(matches!(saved[0].record.phase, IssuancePhase::Completed));
    assert!(saved[0].record.certificate_not_after().is_some());
}

#[tokio::test]
async fn expired_order_is_retained_and_force_cannot_advance_it() {
    let fixture = fixture().await;
    let expired = order(&fixture.server, "pending", Some("2000-01-01T00:00:00Z"));
    mount_creation(&fixture, expired.clone()).await;
    Mock::given(method("POST"))
        .and(path("/order/custom"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "expired")
                .set_body_json(expired),
        )
        .mount(&fixture.server)
        .await;
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let execution = execution();
    assert!(matches!(
        fixture
            .service
            .run(session.as_mut(), &Dns(true), &execution)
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
async fn cancellation_and_pending_finalization_never_replay_a_mutation() {
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let mut record = session.generation().await.unwrap().record;
    record.new_order_intent_saved = true;
    record.order_url =
        Some(AcmeUrl::new(&format!("{}/order/custom", fixture.server.uri())).unwrap());
    record.order = Some(
        serde_json::from_value(order(
            &fixture.server,
            "ready",
            Some("2099-01-01T00:00:00Z"),
        ))
        .unwrap(),
    );
    record.finalize_submitted = SubmissionState::Submitted;
    session.save(&record).await.unwrap();
    drop(session);
    Mock::given(method("POST"))
        .and(path("/order/custom"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "ready")
                .insert_header("Retry-After", "1")
                .set_body_json(order(
                    &fixture.server,
                    "ready",
                    Some("2099-01-01T00:00:00Z"),
                )),
        )
        .mount(&fixture.server)
        .await;
    let mut session = fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
    let mut execution = execution();
    execution.context.deadline =
        aster_acme::solver::Deadline::At(Instant::now() + Duration::from_millis(250));
    assert!(matches!(
        fixture
            .service
            .run(session.as_mut(), &Dns(true), &execution)
            .await,
        Err(IssueError::TimedOut)
    ));
    assert!(
        !fixture
            .server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path().starts_with("/finalize"))
    );
    execution.context.cancellation.cancel();
    assert!(matches!(
        fixture
            .service
            .run(session.as_mut(), &Dns(true), &execution)
            .await,
        Err(IssueError::Cancelled)
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn unsafe_material_and_unknown_journal_versions_fail_without_replacing_files() {
    use aster_acme::storage::issuance::{CertStoreError, StoreFile};
    use std::os::unix::fs::{PermissionsExt, symlink};
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    let key = generation.join("private-key.pk8");
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let csr = generation.join("request.der");
    let backup = fs::read(&csr).unwrap();
    fs::remove_file(&csr).unwrap();
    let target = fixture.temp.path().join("external");
    atomic_write(&target, &backup).unwrap();
    symlink(&target, &csr).unwrap();
    assert!(matches!(
        fixture
            .store
            .open(&record.name, &record.operation_id)
            .await
            .err(),
        Some(IssueError::Store(CertStoreError::Unsafe {
            file: StoreFile::Csr,
            path,
        })) if path == shown(&fixture, &csr)
    ));
    assert_eq!(fs::read(&target).unwrap(), backup);
    fs::remove_file(&csr).unwrap();
    atomic_write(&csr, &backup).unwrap();
    let journal = generation.join("operation.toml");
    let version_one = fs::read_to_string(&journal).unwrap();
    let legacy_fields = version_one.replacen("new_order_intent_saved", "creation_submitted", 1);
    assert_ne!(legacy_fields, version_one);
    atomic_write(&journal, legacy_fields.as_bytes()).unwrap();
    assert!(matches!(
        fixture.store.query(IssueQuery::default()).await,
        Err(IssueError::Store(CertStoreError::Corrupt {
            file: StoreFile::Journal,
            ..
        }))
    ));
    assert_eq!(fs::read_to_string(&journal).unwrap(), legacy_fields);
    atomic_write(&journal, version_one.as_bytes()).unwrap();
    let text = version_one.replacen("version = 1", "version = 99", 1);
    atomic_write(&journal, text.as_bytes()).unwrap();
    assert!(matches!(
        fixture.store.query(IssueQuery::default()).await,
        Err(IssueError::Store(CertStoreError::Corrupt {
            file: StoreFile::Journal,
            ..
        }))
    ));
    assert_eq!(fs::read_to_string(&journal).unwrap(), text);
}

#[tokio::test]
async fn reusing_one_embedded_session_reads_its_latest_checkpoint_instead_of_recreating_order() {
    let fixture = fixture().await;
    mount_flow(&fixture).await;
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let first = fixture
        .service
        .run(session.as_mut(), &Dns(false), &execution())
        .await
        .unwrap();
    let second = fixture
        .service
        .run(session.as_mut(), &Dns(false), &execution())
        .await
        .unwrap();
    let (
        IssueOutcome::ActionRequired {
            record: first,
            records: first_txt,
        },
        IssueOutcome::ActionRequired {
            record: second,
            records: second_txt,
        },
    ) = (first, second)
    else {
        panic!("expected manual publication checkpoints");
    };
    assert_eq!(first.operation_id, second.operation_id);
    assert_eq!(first_txt, second_txt);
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
        fixture
            .server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == "/vendor/create")
            .count(),
        1
    );
}

// Manual publication that finishes only after the wall clock has passed the
// expiry the CA handed out. The wait is on the wall clock itself, not on a
// duration, because monotonic sleeps and the wall clock drift apart on CI hosts.
struct PublicationOutlivesOrder {
    started: std::sync::atomic::AtomicBool,
    order_expires: Arc<std::sync::Mutex<Option<time::OffsetDateTime>>>,
}
#[async_trait]
impl ChallengeSolver for PublicationOutlivesOrder {
    fn kind(&self) -> aster_acme::challenge::ChallengeKind {
        aster_acme::challenge::ChallengeKind::Dns01
    }
    async fn ready(
        &self,
        _records: &[aster_acme::solver::ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<aster_acme::solver::PublicationReport<aster_acme::solver::ReadyOutcome>, IssueError>
    {
        self.started.store(true, Ordering::SeqCst);
        let expires = self
            .order_expires
            .lock()
            .unwrap()
            .expect("the order is served before publication starts");
        while time::OffsetDateTime::now_utc() <= expires {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(aster_acme::solver::PublicationReport::new(
            aster_acme::solver::ReadyOutcome::Ready,
        ))
    }
}

#[tokio::test]
async fn expiry_during_manual_publication_is_rechecked_before_ca_notification() {
    let fixture = fixture().await;
    mount_flow(&fixture).await;
    let order_expires = Arc::new(std::sync::Mutex::new(None));
    let served = order_expires.clone();
    let pending = order(&fixture.server, "pending", Some("2099-01-01T00:00:00Z"));
    Mock::given(method("POST"))
        .and(path("/order/custom"))
        .respond_with(move |_: &wiremock::Request| {
            // The margin only has to cover the local checks before publication
            // starts; publication itself then outlives the order by construction.
            let expires = time::OffsetDateTime::now_utc() + time::Duration::seconds(2);
            *served.lock().unwrap() = Some(expires);
            let mut pending = pending.clone();
            pending["expires"] = serde_json::json!(
                expires
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap()
            );
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "before_publication")
                .set_body_json(pending)
        })
        .with_priority(1)
        .mount(&fixture.server)
        .await;
    let mut session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let dns = PublicationOutlivesOrder {
        started: std::sync::atomic::AtomicBool::new(false),
        order_expires,
    };
    let execution = execution();
    assert!(matches!(
        fixture
            .service
            .run(session.as_mut(), &dns, &execution)
            .await,
        Err(IssueError::Expired)
    ));
    assert!(dns.started.load(Ordering::SeqCst));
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
async fn recovery_refuses_key_algorithm_mismatch_even_when_material_digest_is_unchanged() {
    use aster_acme::crypto::key_algorithm::KeyAlgorithm;
    let fixture = fixture().await;
    completed_generation(&fixture).await;
    let session = fixture
        .store
        .renew_now(&request().name, &fixture.account)
        .await
        .unwrap();
    let mut record = session.generation().await.unwrap().record;
    let path = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name())
        .join("operation.toml");
    drop(session);
    record.key_algorithm = KeyAlgorithm::Rsa2048;
    write_journal(&path, &record).unwrap();
    // Recovery of the tampered generation fails closed on the material check:
    // the recorded choice must agree with the actual PKCS#8 key and CSR.
    assert!(
        fixture
            .store
            .open(&record.name, &record.operation_id)
            .await
            .is_err()
    );
    // Renewal never resumes the tampered generation as renewal material and
    // never silently starts over beside it.
    assert!(
        fixture
            .store
            .renew_now(&record.name, &fixture.account)
            .await
            .is_err()
    );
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
async fn rejected_fixed_csr_survives_restart_even_when_another_request_completes_the_same_order() {
    use aster_acme::crypto::key_algorithm::KeyAlgorithm;
    use aster_acme_protocol::problem::ProblemKind;
    let fixture = fixture().await;
    let stage = mount_flow(&fixture).await;
    // Skip authorizing only in this fixture: the CA reports an already-ready order.
    stage.store(2, Ordering::SeqCst);
    let mut requested = request();
    requested.key_algorithm = KeyAlgorithm::EcdsaP521;
    let mut session = fixture
        .store
        .create(&requested, &fixture.account)
        .await
        .unwrap();
    let initial = session.generation().await.unwrap().record;
    let generation = fixture
        .store
        .slot(&initial.name)
        .join(initial.generation_name());
    let key = fs::read(generation.join("private-key.pk8")).unwrap();
    let csr = fs::read(generation.join("request.der")).unwrap();
    Mock::given(method("POST"))
        .and(path("/finalize/custom"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("Replay-Nonce", "rejected")
                .set_body_json(
                    serde_json::json!({"type":ProblemKind::BadCsr,"detail":"ECDSA curve P-521 not allowed"}),
                ),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    let error = fixture
        .service
        .run(session.as_mut(), &Dns(true), &execution())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(error,IssueError::Transport(ref error) if error.is_problem(&ProblemKind::BadCsr))
    );
    let rejected = session.generation().await.unwrap().record;
    assert_eq!(
        rejected
            .finalize_rejection
            .as_ref()
            .unwrap()
            .problem
            .as_ref()
            .unwrap()
            .detail
            .as_deref(),
        Some("ECDSA curve P-521 not allowed")
    );
    drop(session);
    complete_shared_order_with_p384(&fixture, stage, rejected.order_url.as_ref().unwrap()).await;
    let requests_before = ca_requests(&fixture).await;
    let mut restarted = fixture
        .store
        .open(&initial.name, &initial.operation_id)
        .await
        .unwrap();
    let error = fixture
        .service
        .run(restarted.as_mut(), &Dns(true), &execution())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(error,IssueError::Transport(crate_error) if matches!(&crate_error,aster_acme::transport::TransportError::Problem {status:400,problem,..} if problem.kind==ProblemKind::BadCsr && problem.detail.as_deref()==Some("ECDSA curve P-521 not allowed")))
    );
    assert_eq!(ca_requests(&fixture).await, requests_before);
    assert_eq!(fs::read(generation.join("private-key.pk8")).unwrap(), key);
    assert_eq!(fs::read(generation.join("request.der")).unwrap(), csr);
    assert!(!generation.join("fullchain.pem").exists());
    assert!(
        selection(&fixture.store.slot(&initial.name))
            .unwrap()
            .cert
            .in_use
            .is_none()
    );
}

// Model a second client operation winning finalization of a CA-reused order.
async fn complete_shared_order_with_p384(
    fixture: &Fixture,
    stage: Arc<AtomicUsize>,
    expected_order: &AcmeUrl,
) {
    use aster_acme::crypto::key_algorithm::KeyAlgorithm;
    // A second managed certificate receives the identical CA order URL and succeeds.
    let mut other = request();
    other.name = CertificateName::new("another-cert").unwrap();
    other.key_algorithm = KeyAlgorithm::EcdsaP384;
    let mut second = fixture
        .store
        .create(&other, &fixture.account)
        .await
        .unwrap();
    let second_record = second.generation().await.unwrap().record;
    let second_generation = fixture
        .store
        .slot(&second_record.name)
        .join(second_record.generation_name());
    let chain = leaf_for(&second_generation, &second_record.identifiers);
    let next_stage = stage.clone();
    let valid = order(&fixture.server, "valid", Some("2099-01-01T00:00:00Z"));
    Mock::given(method("POST"))
        .and(path("/finalize/custom"))
        .respond_with(move |_: &wiremock::Request| {
            next_stage.store(3, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "other_finalized")
                .insert_header("Retry-After", "0")
                .set_body_json(valid.clone())
        })
        .with_priority(1)
        .expect(1)
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/certificate"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "certificate")
                .set_body_raw(chain, "application/pem-certificate-chain"),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    // mount_creation expects one request; override it for the second independent identity.
    Mock::given(method("POST"))
        .and(path("/vendor/create"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("Replay-Nonce", "same_order")
                .insert_header("Location", format!("{}/order/custom", fixture.server.uri()))
                .set_body_json(order(
                    &fixture.server,
                    "ready",
                    Some("2099-01-01T00:00:00Z"),
                )),
        )
        .with_priority(1)
        .expect(1)
        .mount(&fixture.server)
        .await;
    let outcome = fixture
        .service
        .run(second.as_mut(), &Dns(true), &execution())
        .await
        .unwrap();
    let IssueOutcome::Completed {
        record: completed, ..
    } = outcome
    else {
        panic!("second request should complete")
    };
    assert_eq!(completed.order_url.as_ref(), Some(expected_order));
    drop(second);
}
