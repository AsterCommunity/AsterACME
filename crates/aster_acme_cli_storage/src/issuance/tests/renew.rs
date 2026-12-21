use crate::issuance::tests::*;
use aster_acme::deployment::{DeploymentEvent, ReloadPlan};
use std::num::NonZeroU8;

#[tokio::test]
async fn renewal_fallback_and_ari_selection_survive_reopen_without_new_get_or_key_changes() {
    use aster_acme::renewal::RenewalSource;
    let fixture = fixture().await;
    let session = fixture
        .store
        .create(&request(), &fixture.account)
        .await
        .unwrap();
    let mut record = session.generation().await.unwrap().record;
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    let key_bytes = fs::read(generation.join("private-key.pk8")).unwrap();
    let leaf = leaf_for(&generation, &record.identifiers);
    record.phase = IssuancePhase::Completed;
    let saved = session.complete(&record, leaf.as_bytes()).await.unwrap();
    let fallback = saved.renewal.as_ref().unwrap();
    assert_eq!(fallback.source, RenewalSource::Fallback);
    let fallback_target = fallback.not_before + (fallback.not_after - fallback.not_before) * 2 / 3;
    assert!(fallback.renew_at > fallback_target - time::Duration::days(1));
    assert!(fallback.renew_at < fallback_target);
    assert!(fallback.renew_at < fallback.not_after);
    let id = fallback.certificate_id.as_ref().unwrap();
    Mock::given(method("GET")).and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "newNonce":format!("{}/nonce",fixture.server.uri()),"newAccount":format!("{}/unused",fixture.server.uri()),
            "keyChange":format!("{}/key-change",fixture.server.uri()),
            "renewalInfo":format!("{}/vendor/renewal",fixture.server.uri())
        }))).with_priority(1).mount(&fixture.server).await;
    let now = time::OffsetDateTime::now_utc();
    let info = aster_acme_protocol::renewal::RenewalInfo {
        suggested_window: aster_acme_protocol::renewal::SuggestedWindow {
            start: now + time::Duration::days(1),
            end: now + time::Duration::days(2),
        },
        explanation_url: None,
        extensions: std::collections::BTreeMap::new(),
    };
    Mock::given(method("GET"))
        .and(path(format!("/vendor/renewal/{id}")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Retry-After", "21600")
                .set_body_json(info),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    let pool = aster_acme::transport::HttpPool::default();
    let mut service = aster_acme::renewal::refresh::RefreshCycle::new(
        &pool,
        TransportOptions {
            allow_loopback_http: true,
            ..TransportOptions::default()
        },
    );
    drop(session);
    let reopened = fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
    let saved = reopened.generation().await.unwrap().record;
    assert_eq!(saved.renewal.unwrap().renew_at, fallback.renew_at);
    let refreshed = service
        .refresh(reopened.as_ref(), &execution().context)
        .await
        .unwrap();
    let ari = refreshed.generation.record.renewal.unwrap();
    assert_eq!(ari.source, RenewalSource::Ari);
    drop(reopened);
    let reopened = fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
    let durable = service
        .refresh(reopened.as_ref(), &execution().context)
        .await
        .unwrap()
        .generation
        .record
        .renewal
        .unwrap();
    assert_eq!(durable.renew_at, ari.renew_at);
    assert_eq!(durable.next_check_at, ari.next_check_at);
    assert_eq!(
        fs::read(generation.join("private-key.pk8")).unwrap(),
        key_bytes
    );
    let text = fs::read_to_string(generation.join("operation.toml")).unwrap();
    assert!(text.contains("[operation.renewal]"));
    assert!(text.contains("source = \"ari\""));
}

#[tokio::test]
async fn renewed_generation_keeps_the_managed_definition_and_rejects_changed_account_bindings() {
    let fixture = fixture().await;
    let initial = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&initial.name);
    let definition = fs::read(slot.join("cert.toml")).unwrap();
    let old_key = fs::read(slot.join(initial.generation_name()).join("private-key.pk8")).unwrap();
    let session = fixture
        .store
        .renew_now(&initial.name, &fixture.account)
        .await
        .unwrap();
    let next = session.generation().await.unwrap().record;
    assert_eq!(next.name, initial.name);
    assert_eq!(next.identifiers, initial.identifiers);
    assert_eq!(next.account_name, initial.account_name);
    assert_eq!(next.account_id, initial.account_id);
    assert_ne!(next.operation_id, initial.operation_id);
    assert_eq!(
        selection(&slot).unwrap().cert.in_use.as_deref(),
        Some(initial.operation_id.as_str())
    );
    assert_eq!(fs::read(slot.join("cert.toml")).unwrap(), definition);
    assert_ne!(
        fs::read(slot.join(next.generation_name()).join("private-key.pk8")).unwrap(),
        old_key
    );
    drop(session);
    for change in ["account", "directory"] {
        let mut other = fixture.account.clone();
        match change {
            "account" => other.account_id = "another".into(),
            _ => other.directory_url = AcmeUrl::new("https://other.example/directory").unwrap(),
        }
        assert!(
            fixture
                .store
                .renew_now(&initial.name, &other)
                .await
                .is_err()
        );
    }
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
    let config = selection(&slot).unwrap();
    assert_eq!(config.cert.identifiers, initial.identifiers);
    assert_eq!(config.cert.solver_id, "manual_dns");
}

#[tokio::test]
async fn certificate_algorithm_is_fixed_in_definition_journal_recovery_and_new_renewal_material() {
    use aster_acme::crypto::key_algorithm::KeyAlgorithm;
    for algorithm in KeyAlgorithm::ALL.iter().copied() {
        let fixture = fixture().await;
        let mut requested = request();
        requested.key_algorithm = algorithm;
        let session = fixture
            .store
            .create(&requested, &fixture.account)
            .await
            .unwrap();
        let record = session.generation().await.unwrap().record;
        assert_eq!(record.key_algorithm, algorithm);
        let generation = fixture
            .store
            .slot(&record.name)
            .join(record.generation_name());
        let key = fs::read(generation.join("private-key.pk8")).unwrap();
        let csr = fs::read(generation.join("request.der")).unwrap();
        algorithm.validate_key(&key).unwrap();
        let config = selection(&fixture.store.slot(&record.name)).unwrap();
        assert_eq!(config.cert.key_algorithm, algorithm);
        drop(session);
        let reopened = fixture
            .store
            .open(&record.name, &record.operation_id)
            .await
            .unwrap();
        assert_eq!(
            reopened.generation().await.unwrap().record.key_algorithm,
            algorithm
        );
        assert_eq!(reopened.csr().await.unwrap(), csr);
        let mut mutated = record.clone();
        mutated.key_algorithm = match algorithm {
            KeyAlgorithm::EcdsaP256 => KeyAlgorithm::EcdsaP384,
            _ => KeyAlgorithm::EcdsaP256,
        };
        assert!(reopened.save(&mutated).await.is_err());
        let mut issued = record.clone();
        let chain = leaf_for(&generation, &record.identifiers);
        issued.phase = IssuancePhase::Completed;
        reopened.complete(&issued, chain.as_bytes()).await.unwrap();
        drop(reopened);
        // Preparing a renewal uses the existing key choice, with new fixed material.
        let renewed = fixture
            .store
            .renew_now(&record.name, &fixture.account)
            .await
            .unwrap();
        let next = renewed.generation().await.unwrap().record;
        assert_eq!(next.key_algorithm, algorithm);
        let next_key = fs::read(
            fixture
                .store
                .slot(&next.name)
                .join(next.generation_name())
                .join("private-key.pk8"),
        )
        .unwrap();
        algorithm.validate_key(&next_key).unwrap();
        assert_ne!(key, next_key);
        assert_ne!(renewed.csr().await.unwrap(), csr);
    }
}

async fn renewal_client(fixture: &Fixture, ari: bool) -> Arc<Issuance> {
    Mock::given(method("GET")).and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "newNonce":format!("{}/nonce",fixture.server.uri()),"newAccount":format!("{}/unused",fixture.server.uri()),
            "newOrder":format!("{}/vendor/create",fixture.server.uri()),"keyChange":format!("{}/key-change",fixture.server.uri()),"renewalInfo":ari.then(||format!("{}/renewal-info",fixture.server.uri()))
        }))).with_priority(1).mount(&fixture.server).await;
    let client = aster_acme::transport::HttpPool::default()
        .discover(
            fixture.account.directory_url.clone(),
            TransportOptions {
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        )
        .await
        .unwrap();
    let accounts = crate::account::CliAccountStore::open(fixture.temp.path(), "default").unwrap();
    let signer = accounts
        .signer(
            &fixture.account.directory_url,
            "default",
            KeyAccess::Existing,
        )
        .await
        .unwrap();
    Arc::new(Issuance::new(
        Arc::new(client),
        IssueIdentity {
            account: fixture.account.clone(),
            signer,
        },
    ))
}

async fn mount_renewal_order(fixture: &Fixture, replacement: Option<String>, chain: String) {
    let valid = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let expected = replacement.clone();
    let mut ready = order(&fixture.server, "ready", Some("2099-01-01T00:00:00Z"));
    let mut issued = order(&fixture.server, "valid", Some("2099-01-01T00:00:00Z"));
    if let Some(replaces) = &replacement {
        ready["replaces"] = serde_json::json!(replaces);
        issued["replaces"] = serde_json::json!(replaces);
    }
    let created = ready.clone();
    Mock::given(method("POST"))
        .and(path("/vendor/create"))
        .respond_with(move |request: &wiremock::Request| {
            let jws: FlattenedJws = serde_json::from_slice(&request.body).unwrap();
            let payload: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jws.payload).unwrap()).unwrap();
            assert_eq!(
                payload.get("replaces").and_then(serde_json::Value::as_str),
                expected.as_deref()
            );
            ResponseTemplate::new(201)
                .insert_header("Replay-Nonce", "renewal_created")
                .insert_header(
                    "Location",
                    created["finalize"]
                        .as_str()
                        .unwrap()
                        .replace("/finalize/custom", "/order/renewal"),
                )
                .insert_header("Retry-After", "0")
                .set_body_json(created.clone())
        })
        .expect(1)
        .mount(&fixture.server)
        .await;
    let observed = valid.clone();
    let ready_poll = ready.clone();
    let valid_poll = issued.clone();
    Mock::given(method("POST"))
        .and(path("/order/renewal"))
        .respond_with(move |_: &wiremock::Request| {
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "renewal_poll")
                .insert_header("Retry-After", "0")
                .set_body_json(if observed.load(Ordering::SeqCst) {
                    valid_poll.clone()
                } else {
                    ready_poll.clone()
                })
        })
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/finalize/custom"))
        .respond_with(move |_: &wiremock::Request| {
            valid.store(true, Ordering::SeqCst);
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "renewal_finalized")
                .insert_header("Retry-After", "0")
                .set_body_json(issued.clone())
        })
        .expect(1)
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/certificate"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "renewed_cert")
                .set_body_raw(chain, "application/pem-certificate-chain"),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
}

#[tokio::test]
async fn scheduled_renewal_keeps_name_definition_and_promotes_new_key_with_and_without_ari() {
    for ari in [false, true] {
        let fixture = fixture().await;
        let in_use = completed_generation(&fixture).await;
        let (name, id) = (&in_use.name, in_use.operation_id.as_str());
        let slot = fixture.store.slot(name);
        let old_key =
            fs::read(slot.join(in_use.generation_name()).join("private-key.pk8")).unwrap();
        assert!(matches!(
            fixture
                .store
                .renew(name, &renewal(id, false, None), &fixture.account)
                .await,
            Ok(RenewalPreparation::NotDue(_))
        ));
        assert_eq!(
            fixture
                .store
                .query(IssueQuery::default())
                .await
                .unwrap()
                .len(),
            1
        );
        let session = ready(
            fixture
                .store
                .renew(name, &renewal(id, true, None), &fixture.account)
                .await
                .unwrap(),
        );
        let record = session.generation().await.unwrap().record;
        let previous = record.renewal_of.as_ref().unwrap();
        assert_eq!(previous.operation_id, in_use.operation_id);
        assert_eq!(record.name, in_use.name);
        let chain = leaf_for(&slot.join(record.generation_name()), &record.identifiers);
        mount_renewal_order(
            &fixture,
            if ari {
                previous.certificate_id.clone()
            } else {
                None
            },
            chain,
        )
        .await;
        drop(session);
        // A subsequent command, even without --now, resumes the same durable operation.
        let mut resumed = ready(
            fixture
                .store
                .renew(name, &renewal(id, false, None), &fixture.account)
                .await
                .unwrap(),
        );
        assert_eq!(
            resumed.generation().await.unwrap().record.operation_id,
            record.operation_id
        );
        assert_eq!(
            selected_view(&slot),
            PathBuf::from(in_use.generation_name())
        );
        let service = renewal_client(&fixture, ari).await;
        // Crypto and durable copy publication can be slow on a contended native
        // Windows runner. This is an end-to-end test, not a timeout boundary test.
        let mut execution = execution();
        execution.context.deadline =
            aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(60));
        let result = service
            .run(resumed.as_mut(), &Dns(true), &execution)
            .await
            .unwrap();
        let IssueOutcome::Completed {
            record: completed, ..
        } = result
        else {
            panic!("expected completed renewal")
        };
        assert_eq!(completed.name, in_use.name);
        assert_eq!(completed.identifiers, in_use.identifiers);
        assert_eq!(completed.key_algorithm, in_use.key_algorithm);
        assert_eq!(
            selected_view(&slot),
            PathBuf::from(record.generation_name())
        );
        assert_eq!(
            fs::read(slot.join(in_use.generation_name()).join("private-key.pk8")).unwrap(),
            old_key
        );
        assert_ne!(
            fs::read(slot.join(record.generation_name()).join("private-key.pk8")).unwrap(),
            old_key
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
}

#[tokio::test]
async fn scheduled_renewal_checks_due_time_stale_in_use_and_revocation_before_creating_material() {
    use aster_acme_core::revocation::RevocationState;
    let fixture = fixture().await;
    let in_use = completed_generation(&fixture).await;
    let session = fixture
        .store
        .open(&in_use.name, &in_use.operation_id)
        .await
        .unwrap();
    let mut saved = session.generation().await.unwrap().record;
    saved.revocation = crate::issuance::tests::revocation_in(RevocationState::Pending);
    session.save(&saved).await.unwrap();
    drop(session);
    assert!(
        fixture
            .store
            .renew(
                &in_use.name,
                &renewal(&in_use.operation_id, true, None),
                &fixture.account
            )
            .await
            .is_err()
    );
    let session = fixture
        .store
        .open(&in_use.name, &in_use.operation_id)
        .await
        .unwrap();
    let mut saved = session.generation().await.unwrap().record;
    saved.revocation = crate::issuance::tests::revocation_in(RevocationState::NotRequested);
    saved.renewal.as_mut().unwrap().renew_at =
        time::OffsetDateTime::now_utc() - time::Duration::seconds(1);
    session.save(&saved).await.unwrap();
    drop(session);
    let RenewalPreparation::Ready {
        session: renewal, ..
    } = fixture
        .store
        .renew(
            &in_use.name,
            &renewal(&in_use.operation_id, false, None),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("renewal session expected")
    };
    assert!(
        renewal
            .generation()
            .await
            .unwrap()
            .record
            .renewal_of
            .is_some()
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
#[expect(
    clippy::too_many_lines,
    reason = "the full retry and barrier sequence is easier to follow in one place"
)]
async fn deployment_retry_is_durable_bounded_and_uncertain_reload_is_never_scheduled() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let target = fixture.temp.path().join("deploy-retry");
    fs::create_dir(&target).unwrap();
    let binding = fixture
        .store
        .add_deployment(
            &current.name,
            DeploymentDefinition {
                permissions: DeploymentPermissions::default(),
                name: Some("retry-test".into()),
                target: DeploymentTarget::Directory { path: target },
                reload_command: vec!["false".into()],
                timeout_seconds: 1,
                max_retries: 0,
            },
        )
        .await
        .unwrap();
    let mut session = fixture
        .store
        .open_deployment(&current.name, &binding.id, None)
        .await
        .unwrap();
    let now = time::OffsetDateTime::now_utc();
    session
        .apply(DeploymentEvent::PublishStarted {
            generation: current.generation_name(),
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::PublishFailed {
            error: "injected publication failure".into(),
            at: now,
        })
        .await
        .unwrap();
    let scheduled = session.definition().clone();
    assert_eq!(scheduled.checkpoint.backoff.failures, 1);
    assert_eq!(
        scheduled.checkpoint.backoff.retry_at,
        Some(now + time::Duration::minutes(1))
    );
    session
        .apply(DeploymentEvent::PublishStarted {
            generation: current.generation_name(),
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::PublishFailed {
            error: "second injected failure".into(),
            at: now + time::Duration::minutes(2),
        })
        .await
        .unwrap();
    let second = session.definition().clone();
    assert_eq!(second.checkpoint.backoff.failures, 2);
    assert_eq!(
        second.checkpoint.backoff.retry_at,
        Some(now + time::Duration::minutes(12))
    );
    drop(session);
    let saved = fixture
        .store
        .deployment(&current.name, &binding.id)
        .await
        .unwrap();
    assert_eq!(
        saved.checkpoint.backoff.retry_at,
        second.checkpoint.backoff.retry_at
    );

    let mut session = fixture
        .store
        .open_deployment(&current.name, &binding.id, None)
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::PublishStarted {
            generation: current.generation_name(),
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::Published {
            reload: ReloadPlan::Configured,
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(1).unwrap(),
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::ReloadUnobservable {
            error: "reload result unknown".into(),
        })
        .await
        .unwrap();
    let blocked = session.definition().clone();
    assert_eq!(blocked.checkpoint.phase, DeploymentPhase::ReloadUncertain);
    assert_eq!(blocked.checkpoint.attempts, 1);
    assert_eq!(
        blocked.checkpoint.last_error.as_deref(),
        Some("reload result unknown")
    );
    assert!(
        !blocked
            .checkpoint
            .due(&current.generation_name(), time::OffsetDateTime::now_utc())
    );
    assert!(matches!(
        session
            .apply(DeploymentEvent::Queued {
                generation: current.generation_name(),
            })
            .await,
        Err(IssueError::Deployment(
            aster_acme::deployment::DeploymentRefusal::UncertainReload
        ))
    ));
    drop(session);
    assert!(matches!(
        fixture
            .store
            .queue_deployment(&current.name, &binding.id, &current.generation_name())
            .await,
        Err(IssueError::Deployment(
            aster_acme::deployment::DeploymentRefusal::UncertainReload
        ))
    ));
    let saved = fixture
        .store
        .deployment(&current.name, &binding.id)
        .await
        .unwrap();
    assert_eq!(saved.checkpoint.phase, DeploymentPhase::ReloadUncertain);
    assert_eq!(saved.checkpoint.attempts, 1);
}

#[tokio::test]
async fn interrupted_manual_renewal_retains_old_in_use_and_resumes_the_same_order_and_material() {
    let fixture = fixture().await;
    let in_use = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&in_use.name);
    let stage = mount_flow(&fixture).await;
    let RenewalPreparation::Ready { mut session, .. } = fixture
        .store
        .renew(
            &in_use.name,
            &renewal(&in_use.operation_id, true, None),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("renewal session expected")
    };
    let initial = session.generation().await.unwrap().record;
    let generation = slot.join(initial.generation_name());
    let key = fs::read(generation.join("private-key.pk8")).unwrap();
    let csr = fs::read(generation.join("request.der")).unwrap();
    let outcome = fixture
        .service
        .run(session.as_mut(), &Dns(false), &execution())
        .await
        .unwrap();
    assert!(matches!(outcome, IssueOutcome::ActionRequired { .. }));
    assert_eq!(stage.load(Ordering::SeqCst), 0);
    drop(session);
    let RenewalPreparation::Ready {
        session: mut restored,
        ..
    } = fixture
        .store
        .renew(
            &in_use.name,
            &renewal(&in_use.operation_id, false, None),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("renewal session expected")
    };
    assert_eq!(
        restored.generation().await.unwrap().record.operation_id,
        initial.operation_id
    );
    let cancelled = execution();
    cancelled.context.cancellation.cancel();
    assert!(matches!(
        fixture
            .service
            .run(restored.as_mut(), &Dns(true), &cancelled)
            .await,
        Err(IssueError::Cancelled)
    ));
    assert_eq!(
        selected_view(&slot),
        PathBuf::from(in_use.generation_name())
    );
    assert_eq!(fs::read(generation.join("private-key.pk8")).unwrap(), key);
    assert_eq!(restored.csr().await.unwrap(), csr);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        fixture
            .server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/vendor/create")
            .count(),
        1
    );
}

#[tokio::test]
async fn renewal_rejects_missing_or_changed_replaces_echo_without_redoing_new_order() {
    for echo in [None, Some("different.identifier")] {
        let fixture = fixture().await;
        let in_use = completed_generation(&fixture).await;
        let RenewalPreparation::Ready { mut session, .. } = fixture
            .store
            .renew(
                &in_use.name,
                &renewal(&in_use.operation_id, true, None),
                &fixture.account,
            )
            .await
            .unwrap()
        else {
            panic!("renewal session expected")
        };
        let record = session.generation().await.unwrap().record;
        let mut created = order(&fixture.server, "ready", Some("2099-01-01T00:00:00Z"));
        if let Some(echo) = echo {
            created["replaces"] = serde_json::json!(echo);
        }
        mount_creation(&fixture, created.clone()).await;
        Mock::given(method("POST"))
            .and(path("/order/custom"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Replay-Nonce", "query")
                    .insert_header("Retry-After", "0")
                    .set_body_json(created),
            )
            .expect(1)
            .mount(&fixture.server)
            .await;
        let service = renewal_client(&fixture, true).await;
        assert!(
            service
                .run(session.as_mut(), &Dns(true), &execution())
                .await
                .is_err()
        );
        let saved = session.generation().await.unwrap().record;
        assert!(saved.order_url.is_some());
        assert!(saved.submitted_replaces.is_some());
        drop(session);
        let RenewalPreparation::Ready { mut session, .. } = fixture
            .store
            .renew(
                &in_use.name,
                &renewal(&in_use.operation_id, false, None),
                &fixture.account,
            )
            .await
            .unwrap()
        else {
            panic!("renewal session expected")
        };
        assert_eq!(
            session.generation().await.unwrap().record.operation_id,
            record.operation_id
        );
        assert!(
            service
                .run(session.as_mut(), &Dns(true), &execution())
                .await
                .is_err()
        );
        assert_eq!(
            selected_view(&fixture.store.slot(&in_use.name)),
            PathBuf::from(in_use.generation_name())
        );
    }
}

#[tokio::test]
async fn renewing_an_expired_predecessor_does_not_try_to_reschedule_the_old_certificate() {
    let fixture = fixture().await;
    let old = completed_generation(&fixture).await;
    let generation = fixture.store.slot(&old.name).join(old.generation_name());
    let key = KeyPair::try_from(
        fs::read(generation.join("private-key.pk8"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let mut params = CertificateParams::new(
        old.identifiers
            .iter()
            .map(Identifier::value)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(90);
    params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    let leaf = params.self_signed(&key).unwrap().pem();
    atomic_write(&generation.join("fullchain.pem"), leaf.as_bytes()).unwrap();
    // Publish the rewritten certificate too: a copy view does not follow its
    // generation the way a link does.
    let slot = fixture.store.slot(&old.name);
    publication::NATIVE.remove(&slot.join("in_use")).unwrap();
    publication::NATIVE.publish(&slot, &old).unwrap();
    let next = fixture
        .store
        .renew_now(&old.name, &fixture.account)
        .await
        .unwrap();
    assert_eq!(
        next.generation()
            .await
            .unwrap()
            .record
            .renewal_of
            .unwrap()
            .operation_id,
        old.operation_id
    );
    let record = next.generation().await.unwrap().record;
    drop(next);
    let reopened = fixture
        .store
        .renew_now(&old.name, &fixture.account)
        .await
        .unwrap();
    assert_eq!(
        reopened.generation().await.unwrap().record.operation_id,
        record.operation_id
    );
}

// Renewal checks the definition and account before admission: an account
// recreated under the same name fails the renewal even before it is due, and
// the read-only preview reports the same refusal.
#[tokio::test]
async fn a_recreated_account_fails_renewal_and_its_preview_before_the_certificate_is_due() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let request = renewal(&current.operation_id, false, None);
    let snapshot = fixture.store.renewal_snapshot(&current.name).await.unwrap();
    let now = time::OffsetDateTime::now_utc();
    assert_eq!(
        snapshot.preview(&request, &fixture.account, now).unwrap(),
        crate::issuance::RenewalPreview::NotDue
    );
    let mut recreated = fixture.account.clone();
    recreated.lifecycle = aster_acme_core::account::AccountLifecycle::Active {
        url: aster_acme_protocol::url::AcmeUrl::new(&format!("{}/account/2", fixture.server.uri()))
            .unwrap(),
    };
    // Another account URL is not a concurrent change but a definition that
    // no longer matches its account.
    let corrupt_journal = |result: Result<_, IssueError>| {
        matches!(
            result,
            Err(IssueError::Store(CertStoreError::Corrupt {
                file: StoreFile::Journal,
                ..
            }))
        )
    };
    assert!(corrupt_journal(
        snapshot.preview(&request, &recreated, now).map(|_| ())
    ));
    assert!(corrupt_journal(
        fixture
            .store
            .renew(&current.name, &request, &recreated)
            .await
            .map(|_| ())
    ));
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

// expected_in_use must name the live selection: a real generation that is no
// longer in_use is stale, not missing.
#[tokio::test]
async fn renewal_from_a_superseded_in_use_generation_is_stale() {
    let fixture = fixture().await;
    let first = completed_generation(&fixture).await;
    let session = fixture
        .store
        .renew_now(&first.name, &fixture.account)
        .await
        .unwrap();
    complete(&fixture, session.as_ref()).await;
    drop(session);
    let error = fixture
        .store
        .renew(
            &first.name,
            &renewal(&first.operation_id, true, None),
            &fixture.account,
        )
        .await
        .err()
        .expect("the superseded generation is no longer in_use");
    assert!(
        matches!(
            error,
            IssueError::Store(CertStoreError::Stale {
                state: aster_acme::storage::issuance::StaleState::InUse,
                ..
            })
        ),
        "{error}"
    );
}
