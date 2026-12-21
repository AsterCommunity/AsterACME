//! Actual file transactions against a loopback ACME server, including restart boundaries.
use crate::account::rotation::*;
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::storage::account::KeyAccess;
use aster_acme::storage::account::{AccountKeyStore, AccountStore};
use aster_acme::{
    account::{AccountService, AccountTimes},
    transport::TransportOptions,
};
use aster_acme_core::{
    account::{AccountLifecycle, KeyRotation},
    protocol::AccountStatus,
};
use aster_acme_protocol::{
    account::AccountObject,
    directory::{Directory, DirectoryMeta},
    jws::FlattenedJws,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::time::Duration;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

struct Fixture {
    temp: tempfile::TempDir,
    server: MockServer,
    store: Arc<CliAccountStore>,
    service: Arc<AccountService>,
    before: AccountRecord,
}

async fn setup(timeout: Duration) -> Fixture {
    let server = MockServer::start().await;
    let url = |path: &str| AcmeUrl::new(&format!("{}{path}", server.uri())).unwrap();
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "response_nonce")
                .set_body_json(Directory {
                    new_order: None,
                    new_nonce: url("/nonce"),
                    new_account: url("/unused"),
                    renewal_info: None,
                    revoke_cert: None,
                    key_change: Some(url("/vendor/rollover")),
                    meta: DirectoryMeta::default(),
                    extensions: std::collections::BTreeMap::new(),
                }),
        )
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(204).insert_header("Replay-Nonce", "fresh"))
        .mount(&server)
        .await;
    let directory = url("/directory");
    let temp = tempfile::tempdir().unwrap();
    let store = Arc::new(CliAccountStore::open(temp.path(), "work").unwrap());
    let key = store
        .signer(&directory, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let thumb = thumbprint(key.as_ref()).unwrap();
    let mut before = store.load(&directory, &thumb).await.unwrap().unwrap();
    before.lifecycle = AccountLifecycle::Active {
        url: url("/account/%41?exact=%2f"),
    };
    before.last_status = Some(AccountStatus::Valid);
    let at = time::OffsetDateTime::from_unix_timestamp(100).unwrap();
    before.times = AccountTimes {
        registered_at: Some(at),
        last_status_at: Some(at),
        last_used_at: Some(at),
    };
    before.contacts = vec!["mailto:local@example.org".into()];
    before.user_agent = Some("account-custom/1".into());
    before.server_contacts = None;
    store.save(&before).await.unwrap();
    let client = aster_acme::transport::HttpPool::default()
        .discover(
            directory,
            TransportOptions {
                request_timeout: timeout,
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        )
        .await
        .unwrap();
    Fixture {
        temp,
        server,
        service: Arc::new(AccountService::new(Arc::new(client), store.clone())),
        store,
        before,
    }
}

fn post_count(requests: &[wiremock::Request], suffix: &str) -> usize {
    requests
        .iter()
        .filter(|request| request.method == "POST" && request.url.path() == suffix)
        .count()
}

#[tokio::test]
async fn empty_success_commits_both_keys_preserving_account_identity_and_status_time() {
    let fixture = setup(Duration::from_secs(30)).await;
    Mock::given(method("POST"))
        .and(path("/vendor/rollover"))
        .respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce", "response_nonce"))
        .expect(1)
        .mount(&fixture.server)
        .await;
    let result = fixture
        .service
        .rotate_key(fixture.store.as_ref(), None, None)
        .await
        .unwrap();
    assert_ne!(result.key_thumbprint, fixture.before.key_thumbprint);
    assert_eq!(result.account_id, fixture.before.account_id);
    assert_eq!(result.lifecycle.url(), fixture.before.lifecycle.url());
    assert_eq!(result.contacts, fixture.before.contacts);
    assert_eq!(result.user_agent, fixture.before.user_agent);
    assert_eq!(result.server_contacts, fixture.before.server_contacts);
    assert_eq!(
        result.times.registered_at,
        fixture.before.times.registered_at
    );
    assert_eq!(
        result.times.last_status_at,
        fixture.before.times.last_status_at
    );
    assert!(result.times.last_used_at > fixture.before.times.last_used_at);
    assert_eq!(result.lifecycle.rotation(), None);
    let restarted = CliAccountStore::open(fixture.temp.path(), "work").unwrap();
    let signer = restarted
        .signer(&result.directory_url, "work", KeyAccess::Existing)
        .await
        .unwrap();
    assert_eq!(thumbprint(signer.as_ref()).unwrap(), result.key_thumbprint);
    assert_eq!(
        restarted
            .load(&result.directory_url, &result.key_thumbprint)
            .await
            .unwrap(),
        Some(result)
    );
    assert_eq!(fs::read_dir(restarted.account_slot()).unwrap().count(), 2);
    let requests = fixture.server.received_requests().await.unwrap();
    let post = requests
        .iter()
        .find(|request| request.method == "POST")
        .unwrap();
    let outer: FlattenedJws = serde_json::from_slice(&post.body).unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(outer.protected).unwrap()).unwrap();
    let inner: FlattenedJws =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(outer.payload).unwrap()).unwrap();
    let inner_header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(inner.protected).unwrap()).unwrap();
    assert_eq!(
        header["kid"],
        fixture.before.lifecycle.url().unwrap().as_str()
    );
    assert_eq!(header["url"], inner_header["url"]);
    assert!(inner_header.get("nonce").is_none());
}

#[tokio::test]
async fn cancelled_request_reconciles_saved_new_key_without_replaying_rollover() {
    // The detached submission retains the lease until the bounded transport
    // classifies the lost response, then reconciliation can acquire it.
    let fixture = setup(Duration::from_millis(400)).await;
    Mock::given(method("POST"))
        .and(path("/vendor/rollover"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "response_nonce")
                .set_delay(Duration::from_secs(10)),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    let task = tokio::spawn({
        let service = fixture.service.clone();
        let store = fixture.store.clone();
        async move {
            service
                .rotate_key(store.as_ref(), Some(KeyAlgorithm::Ed25519), None)
                .await
        }
    });
    for _ in 0..200 {
        if post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover",
        ) > 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        1
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let pending = fixture
        .store
        .load(
            &fixture.before.directory_url,
            &fixture.before.key_thumbprint,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        pending.lifecycle.rotation().unwrap().phase,
        KeyRotationPhase::Pending
    );
    assert!(
        fixture
            .store
            .account_slot()
            .join("account-key.next.pk8")
            .exists()
    );
    let object = AccountObject {
        status: AccountStatus::Valid,
        contact: Some(vec![]),
        external_account_binding: None,
        extensions: std::collections::BTreeMap::new(),
    };
    Mock::given(method("POST"))
        .and(path("/account/%41"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "response_nonce")
                .set_body_json(object),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    let result = fixture
        .service
        .rotate_key(fixture.store.as_ref(), None, None)
        .await
        .unwrap();
    assert_eq!(result.key_algorithm, KeyAlgorithm::Ed25519);
    assert_eq!(
        result.key_thumbprint,
        pending.lifecycle.rotation().unwrap().new_thumbprint
    );
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        1
    );
    assert_eq!(
        result.times.registered_at,
        fixture.before.times.registered_at
    );
}

#[tokio::test]
async fn explicit_rejections_and_pending_unauthorized_never_replace_primary_key() {
    for status in [400, 409, 429, 503] {
        let fixture = setup(Duration::from_secs(30)).await;
        let primary = fixture.store.account_slot().join("account-key.pk8");
        let before = fs::read(&primary).unwrap();
        Mock::given(method("POST"))
            .and(path("/vendor/rollover"))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&fixture.server)
            .await;
        assert!(
            fixture
                .service
                .rotate_key(fixture.store.as_ref(), None, None)
                .await
                .is_err()
        );
        assert_eq!(fs::read(&primary).unwrap(), before);
        Mock::given(method("POST"))
            .and(path("/account/%41"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&fixture.server)
            .await;
        assert!(matches!(
            fixture
                .service
                .rotate_key(fixture.store.as_ref(), None, None)
                .await,
            Err(aster_acme::account::AccountError::KeyRotationUncertain)
        ));
        assert_eq!(
            post_count(
                &fixture.server.received_requests().await.unwrap(),
                "/vendor/rollover"
            ),
            1
        );
        assert_eq!(fs::read(primary).unwrap(), before);
    }
}

#[tokio::test]
async fn confirmed_partial_local_swap_resumes_without_directory_discovery() {
    let fixture = setup(Duration::from_secs(30)).await;
    let session = fixture
        .store
        .rotation(&fixture.before.directory_url)
        .await
        .unwrap();
    let new = session.stage(Some(KeyAlgorithm::Ed25519)).await.unwrap();
    let mut confirmed = fixture.before.clone();
    confirmed.lifecycle = AccountLifecycle::Rotating {
        url: confirmed.lifecycle.url().unwrap().clone(),
        rotation: KeyRotation {
            new_thumbprint: thumbprint(new.as_ref()).unwrap(),
            phase: KeyRotationPhase::Confirmed,
        },
    };
    session.save(&confirmed).await.unwrap();
    let slot = fixture.store.account_slot();
    atomic_write(
        &slot.join("account-key.previous.pk8"),
        &fs::read(slot.join("account-key.pk8")).unwrap(),
    )
    .unwrap();
    atomic_write(
        &slot.join("account-key.pk8"),
        &fs::read(slot.join("account-key.next.pk8")).unwrap(),
    )
    .unwrap();
    drop(session);
    let record = fixture
        .service
        .rotate_key(fixture.store.as_ref(), None, None)
        .await
        .unwrap();
    assert_eq!(record.key_thumbprint, thumbprint(new.as_ref()).unwrap());
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        0
    );
    assert_eq!(record.account_id, fixture.before.account_id);
    assert_eq!(record.key_algorithm, KeyAlgorithm::Ed25519);
}

#[tokio::test]
async fn missing_stage_and_same_key_fail_before_post() {
    let fixture = setup(Duration::from_secs(30)).await;
    let mut record = fixture.before.clone();
    record.lifecycle = AccountLifecycle::Rotating {
        url: record.lifecycle.url().unwrap().clone(),
        rotation: KeyRotation {
            new_thumbprint: "x".repeat(43),
            phase: KeyRotationPhase::Pending,
        },
    };
    fixture.store.save(&record).await.unwrap();
    assert!(
        fixture
            .service
            .rotate_key(fixture.store.as_ref(), None, None)
            .await
            .is_err()
    );
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        0
    );
    record.lifecycle = AccountLifecycle::Rotating {
        url: record.lifecycle.url().unwrap().clone(),
        rotation: KeyRotation {
            new_thumbprint: record.key_thumbprint.clone(),
            phase: KeyRotationPhase::Pending,
        },
    };
    fixture.store.save(&record).await.unwrap();
    let slot = fixture.store.account_slot();
    atomic_write(
        &slot.join("account-key.next.pk8"),
        &fs::read(slot.join("account-key.pk8")).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        fixture
            .service
            .rotate_key(fixture.store.as_ref(), None, None)
            .await,
        Err(aster_acme::account::AccountError::IdentityMismatch(
            aster_acme::account::MismatchKind::StagedKey
        ))
    ));
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        0
    );
}

#[tokio::test]
async fn timeout_keeps_both_keys_and_never_automatically_reposts_key_change() {
    let fixture = setup(Duration::from_millis(250)).await;
    let primary = fixture.store.account_slot().join("account-key.pk8");
    let original = fs::read(&primary).unwrap();
    Mock::given(method("POST"))
        .and(path("/vendor/rollover"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "late")
                .set_delay(Duration::from_secs(1)),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    assert!(
        fixture
            .service
            .rotate_key(fixture.store.as_ref(), None, None)
            .await
            .is_err()
    );
    let record = fixture
        .store
        .load(
            &fixture.before.directory_url,
            &fixture.before.key_thumbprint,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        record.lifecycle.rotation().unwrap().phase,
        KeyRotationPhase::Pending
    );
    assert_eq!(fs::read(&primary).unwrap(), original);
    Mock::given(method("POST"))
        .and(path("/account/%41"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&fixture.server)
        .await;
    assert!(matches!(
        fixture
            .service
            .rotate_key(fixture.store.as_ref(), None, None)
            .await,
        Err(aster_acme::account::AccountError::KeyRotationUncertain)
    ));
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        1
    );
    assert_eq!(fs::read(primary).unwrap(), original);
}

#[tokio::test]
async fn bad_nonce_retries_only_the_outer_signature_with_the_same_durable_new_key() {
    let fixture = setup(Duration::from_secs(30)).await;
    Mock::given(method("POST"))
        .and(path("/vendor/rollover"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("Replay-Nonce", "replacement_nonce")
                .set_body_json(serde_json::json!({"type":"urn:ietf:params:acme:error:badNonce"})),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/vendor/rollover"))
        .respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce", "success_nonce"))
        .with_priority(10)
        .expect(1)
        .mount(&fixture.server)
        .await;
    let result = fixture
        .service
        .rotate_key(fixture.store.as_ref(), None, None)
        .await
        .unwrap();
    let requests = fixture.server.received_requests().await.unwrap();
    let posts: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "POST")
        .collect();
    assert_eq!(posts.len(), 2);
    let first: FlattenedJws = serde_json::from_slice(&posts[0].body).unwrap();
    let second: FlattenedJws = serde_json::from_slice(&posts[1].body).unwrap();
    assert_eq!(first.payload, second.payload);
    assert_ne!(first.signature, second.signature);
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(second.protected).unwrap()).unwrap();
    assert_eq!(header["nonce"], "replacement_nonce");
    assert_ne!(result.key_thumbprint, fixture.before.key_thumbprint);
}

#[tokio::test]
async fn explicit_problem_refusals_preserve_old_identity_and_allow_a_later_rotation() {
    // Any CA problem refusal (not only 400/409) proves the rollover did not happen.
    for status in [403, 404, 409] {
        let fixture = setup(Duration::from_secs(30)).await;
        Mock::given(method("POST")).and(path("/vendor/rollover"))
            .respond_with(ResponseTemplate::new(status).insert_header("Location",format!("{}/other-account",fixture.server.uri()))
                .set_body_json(serde_json::json!({"type":"urn:ietf:params:acme:error:unauthorized","detail":"refused"})))
            .expect(2).mount(&fixture.server).await;
        // A refused rollover starts over: the second call sends keyChange again
        // instead of reconciling an uncertain one.
        for _ in 0..2 {
            assert!(matches!(
                fixture
                    .service
                    .rotate_key(fixture.store.as_ref(), None, None)
                    .await,
                Err(aster_acme::account::AccountError::Transport(_))
            ));
        }
        assert_eq!(
            post_count(
                &fixture.server.received_requests().await.unwrap(),
                "/vendor/rollover"
            ),
            2,
            "{status}"
        );
        let record = fixture
            .store
            .load(
                &fixture.before.directory_url,
                &fixture.before.key_thumbprint,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record, fixture.before, "{status}");
        let key = fixture
            .store
            .signer(&fixture.before.directory_url, "work", KeyAccess::Existing)
            .await
            .unwrap();
        assert_eq!(
            thumbprint(key.as_ref()).unwrap(),
            fixture.before.key_thumbprint
        );
        assert!(
            !fixture
                .store
                .account_slot()
                .join("account-key.next.pk8")
                .exists()
        );
    }
}

#[tokio::test]
async fn a_bare_forbidden_response_keeps_the_rollover_pending() {
    let fixture = setup(Duration::from_secs(30)).await;
    Mock::given(method("POST"))
        .and(path("/vendor/rollover"))
        .respond_with(ResponseTemplate::new(403).set_body_string("proxy refusal"))
        .expect(1)
        .mount(&fixture.server)
        .await;
    assert!(
        fixture
            .service
            .rotate_key(fixture.store.as_ref(), None, None)
            .await
            .is_err()
    );
    let record = fixture
        .store
        .load(
            &fixture.before.directory_url,
            &fixture.before.key_thumbprint,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        record.lifecycle.rotation().map(|rotation| rotation.phase),
        Some(aster_acme_core::account::KeyRotationPhase::Pending)
    );
}

#[tokio::test]
async fn rotation_commit_rejects_changed_identity_and_unconfirmed_journal() {
    let fixture = setup(Duration::from_secs(30)).await;
    let session = fixture
        .store
        .rotation(&fixture.before.directory_url)
        .await
        .unwrap();
    let new = session.stage(None).await.unwrap();
    let mut record = fixture.before.clone();
    record.lifecycle = AccountLifecycle::Rotating {
        url: record.lifecycle.url().unwrap().clone(),
        rotation: KeyRotation {
            new_thumbprint: thumbprint(new.as_ref()).unwrap(),
            phase: KeyRotationPhase::Pending,
        },
    };
    session.save(&record).await.unwrap();
    assert!(session.commit(&record).await.is_err());
    record.account_id = "x".repeat(43);
    assert!(session.save(&record).await.is_err());
    assert!(session.commit(&record).await.is_err());
    assert_eq!(
        thumbprint(
            load_key(&fixture.store.account_slot().join("account-key.pk8"))
                .unwrap()
                .as_ref()
        )
        .unwrap(),
        fixture.before.key_thumbprint
    );
}

#[tokio::test]
async fn cross_algorithm_rotations_commit_actual_type_and_default_to_the_previous_type() {
    use aster_acme::{crypto::key_algorithm::KeyAlgorithm, storage::account::KeyAccess};
    let fixture = setup(Duration::from_secs(30)).await;
    Mock::given(method("POST"))
        .and(path("/vendor/rollover"))
        .respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce", "next_nonce"))
        .expect(6)
        .mount(&fixture.server)
        .await;
    let mut previous = KeyAlgorithm::EcdsaP256;
    for next in [
        Some(KeyAlgorithm::Rsa2048),
        None,
        Some(KeyAlgorithm::Ed25519),
        Some(KeyAlgorithm::EcdsaP384),
        Some(KeyAlgorithm::EcdsaP521),
        Some(KeyAlgorithm::EcdsaP256),
    ] {
        let expected = next.unwrap_or(previous);
        let record = fixture
            .service
            .rotate_key(fixture.store.as_ref(), next, None)
            .await
            .unwrap();
        assert_eq!(record.key_algorithm, expected);
        assert_eq!(record.account_id, fixture.before.account_id);
        let key = fixture
            .store
            .signer(&record.directory_url, "work", KeyAccess::Existing)
            .await
            .unwrap();
        assert_eq!(key.algorithm(), expected);
        assert_eq!(
            key.jwk().unwrap().thumbprint().unwrap(),
            record.key_thumbprint
        );
        let requests = fixture.server.received_requests().await.unwrap();
        let post = requests
            .iter()
            .rev()
            .find(|request| request.method == "POST")
            .unwrap();
        let outer: FlattenedJws = serde_json::from_slice(&post.body).unwrap();
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(outer.protected).unwrap()).unwrap();
        let inner: FlattenedJws =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(outer.payload).unwrap()).unwrap();
        let inner_header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(inner.protected).unwrap()).unwrap();
        assert_eq!(
            header["alg"],
            serde_json::to_value(previous.jws_algorithm()).unwrap()
        );
        assert_eq!(
            inner_header["alg"],
            serde_json::to_value(expected.jws_algorithm()).unwrap()
        );
        assert_eq!(
            inner_header["jwk"],
            serde_json::to_value(key.jwk().unwrap()).unwrap()
        );
        assert!(inner_header.get("nonce").is_none());
        previous = expected;
    }
}

#[tokio::test]
async fn staged_algorithm_survives_restart_and_conflicting_choices_are_rejected() {
    use aster_acme::crypto::key_algorithm::KeyAlgorithm;
    let fixture = setup(Duration::from_secs(30)).await;
    let session = fixture
        .store
        .rotation(&fixture.before.directory_url)
        .await
        .unwrap();
    let staged = session.stage(Some(KeyAlgorithm::Ed25519)).await.unwrap();
    let thumbprint = staged.jwk().unwrap().thumbprint().unwrap();
    let path = fixture.store.account_slot().join("account-key.next.pk8");
    let before = fs::read(&path).unwrap();
    let mut pending = session.record();
    pending.lifecycle = AccountLifecycle::Rotating {
        url: pending.lifecycle.url().unwrap().clone(),
        rotation: KeyRotation {
            new_thumbprint: thumbprint.clone(),
            phase: KeyRotationPhase::Pending,
        },
    };
    session.save(&pending).await.unwrap();
    drop(session);
    let restarted = CliAccountStore::open(fixture.temp.path(), "work").unwrap();
    let session = restarted
        .rotation(&fixture.before.directory_url)
        .await
        .unwrap();
    assert!(session.stage(Some(KeyAlgorithm::Rsa2048)).await.is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    let restored = session.stage(None).await.unwrap();
    assert_eq!(restored.algorithm(), KeyAlgorithm::Ed25519);
    assert_eq!(restored.jwk().unwrap().thumbprint().unwrap(), thumbprint);
    assert_eq!(session.record().key_algorithm, KeyAlgorithm::EcdsaP256);
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        0
    );
}

#[tokio::test]
async fn concurrent_stage_calls_return_the_same_durable_key() {
    let fixture = setup(Duration::from_secs(1)).await;
    let session = fixture
        .store
        .rotation(&fixture.before.directory_url)
        .await
        .unwrap();
    let (a, b, c) = tokio::join!(
        session.stage(None),
        session.stage(None),
        session.stage(None)
    );
    let first = thumbprint(a.unwrap().as_ref()).unwrap();
    assert_eq!(first, thumbprint(b.unwrap().as_ref()).unwrap());
    assert_eq!(first, thumbprint(c.unwrap().as_ref()).unwrap());
    assert_eq!(
        first,
        thumbprint(
            load_key(&fixture.store.account_slot().join("account-key.next.pk8"))
                .unwrap()
                .as_ref()
        )
        .unwrap()
    );
}

#[tokio::test]
async fn stale_rotation_confirmation_never_stages_or_sends_a_request() {
    let fixture = setup(Duration::from_secs(1)).await;
    let mut identity = fixture.before.clone();
    identity.account_id = "different".into();
    let mut directory = fixture.before.clone();
    directory.directory_url = AcmeUrl::new("https://other.example/directory").unwrap();
    let mut lifecycle = fixture.before.clone();
    lifecycle.lifecycle = AccountLifecycle::Active {
        url: AcmeUrl::new("https://other.example/kid").unwrap(),
    };
    let mut algorithm = fixture.before.clone();
    algorithm.key_algorithm = KeyAlgorithm::Ed25519;
    let mut key = fixture.before.clone();
    key.key_thumbprint = "k".repeat(43);
    for (field, expected) in [
        ("account_id", identity),
        ("directory", directory),
        ("lifecycle", lifecycle),
        ("algorithm", algorithm),
        ("thumbprint", key),
    ] {
        assert!(
            matches!(
                fixture
                    .service
                    .rotate_key(fixture.store.as_ref(), None, Some(&expected))
                    .await,
                Err(aster_acme::account::AccountError::IdentityMismatch(
                    aster_acme::account::MismatchKind::Snapshot
                ))
            ),
            "changed snapshot: {field}"
        );
    }
    assert!(
        !fixture
            .store
            .account_slot()
            .join("account-key.next.pk8")
            .exists()
    );
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        0
    );
}

#[tokio::test]
async fn nonce_failure_before_sending_rollover_keeps_prepared_intent_retryable() {
    let fixture = setup(Duration::from_secs(1)).await;
    let directory = fixture.before.directory_url.clone();
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(Directory {
            new_nonce: AcmeUrl::new(&format!("{}/broken-nonce", fixture.server.uri())).unwrap(),
            new_account: AcmeUrl::new(&format!("{}/unused", fixture.server.uri())).unwrap(),
            key_change: Some(
                AcmeUrl::new(&format!("{}/vendor/rollover", fixture.server.uri())).unwrap(),
            ),
            new_order: None,
            renewal_info: None,
            revoke_cert: None,
            meta: DirectoryMeta::default(),
            extensions: std::collections::BTreeMap::new(),
        }))
        .with_priority(1)
        .mount(&fixture.server)
        .await;
    let client = aster_acme::transport::HttpPool::default()
        .discover(
            directory,
            TransportOptions {
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        )
        .await
        .unwrap();
    let service = AccountService::new(Arc::new(client), fixture.store.clone());
    assert!(
        service
            .rotate_key(fixture.store.as_ref(), None, None)
            .await
            .is_err()
    );
    let saved = fixture.store.metadata().await.unwrap().unwrap();
    assert_eq!(
        saved.lifecycle.rotation().unwrap().phase,
        KeyRotationPhase::Prepared
    );
    assert_eq!(saved.key_thumbprint, fixture.before.key_thumbprint);
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        0
    );
}

#[tokio::test]
async fn cancellation_while_fetching_nonce_leaves_prepared_rotation_retryable_without_post() {
    use aster_acme::storage::account::AccountRotationStore as _;
    let fixture = setup(Duration::from_secs(5)).await;
    let delayed_nonce = AcmeUrl::new(&format!("{}/delayed-nonce", fixture.server.uri())).unwrap();
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(Directory {
            new_nonce: delayed_nonce,
            new_account: AcmeUrl::new(&format!("{}/unused", fixture.server.uri())).unwrap(),
            key_change: Some(
                AcmeUrl::new(&format!("{}/vendor/rollover", fixture.server.uri())).unwrap(),
            ),
            new_order: None,
            renewal_info: None,
            revoke_cert: None,
            meta: DirectoryMeta::default(),
            extensions: std::collections::BTreeMap::new(),
        }))
        .with_priority(1)
        .mount(&fixture.server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/delayed-nonce"))
        .respond_with(
            ResponseTemplate::new(204)
                .set_delay(Duration::from_secs(5))
                .insert_header("Replay-Nonce", "late"),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    let client = aster_acme::transport::HttpPool::default()
        .discover(
            fixture.before.directory_url.clone(),
            TransportOptions {
                allow_loopback_http: true,
                request_timeout: Duration::from_millis(400),
                ..TransportOptions::default()
            },
        )
        .await
        .unwrap();
    let service = AccountService::new(Arc::new(client), fixture.store.clone());
    {
        let rotation = service.rotate_key(fixture.store.as_ref(), None, None);
        tokio::pin!(rotation);
        tokio::select! {
            result = &mut rotation => panic!("rotation unexpectedly completed: {result:?}"),
            () = async {
                tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        // HEAD can only start after Prepared was durably saved;
                        // use wire observation instead of racing a metadata swap.
                        if fixture.server.received_requests().await.unwrap().iter().any(|request| request.method == "HEAD" && request.url.path() == "/delayed-nonce") { break; }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.unwrap();
            } => {},
        }
    }
    let saved = fixture.store.metadata().await.unwrap().unwrap();
    assert_eq!(
        saved.lifecycle.rotation().unwrap().phase,
        KeyRotationPhase::Prepared
    );
    // The detached request owns the session lease until its 400ms transport
    // deadline is classified. Windows CI runs this workspace test beside other
    // CPU-heavy tests, so let the ordinary lock wait span that scheduler delay.
    let retry_store = Arc::new(CliAccountStore::open(fixture.temp.path(), "work").unwrap());
    let retry = retry_store.rotation(&saved.directory_url).await.unwrap();
    assert_eq!(
        retry
            .record()
            .action(aster_acme_core::account::AccountOperation::RotateKey)
            .unwrap(),
        aster_acme_core::account::AccountAction::SendKeyChange
    );
    assert_eq!(
        post_count(
            &fixture.server.received_requests().await.unwrap(),
            "/vendor/rollover"
        ),
        0
    );
}

mod cancellation;

mod identity;
