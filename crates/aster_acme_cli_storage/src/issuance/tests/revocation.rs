//! Managed revocation checkpoints, artifact preservation and execution eligibility.
use crate::issuance::tests::*;

#[tokio::test]
async fn confirmed_revocation_is_durable_preserves_in_use_and_suppresses_renewal_queries() {
    use aster_acme_core::revocation::RevocationState;
    use aster_acme_protocol::revocation::RevocationReason;
    let fixture = fixture().await;
    let record = completed_generation(&fixture).await;
    let service = revocation_service(&fixture).await;
    let mut session = fixture
        .store
        .open_revocation(&record.name, &record.operation_id)
        .await
        .unwrap();
    let slot = fixture.store.slot(&record.name);
    let generation = slot.join(record.generation_name());
    let chain = fs::read_to_string(generation.join("fullchain.pem")).unwrap();
    let key_before = fs::read(generation.join("private-key.pk8")).unwrap();
    service
        .revoke(
            &mut session,
            Some(RevocationReason::Superseded),
            &execution().context,
        )
        .await
        .unwrap();
    drop(session);
    let reopened = fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
    let durable = reopened.generation().await.unwrap().record;
    assert_eq!(durable.revocation.state(), RevocationState::Confirmed);
    let reason = Some(RevocationReason::Superseded);
    assert_eq!(
        durable
            .revocation
            .binding()
            .and_then(|binding| binding.reason),
        reason
    );
    assert!(durable.revocation.confirmed_at().is_some());
    drop(reopened);
    let mut revocation = fixture
        .store
        .open_revocation(&record.name, &record.operation_id)
        .await
        .unwrap();
    service
        .revoke(&mut revocation, None, &execution().context)
        .await
        .unwrap();
    drop(revocation);
    let mut reopened = fixture
        .store
        .open(&record.name, &record.operation_id)
        .await
        .unwrap();
    let pool = aster_acme::transport::HttpPool::default();
    aster_acme::renewal::refresh::RefreshCycle::new(
        &pool,
        TransportOptions {
            allow_loopback_http: true,
            ..TransportOptions::default()
        },
    )
    .refresh(reopened.as_ref(), &execution().context)
    .await
    .unwrap();
    assert_eq!(
        fs::read_to_string(generation.join("fullchain.pem")).unwrap(),
        chain
    );
    assert_eq!(
        fs::read(generation.join("private-key.pk8")).unwrap(),
        key_before
    );
    assert_eq!(
        selected_view(&slot),
        PathBuf::from(record.generation_name())
    );
    let calls = fixture.server.received_requests().await.unwrap();
    assert!(
        calls
            .iter()
            .all(|request| !request.url.path().starts_with("/ari/"))
    );
    assert!(
        fixture
            .service
            .run(reopened.as_mut(), &Dns(true), &execution())
            .await
            .is_err()
    );
}

async fn revocation_service(fixture: &Fixture) -> aster_acme::revocation::RevocationService {
    Mock::given(method("GET")).and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "newNonce":format!("{}/nonce",fixture.server.uri()),"newAccount":format!("{}/unused",fixture.server.uri()),
            "keyChange":format!("{}/key-change",fixture.server.uri()),
            "revokeCert":format!("{}/vendor/revoke",fixture.server.uri()),"renewalInfo":format!("{}/ari",fixture.server.uri())
        }))).with_priority(1).mount(&fixture.server).await;
    Mock::given(method("POST"))
        .and(path("/vendor/revoke"))
        .respond_with(ResponseTemplate::new(200).insert_header("Replay-Nonce", "revoked"))
        .expect(1)
        .mount(&fixture.server)
        .await;
    let client = Arc::new(
        aster_acme::transport::HttpPool::default()
            .discover(
                fixture.account.directory_url.clone(),
                TransportOptions {
                    allow_loopback_http: true,
                    ..TransportOptions::default()
                },
            )
            .await
            .unwrap(),
    );
    let accounts = crate::account::CliAccountStore::open(fixture.temp.path(), "default").unwrap();
    let signer = accounts
        .signer(
            &fixture.account.directory_url,
            "default",
            KeyAccess::Existing,
        )
        .await
        .unwrap();
    aster_acme::revocation::RevocationService::new(
        client,
        aster_acme::revocation::authority::RevocationAuthority::Account {
            account: Arc::new(fixture.account.clone()),
            signer,
        },
    )
}

#[tokio::test]
async fn revocation_certificate_lease_excludes_another_process_and_releases_on_drop() {
    let fixture = fixture().await;
    let record = completed_generation(&fixture).await;
    let session = fixture
        .store
        .open_revocation(&record.name, &record.operation_id)
        .await
        .unwrap();
    let root = fixture.temp.path().to_path_buf();
    let name = record.name.as_str().to_owned();
    let operation = record.operation_id.clone();
    let output = revocation_child(root.clone(), name.clone(), operation.clone(), true).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    drop(session);
    let output = revocation_child(root, name, operation, false).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn revocation_child(
    root: PathBuf,
    name: String,
    operation: String,
    held: bool,
) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "issuance::tests::revocation::cross_process_revocation_child",
                "--ignored",
                "--nocapture",
            ])
            .env("ASTER_REVOCATION_TEST_ROOT", root)
            .env("ASTER_REVOCATION_TEST_NAME", name)
            .env("ASTER_REVOCATION_TEST_OPERATION", operation)
            .env(
                "ASTER_REVOCATION_TEST_HELD",
                if held { "yes" } else { "no" },
            )
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "subprocess revocation lease fixture"]
async fn cross_process_revocation_child() {
    let store = CliIssueStore::new(PathBuf::from(
        std::env::var_os("ASTER_REVOCATION_TEST_ROOT").unwrap(),
    ));
    let name = CertificateName::new(&std::env::var("ASTER_REVOCATION_TEST_NAME").unwrap()).unwrap();
    let operation = std::env::var("ASTER_REVOCATION_TEST_OPERATION").unwrap();
    let held = std::env::var("ASTER_REVOCATION_TEST_HELD").unwrap() == "yes";
    if held {
        // The parent process holds the certificate lease: opening the
        // revocation here waits for it instead of proceeding.
        let lock = toml_file::object_lock(
            &store.root,
            toml_file::ObjectKind::Certificate,
            name.as_str(),
        )
        .unwrap();
        assert_eq!(
            toml_file::round(
                &toml_file::open_lock(&lock).unwrap(),
                toml_file::LockMode::Exclusive
            ),
            Ok(toml_file::Round::Held)
        );
        let mut pending = Box::pin(store.open_revocation(&name, &operation));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut pending)
                .await
                .is_err(),
            "revocation must wait for the parent process lease"
        );
        // Exit while the parent still holds the lease; nothing was opened.
        // Exiting directly skips the runtime shutdown, which would otherwise
        // wait out the abandoned lease attempt.
        std::process::exit(0);
    }
    assert!(store.open_revocation(&name, &operation).await.is_ok());
}

/// The `revocation` table exactly as v0.1.0-alpha.4 declared it
/// (`git show v0.1.0-alpha.4:crates/aster_acme/src/revocation.rs`).
#[derive(serde::Serialize)]
struct Alpha4Revocation {
    state: aster_acme_core::revocation::RevocationState,
    reason: Option<aster_acme_protocol::revocation::RevocationReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    directory: Option<AcmeUrl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer: Option<aster_acme::revocation::RevocationSigner>,
    #[serde(with = "time::serde::rfc3339::option")]
    requested_at: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    confirmed_at: Option<time::OffsetDateTime>,
}

#[derive(serde::Serialize)]
struct Alpha4Section {
    revocation: Alpha4Revocation,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Section {
    revocation: aster_acme::revocation::RevocationRecord,
}

#[test]
fn alpha4_revocation_tables_read_into_the_state_enum_and_write_back_unchanged() {
    use aster_acme::revocation::{RevocationBinding, RevocationSigner};
    use aster_acme_core::revocation::{Revocation, RevocationState};
    use aster_acme_protocol::revocation::RevocationReason;
    let directory = AcmeUrl::new("https://ca.example/directory").unwrap();
    let account = RevocationSigner::Account {
        account_id: "stable-account".into(),
        account_url: AcmeUrl::new("https://ca.example/account/1").unwrap(),
        key_thumbprint: "account-key".into(),
    };
    let certificate = RevocationSigner::CertificateKey {
        key_thumbprint: "certificate-key".into(),
    };
    let requested = time::OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
    let confirmed = requested + time::Duration::hours(1);
    let alpha4 = |state, reason, signer: Option<RevocationSigner>, confirmed_at| Alpha4Section {
        revocation: Alpha4Revocation {
            state,
            reason,
            certificate_sha256: signer.as_ref().map(|_| "sha".into()),
            directory: signer.as_ref().map(|_| directory.clone()),
            requested_at: signer.as_ref().map(|_| requested),
            signer,
            confirmed_at,
        },
    };
    let binding = |reason, signer| RevocationBinding {
        reason,
        certificate_sha256: "sha".into(),
        directory: directory.clone(),
        signer,
    };
    for (written, expected) in [
        (
            alpha4(RevocationState::NotRequested, None, None, None),
            Revocation::NotRequested,
        ),
        (
            alpha4(
                RevocationState::Pending,
                Some(RevocationReason::KeyCompromise),
                Some(account.clone()),
                None,
            ),
            Revocation::Pending {
                binding: binding(Some(RevocationReason::KeyCompromise), account.clone()),
                requested_at: requested,
            },
        ),
        (
            alpha4(
                RevocationState::Confirmed,
                None,
                Some(certificate.clone()),
                Some(confirmed),
            ),
            Revocation::Confirmed {
                binding: binding(None, certificate.clone()),
                requested_at: requested,
                confirmed_at: confirmed,
            },
        ),
    ] {
        let text = toml::to_string(&written).unwrap();
        let read: Section = toml::from_str(&text).unwrap();
        assert_eq!(read.revocation, expected, "{text}");
        assert_eq!(toml::to_string(&read).unwrap(), text);
    }
}
