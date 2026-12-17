//! Loopback CA drives the same ACME service with real manual/webroot CLI adapters.
//! Finalization signs the persisted key; assertions verify no repeated newOrder on resume.
use crate::commands::cert::validation::tests::*;
use aster_acme::solver::{CleanupOutcome, PublicationReport, ReadyOutcome};
use aster_acme::storage::account::{AccountKeyStore, AccountStore, KeyAccess};
use aster_acme::storage::issuance::{IssueSession, IssueStore};
use aster_acme::storage::query::IssueQuery;
use aster_acme::{
    account::AccountRecord,
    challenge::{ChallengeToken, tls_alpn01::TlsAlpn01Response},
    identifier::{DnsIdentifier, Identifier},
    issuance::{IssueExecution, IssueOutcome, IssueRequest},
    transport::{HttpPool, TransportOptions},
};
use aster_acme_cli_storage::account::CliAccountStore;
use aster_acme_cli_storage::issuance::CliIssueStore;
use aster_acme_core::{account::AccountRecordState, protocol::AccountStatus};
use aster_acme_protocol::order::WireIdentifier;
use aster_acme_protocol::{jws::FlattenedJws, url::AcmeUrl};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

mod definition;
mod dns_persist;
mod dns_provider;
mod http;
mod recovery;
mod tls_alpn;
mod webroot;

const TOKEN: &str = "opaque-HTTP-token-with-enough-entropy";
fn fixture_solver_config(
    implementation: ValidationMethod,
    root: &std::path::Path,
) -> serde_json::Value {
    if implementation == ValidationMethod::DnsProvider {
        return provider_configuration(Some("test-provider")).unwrap();
    }
    configuration(
        implementation,
        if implementation == ValidationMethod::Webroot {
            Some(root)
        } else {
            None
        },
        if matches!(
            implementation,
            ValidationMethod::Standalone | ValidationMethod::TlsAlpn
        ) {
            let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            Some(reservation.local_addr().unwrap())
        } else {
            None
        },
    )
    .unwrap()
}

/// Runs issuance through the public `Workflow` entry against the loopback CA.
struct Issuance {
    workflow: aster_acme::issuance::workflow::Workflow,
    identity: aster_acme::issuance::IssueIdentity,
}

impl Issuance {
    fn new(
        client: &aster_acme::transport::AcmeClient,
        identity: aster_acme::issuance::IssueIdentity,
    ) -> Self {
        let workflow = aster_acme::issuance::workflow::Workflow::new(
            HttpPool::default(),
            client.directory_url().clone(),
            TransportOptions {
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        )
        .unwrap();
        Self { workflow, identity }
    }

    async fn run(
        &self,
        session: &mut dyn IssueSession,
        solver: &dyn ChallengeSolver,
        execution: &IssueExecution,
    ) -> Result<IssueOutcome, IssueError> {
        let identity = aster_acme::issuance::IssueIdentity {
            account: self.identity.account.clone(),
            signer: self.identity.signer.clone(),
        };
        self.workflow
            .run(identity, session, solver, execution, None)
            .await
    }
}

struct Fixture {
    implementation: ValidationMethod,
    identifier: Identifier,
    identifier_json: serde_json::Value,
    profile: Option<String>,
    temp: tempfile::TempDir,
    server: MockServer,
    store: CliIssueStore,
    account: AccountRecord,
    service: Issuance,
    session: Option<Box<dyn IssueSession>>,
    publication_fault: Arc<AtomicUsize>,
    generation: Arc<Mutex<PathBuf>>,
    stage: Arc<AtomicUsize>,
}

impl Fixture {
    /// The open session's saved journal.
    async fn saved(&self) -> aster_acme::issuance::IssueRecord {
        self.session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record
    }

    async fn new(implementation: ValidationMethod) -> Self {
        Self::for_identifier(
            implementation,
            Identifier::Dns(DnsIdentifier::new("example.com").unwrap()),
            None,
        )
        .await
    }

    async fn for_identifier(
        implementation: ValidationMethod,
        identifier: Identifier,
        profile: Option<&str>,
    ) -> Self {
        let identifier_json = serde_json::to_value(WireIdentifier::from(&identifier)).unwrap();
        let server = MockServer::start().await;
        Mock::given(method("GET")).and(path("/arbitrary-directory")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "newNonce": format!("{}/nonce",server.uri()), "newAccount": format!("{}/account",server.uri()), "newOrder": format!("{}/orders/create",server.uri()), "keyChange": format!("{}/key-change",server.uri()),
            "meta": {"issuerDomainNames":["authority.example"], "caaIdentities":["authority.example"], "accountHashPrefix":"https://ca.example/account-hash/", "profiles": {"classic": "https://ca.example/profiles#classic", "shortlived": "https://ca.example/profiles#shortlived"}}
        }))).mount(&server).await;
        mount_account_proof(&server).await;
        Mock::given(method("HEAD"))
            .and(path("/nonce"))
            .respond_with(ResponseTemplate::new(204).insert_header("Replay-Nonce", "fresh_nonce"))
            .mount(&server)
            .await;
        let temp = tempfile::tempdir().unwrap();
        let accounts = Arc::new(CliAccountStore::open(temp.path(), "default").unwrap());
        let directory = AcmeUrl::new(&format!("{}/arbitrary-directory", server.uri())).unwrap();
        let signer = accounts
            .signer(&directory, "default", KeyAccess::Create(None))
            .await
            .unwrap();
        let thumb = signer.jwk().unwrap().thumbprint().unwrap();
        let mut account = accounts.load(&directory, &thumb).await.unwrap().unwrap();
        account.state = AccountRecordState::Registered;
        account.last_status = Some(AccountStatus::Valid);
        account.account_url = Some(AcmeUrl::new(&format!("{}/account/1", server.uri())).unwrap());
        accounts.save(&account).await.unwrap();
        let client = HttpPool::default()
            .discover(
                directory,
                TransportOptions {
                    allow_loopback_http: true,
                    ..TransportOptions::default()
                },
            )
            .await
            .unwrap();
        let service = Issuance::new(
            &client,
            aster_acme::issuance::IssueIdentity {
                account: account.clone(),
                signer,
            },
        );
        let store = CliIssueStore::new(temp.path().into());
        let root = temp.path().join("www");
        std::fs::create_dir(&root).unwrap();
        let solver_config = fixture_solver_config(implementation, &root);
        let request = IssueRequest {
            chain_selection: None,
            name: aster_acme::issuance::CertificateName::new("web").unwrap(),
            identifiers: vec![identifier.clone()],
            profile: profile.map(str::to_owned),
            key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
            account_name: "default".into(),
            challenge: implementation.kind(),
            solver_id: implementation.as_str().into(),
            solver_config,
        };
        let session = store.create(&request, &account).await.unwrap();
        let record = session.generation().await.unwrap().record;
        let generation = Arc::new(Mutex::new(
            temp.path().join("certs/web").join(record.generation_name()),
        ));
        let fixture = Self {
            implementation,
            identifier,
            identifier_json,
            profile: profile.map(str::to_owned),
            temp,
            server,
            store,
            account,
            service,
            session: Some(session),
            publication_fault: Arc::new(AtomicUsize::new(0)),
            generation,
            stage: Arc::new(AtomicUsize::new(0)),
        };
        fixture.mount().await;
        fixture
    }

    async fn mount(&self) {
        let stage = self.stage.clone();
        let base = self.server.uri();
        let identifier_json = self.identifier_json.clone();
        let profile = self.profile.clone();
        let order = move |status: &str| {
            let mut body = serde_json::json!({"status":status,"expires":"2099-01-01T00:00:00Z","identifiers":[identifier_json],"authorizations":[format!("{base}/authorize")],"finalize":format!("{base}/finalize"),"certificate":format!("{base}/certificate")});
            if let Some(profile) = &profile {
                body["profile"] = serde_json::json!(profile);
            }
            body
        };
        let initial = order("pending");
        let reset = stage.clone();
        let location = format!("{}/order/1", self.server.uri());
        Mock::given(method("POST"))
            .and(path("/orders/create"))
            .respond_with(move |_: &wiremock::Request| {
                reset.store(0, Ordering::SeqCst);
                ResponseTemplate::new(201)
                    .insert_header("Replay-Nonce", "created")
                    .insert_header("Location", location.clone())
                    .insert_header("Retry-After", "0")
                    .set_body_json(initial.clone())
            })
            .mount(&self.server)
            .await;
        let pending = order("pending");
        let ready = order("ready");
        let valid = order("valid");
        let current = stage.clone();
        let implementation = self.implementation;
        Mock::given(method("POST"))
            .and(path("/order/1"))
            .respond_with(move |_: &wiremock::Request| {
                ResponseTemplate::new(200)
                    .insert_header("Replay-Nonce", "queried")
                    .insert_header("Retry-After", "0")
                    .set_body_json(match (current.load(Ordering::SeqCst), implementation) {
                        (0, _) | (1, ValidationMethod::TlsAlpn) => pending.clone(),
                        (2, ValidationMethod::TlsAlpn) | (1, _) => ready.clone(),
                        _ => valid.clone(),
                    })
            })
            .mount(&self.server)
            .await;
        self.mount_authorization_challenge(stage.clone(), self.server.uri(), implementation)
            .await;
        let current = stage;
        let base = self.server.uri();
        let generation = self.generation.clone();
        let identifier_json = self.identifier_json.clone();
        let finalize_profile = self.profile.clone();
        Mock::given(method("POST")).and(path("/finalize")).respond_with(move |request: &wiremock::Request| {
            let jws: FlattenedJws = serde_json::from_slice(&request.body).unwrap();
            let payload: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jws.payload).unwrap()).unwrap();
            assert_eq!(URL_SAFE_NO_PAD.decode(payload["csr"].as_str().unwrap()).unwrap(), std::fs::read(generation.lock().unwrap().join("request.der")).unwrap());
            current.store(3,Ordering::SeqCst);
            let mut body = serde_json::json!({"status":"valid","expires":"2099-01-01T00:00:00Z","identifiers":[identifier_json],"authorizations":[format!("{base}/authorize")],"finalize":format!("{base}/finalize"),"certificate":format!("{base}/certificate")});
            if let Some(profile) = &finalize_profile {
                body["profile"] = serde_json::json!(profile);
            }
            ResponseTemplate::new(200).insert_header("Replay-Nonce","finalized").insert_header("Retry-After","0").set_body_json(body)
        }).mount(&self.server).await;
        self.mount_certificate().await;
    }

    async fn mount_certificate(&self) {
        let generation = self.generation.clone();
        let fault = self.publication_fault.clone();
        let identifier = self.identifier.clone();
        let public_file = self
            .temp
            .path()
            .join(format!("www/.well-known/acme-challenge/{TOKEN}"));
        Mock::given(method("POST"))
            .and(path("/certificate"))
            .respond_with(move |_: &wiremock::Request| {
                if fault.load(Ordering::SeqCst) == 1 {
                    std::fs::write(&public_file, b"changed by user").unwrap();
                }
                let key = rcgen::KeyPair::try_from(
                    std::fs::read(generation.lock().unwrap().join("private-key.pk8"))
                        .unwrap()
                        .as_slice(),
                )
                .unwrap();
                let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
                params.subject_alt_names = vec![match &identifier {
                    Identifier::Dns(dns) => {
                        rcgen::SanType::DnsName(dns.value().as_str().try_into().unwrap())
                    }
                    Identifier::Ip(ip) => rcgen::SanType::IpAddress(ip.address()),
                }];
                params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
                params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(89);
                let leaf = params.self_signed(&key).unwrap();
                ResponseTemplate::new(200)
                    .insert_header("Replay-Nonce", "certificate")
                    .insert_header("Content-Type", "application/pem-certificate-chain")
                    .set_body_raw(leaf.pem(), "application/pem-certificate-chain")
            })
            .mount(&self.server)
            .await;
    }

    async fn mount_authorization_challenge(
        &self,
        stage: Arc<AtomicUsize>,
        base: String,
        implementation: ValidationMethod,
    ) {
        let (challenge_kind, challenge_path) = match implementation {
            ValidationMethod::TlsAlpn => ("tls-alpn-01", "/tls-challenge"),
            ValidationMethod::DnsPersist => ("dns-persist-01", "/persist-challenge"),
            ValidationMethod::DnsProvider => ("dns-01", "/dns-challenge"),
            ValidationMethod::ManualDns
            | ValidationMethod::ManualHttp
            | ValidationMethod::Webroot
            | ValidationMethod::Standalone => ("http-01", "/http-challenge"),
        };
        let challenge_url = format!("{base}{challenge_path}");
        let auth_stage = stage.clone();
        let auth_url = challenge_url.clone();
        let identifier_json = self.identifier_json.clone();
        Mock::given(method("POST")).and(path("/authorize"))
            .respond_with(move |_: &wiremock::Request| {
                let validated = implementation == ValidationMethod::TlsAlpn && auth_stage.load(Ordering::SeqCst) >= 2;
                let processing = implementation == ValidationMethod::TlsAlpn && auth_stage.load(Ordering::SeqCst) > 0;
                let mut challenge = serde_json::json!({"type":challenge_kind,"url":auth_url,"status":if processing { "processing" } else { "pending" }});
                if implementation == ValidationMethod::DnsPersist {
                    challenge["issuerDomainNames"] = serde_json::json!(["authority.example"]);
                } else { challenge["token"] = serde_json::json!(TOKEN); }
                ResponseTemplate::new(200).insert_header("Replay-Nonce", "authz").set_body_json(serde_json::json!({
                    "identifier":identifier_json,"status":if validated { "valid" } else { "pending" },"expires":"2099-01-01T00:00:00Z",
                    "challenges":[challenge]
                }))
            }).mount(&self.server).await;
        Mock::given(method("POST")).and(path(challenge_path))
            .respond_with(move |request: &wiremock::Request| {
                let jws: FlattenedJws = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(URL_SAFE_NO_PAD.decode(jws.payload).unwrap(), b"{}");
                stage.store(1, Ordering::SeqCst);
                let mut challenge = serde_json::json!({"type":challenge_kind,"url":challenge_url,"status":"processing"});
                if implementation == ValidationMethod::DnsPersist { challenge["issuerDomainNames"] = serde_json::json!(["authority.example"]); }
                else { challenge["token"] = serde_json::json!(TOKEN); }
                ResponseTemplate::new(200).insert_header("Replay-Nonce", "ack").set_body_json(challenge)
            }).mount(&self.server).await;
    }

    async fn mount_standalone_ca(&self, ack_wait: u64) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let state = Arc::new(AtomicUsize::new(0));
        let acknowledged = Arc::new(AtomicUsize::new(0));
        let ack = acknowledged.clone();
        let base = self.server.uri();
        let identifier_json = self.identifier_json.clone();
        Mock::given(method("POST")).and(path("/http-challenge"))
            .respond_with(move |_: &wiremock::Request| {
                ack.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).insert_header("Replay-Nonce", "ack").insert_header("Retry-After", ack_wait.to_string()).set_body_json(serde_json::json!({"type":"http-01","url":format!("{base}/http-challenge"),"status":"processing","token":TOKEN}))
            }).with_priority(2).mount(&self.server).await;
        let remote = state.clone();
        let base = self.server.uri();
        let order_profile = self.profile.clone();
        Mock::given(method("POST")).and(path("/order/1"))
            .respond_with(move |_: &wiremock::Request| {
                let status = match remote.load(Ordering::SeqCst) { 0 => "pending", 1 => "ready", _ => "valid" };
                let mut body = serde_json::json!({"status":status,"expires":"2099-01-01T00:00:00Z","identifiers":[identifier_json],"authorizations":[format!("{base}/authorize")],"finalize":format!("{base}/finalize"),"certificate":format!("{base}/certificate")});
                if let Some(profile) = &order_profile {
                    body["profile"] = serde_json::json!(profile);
                }
                ResponseTemplate::new(200).insert_header("Replay-Nonce", "poll").insert_header("Retry-After", "0").set_body_json(body)
            }).with_priority(2).mount(&self.server).await;

        (state, acknowledged)
    }

    async fn invalidate_standalone_after_ack(&self, acknowledged: Arc<AtomicUsize>) {
        let ack = acknowledged;
        let base = self.server.uri();
        let identifier_json = self.identifier_json.clone();
        Mock::given(method("POST")).and(path("/order/1"))
                .respond_with(move |_: &wiremock::Request| {
                    let status = if ack.load(Ordering::SeqCst) == 0 { "pending" } else { "invalid" };
                    ResponseTemplate::new(200).insert_header("Replay-Nonce", "terminal").insert_header("Retry-After", "0").set_body_json(serde_json::json!({"status":status,"expires":"2099-01-01T00:00:00Z","identifiers":[identifier_json],"authorizations":[format!("{base}/authorize")],"finalize":format!("{base}/finalize"),"error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"HTTP validation failed"}}))
                }).with_priority(1).mount(&self.server).await;
    }

    async fn run(&mut self, yes: bool) -> Result<IssueOutcome, IssueError> {
        let record = self
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let solver = adapter(&record, false, yes, progress()).unwrap();
        self.service
            .run(
                self.session.as_mut().unwrap().as_mut(),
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
    }

    async fn reopen(&mut self) {
        let record = self
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        drop(self.session.take());
        self.session = Some(
            self.store
                .open(&record.name, &record.operation_id)
                .await
                .unwrap(),
        );
    }

    async fn publish_then_cancel(&mut self) {
        let initial = self
            .session
            .as_ref()
            .unwrap()
            .generation()
            .await
            .unwrap()
            .record;
        let solver = CancelAfterPublication(adapter(&initial, false, false, progress()).unwrap());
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
        assert!(matches!(
            self.service
                .run(self.session.as_mut().unwrap().as_mut(), &solver, &controls)
                .await,
            Err(IssueError::Cancelled)
        ));
    }

    async fn count(&self, endpoint: &str) -> usize {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method == "POST" && request.url.path() == endpoint)
            .count()
    }
}

async fn mount_account_proof(server: &MockServer) {
    let proof_url = format!("{}/account/1", server.uri());
    Mock::given(method("POST"))
        .and(path("/account/1"))
        .respond_with(move |request: &wiremock::Request| {
            let jws: FlattenedJws = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(URL_SAFE_NO_PAD.decode(jws.payload).unwrap(), b"");
            let protected: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jws.protected).unwrap()).unwrap();
            assert_eq!(protected["url"], proof_url);
            assert_eq!(protected["kid"], proof_url);
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "account_proof")
                .set_body_json(serde_json::json!({"status":"valid"}))
        })
        .mount(server)
        .await;
}

/// Pin the [RFC 8738](https://datatracker.ietf.org/doc/html/rfc8738) wire contract: newOrder must transmit the ip identifier
/// kind through the single Identifier-to-WireIdentifier conversion owner,
/// never a DNS spelling of the address.
async fn assert_ip_order_wire_kind(fixture: &Fixture, expected: &str) {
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
    assert_eq!(
        payload["identifiers"],
        serde_json::json!([{ "type": "ip", "value": expected }])
    );
}

struct CancelAfterPublication(Box<dyn ChallengeSolver>);
#[async_trait::async_trait]
impl ChallengeSolver for CancelAfterPublication {
    fn kind(&self) -> ChallengeKind {
        self.0.kind()
    }

    async fn ready(
        &self,
        requirements: &[aster_acme::solver::ChallengePublication],
        context: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        let ready = self.0.ready(requirements, context).await?;
        context.cancellation.cancel();
        Ok(ready)
    }
}
