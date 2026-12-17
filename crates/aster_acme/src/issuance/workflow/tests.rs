//! Real loopback discovery and protocol progression with isolated durable snapshots.
#[cfg(feature = "precheck")]
mod advisory;
mod chain;
mod lifecycle;
mod protocol;
use crate::{
    account::AccountRecord,
    challenge::ChallengeKind,
    crypto::{JwsSigner, key::SoftwareSigningKey, key_algorithm::KeyAlgorithm},
    issuance::{
        IssueError, IssueExecution, IssueIdentity, IssueOutcome, IssueRecord,
        workflow::{Workflow, WorkflowObserver},
    },
    solver::{ChallengeSolver, ExecutionContext, PublicationReport, ReadyOutcome},
    storage::issuance::{IssueSession, ObservationSession},
    transport::{HttpPool, TransportOptions},
};
use aster_acme_protocol::directory::Directory;
use async_trait::async_trait;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// Journal, committed chain, fixed key, one injected completion failure, and
/// what fails once the generation is committed: 1 = saves, 2 = saves and reads.
struct Session(
    Mutex<IssueRecord>,
    Mutex<Option<Vec<u8>>>,
    Vec<u8>,
    std::sync::atomic::AtomicBool,
    std::sync::atomic::AtomicU8,
);
#[async_trait]
impl ObservationSession for Session {
    // The completed generation is the one this fixture selects.
    async fn generation(&self) -> Result<crate::issuance::Generation, IssueError> {
        let record = self.0.lock().unwrap().clone();
        if self.4.load(Ordering::SeqCst) == 2 && !record.unfinished() {
            return Err(IssueError::Store(
                crate::storage::issuance::CertStoreError::Worker {
                    path: std::path::PathBuf::from("operation.toml"),
                },
            ));
        }
        let selection = if record.unfinished() {
            crate::issuance::Selection::Historical
        } else {
            crate::issuance::Selection::InUse
        };
        Ok(crate::issuance::Generation {
            record,
            selection,
            deployments: 0,
        })
    }
    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError> {
        if self.4.load(Ordering::SeqCst) > 0 && !record.unfinished() {
            return Err(IssueError::Store(
                crate::storage::issuance::CertStoreError::Worker {
                    path: std::path::PathBuf::from("operation.toml"),
                },
            ));
        }
        *self.0.lock().unwrap() = record.clone();
        Ok(())
    }
}

#[async_trait]
impl IssueSession for Session {
    async fn csr(&self) -> Result<Vec<u8>, IssueError> {
        Ok(b"fixed-csr".to_vec())
    }

    async fn certificate_key(&self) -> Result<Vec<u8>, IssueError> {
        Ok(self.2.clone())
    }

    async fn complete(
        &self,
        record: &IssueRecord,
        chain: &[u8],
    ) -> Result<IssueRecord, IssueError> {
        assert_eq!(
            self.0.lock().unwrap().phase,
            aster_acme_core::workflow::IssuancePhase::Downloading
        );
        if self.3.swap(false, Ordering::SeqCst) {
            return Err(IssueError::InvalidInput("injected completion failure"));
        }
        let mut completed = record.clone();
        let now = time::OffsetDateTime::now_utc();
        if completed.renewal.is_none() {
            completed.renewal = Some(crate::renewal::RenewalPlan {
                certificate_id: Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".into()),
                not_before: now - time::Duration::days(30),
                not_after: now + time::Duration::days(60),
                renew_at: now - time::Duration::seconds(1),
                source: crate::renewal::RenewalSource::Fallback,
                suggested_window: None,
                explanation_url: None,
                last_checked_at: None,
                next_check_at: None,
                last_query_failed: false,
            });
        }
        *self.0.lock().unwrap() = completed.clone();
        *self.1.lock().unwrap() = Some(chain.to_vec());
        Ok(completed)
    }
    async fn record_renewal_failure(
        &self,
        _: crate::renewal::admission::RenewalFailure,
    ) -> Result<crate::issuance::RenewalRetryState, IssueError> {
        Err(IssueError::InvalidInput(
            "renewal retry checkpoint not used",
        ))
    }
}
struct Solver(AtomicUsize, bool);
impl Default for Solver {
    fn default() -> Self {
        Self(AtomicUsize::new(0), false)
    }
}
#[async_trait]
impl ChallengeSolver for Solver {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Dns01
    }
    async fn ready(
        &self,
        _: &[crate::solver::ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        Ok(PublicationReport::new(if self.1 {
            ReadyOutcome::Ready
        } else {
            ReadyOutcome::ActionRequired
        }))
    }
    async fn shutdown(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
#[derive(Default)]
struct Observer {
    stages: Mutex<Vec<&'static str>>,
    events: Mutex<Vec<crate::issuance::progress::IssueEvent>>,
}
impl crate::issuance::progress::IssueObserver for Observer {
    fn observe(&self, event: &crate::issuance::progress::IssueEvent) {
        use crate::issuance::progress::IssueEvent;
        self.events.lock().unwrap().push(event.clone());
        let stage = match event {
            IssueEvent::CreatingOrder { .. } => "new-order",
            IssueEvent::CertificateSaved { .. } => "saved",
            _ => return,
        };
        self.stages.lock().unwrap().push(stage);
    }
}
impl WorkflowObserver for Observer {
    fn discovering(&self) {
        self.stages.lock().unwrap().push("discovering");
    }
    fn discovered(&self, _: &Directory, _: &IssueRecord) {
        self.stages.lock().unwrap().push("discovered");
    }
}
struct Fixture {
    server: MockServer,
    identity: IssueIdentity,
    session: Session,
    observer: Arc<Observer>,
    /// Leaf and issuing intermediate.
    issued_chain: Vec<u8>,
    /// Second valid chain over the same leaf, advertised via rel="alternate".
    alternate_chain: Vec<u8>,
}

/// PEM leaf signed by the same fixed key the CSR used, so mock CA responses
/// satisfy the download stage's key/identifier validation.
fn certificate_chain(key_der: &[u8], common_name: &'static str) -> Vec<u8> {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
    let key = KeyPair::try_from(key_der).unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.subject_alt_names = vec![SanType::DnsName("example.com".try_into().unwrap())];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(89);
    params.self_signed(&key).unwrap().pem().into_bytes()
}
fn shared_leaf_chains(key_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let leaf_key = KeyPair::try_from(key_der).unwrap();
    let ca_params = |name: &str| {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    };
    let root_key = KeyPair::generate().unwrap();
    let root_params = ca_params("Mock Alternate CA");
    let root = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(root_params, root_key);
    let intermediate_key = KeyPair::generate().unwrap();
    let intermediate_params = ca_params("Mock Default CA");
    let intermediate = intermediate_params
        .signed_by(&intermediate_key, &root_issuer)
        .unwrap();
    let intermediate_issuer = Issuer::new(intermediate_params, intermediate_key);
    let leaf = CertificateParams::new(vec!["example.com".into()])
        .unwrap()
        .signed_by(&leaf_key, &intermediate_issuer)
        .unwrap();
    let default = format!("{}{}", leaf.pem(), intermediate.pem());
    let alternate = format!("{default}{}", root.pem());
    (default.into_bytes(), alternate.into_bytes())
}

fn same_name_cross_signed_chains(key_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let leaf_key = KeyPair::try_from(key_der).unwrap();
    let intermediate_der = KeyPair::generate().unwrap().serialize_der();
    let issuer_key = KeyPair::try_from(intermediate_der.as_slice()).unwrap();
    let issuer_key_for_alternate = KeyPair::try_from(intermediate_der.as_slice()).unwrap();
    let root_one_key = KeyPair::generate().unwrap();
    let root_two_key = KeyPair::generate().unwrap();
    let root = |name: &str| {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    };
    let root_one_params = root("Mock Root One");
    let root_two_params = root("Mock Root Two");
    let issuer_params = root("Mock Default CA");
    let issuer_one = issuer_params
        .clone()
        .signed_by(&issuer_key, &Issuer::new(root_one_params, root_one_key))
        .unwrap();
    let issuer_two = issuer_params
        .clone()
        .signed_by(
            &issuer_key_for_alternate,
            &Issuer::new(root_two_params, root_two_key),
        )
        .unwrap();
    let leaf_issuer = Issuer::new(issuer_params, issuer_key);
    let leaf = CertificateParams::new(vec!["example.com".into()])
        .unwrap()
        .signed_by(&leaf_key, &leaf_issuer)
        .unwrap();
    (
        format!("{}{}", leaf.pem(), issuer_one.pem()).into_bytes(),
        format!("{}{}", leaf.pem(), issuer_two.pem()).into_bytes(),
    )
}

impl Fixture {
    async fn new() -> Self {
        let server = MockServer::start().await;
        let url = |suffix: &str| format!("{}{suffix}", server.uri());
        Mock::given(method("GET")).and(path("/directory")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"newNonce":url("/nonce"),"newAccount":url("/account"),"newOrder":url("/create"),"keyChange":url("/key-change"),"meta":{"caaIdentities":["ca.example"]}}))).mount(&server).await;
        Mock::given(method("HEAD"))
            .and(path("/nonce"))
            .respond_with(ResponseTemplate::new(204).insert_header("Replay-Nonce", "fresh"))
            .mount(&server)
            .await;
        let order = serde_json::json!({"status":"pending","expires":"2099-01-01T00:00:00Z","identifiers":[{"type":"dns","value":"example.com"}],"authorizations":[url("/auth")],"finalize":url("/finalize")});
        Mock::given(method("POST"))
            .and(path("/create"))
            .respond_with(
                ResponseTemplate::new(201)
                    .insert_header("Location", url("/order"))
                    .set_body_json(order.clone()),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/order"))
            .respond_with(ResponseTemplate::new(200).set_body_json(order))
            .mount(&server)
            .await;
        Mock::given(method("POST")).and(path("/auth")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"identifier":{"type":"dns","value":"example.com"},"status":"pending","challenges":[{"type":"dns-01","url":url("/challenge"),"status":"pending","token":"opaque-token-with-enough-entropy"}]}))).mount(&server).await;
        let signer = Arc::new(SoftwareSigningKey::generate(KeyAlgorithm::EcdsaP256).unwrap());
        let thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
        let account: AccountRecord = serde_json::from_value(serde_json::json!({"key_algorithm":"ecdsa-p256","account_id":"a".repeat(43),"directory_url":url("/directory"),"key_thumbprint":thumbprint,"account_url":url("/account/1"),"contacts":[],"server_contacts":null,"last_status":"valid","deactivation":"not_requested","key_rotation":null,"accepted_terms_url":null,"state":"registered"})).unwrap();
        let record: IssueRecord = serde_json::from_value(serde_json::json!({"operation_id":"a".repeat(43),"name":"web","created_at":"2026-11-12T00:00:00Z","account_name":"default","account_id":account.account_id,"directory":url("/directory"),"account_url":url("/account/1"),"account_thumbprint":thumbprint,"key_algorithm":"ecdsa-p256","identifiers":["example.com"],"solver_id":"manual_dns","solver_config":{},"challenge":"dns-01","phase":"creating_order","new_order_intent_saved":false,"authorizations":[],"finalize_submitted":"not_submitted","renewal":{"certificate_id":"aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE","not_before":"2026-11-01T00:00:00Z","not_after":"2099-01-01T00:00:00Z","renew_at":"2099-01-01T00:00:00Z","source":"fallback","suggested_window":null,"explanation_url":null,"last_checked_at":null,"next_check_at":"2099-01-01T00:00:00Z","last_query_failed":false}})).unwrap();
        let material = crate::issuance::certificate::generate(
            &[crate::identifier::Identifier::Dns(
                crate::identifier::DnsIdentifier::new("example.com").unwrap(),
            )],
            KeyAlgorithm::EcdsaP256,
        )
        .unwrap();
        let (issued_chain, alternate_chain) = shared_leaf_chains(&material.key);
        Self {
            server,
            identity: IssueIdentity { account, signer },
            session: Session(
                Mutex::new(record),
                Mutex::new(None),
                material.key.to_vec(),
                std::sync::atomic::AtomicBool::new(false),
                std::sync::atomic::AtomicU8::new(0),
            ),
            observer: Arc::new(Observer::default()),
            issued_chain,
            alternate_chain,
        }
    }
    fn identity(&self) -> IssueIdentity {
        IssueIdentity {
            account: self.identity.account.clone(),
            signer: self.identity.signer.clone(),
        }
    }
    fn workflow(&self) -> Workflow {
        Workflow::new(
            HttpPool::default(),
            self.identity.account.directory_url.clone(),
            TransportOptions {
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        )
        .unwrap()
        .with_observer(self.observer.clone())
    }
    fn workflow_with_selector(
        &self,
        selector: Arc<dyn crate::issuance::ChainSelector>,
    ) -> Workflow {
        self.workflow().with_chain_selector(selector)
    }
    async fn count(&self, target: &str) -> usize {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == target)
            .count()
    }
}
fn execution() -> IssueExecution {
    IssueExecution {
        max_polls: 5,
        poll_interval: Duration::from_millis(1),
        context: ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: crate::solver::Deadline::At(Instant::now() + Duration::from_secs(5)),
        },
    }
}
async fn mount_complete_ca(f: &Fixture) {
    mount_protocol(f).await;
    mount_certificate(f, None, 0).await;
}

/// Response the single alternate URL offers; `None` keeps a single-chain CA.
#[derive(Clone, Copy)]
enum AlternateResponse {
    Valid,
    ServerError,
    WrongCertificate,
    DifferentLeafSameKey,
    TooManyLinks,
}

async fn mount_chain_ca(
    f: &Fixture,
    alternate: AlternateResponse,
    expected_alternate_requests: usize,
) {
    mount_protocol(f).await;
    mount_certificate(f, Some(alternate), expected_alternate_requests).await;
}

async fn mount_protocol(f: &Fixture) {
    let url = |suffix: &str| format!("{}{suffix}", f.server.uri());
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "newNonce":url("/nonce"),"newAccount":url("/account"),"newOrder":url("/create"),
            "keyChange":url("/key-change"),"renewalInfo":url("/ari")
        })))
        .with_priority(1)
        .mount(&f.server)
        .await;
    let pending = serde_json::json!({
        "status":"pending","expires":"2099-01-01T00:00:00Z",
        "identifiers":[{"type":"dns","value":"example.com"}],
        "authorizations":[],"finalize":url("/finalize")
    });
    let ready = serde_json::json!({
        "status":"ready","expires":"2099-01-01T00:00:00Z",
        "identifiers":[{"type":"dns","value":"example.com"}],
        "authorizations":[],"finalize":url("/finalize")
    });
    let valid = serde_json::json!({
        "status":"valid","expires":"2099-01-01T00:00:00Z",
        "identifiers":[{"type":"dns","value":"example.com"}],
        "authorizations":[],"finalize":url("/finalize"),"certificate":url("/certificate")
    });
    Mock::given(method("POST"))
        .and(path("/create"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("Location", url("/order"))
                .set_body_json(pending),
        )
        .with_priority(1)
        .expect(1)
        .mount(&f.server)
        .await;
    let poll = Arc::new(AtomicUsize::new(0));
    let poll_responses = poll.clone();
    let ready_for_poll = ready.clone();
    let valid_for_poll = valid.clone();
    Mock::given(method("POST"))
        .and(path("/order"))
        .respond_with(move |_request: &wiremock::Request| {
            if poll_responses.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200).set_body_json(ready_for_poll.clone())
            } else {
                ResponseTemplate::new(200).set_body_json(valid_for_poll.clone())
            }
        })
        .with_priority(1)
        .expect(2..=3)
        .mount(&f.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/finalize"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ready))
        .expect(1)
        .mount(&f.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&f.server)
        .await;
}

async fn mount_certificate(
    f: &Fixture,
    alternate: Option<AlternateResponse>,
    expected_alternate_requests: usize,
) {
    let url = |suffix: &str| format!("{}{suffix}", f.server.uri());
    let certificate = ResponseTemplate::new(200)
        .insert_header(
            "Content-Type",
            "application/pem-certificate-chain; charset=utf-8",
        )
        .set_body_bytes(f.issued_chain.clone());
    let certificate = if matches!(alternate, Some(AlternateResponse::TooManyLinks)) {
        let mut certificate = certificate;
        for index in 1..=9 {
            certificate = certificate.append_header(
                "Link",
                format!(
                    r#"<{}>; rel="alternate""#,
                    url(&format!("/acme/alt/{index}"))
                ),
            );
        }
        certificate
    } else if alternate.is_some() {
        certificate.insert_header(
            "Link",
            format!(r#"<{}/acme/alt/1>; rel="alternate""#, url("")),
        )
    } else {
        certificate
    };
    Mock::given(method("POST"))
        .and(path("/certificate"))
        .respond_with(certificate)
        .expect(1)
        .mount(&f.server)
        .await;
    let Some(alternate) = alternate else { return };
    let response = match alternate {
        AlternateResponse::Valid => ResponseTemplate::new(200)
            .insert_header("Content-Type", "application/pem-certificate-chain")
            .set_body_bytes(f.alternate_chain.clone()),
        AlternateResponse::ServerError => ResponseTemplate::new(500),
        AlternateResponse::DifferentLeafSameKey => ResponseTemplate::new(200)
            .insert_header("Content-Type", "application/pem-certificate-chain")
            .set_body_bytes(certificate_chain(&f.session.2, "Different Leaf")),
        AlternateResponse::TooManyLinks => return,
        AlternateResponse::WrongCertificate => {
            use rcgen::KeyPair;
            let wrong_key = KeyPair::generate().unwrap();
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/pem-certificate-chain")
                .set_body_bytes(certificate_chain(
                    wrong_key.serialize_der().as_slice(),
                    "Wrong Leaf",
                ))
        }
    };
    Mock::given(method("POST"))
        .and(path("/acme/alt/1"))
        .respond_with(response)
        .expect(expected_alternate_requests as u64)
        .mount(&f.server)
        .await;
}

async fn cancel_when_ari_is_requested(server: &MockServer, cancellation: CancellationToken) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| request.url.path().starts_with("/ari/"))
            {
                cancellation.cancel();
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
