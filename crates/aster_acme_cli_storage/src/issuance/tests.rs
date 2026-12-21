//! Loopback CA exercises real journals, fixed CSR and restartable foreground execution.
mod alpha4_deployment_goldens;
mod alpha4_journal;
mod alpha4_predicates;
mod alpha4_promotions;
mod alpha4_receipt;
mod artifacts;
mod chain;
mod challenge_material;
mod cleanup;
mod corrupt_state;
mod create;
mod deployment_checkpoint;
mod failed_removal;
mod history_cleanup;
mod key_algorithm;
mod maintenance;
mod promotion;
mod promotion_safety;
mod query;
mod query_view;
mod removal_recovery;
mod renew;
mod requested_ttl;
mod resubmission;
mod resume;
mod retry;
mod revocation;
mod rfc_errors;
mod snapshot;
mod solver_definitions;
mod store_errors;
mod store_triggers;
mod submission;
mod workflow;
use crate::issuance::*;
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::identifier::{DnsIdentifier, Identifier};
use aster_acme::issuance::service::IssueService;
use aster_acme::issuance::workflow::Workflow;
use aster_acme::solver::ChallengeSolver;
use aster_acme::storage::account::KeyAccess;
use aster_acme::storage::account::{AccountKeyStore, AccountStore};
use aster_acme::storage::issuance::RenewalPreparation;
use aster_acme::storage::query::IssueQuery;
use aster_acme::{
    challenge::ChallengeMaterial,
    deployment::DeploymentPhase,
    issuance::{IssueExecution, IssueIdentity, IssueOutcome},
    solver::ExecutionContext,
    transport::TransportOptions,
};
use aster_acme_core::{
    account::AccountLifecycle, protocol::AccountStatus, workflow::SubmissionState,
};
use aster_acme_protocol::{jws::FlattenedJws, url::AcmeUrl};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rcgen::PublicKeyData as _;
use rcgen::{CertificateParams, DistinguishedName, Issuer, KeyPair, SanType};
use std::{
    num::NonZeroUsize,
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

struct Fixture {
    temp: tempfile::TempDir,
    server: MockServer,
    store: CliIssueStore,
    account: AccountRecord,
    service: Arc<Issuance>,
}

/// Runs issuance through the public `Workflow` entry, and inspects through
/// `IssueService`, against the fixture's loopback CA.
struct Issuance {
    workflow: Workflow,
    service: IssueService,
    account: aster_acme::account::AccountRecord,
    signer: Arc<dyn aster_acme::crypto::JwsSigner>,
}

impl Issuance {
    fn new(client: Arc<aster_acme::transport::AcmeClient>, identity: IssueIdentity) -> Self {
        let workflow = Workflow::new(
            aster_acme::transport::HttpPool::default(),
            client.directory_url().clone(),
            TransportOptions {
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        )
        .unwrap();
        Self {
            workflow,
            account: identity.account.clone(),
            signer: identity.signer.clone(),
            service: IssueService::new(client, identity).unwrap(),
        }
    }

    fn with_observer(
        self,
        observer: Arc<dyn aster_acme::issuance::workflow::WorkflowObserver>,
    ) -> Self {
        Self {
            workflow: self.workflow.with_observer(observer),
            ..self
        }
    }

    async fn run(
        &self,
        session: &mut dyn aster_acme::storage::issuance::IssueSession,
        solver: &dyn ChallengeSolver,
        execution: &IssueExecution,
    ) -> Result<IssueOutcome, IssueError> {
        let identity = IssueIdentity {
            account: self.account.clone(),
            signer: self.signer.clone(),
        };
        self.workflow
            .run(identity, session, solver, execution, None)
            .await
    }

    async fn inspect(
        &self,
        session: &mut dyn aster_acme::storage::issuance::IssueSession,
        execution: &ExecutionContext,
    ) -> Result<IssueRecord, IssueError> {
        self.service.inspect(session, execution).await
    }
}

impl CliIssueStore {
    /// Renew `name` now, resuming an unfinished renewal, through the public entry.
    async fn renew_now(
        &self,
        name: &CertificateName,
        account: &AccountRecord,
    ) -> Result<Box<dyn IssueSession>, IssueError> {
        let in_use = selection(&self.slot(name))?.cert.in_use.ok_or_else(|| {
            IssueError::from(CertStoreError::NotFound {
                entry: StoreEntry::InUse,
                path: self.slot(name).join("cert.toml"),
            })
        })?;
        match self
            .renew(name, &renewal(&in_use, true, None), account)
            .await?
        {
            RenewalPreparation::Ready { session, .. } => Ok(session),
            RenewalPreparation::NotDue(_) => Err(IssueError::InvalidInput("renewal not due")),
        }
    }
}

/// The session of a renewal that must not be declined.
fn ready(prepared: RenewalPreparation) -> Box<dyn IssueSession> {
    match prepared {
        RenewalPreparation::Ready { session, .. } => session,
        RenewalPreparation::NotDue(_) => panic!("the renewal must be ready"),
    }
}

/// A renewal request for `expected_in_use` at its saved time or now.
fn renewal(
    expected_in_use: &str,
    now: bool,
    key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
) -> aster_acme::renewal::admission::RenewalRequest {
    aster_acme::renewal::admission::RenewalRequest {
        expected_in_use: expected_in_use.into(),
        timing: if now {
            aster_acme_core::renewal::RenewalTiming::Now
        } else {
            aster_acme_core::renewal::RenewalTiming::Scheduled
        },
        key_algorithm,
    }
}

/// One ARI maintenance pass through the public cycle, with no host tasks.
async fn run_maintenance(
    store: &dyn IssueStore,
    pool: &aster_acme::transport::HttpPool,
    options: &aster_acme::maintenance::Options,
    cancellation: &CancellationToken,
    observer: Option<&dyn aster_acme::maintenance::Observer>,
) -> Result<aster_acme::maintenance::Report, IssueError> {
    struct NoTasks;
    #[async_trait::async_trait(?Send)]
    impl aster_acme::maintenance::AutomaticTasks for NoTasks {
        type Renewals = ();
        type Deployments = ();
        async fn renew(
            &self,
            _: Vec<aster_acme::issuance::Generation>,
            _: Vec<aster_acme::maintenance::Unreadable>,
            _: &CancellationToken,
        ) {
        }
        async fn deploy(
            &self,
            _: Vec<aster_acme::issuance::Generation>,
            _: Vec<aster_acme::maintenance::Unreadable>,
            _: &CancellationToken,
        ) {
        }
    }
    Ok(
        aster_acme::maintenance::run_cycle(store, pool, options, cancellation, observer, &NoTasks)
            .await?
            .ari,
    )
}

/// Requests that act on the CA: everything except directory discovery, which
/// every `Workflow` run performs first.
async fn ca_requests(fixture: &Fixture) -> usize {
    fixture
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() != "/directory")
        .count()
}

async fn fixture() -> Fixture {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/directory")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"newNonce":format!("{}/nonce",server.uri()),"newAccount":format!("{}/unused",server.uri()),"newOrder":format!("{}/vendor/create",server.uri()),"keyChange":format!("{}/key-change",server.uri())}))).mount(&server).await;
    Mock::given(method("HEAD"))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(204).insert_header("Replay-Nonce", "fresh"))
        .mount(&server)
        .await;
    let temp = tempfile::tempdir().unwrap();
    let accounts = crate::account::CliAccountStore::open(temp.path(), "default").unwrap();
    let directory = AcmeUrl::new(&format!("{}/directory", server.uri())).unwrap();
    let signer = accounts
        .signer(&directory, "default", KeyAccess::Create(None))
        .await
        .unwrap();
    let thumb = signer.jwk().unwrap().thumbprint().unwrap();
    let mut account = accounts.load(&directory, &thumb).await.unwrap().unwrap();
    account.last_status = Some(AccountStatus::Valid);
    account.lifecycle = AccountLifecycle::Active {
        url: AcmeUrl::new(&format!("{}/account/1", server.uri())).unwrap(),
    };
    accounts.save(&account).await.unwrap();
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
    let store = CliIssueStore::new(temp.path().into());
    let service = Arc::new(Issuance::new(
        Arc::new(client),
        IssueIdentity {
            account: account.clone(),
            signer,
        },
    ));
    Fixture {
        temp,
        server,
        store,
        account,
        service,
    }
}

fn request() -> IssueRequest {
    IssueRequest {
        chain_selection: None,
        challenge: aster_acme::challenge::ChallengeKind::Dns01,
        solver_id: "manual_dns".into(),
        solver_config: serde_json::Value::Object(serde_json::Map::default()),
        key_algorithm: KeyAlgorithm::EcdsaP256,
        profile: None,
        name: CertificateName::new("example.com").unwrap(),
        identifiers: vec![
            Identifier::Dns(DnsIdentifier::new("example.com").unwrap()),
            Identifier::Dns(DnsIdentifier::new("*.example.com").unwrap()),
        ],
        account_name: "default".into(),
    }
}

fn execution() -> IssueExecution {
    IssueExecution {
        max_polls: 30,
        context: ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(5)),
        },

        poll_interval: Duration::from_millis(100),
    }
}

struct Dns(bool);
#[async_trait]
impl ChallengeSolver for Dns {
    fn kind(&self) -> aster_acme::challenge::ChallengeKind {
        aster_acme::challenge::ChallengeKind::Dns01
    }
    async fn ready(
        &self,
        records: &[aster_acme::solver::ChallengePublication],
        _execution: &ExecutionContext,
    ) -> Result<aster_acme::solver::PublicationReport<aster_acme::solver::ReadyOutcome>, IssueError>
    {
        assert_eq!(records.len(), 2);
        let ChallengeMaterial::Dns01(first) = &records[0].requirement else {
            panic!("expected DNS");
        };
        let ChallengeMaterial::Dns01(second) = &records[1].requirement else {
            panic!("expected DNS");
        };
        assert_eq!(first.record_name, second.record_name);
        assert_ne!(first.txt_value, second.txt_value);
        Ok(aster_acme::solver::PublicationReport::new(if self.0 {
            aster_acme::solver::ReadyOutcome::Ready
        } else {
            aster_acme::solver::ReadyOutcome::ActionRequired
        }))
    }
}

fn order(server: &MockServer, status: &str, expires: Option<&str>) -> serde_json::Value {
    serde_json::json!({"status":status,"expires":expires,"identifiers":[{"type":"dns","value":"example.com"},{"type":"dns","value":"*.example.com"}],"authorizations":[format!("{}/auth/0",server.uri()),format!("{}/auth/1",server.uri())],"finalize":format!("{}/finalize/custom",server.uri()),"certificate":format!("{}/certificate",server.uri())})
}

async fn mount_creation(fixture: &Fixture, body: serde_json::Value) {
    Mock::given(method("POST"))
        .and(path("/vendor/create"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("Replay-Nonce", "created")
                .insert_header("Location", format!("{}/order/custom", fixture.server.uri()))
                .set_body_json(body),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
}

async fn mount_flow(fixture: &Fixture) -> Arc<AtomicUsize> {
    let stage = Arc::new(AtomicUsize::new(0));
    mount_creation(
        fixture,
        order(&fixture.server, "pending", Some("2099-01-01T00:00:00Z")),
    )
    .await;
    let pending = order(&fixture.server, "pending", Some("2099-01-01T00:00:00Z"));
    let ready = order(&fixture.server, "ready", Some("2099-01-01T00:00:00Z"));
    let valid = order(&fixture.server, "valid", Some("2099-01-01T00:00:00Z"));
    let observed = stage.clone();
    Mock::given(method("POST"))
        .and(path("/order/custom"))
        .respond_with(move |_: &wiremock::Request| {
            let progress = observed.load(Ordering::SeqCst);
            ResponseTemplate::new(200)
                .insert_header("Replay-Nonce", "read")
                .insert_header("Retry-After", "0")
                .set_body_json(if progress >= 3 {
                    valid.clone()
                } else if progress >= 2 {
                    ready.clone()
                } else {
                    pending.clone()
                })
        })
        .mount(&fixture.server)
        .await;
    for index in 0..2 {
        let url = format!("{}/challenge/{index}", fixture.server.uri());
        let observed = stage.clone();
        Mock::given(method("POST")).and(path(format!("/auth/{index}"))).respond_with(move|_:&wiremock::Request|{
            let valid=observed.load(Ordering::SeqCst)>=2;
            ResponseTemplate::new(200).insert_header("Replay-Nonce","auth").set_body_json(serde_json::json!({"identifier":{"type":"dns","value":"example.com"},"wildcard":index==1,"status":if valid{"valid"}else{"pending"},"expires":"2099-01-01T00:00:00Z","challenges":[{"type":"dns-persist-01","url":format!("{url}/persist"),"status":"pending","issuer-domain-names":["letsencrypt.org"]},{"type":"dns-01","url":url,"status":if valid{"valid"}else{"pending"},"token":format!("long-enough-opaque-token-{index}")}]}))
        }).with_priority(10).mount(&fixture.server).await;
        let observed = stage.clone();
        let challenge_url = format!("{}/challenge/{index}", fixture.server.uri());
        Mock::given(method("POST"))
            .and(path(format!("/challenge/{index}")))
            .respond_with(move |request: &wiremock::Request| {
                let jws: FlattenedJws = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(URL_SAFE_NO_PAD.decode(jws.payload).unwrap(), b"{}");
                observed.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200)
                    .insert_header("Replay-Nonce", "ack")
                    .insert_header("Retry-After", "0")
                    .set_body_json(serde_json::json!({"type":"dns-01","url":challenge_url,"token":format!("long-enough-opaque-token-{index}"),"status":"processing"}))
            })
            .expect(0..=1)
            .mount(&fixture.server)
            .await;
    }
    stage
}

fn leaf_for(generation: &Path, identifiers: &[Identifier]) -> String {
    let key = KeyPair::try_from(
        fs::read(generation.join("private-key.pk8"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.subject_alt_names = identifiers
        .iter()
        .map(|identifier| match identifier {
            Identifier::Dns(dns) => SanType::DnsName(dns.value().as_str().try_into().unwrap()),
            Identifier::Ip(ip) => SanType::IpAddress(ip.address()),
        })
        .collect();
    params.distinguished_name = DistinguishedName::new();
    params.use_authority_key_identifier_extension = true;
    let ca_key = KeyPair::generate().unwrap();
    let ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    params.signed_by(&key, &issuer).unwrap().pem()
}

const ALPHA4_ORDER: &str = include_str!("tests/fixtures/alpha4_order.toml");

fn saved_journal(text: &str) -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let dir = root
        .path()
        .join("certs/example.com/20261218T173119Z-pLd9IGIu");
    fs::create_dir_all(&dir).unwrap();
    crate::state_file::prepare_directory(&dir).unwrap();
    let path = dir.join("operation.toml");
    atomic_write(&path, text.as_bytes()).unwrap();
    (root, path)
}

fn alpha4_snapshot(encoded: &str) -> (tempfile::TempDir, PathBuf) {
    saved_journal(&ALPHA4_ORDER.replace(
        "version = 1",
        &format!("version = 1\nauthorizations_json = '{encoded}'"),
    ))
}

pub(super) fn order_url() -> AcmeUrl {
    AcmeUrl::new("https://ca.example/order/1").unwrap()
}

pub(super) fn promoting() -> IssueLifecycle {
    IssueLifecycle::Promoting {
        order_url: order_url(),
    }
}

fn assert_current_journal_schema(generation: &Path, state: &str, has_requirement: bool) {
    let journal = fs::read_to_string(generation.join("operation.toml")).unwrap();
    assert!(journal.starts_with("# Managed by aster-acme. DO NOT EDIT this file.\nversion = 2\n"));
    let parsed: toml::Table = toml::from_str(&journal).unwrap();
    assert_eq!(
        parsed["operation"]["lifecycle"]["state"].as_str(),
        Some(state)
    );
    assert!(!journal.contains("new_order_intent_saved"));
    assert!(!journal.contains("creation_submitted"));
    assert!(!journal.contains("\nvalidation = "));
    assert_eq!(journal.contains("validation_requirement"), has_requirement);
    assert!(!journal.contains("certificate_not_after"));
}

/// A store path as failures report it: relative to the fixture's data directory.
fn shown(fixture: &Fixture, path: impl AsRef<Path>) -> PathBuf {
    path.as_ref()
        .strip_prefix(fixture.temp.path())
        .unwrap()
        .to_path_buf()
}

async fn completed_generation(fixture: &Fixture) -> IssueRecord {
    let session = if fixture
        .store
        .query(IssueQuery::default())
        .await
        .unwrap()
        .is_empty()
    {
        fixture
            .store
            .create(&request(), &fixture.account)
            .await
            .unwrap()
    } else {
        fixture
            .store
            .renew_now(&request().name, &fixture.account)
            .await
            .unwrap()
    };
    complete(fixture, session.as_ref()).await
}

/// Issue the session's fixed key with a local leaf and promote it to `in_use`.
async fn complete(fixture: &Fixture, session: &dyn IssueSession) -> IssueRecord {
    let mut record = session.generation().await.unwrap().record;
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    let chain = leaf_for(&generation, &record.identifiers);
    record.lifecycle = promoting();
    session.complete(&record, chain.as_bytes()).await.unwrap()
}

fn selected_view(slot: &Path) -> PathBuf {
    let target = publication::NATIVE
        .target(&slot.join("in_use"))
        .unwrap()
        .unwrap();
    let record = read_journal(&slot.join(&target).join("operation.toml")).unwrap();
    assert_eq!(record.generation_name(), target);
    assert!(
        publication::NATIVE
            .matches(slot, &record, &slot.join("in_use"))
            .unwrap()
    );
    PathBuf::from(target)
}

fn test_chain(generation: &Path, identifiers: &[Identifier], ca_name: &str) -> (String, String) {
    let key = KeyPair::try_from(
        fs::read(generation.join("private-key.pk8"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, ca_name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(params, ca_key);
    let leaf = CertificateParams::new(
        identifiers
            .iter()
            .map(Identifier::value)
            .collect::<Vec<_>>(),
    )
    .unwrap()
    .signed_by(&key, &issuer)
    .unwrap();
    (
        format!("{}{}", leaf.pem(), ca.pem()),
        ca.pem().replace("\r\n", "\n"),
    )
}

/// A saved revocation in `state`, bound to a placeholder certificate.
pub(crate) fn revocation_in(
    state: aster_acme_core::revocation::RevocationState,
) -> aster_acme::revocation::RevocationRecord {
    use aster_acme_core::revocation::{Revocation, RevocationState};
    let binding = aster_acme::revocation::RevocationBinding {
        reason: None,
        certificate_sha256: "placeholder".into(),
        directory: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/directory").unwrap(),
        signer: aster_acme::revocation::RevocationSigner::CertificateKey {
            key_thumbprint: "placeholder".into(),
        },
    };
    let at = time::OffsetDateTime::UNIX_EPOCH;
    match state {
        RevocationState::NotRequested => Revocation::NotRequested,
        RevocationState::Pending => Revocation::Pending {
            binding,
            requested_at: at,
        },
        RevocationState::Confirmed => Revocation::Confirmed {
            binding,
            requested_at: at,
            confirmed_at: at,
        },
    }
}
