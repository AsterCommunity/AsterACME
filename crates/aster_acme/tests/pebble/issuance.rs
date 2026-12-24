//! Full issuance scenario: real TLS discovery, registration, order,
//! challenge, finalization and certificate download against Pebble.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use aster_acme::{
    account::{AccountRecord, AccountService, RegistrationOptions},
    challenge::ChallengeKind,
    crypto::{JwsSigner, key_algorithm::KeyAlgorithm},
    issuance::{
        CertificateName, IssueError, IssueExecution, IssueIdentity, IssueOutcome, IssueRequest,
        progress::IssueEvent,
        workflow::{Workflow, WorkflowObserver},
    },
    solver::{ChallengeSolver, Deadline, ExecutionContext},
    storage::issuance::{IssueSession, IssueStore},
};
use aster_acme_protocol::url::AcmeUrl;
use tokio_util::sync::CancellationToken;
use x509_parser::{pem::parse_x509_pem, prelude::FromDer as _};

use crate::{harness, stores};

/// Total per-scenario wall-clock budget; Pebble is local and fast.
const SCENARIO_BUDGET: Duration = Duration::from_secs(120);
const MAX_POLLS: u32 = 60;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Registers (or recovers) the scenario account against `pebble`.
pub async fn register_account(
    pebble: &harness::Pebble,
    state: &Arc<stores::AccountState>,
) -> AccountRecord {
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(state, &directory).await;
    let client = Arc::new(
        pebble
            .pool
            .discover(directory, pebble.transport.clone())
            .await
            .expect("directory discovery over real TLS"),
    );
    let service = AccountService::new(client, state.clone());
    let registered = service
        .register_or_recover(
            signer.as_ref(),
            RegistrationOptions {
                contacts: vec!["mailto:pebble-e2e@aster.test".to_owned()],
                terms_accepted: true,
                ..RegistrationOptions::default()
            },
        )
        .await
        .expect("account registration");
    let thumbprint = signer
        .jwk()
        .expect("account JWK")
        .thumbprint()
        .expect("account thumbprint");
    aster_acme::storage::account::AccountStore::load(
        state.as_ref(),
        &registered.directory_url,
        &thumbprint,
    )
    .await
    .expect("scenario account store")
    .expect("registered account record must be stored")
}

/// Observes every typed protocol event into the scenario's shared event list.
struct EventRecorder(Arc<Mutex<Vec<IssueEvent>>>);

impl aster_acme::issuance::progress::IssueObserver for EventRecorder {
    fn observe(&self, event: &IssueEvent) {
        self.0
            .lock()
            .expect("event recorder lock")
            .push(event.clone());
    }
}

impl WorkflowObserver for EventRecorder {}

/// Fresh execution controls with the scenario wall-clock budget.
pub fn scenario_execution(max_polls: u32, poll_interval: Duration) -> IssueExecution {
    IssueExecution {
        max_polls,
        context: ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: Deadline::At(Instant::now() + SCENARIO_BUDGET),
        },
        poll_interval,
    }
}

/// Run one saved or newly prepared session with optional progress observation.
pub async fn execute_session(
    pebble: &harness::Pebble,
    identity: IssueIdentity,
    session: &mut dyn IssueSession,
    solver: &dyn ChallengeSolver,
    execution: &IssueExecution,
    observer: Option<Arc<dyn WorkflowObserver>>,
) -> Result<IssueOutcome, IssueError> {
    let mut workflow = Workflow::new(
        pebble.pool.clone(),
        pebble.directory.clone(),
        pebble.transport.clone(),
    )?;
    if let Some(observer) = observer {
        workflow = workflow.with_observer(observer);
    }
    workflow
        .run(identity, session, solver, execution, None)
        .await
}

/// Runs one complete issuance for `name`, returning the outcome and every
/// observed protocol event.
pub async fn run_issuance(
    pebble: &harness::Pebble,
    account: AccountRecord,
    issue_store: &stores::issuance::IssueStoreState,
    name: &CertificateName,
    signer: Arc<dyn JwsSigner>,
) -> (IssueOutcome, Arc<Mutex<Vec<IssueEvent>>>) {
    let request = IssueRequest {
        chain_selection: None,
        challenge: ChallengeKind::Http01,
        solver_id: "accepting-http01".to_owned(),
        solver_config: serde_json::json!({}),
        name: name.clone(),
        identifiers: vec![stores::scenario_identifier()],
        profile: None,
        key_algorithm: KeyAlgorithm::EcdsaP384,
        account_name: "pebble-e2e".to_owned(),
    };
    request.validate().expect("scenario issue request");
    let mut session = issue_store
        .create(&request, &account)
        .await
        .expect("issue session");
    let events = Arc::new(Mutex::new(Vec::new()));
    let execution = scenario_execution(MAX_POLLS, POLL_INTERVAL);
    let observer = Arc::new(EventRecorder(events.clone())) as Arc<dyn WorkflowObserver>;
    let identity = IssueIdentity { account, signer };
    let outcome = execute_session(
        pebble,
        identity,
        session.as_mut(),
        &stores::AcceptingSolver,
        &execution,
        Some(observer),
    )
    .await
    .expect("issuance workflow");
    (outcome, events)
}

/// Asserts the stored chain carries the requested identifier and descends
/// from Pebble's issuance chain (the TLS root is a different, local one).
pub fn assert_chain_matches_scenario(chain: &[u8]) {
    assert!(
        !chain.is_empty(),
        "completed issuance must persist the chain"
    );
    let (_, pem) = parse_x509_pem(chain).expect("leaf PEM block");
    let leaf = x509_parser::certificate::X509Certificate::from_der(&pem.contents)
        .expect("leaf DER")
        .1;
    let now = x509_parser::time::ASN1Time::now();
    assert!(
        leaf.validity().not_before <= now && now <= leaf.validity().not_after,
        "issued leaf must already be valid: notBefore {:?} notAfter {:?}",
        leaf.validity().not_before,
        leaf.validity().not_after
    );
    assert!(
        leaf.issuer().to_string().contains("Pebble"),
        "leaf issuer must be Pebble's issuance chain, got {}",
        leaf.issuer()
    );
    let names = leaf
        .subject_alternative_name()
        .expect("leaf SAN extension is parseable")
        .expect("issued leaf carries a SAN");
    let mut dns_names: Vec<String> = names
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            x509_parser::extensions::GeneralName::DNSName(name) => Some((*name).to_owned()),
            _ => None,
        })
        .collect();
    dns_names.sort();
    assert_eq!(
        dns_names,
        vec![harness::SCENARIO_DOMAIN.to_owned()],
        "issued leaf must carry exactly the requested identifier"
    );
}

/// End-to-end issuance: every protocol layer is real except challenge
/// validation, which Pebble's VA short-circuits to valid.
#[tokio::test]
async fn pebble_end_to_end_issuance_completes_with_valid_certificate() {
    let Some(pebble) = harness::start_or_skip(&[]).await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let account = register_account(&pebble, &account_state).await;
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let issue_store = stores::issuance::IssueStoreState::new();
    let name = CertificateName::new("pebble-e2e").expect("certificate name");
    let (outcome, events) = run_issuance(&pebble, account, &issue_store, &name, signer).await;

    let IssueOutcome::Completed { record, .. } = outcome else {
        panic!("issuance did not complete; see the recorded protocol events");
    };
    assert_chain_matches_scenario(&issue_store.chain());
    // The protocol walk must have observed a pending authorization transition
    // into the valid state before finalization.
    let saw_pending = events.lock().expect("events").iter().any(|event| {
        matches!(
            event,
            IssueEvent::AuthorizationObserved {
                status: aster_acme_core::protocol::AuthorizationStatus::Pending,
                ..
            }
        )
    });
    assert!(
        saw_pending,
        "authorization polling must observe the pending state: {:?}",
        events.lock().expect("events")
    );
    assert!(
        !record.unfinished(),
        "completed record must be in a finished lifecycle state"
    );
}
