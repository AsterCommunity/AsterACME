//! Renewal scenarios against Pebble: admission and promotion of a second
//! generation, key-algorithm changes, CA Retry-After waits, and renewal
//! failure evidence with `ca_retry_at` recovery.

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use aster_acme::{
    account::AccountRecord,
    challenge::ChallengeKind,
    crypto::{JwsSigner, key_algorithm::KeyAlgorithm},
    identifier::Identifier,
    issuance::{
        CertificateName, Generation, IssueError, IssueIdentity, IssueLifecycle, IssueOutcome,
        IssueRecord, IssueRequest, PollWaitSource,
        progress::{IssueEvent, IssueObserver},
        workflow::WorkflowObserver,
    },
    renewal::{
        RenewalSource,
        admission::{AdmissionError, AttemptOutcome, RenewalRequest},
        identifier_from_certificate,
    },
    storage::{
        issuance::{
            CertStoreError, IssueSession, IssueStore, ObservationSession, RenewalPreparation,
            StaleState,
        },
        query::IssueQuery,
    },
};
use aster_acme_core::{protocol::AuthorizationStatus, renewal::RenewalTiming};
use aster_acme_protocol::url::AcmeUrl;
use async_trait::async_trait;

use crate::{certificates, harness, issuance, stores};

fn renewal_request(
    expected_in_use: &str,
    timing: RenewalTiming,
    key_algorithm: Option<KeyAlgorithm>,
) -> RenewalRequest {
    RenewalRequest {
        expected_in_use: expected_in_use.to_owned(),
        timing,
        key_algorithm,
    }
}

async fn issue_initial(
    pebble: &harness::Pebble,
    account: AccountRecord,
    signer: Arc<dyn JwsSigner>,
    name: &CertificateName,
) -> (stores::issuance::IssueStoreState, IssueRecord, Vec<u8>) {
    let store = stores::issuance::IssueStoreState::new();
    let (outcome, _) = issuance::run_issuance(pebble, account, &store, name, signer).await;
    let IssueOutcome::Completed { record, .. } = outcome else {
        panic!("initial issuance must complete");
    };
    let chain = store.chain();
    (store, *record, chain)
}

async fn assert_predecessor_retained(
    store: &stores::issuance::IssueStoreState,
    name: &CertificateName,
    old_operation: &str,
    new_operation: &str,
) {
    assert_eq!(
        store.in_use_operation(name).as_deref(),
        Some(new_operation),
        "the promoted renewal becomes the in_use generation"
    );
    let generations = query_named(store, name).await;
    let old = generations
        .iter()
        .find(|generation| generation.record.operation_id == old_operation)
        .expect("old generation retained");
    let new = generations
        .iter()
        .find(|generation| generation.record.operation_id == new_operation)
        .expect("new generation retained");
    assert!(
        !old.record.unfinished(),
        "old generation is still completed"
    );
    assert!(!old.in_use(), "old generation no longer selected");
    assert!(new.in_use(), "new generation is selected");
    assert_eq!(
        generations.len(),
        2,
        "one renewal adds exactly one generation"
    );
}

async fn query_named(
    store: &stores::issuance::IssueStoreState,
    name: &CertificateName,
) -> Vec<Generation> {
    store
        .query(IssueQuery {
            name: Some(name.clone()),
            ..IssueQuery::default()
        })
        .await
        .expect("generation query")
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one linear renewal scenario asserts admission, promotion and stale selection"
)]
async fn pebble_same_name_renewal_uses_admission_and_promotes_the_new_generation() {
    let Some(pebble) = harness::start_or_skip(&[]).await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let account = issuance::register_account(&pebble, &account_state).await;
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let name = CertificateName::new("pebble-renew-same").expect("certificate name");
    let (store, old_record, old_chain) =
        issue_initial(&pebble, account.clone(), signer.clone(), &name).await;
    let old_operation = old_record.operation_id.clone();
    assert_eq!(
        store.in_use_operation(&name).as_deref(),
        Some(old_operation.as_str())
    );
    assert!(
        old_record
            .renewal
            .as_ref()
            .is_some_and(|plan| plan.renew_at > time::OffsetDateTime::now_utc()),
        "the fresh ARI plan is not due yet"
    );

    let not_due = store
        .renew(
            &name,
            &renewal_request(&old_operation, RenewalTiming::Scheduled, None),
            &account,
        )
        .await
        .expect("admission evaluation");
    let RenewalPreparation::NotDue(record) = not_due else {
        panic!("a fresh certificate must not renew on schedule");
    };
    assert_eq!(record.operation_id, old_operation);
    let untouched = query_named(&store, &name).await;
    assert_eq!(untouched.len(), 1, "not-due admission writes no generation");

    let prepared = store
        .renew(
            &name,
            &renewal_request(&old_operation, RenewalTiming::Now, None),
            &account,
        )
        .await
        .expect("explicit renewal admission");
    let RenewalPreparation::Ready { session, keys } = prepared else {
        panic!("explicit renewal must be admitted");
    };
    assert_eq!(keys.previous, KeyAlgorithm::EcdsaP384);
    assert_eq!(keys.abandoned, None);
    let new_before = session.generation().await.expect("new generation").record;
    let new_operation = new_before.operation_id.clone();
    assert_ne!(new_operation, old_operation);
    assert_eq!(new_before.key_algorithm, old_record.key_algorithm);
    let predecessor = new_before
        .renewal_of
        .as_ref()
        .expect("renewal generation links its predecessor");
    assert_eq!(predecessor.operation_id, old_operation);
    assert_eq!(
        Some(&predecessor.certificate_id),
        old_record.renewal.as_ref().map(|plan| &plan.certificate_id)
    );
    assert_eq!(
        store.in_use_operation(&name).as_deref(),
        Some(old_operation.as_str()),
        "the old in_use generation stays selected until promotion"
    );
    let during = query_named(&store, &name).await;
    assert_eq!(during.len(), 2, "new generation exists before promotion");
    let unfinished = during
        .iter()
        .find(|generation| generation.record.operation_id == new_operation)
        .expect("unfinished generation listed");
    assert!(!unfinished.in_use(), "new generation is not selected yet");
    let selected = during
        .iter()
        .find(|generation| generation.record.operation_id == old_operation)
        .expect("old generation listed");
    assert!(selected.in_use(), "old generation remains selected");
    drop(session);

    // Reacquire through the admitted session to run the real second issuance.
    let RenewalPreparation::Ready { mut session, .. } = store
        .renew(
            &name,
            &renewal_request(&old_operation, RenewalTiming::Now, None),
            &account,
        )
        .await
        .expect("resume admitted renewal")
    else {
        panic!("the unfinished renewal must resume");
    };
    let resumed = session
        .generation()
        .await
        .expect("resumed generation")
        .record;
    assert_eq!(resumed.operation_id, new_operation);
    let execution = issuance::scenario_execution(60, Duration::from_millis(500));
    let outcome = issuance::execute_session(
        &pebble,
        IssueIdentity {
            account: account.clone(),
            signer: signer.clone(),
        },
        session.as_mut(),
        &stores::AcceptingSolver,
        &execution,
        None,
    )
    .await
    .expect("renewal issuance");
    let IssueOutcome::Completed {
        record: completed, ..
    } = outcome
    else {
        panic!("renewal issuance must complete");
    };
    assert_eq!(completed.operation_id, new_operation);
    assert_eq!(
        completed
            .renewal_of
            .as_ref()
            .map(|predecessor| predecessor.operation_id.as_str()),
        Some(old_operation.as_str())
    );
    assert_eq!(
        store.in_use_operation(&name).as_deref(),
        Some(new_operation.as_str())
    );
    let new_chain = store.chain();
    let old_after = store
        .chain_of(&old_operation)
        .expect("old generation chain retained");
    assert_eq!(
        old_after, old_chain,
        "old generation artifacts remain unchanged"
    );
    assert_ne!(new_chain, old_chain, "Pebble signed a second certificate");
    assert_ne!(
        certificates::leaf_serial_hex(&new_chain),
        certificates::leaf_serial_hex(&old_chain)
    );
    assert_ne!(
        certificates::leaf_public_jwk(&new_chain),
        certificates::leaf_public_jwk(&old_chain)
    );
    assert_eq!(
        certificates::leaf_dns_names(&new_chain),
        vec![harness::SCENARIO_DOMAIN.to_owned()]
    );
    assert!(certificates::leaf_currently_valid(&new_chain));
    let plan = completed.renewal.as_ref().expect("renewed ARI plan");
    assert_eq!(plan.source, RenewalSource::Ari);
    assert_eq!(
        plan.certificate_id,
        identifier_from_certificate(&new_chain).expect("new ARI identifier")
    );
    assert_predecessor_retained(&store, &name, &old_operation, &new_operation).await;

    let Err(stale) = store
        .renew(
            &name,
            &renewal_request(&old_operation, RenewalTiming::Now, None),
            &account,
        )
        .await
    else {
        panic!("the previous in_use generation is stale");
    };
    assert!(
        matches!(
            stale,
            IssueError::Store(CertStoreError::Stale {
                state: StaleState::InUse,
                ..
            })
        ),
        "stale in_use selection must be refused, got {stale:?}"
    );
}

#[tokio::test]
async fn pebble_renewal_with_new_key_algorithm_keeps_the_old_generation() {
    let Some(pebble) = harness::start_or_skip(&[]).await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let account = issuance::register_account(&pebble, &account_state).await;
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let name = CertificateName::new("pebble-renew-key").expect("certificate name");
    let (store, old_record, old_chain) =
        issue_initial(&pebble, account.clone(), signer.clone(), &name).await;
    let old_operation = old_record.operation_id.clone();
    assert_eq!(old_record.key_algorithm, KeyAlgorithm::EcdsaP384);

    // A different algorithm acts as an early request even without --now.
    let prepared = store
        .renew(
            &name,
            &renewal_request(
                &old_operation,
                RenewalTiming::Scheduled,
                Some(KeyAlgorithm::EcdsaP256),
            ),
            &account,
        )
        .await
        .expect("key algorithm change admission");
    let RenewalPreparation::Ready { mut session, keys } = prepared else {
        panic!("a different key algorithm must start immediately");
    };
    assert_eq!(keys.previous, KeyAlgorithm::EcdsaP384);
    assert_eq!(keys.abandoned, None);
    let new_before = session.generation().await.expect("new generation").record;
    assert_eq!(new_before.key_algorithm, KeyAlgorithm::EcdsaP256);
    let new_operation = new_before.operation_id.clone();
    assert_ne!(new_operation, old_operation);
    assert_eq!(
        new_before
            .renewal_of
            .as_ref()
            .map(|predecessor| predecessor.operation_id.as_str()),
        Some(old_operation.as_str())
    );
    assert_eq!(old_record.key_algorithm, KeyAlgorithm::EcdsaP384);

    let execution = issuance::scenario_execution(60, Duration::from_millis(500));
    let outcome = issuance::execute_session(
        &pebble,
        IssueIdentity {
            account: account.clone(),
            signer,
        },
        session.as_mut(),
        &stores::AcceptingSolver,
        &execution,
        None,
    )
    .await
    .expect("key-change renewal");
    let IssueOutcome::Completed {
        record: completed, ..
    } = outcome
    else {
        panic!("key-change renewal must complete");
    };
    assert_eq!(completed.key_algorithm, KeyAlgorithm::EcdsaP256);
    assert_eq!(completed.operation_id, new_operation);
    let new_chain = store.chain();
    let old_after = store.chain_of(&old_operation).expect("old chain retained");
    assert_eq!(old_after, old_chain);
    assert_eq!(certificates::leaf_key_curve(&new_chain), "P-256");
    assert_eq!(certificates::leaf_key_curve(&old_chain), "P-384");
    assert_eq!(
        store
            .record_of(&name, &old_operation)
            .expect("old record retained")
            .key_algorithm,
        KeyAlgorithm::EcdsaP384
    );
    assert_predecessor_retained(&store, &name, &old_operation, &new_operation).await;
}

#[derive(Clone)]
struct ObservedEvent {
    at: Instant,
    wall: time::OffsetDateTime,
    event: IssueEvent,
}

struct TimedRecorder {
    events: Arc<Mutex<Vec<ObservedEvent>>>,
    pending: stores::PendingSignal,
}

impl TimedRecorder {
    fn new(pending: stores::PendingSignal) -> (Arc<Self>, Arc<Mutex<Vec<ObservedEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(Self {
                events: events.clone(),
                pending,
            }),
            events,
        )
    }
}

impl IssueObserver for TimedRecorder {
    fn observe(&self, event: &IssueEvent) {
        if matches!(
            event,
            IssueEvent::AuthorizationObserved {
                status: AuthorizationStatus::Pending,
                ..
            }
        ) {
            self.pending.mark();
        }
        self.events
            .lock()
            .expect("timed recorder lock")
            .push(ObservedEvent {
                at: Instant::now(),
                wall: time::OffsetDateTime::now_utc(),
                event: event.clone(),
            });
    }
}

impl WorkflowObserver for TimedRecorder {}

fn assert_wait_honors_deadline(
    waits: &[(usize, ObservedEvent, Duration)],
    deadline: time::OffsetDateTime,
    events: &[ObservedEvent],
) {
    let (index, wait, delay) = waits
        .first()
        .map(|(index, event, delay)| (*index, event, *delay))
        .expect("Retry-After wait observed");
    let delay_time = time::Duration::try_from(delay).expect("wait delay range");
    let expected_remaining = deadline - wait.wall;
    let difference = if expected_remaining >= delay_time {
        expected_remaining - delay_time
    } else {
        delay_time - expected_remaining
    };
    assert!(
        difference <= time::Duration::milliseconds(500),
        "wait delay {delay_time:?} must match persisted deadline remaining {expected_remaining:?} from {deadline:?}"
    );
    let poll = events
        .iter()
        .skip(index + 1)
        .find(|event| matches!(event.event, IssueEvent::Polling { .. }))
        .expect("poll follows wait");
    assert!(
        poll.wall >= deadline - time::Duration::milliseconds(100),
        "polling at {:?} must not precede the persisted absolute deadline {deadline:?}",
        poll.wall
    );
    assert!(
        poll.at.saturating_duration_since(wait.at) + Duration::from_millis(100) >= delay,
        "client must honor the recorded Retry-After delay: waited {:?} for {delay:?}",
        poll.at.saturating_duration_since(wait.at)
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one linear scenario captures event timestamps and persisted Retry-After deadlines"
)]
async fn pebble_retry_after_controls_order_and_authorization_poll_waits() {
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", 0))
        .await
        .expect("gated HTTP-01 listener");
    let http_port = listener.local_addr().expect("listener address").port();
    let config = harness::Config {
        retry_after_order: 5,
        retry_after_authz: 3,
        eab: None,
        http_port,
        va_always_valid: false,
    };
    let Some(pebble) = harness::start_or_skip_with(&[("PEBBLE_VA_NOSLEEP", "1")], config).await
    else {
        return;
    };
    assert_eq!(pebble.config.retry_after_order, 5);
    assert_eq!(pebble.config.retry_after_authz, 3);
    let account_state = Arc::new(stores::AccountState::default());
    let account = issuance::register_account(&pebble, &account_state).await;
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let store = stores::issuance::IssueStoreState::new();
    let name = CertificateName::new("pebble-retry-after").expect("certificate name");
    let identifiers = vec![Identifier::new(harness::CHALLENGE_HOST).expect("identifier")];
    let request = IssueRequest {
        chain_selection: None,
        challenge: ChallengeKind::Http01,
        solver_id: "accepting-http01".to_owned(),
        solver_config: serde_json::json!({}),
        name: name.clone(),
        identifiers,
        profile: None,
        key_algorithm: KeyAlgorithm::EcdsaP384,
        account_name: "pebble-e2e".to_owned(),
    };
    request.validate().expect("scenario issue request");
    let mut session = store
        .create(&request, &account)
        .await
        .expect("issue session");
    let operation_id = session
        .generation()
        .await
        .expect("initial generation")
        .record
        .operation_id;
    let gate = stores::PendingSignal::new();
    let (recorder, event_log) = TimedRecorder::new(gate.clone());
    let solver = stores::GatedHttp01Solver::start(listener, gate, Duration::from_secs(10));
    let execution = issuance::scenario_execution(60, Duration::from_millis(200));
    let outcome = issuance::execute_session(
        &pebble,
        IssueIdentity { account, signer },
        session.as_mut(),
        &solver,
        &execution,
        Some(recorder),
    )
    .await
    .expect("issuance under CA Retry-After");
    solver.stop();
    assert!(
        matches!(outcome, IssueOutcome::Completed { .. }),
        "issuance must complete after honoring Retry-After"
    );

    let events = event_log.lock().expect("timed recorder lock").clone();
    let mut finalizing = false;
    let mut authz_waits = Vec::new();
    let mut order_waits = Vec::new();
    for (index, event) in events.iter().enumerate() {
        if matches!(event.event, IssueEvent::Finalizing) {
            finalizing = true;
            continue;
        }
        if let IssueEvent::Waiting {
            delay,
            source: PollWaitSource::RetryAfter,
            ..
        } = &event.event
        {
            let wait = (index, event.clone(), *delay);
            if finalizing {
                order_waits.push(wait);
            } else {
                authz_waits.push(wait);
            }
        }
    }
    assert!(
        !authz_waits.is_empty(),
        "authorization Retry-After 3 wait observed"
    );
    assert!(!order_waits.is_empty(), "order Retry-After 5 wait observed");

    let snapshots = store.snapshots(&name, &operation_id);
    let authz_deadline = snapshots
        .iter()
        .find_map(|(saved_at, record)| {
            if record.poll_wait_source == Some(PollWaitSource::RetryAfter)
                && matches!(record.lifecycle, IssueLifecycle::Authorizing { .. })
            {
                record.next_poll_at.map(|next| (*saved_at, next))
            } else {
                None
            }
        })
        .expect("persisted authorization Retry-After deadline");
    let order_deadline = snapshots
        .iter()
        .find_map(|(saved_at, record)| {
            if record.poll_wait_source == Some(PollWaitSource::RetryAfter)
                && matches!(record.lifecycle, IssueLifecycle::AwaitingCertificate { .. })
            {
                record.next_poll_at.map(|next| (*saved_at, next))
            } else {
                None
            }
        })
        .expect("persisted order Retry-After deadline");

    // CA configuration bound: the persisted deadline cannot exceed the
    // Retry-After seconds from the response, regardless of local scheduling.
    let authz_configured = time::Duration::seconds(
        i64::try_from(pebble.config.retry_after_authz).expect("authz Retry-After fits i64"),
    );
    let order_configured = time::Duration::seconds(
        i64::try_from(pebble.config.retry_after_order).expect("order Retry-After fits i64"),
    );
    let authz_delta = authz_deadline.1 - authz_deadline.0;
    let order_delta = order_deadline.1 - order_deadline.0;
    assert!(
        authz_delta > time::Duration::ZERO && authz_delta <= authz_configured,
        "persisted authz deadline {authz_delta:?} must fit the CA Retry-After {authz_configured:?}"
    );
    assert!(
        order_delta > time::Duration::ZERO && order_delta <= order_configured,
        "persisted order deadline {order_delta:?} must fit the CA Retry-After {order_configured:?}"
    );

    // Client behavior: each wait targets its persisted deadline, and the next
    // poll never precedes that absolute deadline.
    assert_wait_honors_deadline(&authz_waits, authz_deadline.1, &events);
    assert_wait_honors_deadline(&order_waits, order_deadline.1, &events);
}

struct FailAfterRetryAfter {
    inner: Box<dyn IssueSession>,
    failed: AtomicBool,
}

#[async_trait]
impl ObservationSession for FailAfterRetryAfter {
    async fn generation(&self) -> Result<Generation, IssueError> {
        self.inner.generation().await
    }

    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError> {
        self.inner.save(record).await?;
        if !self.failed.load(Ordering::SeqCst)
            && matches!(record.lifecycle, IssueLifecycle::AwaitingCertificate { .. })
            && record.poll_wait_source == Some(PollWaitSource::RetryAfter)
        {
            self.failed.store(true, Ordering::SeqCst);
            return Err(CertStoreError::Worker {
                path: PathBuf::from("operation.toml"),
            }
            .into());
        }
        Ok(())
    }
}

#[async_trait]
impl IssueSession for FailAfterRetryAfter {
    async fn certificate_key(&self) -> Result<Vec<u8>, IssueError> {
        self.inner.certificate_key().await
    }

    async fn csr(&self) -> Result<Vec<u8>, IssueError> {
        self.inner.csr().await
    }

    async fn complete(
        &self,
        record: &IssueRecord,
        chain: &[u8],
    ) -> Result<IssueRecord, IssueError> {
        self.inner.complete(record, chain).await
    }

    async fn record_renewal_failure(
        &self,
        failure: aster_acme::renewal::admission::RenewalFailure,
    ) -> Result<aster_acme::issuance::RenewalRetryState, IssueError> {
        self.inner.record_renewal_failure(failure).await
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one linear failure-and-recovery scenario asserts persisted state at each step"
)]
async fn pebble_renewal_failure_records_ca_retry_at_and_resumes_after_it_elapses() {
    let Some(pebble) = harness::start_or_skip(&[]).await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let account = issuance::register_account(&pebble, &account_state).await;
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let name = CertificateName::new("pebble-renew-failure").expect("certificate name");
    let (store, old_record, old_chain) =
        issue_initial(&pebble, account.clone(), signer.clone(), &name).await;
    let old_operation = old_record.operation_id.clone();

    let prepared = store
        .renew(
            &name,
            &renewal_request(&old_operation, RenewalTiming::Now, None),
            &account,
        )
        .await
        .expect("renewal admission");
    let RenewalPreparation::Ready { session, .. } = prepared else {
        panic!("renewal must be admitted");
    };
    let mut failing = FailAfterRetryAfter {
        inner: session,
        failed: AtomicBool::new(false),
    };
    let child_operation = failing
        .generation()
        .await
        .expect("child generation")
        .record
        .operation_id;
    let key_before = failing.certificate_key().await.expect("fixed key");
    let csr_before = failing.csr().await.expect("fixed CSR");
    let execution = issuance::scenario_execution(60, Duration::from_millis(500));
    let Err(error) = issuance::execute_session(
        &pebble,
        IssueIdentity {
            account: account.clone(),
            signer: signer.clone(),
        },
        &mut failing,
        &stores::AcceptingSolver,
        &execution,
        None,
    )
    .await
    else {
        panic!("injected local persistence failure after CA Retry-After");
    };
    assert!(
        matches!(error, IssueError::Store(CertStoreError::Worker { .. })),
        "expected the injected worker failure, got {error:?}"
    );
    assert_eq!(error.attempt_outcome(), AttemptOutcome::Counted);

    let saved = failing
        .generation()
        .await
        .expect("saved failed generation")
        .record;
    assert!(matches!(
        saved.lifecycle,
        IssueLifecycle::AwaitingCertificate { .. }
    ));
    assert_eq!(saved.poll_wait_source, Some(PollWaitSource::RetryAfter));
    let ca_retry_at = saved.next_poll_at.expect("CA Retry-After deadline saved");
    let failed_at = time::OffsetDateTime::now_utc();
    assert!(
        ca_retry_at > failed_at,
        "the CA deadline is still in the future"
    );
    let failure = saved
        .renewal_failure(failed_at)
        .expect("renewal failure evidence");
    assert_eq!(failure.ca_retry_at, Some(ca_retry_at));
    assert_eq!(failure.blocked_reason, None);

    let retry = failing
        .record_renewal_failure(failure)
        .await
        .expect("persist renewal retry state");
    assert_eq!(retry.failures, 1);
    assert_eq!(retry.ca_retry_at, Some(ca_retry_at));
    assert_eq!(
        retry.retry_at,
        Some(failed_at + time::Duration::seconds(60))
    );
    assert_eq!(retry.blocked_reason, None);
    assert_eq!(
        store
            .record_of(&name, &old_operation)
            .expect("old in_use record")
            .renewal_retry,
        Some(retry.clone())
    );
    assert_eq!(
        store.in_use_operation(&name).as_deref(),
        Some(old_operation.as_str()),
        "the failed renewal does not displace the old in_use generation"
    );

    let Err(blocked) = store
        .renew(
            &name,
            &renewal_request(&old_operation, RenewalTiming::Now, None),
            &account,
        )
        .await
    else {
        panic!("CA Retry-After blocks an immediate renewal");
    };
    assert!(
        matches!(
            blocked,
            IssueError::RenewalAdmission(AdmissionError::CaBackoff)
        ),
        "explicit renewal cannot bypass CA Retry-After, got {blocked:?}"
    );
    drop(failing);

    let remaining = (ca_retry_at - time::OffsetDateTime::now_utc())
        .max(time::Duration::ZERO)
        .whole_milliseconds()
        .max(0);
    let remaining = u64::try_from(remaining).expect("positive retry delay") + 300;
    tokio::time::sleep(Duration::from_millis(remaining)).await;

    let prepared = store
        .renew(
            &name,
            &renewal_request(&old_operation, RenewalTiming::Now, None),
            &account,
        )
        .await
        .expect("renewal resumes after CA Retry-After");
    let RenewalPreparation::Ready { mut session, keys } = prepared else {
        panic!("failed renewal should resume after ca_retry_at");
    };
    assert_eq!(keys.previous, KeyAlgorithm::EcdsaP384);
    let resumed = session
        .generation()
        .await
        .expect("resumed generation")
        .record;
    assert_eq!(
        resumed.operation_id, child_operation,
        "recovery resumes the same generation without regenerating material"
    );
    assert_eq!(
        session.certificate_key().await.expect("resumed key"),
        key_before
    );
    assert_eq!(session.csr().await.expect("resumed CSR"), csr_before);

    let outcome = issuance::execute_session(
        &pebble,
        IssueIdentity { account, signer },
        session.as_mut(),
        &stores::AcceptingSolver,
        &execution,
        None,
    )
    .await
    .expect("renewal recovery completes");
    let IssueOutcome::Completed { record, .. } = outcome else {
        panic!("resumed renewal must complete");
    };
    assert_eq!(record.operation_id, child_operation);
    assert_eq!(
        store.in_use_operation(&name).as_deref(),
        Some(child_operation.as_str())
    );
    assert_eq!(
        store.chain_of(&old_operation),
        Some(old_chain),
        "old generation retained unchanged"
    );
    let new_chain = store.chain();
    assert!(certificates::leaf_currently_valid(&new_chain));
    assert_eq!(
        certificates::leaf_dns_names(&new_chain),
        vec![harness::SCENARIO_DOMAIN.to_owned()]
    );
    assert_ne!(
        certificates::leaf_serial_hex(&new_chain),
        certificates::leaf_serial_hex(&store.chain_of(&old_operation).expect("old chain"))
    );
}
