//! Authorization-reuse scenario against a reuse-forcing Pebble.

use std::sync::{Arc, Mutex};

use aster_acme::issuance::{CertificateName, IssueOutcome, progress::IssueEvent};
use aster_acme_core::protocol::AuthorizationStatus;

use crate::{harness, issuance, stores};

/// One issuance per certificate name; both share the account and identifier,
/// so Pebble can only satisfy the second order by reusing the first
/// authorization.
async fn issue_named(
    pebble: &harness::Pebble,
    account_state: &Arc<stores::AccountState>,
    issue_store: &stores::issuance::IssueStoreState,
    name: &str,
) -> (IssueOutcome, Arc<Mutex<Vec<IssueEvent>>>) {
    let account = issuance::register_account(pebble, account_state).await;
    let directory = pebble.directory.clone();
    let signer = stores::account_signer(account_state, &directory).await;
    let certificate_name = CertificateName::new(name).expect("certificate name");
    issuance::run_issuance(pebble, account, issue_store, &certificate_name, signer).await
}

/// With reuse forced, the second order must observe its authorization already
/// valid from the first poll: Pebble handed back the stored authorization
/// instead of creating a fresh pending one.
#[tokio::test]
async fn pebble_reuses_valid_authorization_for_a_second_order() {
    let Some(pebble) = harness::start_or_skip(&[("PEBBLE_AUTHZREUSE", "100")]).await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let first = stores::issuance::IssueStoreState::new();
    let (first_outcome, _first_events) =
        issue_named(&pebble, &account_state, &first, "pebble-reuse-first").await;
    assert!(
        matches!(first_outcome, IssueOutcome::Completed { .. }),
        "first issuance must complete before the reuse scenario"
    );

    let second = stores::issuance::IssueStoreState::new();
    let (second_outcome, second_events) =
        issue_named(&pebble, &account_state, &second, "pebble-reuse-second").await;
    let IssueOutcome::Completed { .. } = second_outcome else {
        panic!("second issuance must complete; see the recorded protocol events");
    };
    // A reused authorization is already valid when the order response arrives,
    // so the workflow never polls it: no AuthorizationObserved event may show
    // a pending state, unlike the fresh authorization of the first order.
    let events = second_events.lock().expect("second order events");
    let pending = events
        .iter()
        .filter_map(|event| match event {
            IssueEvent::AuthorizationObserved { status, .. } => Some(status),
            _ => None,
        })
        .any(|status| matches!(status, AuthorizationStatus::Pending));
    assert!(
        !pending,
        "forced authorization reuse must never create a pending authorization: {events:?}"
    );
}
