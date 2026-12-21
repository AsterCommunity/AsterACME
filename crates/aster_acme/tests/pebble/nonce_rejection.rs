//! badNonce rejection scenarios against a fully nonce-rejecting Pebble.

use std::sync::Arc;

use aster_acme::account::{AccountService, RegistrationOptions};
use aster_acme_protocol::{problem::ProblemKind, url::AcmeUrl};

use crate::{harness, stores};

/// Starts Pebble that rejects every POST with badNonce.
async fn start_nonce_rejecting() -> Option<harness::Pebble> {
    harness::start_or_skip(&[harness::NONCE_REJECT_PERCENT]).await
}

/// The first signed request must be rejected with the CA's badNonce problem
/// when the transport is not allowed to retry.
#[tokio::test]
async fn pebble_nonce_rejection_without_retries_yields_badnonce_problem() {
    let Some(pebble) = start_nonce_rejecting().await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let transport = aster_acme::transport::TransportOptions {
        bad_nonce_retries: 0,
        ..aster_acme::transport::TransportOptions::default()
    };
    let client = Arc::new(
        pebble
            .pool
            .discover(directory, transport)
            .await
            .expect("directory discovery"),
    );
    let service = AccountService::new(client, account_state);
    let error = service
        .register_or_recover(
            signer.as_ref(),
            RegistrationOptions {
                contacts: vec!["mailto:pebble-e2e@aster.test".to_owned()],
                terms_accepted: true,
                ..RegistrationOptions::default()
            },
        )
        .await
        .expect_err("registration must fail without nonce retries");
    let aster_acme::account::AccountError::Transport(transport_error) = &error else {
        panic!("expected a transport error, got {error:?}");
    };
    assert!(
        transport_error.is_problem(&ProblemKind::BadNonce),
        "expected a badNonce problem, got {transport_error}"
    );
}

/// With the retry budget, every replacement nonce is also rejected; the retry
/// loop must consume each response nonce and still terminate in the
/// classified badNonce rejection, never hanging or looping unbounded. The
/// retry-then-succeed path stays covered by the in-process transport tests,
/// because Pebble has no "reject once" mode.
#[tokio::test]
async fn pebble_nonce_rejection_terminates_after_bounded_retries() {
    let Some(pebble) = start_nonce_rejecting().await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let transport = aster_acme::transport::TransportOptions {
        bad_nonce_retries: 3,
        ..aster_acme::transport::TransportOptions::default()
    };
    let client = Arc::new(
        pebble
            .pool
            .discover(directory, transport)
            .await
            .expect("directory discovery"),
    );
    let service = AccountService::new(client, account_state);
    let error = service
        .register_or_recover(
            signer.as_ref(),
            RegistrationOptions {
                contacts: vec!["mailto:pebble-e2e@aster.test".to_owned()],
                terms_accepted: true,
                ..RegistrationOptions::default()
            },
        )
        .await
        .expect_err("an always-rejecting CA must exhaust the retry budget");
    let aster_acme::account::AccountError::Transport(transport_error) = &error else {
        panic!("expected a transport error, got {error:?}");
    };
    assert!(
        transport_error.is_problem(&ProblemKind::BadNonce),
        "expected the final badNonce rejection, got {transport_error}"
    );
}
