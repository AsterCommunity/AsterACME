//! External Account Binding scenarios: discovery flag, missing credentials,
//! valid HMAC registration and precise invalid-HMAC problem classification.

use std::sync::Arc;

use aster_acme::transport::TransportError;
use aster_acme::{
    account::{AccountError, AccountService, Recovery, RegistrationOptions},
    crypto::ExternalAccountCredentials,
    storage::account::AccountStore,
};
use aster_acme_core::protocol::AccountStatus;
use aster_acme_protocol::problem::ProblemKind;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::{harness, stores};

const EAB_KID: &str = "pebble-e2e-kid";

fn encoded_key(byte: u8) -> String {
    URL_SAFE_NO_PAD.encode(Zeroizing::new(vec![byte; 32]))
}

fn account_contacts() -> Vec<String> {
    vec!["mailto:pebble-e2e@aster.test".to_owned()]
}

fn registration(credentials: Option<ExternalAccountCredentials>) -> RegistrationOptions {
    RegistrationOptions {
        contacts: vec!["mailto:pebble-e2e@aster.test".to_owned()],
        terms_accepted: true,
        external_account: credentials,
        ..RegistrationOptions::default()
    }
}

#[tokio::test]
async fn pebble_eab_requires_credentials_accepts_valid_hmac_and_classifies_invalid_hmac() {
    let valid_key = encoded_key(0x5a);
    let Some(pebble) = harness::start_or_skip_with(
        &[],
        harness::Config {
            eab: Some(harness::EabConfig {
                kid: EAB_KID.to_owned(),
                encoded_key: valid_key.clone(),
            }),
            ..harness::Config::default()
        },
    )
    .await
    else {
        return;
    };
    let directory = pebble.directory.clone();
    let client = Arc::new(
        pebble
            .pool
            .discover(directory.clone(), pebble.transport.clone())
            .await
            .expect("directory discovery"),
    );
    assert!(
        client.directory().meta.external_account_required,
        "Pebble must advertise externalAccountRequired from the custom configuration"
    );

    // Discovery branch: the client refuses before creating a new account.
    let missing_state = Arc::new(stores::AccountState::default());
    let missing_signer = stores::account_signer(&missing_state, &directory).await;
    let missing_service = AccountService::new(client.clone(), missing_state.clone());
    let missing = missing_service
        .register_or_recover(missing_signer.as_ref(), registration(None))
        .await
        .expect_err("EAB-required CA must refuse registration without credentials");
    assert!(
        matches!(missing, AccountError::ExternalAccountRequired),
        "missing EAB must map to ExternalAccountRequired, got {missing:?}"
    );

    // Valid HMAC registration succeeds and the CA echoes the binding.
    let valid_state = Arc::new(stores::AccountState::default());
    let valid_signer = stores::account_signer(&valid_state, &directory).await;
    let valid_service = AccountService::new(client.clone(), valid_state.clone());
    let credentials =
        ExternalAccountCredentials::new(EAB_KID, &valid_key).expect("valid base64url HMAC key");
    let account = valid_service
        .register_or_recover(valid_signer.as_ref(), registration(Some(credentials)))
        .await
        .expect("valid EAB registration");
    assert_eq!(account.recovery, Recovery::NotRecovered);
    assert_eq!(account.status, AccountStatus::Valid);
    assert_eq!(account.directory_url, directory);
    let terms = client.directory().meta.terms_of_service.clone();
    let thumbprint = valid_signer
        .jwk()
        .expect("account JWK")
        .thumbprint()
        .expect("thumbprint");
    let saved = AccountStore::load(valid_state.as_ref(), &directory, &thumbprint)
        .await
        .expect("account store")
        .expect("registered account record");
    assert_eq!(saved.key_thumbprint, thumbprint);
    assert_eq!(saved.last_status, Some(AccountStatus::Valid));
    assert_eq!(saved.accepted_terms_url, terms);
    assert_eq!(saved.contacts, account_contacts());

    // An existing key id with the wrong HMAC key is rejected by Pebble with
    // the exact unauthorized problem; the local record never becomes active.
    let invalid_key = encoded_key(0x11);
    let invalid_state = Arc::new(stores::AccountState::default());
    let invalid_signer = stores::account_signer(&invalid_state, &directory).await;
    let invalid_service = AccountService::new(client, invalid_state.clone());
    let bad_credentials = ExternalAccountCredentials::new(EAB_KID, &invalid_key)
        .expect("well-formed but wrong HMAC key");
    let rejected = invalid_service
        .register_or_recover(invalid_signer.as_ref(), registration(Some(bad_credentials)))
        .await
        .expect_err("invalid EAB HMAC must be rejected");
    let AccountError::Transport(error) = rejected else {
        panic!("expected the CA problem transport error, got {rejected:?}");
    };
    assert!(
        error.is_problem(&ProblemKind::Unauthorized),
        "invalid EAB HMAC must classify as unauthorized, got {error}"
    );
    assert!(
        matches!(error, TransportError::Problem { status: 403, .. }),
        "Pebble rejects invalid EAB with HTTP 403, got {error}"
    );
    let invalid_thumbprint = invalid_signer
        .jwk()
        .expect("invalid-attempt account JWK")
        .thumbprint()
        .expect("invalid-attempt thumbprint");
    let pending = AccountStore::load(invalid_state.as_ref(), &directory, &invalid_thumbprint)
        .await
        .expect("account store")
        .expect("pending local record retained");
    assert_eq!(
        pending.last_status, None,
        "failed EAB is not confirmed as active"
    );
}
