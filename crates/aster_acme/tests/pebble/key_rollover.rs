//! Account key rollover against Pebble: keyChange installs the staged key,
//! the new key continues issuing and Pebble rejects the old key.

use std::sync::Arc;

use aster_acme::{
    account::{AccountService, RegistrationOptions},
    crypto::{JwsSigner, key_algorithm::KeyAlgorithm},
    issuance::{CertificateName, IssueOutcome},
    storage::account::AccountStore,
};
use aster_acme_protocol::{problem::ProblemKind, url::AcmeUrl};

use crate::{certificates, harness, harness::RawIdentity, issuance, stores};

fn thumbprint(signer: &dyn JwsSigner) -> String {
    signer.jwk().expect("JWK").thumbprint().expect("thumbprint")
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one linear rollover scenario asserts state at each CA interaction"
)]
async fn pebble_key_change_rotates_account_key_and_rejects_the_old_one() {
    let Some(pebble) = harness::start_or_skip(&[]).await else {
        return;
    };
    let directory: AcmeUrl = pebble.directory.clone();
    let client = Arc::new(
        pebble
            .pool
            .discover(directory.clone(), pebble.transport.clone())
            .await
            .expect("directory discovery"),
    );
    let account_state = Arc::new(stores::AccountState::default());
    let old_signer = stores::account_signer(&account_state, &directory).await;
    let old_thumbprint = thumbprint(old_signer.as_ref());
    assert_eq!(old_signer.algorithm(), KeyAlgorithm::EcdsaP256);
    let service = AccountService::new(client.clone(), account_state.clone());
    service
        .register_or_recover(
            old_signer.as_ref(),
            RegistrationOptions {
                contacts: vec!["mailto:pebble-e2e@aster.test".to_owned()],
                terms_accepted: true,
                ..RegistrationOptions::default()
            },
        )
        .await
        .expect("account registration");
    let account = AccountStore::load(account_state.as_ref(), &directory, &old_thumbprint)
        .await
        .expect("account store")
        .expect("registered account record");

    let rotated = service
        .rotate_key(
            account_state.as_ref(),
            Some(KeyAlgorithm::EcdsaP384),
            Some(&account),
        )
        .await
        .expect("keyChange against Pebble");
    assert_eq!(rotated.key_algorithm, KeyAlgorithm::EcdsaP384);
    assert_eq!(rotated.account_id, account.account_id);
    assert_eq!(rotated.lifecycle.url(), account.lifecycle.url());
    assert_ne!(rotated.key_thumbprint, old_thumbprint);
    assert_eq!(rotated.last_status, account.last_status);

    // The local adapter installed the staged key as the only current signer.
    let new_signer = stores::account_signer(&account_state, &directory).await;
    assert_eq!(new_signer.algorithm(), KeyAlgorithm::EcdsaP384);
    let new_thumbprint = thumbprint(new_signer.as_ref());
    assert_eq!(new_thumbprint, rotated.key_thumbprint);
    assert!(
        AccountStore::load(account_state.as_ref(), &directory, &old_thumbprint)
            .await
            .expect("account store")
            .is_none(),
        "the old thumbprint must not resolve to an account record"
    );
    assert_eq!(
        AccountStore::load(account_state.as_ref(), &directory, &new_thumbprint)
            .await
            .expect("account store")
            .expect("rotated account record")
            .key_algorithm,
        KeyAlgorithm::EcdsaP384
    );

    let account_url = rotated
        .lifecycle
        .url()
        .expect("account URL remains bound")
        .clone();
    // Pebble rejects a request signed by the retired key with malformed JWS.
    let nonce = pebble.nonce(&client.directory().new_nonce).await;
    let old_attempt = pebble
        .raw_post(
            &account_url,
            RawIdentity::Kid(&account_url),
            old_signer.as_ref(),
            &nonce,
            b"",
        )
        .await;
    assert_eq!(old_attempt.status, 400, "old key must not authenticate");
    assert_eq!(old_attempt.problem_kind(), ProblemKind::Malformed);

    let nonce = pebble.nonce(&client.directory().new_nonce).await;
    let new_attempt = pebble
        .raw_post(
            &account_url,
            RawIdentity::Kid(&account_url),
            new_signer.as_ref(),
            &nonce,
            b"",
        )
        .await;
    assert_eq!(new_attempt.status, 200, "new key must authenticate");
    assert_eq!(new_attempt.json()["status"], "valid");

    // The rotated account keeps issuing certificates under the new key.
    let store = stores::issuance::IssueStoreState::new();
    let name = CertificateName::new("pebble-rollover-issued").expect("certificate name");
    let (outcome, _) =
        issuance::run_issuance(&pebble, rotated, &store, &name, new_signer.clone()).await;
    assert!(
        matches!(outcome, IssueOutcome::Completed { .. }),
        "the rotated key must continue issuing"
    );
    let chain = store.chain();
    assert!(certificates::leaf_currently_valid(&chain));
    assert_eq!(
        certificates::leaf_dns_names(&chain),
        vec![harness::SCENARIO_DOMAIN.to_owned()]
    );
}
