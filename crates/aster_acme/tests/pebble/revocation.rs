//! Revocation scenarios: account-kid and certificate-key authorization,
//! re-revocation and invalid-signature problem classification, and Pebble's
//! recorded revoked state through its management interface.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use aster_acme::{
    account::AccountRecord,
    crypto::key::SoftwareSigningKey,
    issuance::{CertificateName, IssueOutcome},
    revocation::{
        RevocationIssuer, RevocationService, RevocationSigner, RevocationSigningMethod,
        RevocationTarget, authority::RevocationAuthority,
    },
    solver::{Deadline, ExecutionContext},
};
use aster_acme_core::revocation::RevocationState;
use aster_acme_protocol::{
    problem::ProblemKind,
    revocation::{RevocationReason, RevocationRequest},
    url::AcmeUrl,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio_util::sync::CancellationToken;

use crate::{
    certificates, harness,
    harness::{RawIdentity, RawResponse},
    issuance, stores,
};

fn execution() -> ExecutionContext {
    ExecutionContext {
        cancellation: CancellationToken::new(),
        deadline: Deadline::At(Instant::now() + Duration::from_secs(60)),
    }
}

fn target(directory: &AcmeUrl, chain: &[u8], issuer: Option<RevocationIssuer>) -> RevocationTarget {
    RevocationTarget {
        directory: directory.clone(),
        certificate_der: certificates::leaf_der(chain),
        issuer,
    }
}

fn revocation_payload(chain: &[u8], reason: RevocationReason) -> Vec<u8> {
    serde_json::to_vec(&RevocationRequest {
        certificate: URL_SAFE_NO_PAD.encode(certificates::leaf_der(chain)),
        reason: Some(reason),
    })
    .expect("revocation JSON")
}

async fn issue(
    pebble: &harness::Pebble,
    account: AccountRecord,
    signer: Arc<dyn aster_acme::crypto::JwsSigner>,
    name: &str,
) -> (stores::issuance::IssueStoreState, Vec<u8>, String) {
    let store = stores::issuance::IssueStoreState::new();
    let certificate_name = CertificateName::new(name).expect("certificate name");
    let (outcome, _) =
        issuance::run_issuance(pebble, account, &store, &certificate_name, signer).await;
    assert!(
        matches!(outcome, IssueOutcome::Completed { .. }),
        "{name} issuance must complete before revocation"
    );
    let chain = store.chain();
    let operation = store
        .in_use_operation(&certificate_name)
        .expect("issued certificate selection");
    (store, chain, operation)
}

fn assert_problem(response: &RawResponse, status: u16, kind: &ProblemKind) {
    assert_eq!(
        response.status,
        status,
        "unexpected HTTP status: {:?}",
        response.json()
    );
    assert_eq!(
        &response.problem_kind(),
        kind,
        "unexpected ACME problem: {:?}",
        response.json()
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one linear scenario issues two certificates and checks both authorities and problem classes"
)]
async fn pebble_revocation_authorizes_both_kinds_and_classifies_ca_problems() {
    let Some(pebble) = harness::start_or_skip(&[]).await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let account = issuance::register_account(&pebble, &account_state).await;
    let directory = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let client = Arc::new(
        pebble
            .pool
            .discover(directory.clone(), pebble.transport.clone())
            .await
            .expect("directory discovery"),
    );
    let account_url = account
        .lifecycle
        .url()
        .expect("registered account URL")
        .clone();
    let expected_account_url = account_url.clone();

    let (_, chain_a, _) = issue(
        &pebble,
        account.clone(),
        signer.clone(),
        "pebble-revoke-account",
    )
    .await;
    let (store_b, chain_b, _) = issue(
        &pebble,
        account.clone(),
        signer.clone(),
        "pebble-revoke-cert-key",
    )
    .await;
    let serial_a = certificates::leaf_serial_hex(&chain_a);
    let serial_b = certificates::leaf_serial_hex(&chain_b);

    let valid_a = pebble.certificate_status(&serial_a).await;
    assert_eq!(
        valid_a["Status"], "Valid",
        "new certificate must be valid: {valid_a}"
    );

    let issuer = RevocationIssuer {
        account_id: account.account_id.clone(),
        account_url: account_url.clone(),
    };
    let mut session_a =
        stores::revocation::RevocationState::new(target(&directory, &chain_a, Some(issuer)));
    let service = RevocationService::new(
        client.clone(),
        RevocationAuthority::Account {
            account: Arc::new(account.clone()),
            signer: signer.clone(),
        },
    );
    let confirmed = service
        .revoke(
            &mut session_a,
            Some(RevocationReason::Superseded),
            &execution(),
        )
        .await
        .expect("account-authorized revocation");
    assert_eq!(confirmed.state(), RevocationState::Confirmed);
    let binding = confirmed.binding().expect("confirmed binding");
    assert_eq!(binding.reason, Some(RevocationReason::Superseded));
    assert!(matches!(
        binding.signer,
        RevocationSigner::Account { ref account_url, .. } if *account_url == expected_account_url
    ));
    assert_eq!(binding.signer.method(), RevocationSigningMethod::Account);

    let revoked_a = pebble.certificate_status(&serial_a).await;
    assert_eq!(
        revoked_a["Status"], "Revoked",
        "Pebble must record revocation: {revoked_a}"
    );
    assert_eq!(
        revoked_a["Reason"],
        u64::from(RevocationReason::Superseded.code())
    );
    assert!(
        revoked_a["RevokedAt"]
            .as_str()
            .is_some_and(|at| !at.is_empty())
    );

    // A fresh attempt for an already revoked certificate is re-classified
    // from the CA's alreadyRevoked problem and confirms local state.
    let mut fresh = stores::revocation::RevocationState::new(target(
        &directory,
        &chain_a,
        Some(RevocationIssuer {
            account_id: account.account_id.clone(),
            account_url: account_url.clone(),
        }),
    ));
    let repeated = service
        .revoke(&mut fresh, Some(RevocationReason::Superseded), &execution())
        .await
        .expect("already revoked response confirms the certificate");
    assert_eq!(repeated.state(), RevocationState::Confirmed);
    assert_eq!(
        repeated.binding().and_then(|binding| binding.reason),
        Some(RevocationReason::Superseded),
        "the earlier confirmed reason is retained"
    );

    // Raw protocol evidence pins both problem classifications exactly.
    let revoke_url = client
        .directory()
        .revoke_cert
        .as_ref()
        .expect("revokeCert endpoint");
    let nonce = pebble.nonce(&client.directory().new_nonce).await;
    let already_revoked = pebble
        .raw_post(
            revoke_url,
            RawIdentity::Kid(&account_url),
            signer.as_ref(),
            &nonce,
            &revocation_payload(&chain_a, RevocationReason::Superseded),
        )
        .await;
    assert_problem(&already_revoked, 400, &ProblemKind::AlreadyRevoked);

    let valid_b = pebble.certificate_status(&serial_b).await;
    assert_eq!(
        valid_b["Status"], "Valid",
        "second certificate must be valid: {valid_b}"
    );
    let cert_jwk = certificates::leaf_public_jwk(&chain_b);
    let mismatched_key = SoftwareSigningKey::generate(cert_jwk_algorithm(&cert_jwk))
        .expect("mismatched signing key");
    let nonce = pebble.nonce(&client.directory().new_nonce).await;
    let mismatched = pebble
        .raw_post(
            revoke_url,
            RawIdentity::Jwk(&cert_jwk),
            &mismatched_key,
            &nonce,
            &revocation_payload(&chain_b, RevocationReason::KeyCompromise),
        )
        .await;
    assert_problem(&mismatched, 400, &ProblemKind::Malformed);
    assert_eq!(
        pebble.certificate_status(&serial_b).await["Status"],
        "Valid",
        "an invalid JWS signature must not revoke"
    );

    let other_key =
        SoftwareSigningKey::generate(cert_jwk_algorithm(&cert_jwk)).expect("unrelated signing key");
    let other_jwk = {
        use aster_acme::crypto::JwsSigner as _;
        other_key.jwk().expect("unrelated JWK")
    };
    let nonce = pebble.nonce(&client.directory().new_nonce).await;
    let wrong_authority = pebble
        .raw_post(
            revoke_url,
            RawIdentity::Jwk(&other_jwk),
            &other_key,
            &nonce,
            &revocation_payload(&chain_b, RevocationReason::KeyCompromise),
        )
        .await;
    assert_problem(&wrong_authority, 403, &ProblemKind::Unauthorized);
    assert_eq!(
        pebble.certificate_status(&serial_b).await["Status"],
        "Valid",
        "a valid signature by another key must not revoke"
    );

    // Certificate-key authorization needs no ACME account state.
    let cert_name = CertificateName::new("pebble-revoke-cert-key").expect("name");
    let cert_operation = store_b
        .in_use_operation(&cert_name)
        .expect("certificate operation");
    let cert_key = store_b
        .key_of(&cert_operation)
        .expect("certificate private key");
    let cert_signer: Arc<dyn aster_acme::crypto::JwsSigner> =
        Arc::new(SoftwareSigningKey::from_pkcs8(&cert_key).expect("certificate signing key"));
    let mut session_b =
        stores::revocation::RevocationState::new(target(&directory, &chain_b, None));
    let cert_service = RevocationService::new(
        client.clone(),
        RevocationAuthority::CertificateKey {
            signer: cert_signer,
        },
    );
    let confirmed_b = cert_service
        .revoke(
            &mut session_b,
            Some(RevocationReason::KeyCompromise),
            &execution(),
        )
        .await
        .expect("certificate-key revocation");
    assert_eq!(confirmed_b.state(), RevocationState::Confirmed);
    assert_eq!(
        confirmed_b.binding().map(|binding| binding.signer.method()),
        Some(RevocationSigningMethod::CertificateKey)
    );
    let revoked_b = pebble.certificate_status(&serial_b).await;
    assert_eq!(
        revoked_b["Status"], "Revoked",
        "certificate-key revocation recorded: {revoked_b}"
    );
    assert_eq!(
        revoked_b["Reason"],
        u64::from(RevocationReason::KeyCompromise.code())
    );
    assert!(matches!(
        RevocationService::new(
            client,
            RevocationAuthority::Account {
                account: Arc::new(account),
                signer,
            },
        )
        .revoke(&mut session_a, None, &execution())
        .await,
        Ok(record) if record.state() == RevocationState::Confirmed
    ));
}

fn cert_jwk_algorithm(
    jwk: &aster_acme::crypto::jwk::Jwk,
) -> aster_acme::crypto::key_algorithm::KeyAlgorithm {
    let value = serde_json::to_value(jwk).expect("JWK JSON");
    match value.get("crv").and_then(|value| value.as_str()) {
        Some("P-256") => aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        Some("P-384") => aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP384,
        Some("P-521") => aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP521,
        Some("Ed25519") => aster_acme::crypto::key_algorithm::KeyAlgorithm::Ed25519,
        other => panic!("unexpected leaf key curve: {other:?}"),
    }
}
