//! Wire and storage spellings of the closed string enums, recorded before
//! `str_enum!` replaced their hand-written tables (#108): every value must
//! stay byte-for-byte the same.
#![expect(clippy::unwrap_used, clippy::panic, reason = "test assertions")]

use aster_acme::{
    challenge::ChallengeKind, crypto::key_algorithm::KeyAlgorithm,
    issuance::chain::ChainFallbackReason, renewal::RenewalSource,
    revocation::RevocationSigningMethod,
};
use aster_acme_protocol::{directory::Provider, jws::SignatureAlgorithm};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
struct Field<T> {
    value: T,
}

fn entry<T: Serialize + std::fmt::Debug>(value: T, name: Option<&str>) -> Value {
    json!({
        "variant": format!("{value:?}"),
        "json": serde_json::to_string(&value).unwrap(),
        "toml": toml::to_string(&Field { value: &value }).unwrap(),
        "name": name,
    })
}

fn entries<T: Serialize + std::fmt::Debug + Copy>(
    values: &[T],
    name: impl Fn(T) -> Option<&'static str>,
) -> Vec<Value> {
    values
        .iter()
        .map(|value| entry(*value, name(*value)))
        .collect()
}

fn actual() -> Value {
    let challenges = [
        ChallengeKind::Http01,
        ChallengeKind::Dns01,
        ChallengeKind::DnsPersist01,
        ChallengeKind::TlsAlpn01,
    ];
    let signatures = [
        SignatureAlgorithm::Es256,
        SignatureAlgorithm::Es384,
        SignatureAlgorithm::Es512,
        SignatureAlgorithm::EdDsa,
        SignatureAlgorithm::Rs256,
    ];
    let fallbacks = [
        ChainFallbackReason::Unavailable,
        ChainFallbackReason::Ambiguous,
    ];
    let sources = [RenewalSource::Ari, RenewalSource::Fallback];
    json!({
        "KeyAlgorithm": entries(KeyAlgorithm::ALL, |value| Some(value.as_str())),
        "RevocationSigningMethod": entries(RevocationSigningMethod::ALL, |value| Some(value.as_str())),
        "Provider": entries(Provider::ALL, |value| Some(value.as_str())),
        "ChallengeKind": entries(&challenges, |value| Some(value.name())),
        "SignatureAlgorithm": entries(&signatures, |_| None),
        "ChainFallbackReason": entries(&fallbacks, |_| None),
        "RenewalSource": entries(&sources, |_| None),
    })
}

#[test]
fn closed_enum_spellings_match_the_recorded_fixture() {
    let expected: Value = serde_json::from_str(include_str!("fixtures/str_enums.json")).unwrap();
    let actual = actual();
    if actual != expected {
        println!("{}", serde_json::to_string_pretty(&actual).unwrap());
        panic!("closed enum spellings changed");
    }
}

#[test]
fn revocation_signer_tags_use_the_signing_method_values() {
    use aster_acme::revocation::RevocationSigner;
    use aster_acme_protocol::url::AcmeUrl;
    let signers = [
        RevocationSigner::Account {
            account_id: "id".into(),
            account_url: AcmeUrl::new("https://ca.example/acct/1").unwrap(),
            key_thumbprint: "t".into(),
        },
        RevocationSigner::CertificateKey {
            key_thumbprint: "t".into(),
        },
    ];
    for signer in signers {
        assert_eq!(
            serde_json::to_value(&signer).unwrap()["method"],
            signer.method().as_str()
        );
    }
}
