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

#[derive(Serialize, serde::Deserialize)]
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
        "ChallengeKind": entries(&challenges, |value| Some(value.as_str())),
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
fn deployment_phase_json_and_toml_match_the_premacro_spellings() {
    use aster_acme::deployment::DeploymentPhase as P;
    for (phase, name) in [
        (P::Configured, "configured"),
        (P::Publishing, "publishing"),
        (P::PublishFailed, "publish_failed"),
        (P::PublicationComplete, "publication_complete"),
        (P::Reloading, "reloading"),
        (P::ReloadFailed, "reload_failed"),
        (P::ReloadUncertain, "reload_uncertain"),
        (P::Deployed, "deployed"),
    ] {
        assert_eq!(
            serde_json::to_string(&phase).unwrap(),
            format!("\"{name}\"")
        );
        assert_eq!(
            toml::to_string(&Field { value: phase }).unwrap(),
            format!("value = \"{name}\"\n")
        );
        assert_eq!(
            serde_json::from_str::<P>(&format!("\"{name}\"")).unwrap(),
            phase
        );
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

fn reads_back<T: serde::de::DeserializeOwned + Serialize>(fixture: &Value, name: &str) {
    for entry in fixture[name].as_array().unwrap() {
        let saved = entry["json"].as_str().unwrap();
        let value: T = serde_json::from_str(saved).unwrap();
        assert_eq!(serde_json::to_string(&value).unwrap(), saved, "{name}");
        let toml_saved = entry["toml"].as_str().unwrap();
        let field: Field<T> = toml::from_str(toml_saved).unwrap();
        assert_eq!(toml::to_string(&field).unwrap(), toml_saved, "{name}");
    }
    // Spellings are exact: another case is a different, refused value.
    let first = fixture[name][0]["json"].as_str().unwrap();
    let shouted = first.to_ascii_uppercase();
    if shouted != first {
        assert!(serde_json::from_str::<T>(&shouted).is_err(), "{name}");
    }
}

#[test]
fn recorded_spellings_read_back_unchanged() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/str_enums.json")).unwrap();
    reads_back::<KeyAlgorithm>(&fixture, "KeyAlgorithm");
    reads_back::<RevocationSigningMethod>(&fixture, "RevocationSigningMethod");
    reads_back::<Provider>(&fixture, "Provider");
    reads_back::<ChallengeKind>(&fixture, "ChallengeKind");
    reads_back::<SignatureAlgorithm>(&fixture, "SignatureAlgorithm");
    reads_back::<ChainFallbackReason>(&fixture, "ChainFallbackReason");
    reads_back::<RenewalSource>(&fixture, "RenewalSource");
}
