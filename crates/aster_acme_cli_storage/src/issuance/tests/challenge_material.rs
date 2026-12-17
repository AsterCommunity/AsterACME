//! Saved validation material is read into `ChallengeMaterial` and written back
//! byte for byte, so no journal conversion exists.
use crate::issuance::tests::{fixture, request};
use crate::issuance::{JOURNAL_VERSION, Journal, read_journal, write_journal};
use aster_acme::challenge::{
    ChallengeMaterial, ChallengeToken, dns_persist::DnsPersistRecord, dns01::Dns01Record,
    http01::Http01Response, tls_alpn01::TlsAlpn01Response,
};
use aster_acme::identifier::{DnsIdentifier, DnsName, Identifier};
use aster_acme::storage::issuance::IssueStore as _;

const THUMBPRINT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TOKEN: &str = "long-enough-opaque-challenge-token";

/// `ValidationRequirement` exactly as v0.1.0-alpha.4 declared it
/// (`git show v0.1.0-alpha.4:crates/aster_acme/src/issuance/validation.rs`).
#[derive(serde::Serialize)]
#[serde(tag = "method")]
enum Alpha4Requirement {
    #[serde(rename = "dns-persist-01")]
    DnsPersist01 {
        #[serde(flatten)]
        record: DnsPersistRecord,
    },
    #[serde(rename = "dns-01")]
    Dns01 { name: String, value: String },
    #[serde(rename = "http-01")]
    Http01 {
        url: String,
        path: String,
        content: String,
    },
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01 {
        identifier: String,
        digest: [u8; 32],
    },
}

fn token() -> ChallengeToken {
    ChallengeToken::new(TOKEN).unwrap()
}

/// Each method as alpha.4 wrote it, paired with the material it now reads as.
fn samples() -> Vec<(Alpha4Requirement, ChallengeMaterial)> {
    let http = |host: &str, authority: &str| {
        (
            Alpha4Requirement::Http01 {
                url: format!("http://{authority}/.well-known/acme-challenge/{TOKEN}"),
                path: format!("/.well-known/acme-challenge/{TOKEN}"),
                content: format!("{TOKEN}.{THUMBPRINT}"),
            },
            ChallengeMaterial::Http01(
                Http01Response::derive(&Identifier::new(host).unwrap(), &token(), THUMBPRINT)
                    .unwrap(),
            ),
        )
    };
    let dns = Dns01Record::derive(
        &DnsIdentifier::new("example.com").unwrap(),
        &token(),
        THUMBPRINT,
    )
    .unwrap();
    let alpn = TlsAlpn01Response::derive(
        &Identifier::new("example.com").unwrap(),
        &token(),
        THUMBPRINT,
    )
    .unwrap();
    let persistent = DnsPersistRecord {
        name: DnsName::new("_validation-persist.example.com").unwrap(),
        value: "ca.example; accounturi=https://ca.example/acct/1".into(),
    };
    vec![
        (
            Alpha4Requirement::Dns01 {
                name: "_acme-challenge.example.com".into(),
                value: dns.txt_value.clone(),
            },
            ChallengeMaterial::Dns01(dns),
        ),
        http("example.com", "example.com"),
        http("192.0.2.1", "192.0.2.1"),
        http("2001:db8::1", "[2001:db8::1]"),
        (
            Alpha4Requirement::TlsAlpn01 {
                identifier: "example.com".into(),
                digest: alpn.authorization_digest,
            },
            ChallengeMaterial::TlsAlpn01(alpn),
        ),
        (
            Alpha4Requirement::DnsPersist01 {
                record: persistent.clone(),
            },
            ChallengeMaterial::DnsPersist01(persistent),
        ),
    ]
}

#[test]
fn alpha4_material_reads_as_challenge_material_and_serializes_to_the_same_bytes() {
    for (alpha4, expected) in samples() {
        let written = serde_json::to_string(&alpha4).unwrap();
        let read: ChallengeMaterial = serde_json::from_str(&written).unwrap();
        assert_eq!(read, expected, "{written}");
        assert_eq!(serde_json::to_string(&read).unwrap(), written);
    }
}

#[test]
fn saved_http01_fields_that_disagree_with_each_other_are_rejected() {
    let path = format!("/.well-known/acme-challenge/{TOKEN}");
    let content = format!("{TOKEN}.{THUMBPRINT}");
    for (url, path, content) in [
        // URL host and path must be the ones derived from the identifier and token.
        (
            format!("http://example.com:8080{path}"),
            path.clone(),
            content.clone(),
        ),
        (
            format!("https://example.com{path}"),
            path.clone(),
            content.clone(),
        ),
        (
            "http://example.com/other".into(),
            path.clone(),
            content.clone(),
        ),
        // A non-canonical spelling would not write back byte for byte.
        (
            format!("http://EXAMPLE.com{path}"),
            path.clone(),
            content.clone(),
        ),
        // The key authorization must be bound to the same token.
        (
            format!("http://example.com{path}"),
            path.clone(),
            format!("other-long-enough-opaque-token.{THUMBPRINT}"),
        ),
        (
            format!("http://example.com{path}"),
            path.clone(),
            format!("{TOKEN}.not-a-thumbprint"),
        ),
        (
            "http://example.com/token".into(),
            "/token".into(),
            content.clone(),
        ),
    ] {
        let saved = serde_json::json!({
            "method": "http-01", "url": url, "path": path, "content": content
        });
        assert!(
            serde_json::from_value::<ChallengeMaterial>(saved.clone()).is_err(),
            "{saved}"
        );
    }
}

#[tokio::test]
async fn alpha4_journal_authorizations_survive_a_read_write_cycle_unchanged() {
    let f = fixture().await;
    let session = f.store.create(&request(), &f.account).await.unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    // Field order is the `AuthorizationRecord` declaration order, unchanged since alpha.4.
    let saved = format!(
        "[{}]",
        samples()
            .into_iter()
            .enumerate()
            .map(|(index, (alpha4, _))| format!(
                r#"{{"url":"https://ca.example/auth/{index}","resource":{{"identifier":{{"type":"dns","value":"example.com"}},"status":"pending","expires":null,"wildcard":false,"challenges":[]}},"challenge_url":null,"validation_requirement":{},"cleanup_pending":false,"acknowledgement":"not_submitted"}}"#,
                serde_json::to_string(&alpha4).unwrap()
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let path = f
        .temp
        .path()
        .join("certs/example.com")
        .join(record.generation_name())
        .join("operation.toml");
    std::fs::write(
        &path,
        toml::to_string_pretty(&Journal {
            version: JOURNAL_VERSION,
            operation: &record,
            order_json: None,
            authorizations_json: Some(saved.clone()),
        })
        .unwrap(),
    )
    .unwrap();
    let read = read_journal(&path).unwrap();
    let expected = samples()
        .into_iter()
        .map(|(_, material)| Some(material))
        .collect::<Vec<_>>();
    assert_eq!(
        read.authorizations
            .iter()
            .map(|auth| auth.validation_requirement.clone())
            .collect::<Vec<_>>(),
        expected
    );
    write_journal(&path, &read).unwrap();
    let rewritten: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        rewritten["authorizations_json"].as_str(),
        Some(saved.as_str())
    );
}
