//! [RFC 8555 §7.1.3](https://datatracker.ietf.org/doc/html/rfc8555#section-7.1.3)–7.1.5, 7.4 and 7.5 wire resources and requests.
use crate::{problem::Problem, url::AcmeUrl};
use aster_acme_core::protocol::{AuthorizationStatus, ChallengeStatus, OrderStatus};
use aster_forge_macros::wire_enum;
use serde::{Deserialize, Serialize};

wire_enum! {
    /// Challenge methods advertised by a CA; unknown extensions remain lossless.
    pub enum WireChallengeKind {
        /// HTTP token publication.
        Http01 => "http-01",
        /// DNS TXT publication.
        Dns01 => "dns-01",
        /// Persistent DNS TXT publication ([draft-ietf-acme-dns-persist-02](https://datatracker.ietf.org/doc/html/draft-ietf-acme-dns-persist-02)).
        DnsPersist01 => "dns-persist-01",
        /// Dedicated TLS ALPN response.
        TlsAlpn01 => "tls-alpn-01",
    }
}

wire_enum! {
    /// [IANA ACME identifier type](https://www.iana.org/assignments/acme/acme.xhtml#acme-identifier-types);
    /// the registry is open, so an unknown type is kept and written back verbatim.
    pub enum IdentifierType {
        /// Fully qualified domain name ([RFC 8555 §9.7.7](https://datatracker.ietf.org/doc/html/rfc8555#section-9.7.7)).
        Dns => "dns",
        /// IP address ([RFC 8738](https://datatracker.ietf.org/doc/html/rfc8738)).
        Ip => "ip",
    }
}

/// Identifier as transmitted by the CA; execution validation belongs to the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireIdentifier {
    /// Registry identifier type.
    #[serde(rename = "type")]
    pub kind: IdentifierType,
    /// Exact identifier value.
    pub value: String,
    /// Fields introduced by identifier extensions unknown to this client.
    #[serde(flatten)]
    pub extensions: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Complete newOrder payload. Requested certificate dates are omitted by this client.
#[derive(Serialize)]
pub struct NewOrderRequest<'a> {
    /// Requested DNS and IP identifiers, preserving primary-domain order.
    pub identifiers: &'a [WireIdentifier],
    /// [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) predecessor; only sent to servers advertising renewalInfo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaces: Option<&'a str>,
    /// Selected certificate profile ([draft-ietf-acme-profiles](https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles) §4,    /// <https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles>); omitted
    /// unless the operator explicitly chose one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<&'a str>,
}

/// CSR encoded as unpadded base64url DER ([RFC 8555 §7.4](https://datatracker.ietf.org/doc/html/rfc8555#section-7.4)).
#[derive(Serialize)]
pub struct FinalizeRequest<'a> {
    /// Stable, already persisted CSR.
    pub csr: &'a str,
}

/// Challenge acknowledgement is an empty object, unlike POST-as-GET's empty payload.
#[derive(Serialize)]
pub struct AcknowledgeRequest {}

/// CA order resource. Optional dates are parsed strictly as [RFC 3339](https://datatracker.ietf.org/doc/html/rfc3339).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrderObject {
    /// Authoritative CA lifecycle state.
    pub status: OrderStatus,
    /// Required by [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) for pending and valid orders; checked by the client.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<time::OffsetDateTime>,
    /// Identifiers authorized by this order.
    pub identifiers: Vec<WireIdentifier>,
    /// Authorization resource URLs, not constructed paths.
    pub authorizations: Vec<AcmeUrl>,
    /// CSR submission endpoint.
    pub finalize: AcmeUrl,
    /// Issued certificate URL when available.
    pub certificate: Option<AcmeUrl>,
    /// [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) replacement acknowledgement; required to echo a submitted replaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    /// Certificate profile the CA associated with this order
    /// (draft-ietf-acme-profiles §4 <https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles>).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional CA explanation for an invalid order.
    pub error: Option<Problem>,
    /// Fields introduced by CA extensions unknown to this client.
    #[serde(flatten)]
    pub extensions: std::collections::BTreeMap<String, serde_json::Value>,
}

/// CA authorization resource; wildcard values omit the `*.` prefix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationObject {
    /// Exact wire identifier.
    pub identifier: WireIdentifier,
    /// CA authorization lifecycle state.
    pub status: AuthorizationStatus,
    /// A valid authorization must include its expiry.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<time::OffsetDateTime>,
    /// Wildcard authorization flag, absent means false.
    #[serde(default)]
    pub wildcard: bool,
    /// Offered challenges; unsupported methods are retained.
    pub challenges: Vec<ChallengeObject>,
    /// Fields introduced by CA extensions unknown to this client.
    #[serde(flatten)]
    pub extensions: std::collections::BTreeMap<String, serde_json::Value>,
}

/// CA challenge resource, including optional validation failure details.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeObject {
    /// Advertised challenge type.
    #[serde(rename = "type")]
    pub kind: WireChallengeKind,
    /// Challenge resource URL.
    pub url: AcmeUrl,
    /// Authoritative challenge lifecycle state.
    pub status: ChallengeStatus,
    /// Optional validation failure.
    pub error: Option<Problem>,
    /// Method-specific fields. [RFC 8555 §7.1.5](https://datatracker.ietf.org/doc/html/rfc8555#section-7.1.5) does not require every method
    /// to have a token; unsupported methods retain their complete extension data.
    #[serde(flatten)]
    pub parameters: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Selected dns-persist-01 parameters, decoded only when executing that method.
/// Draft-02 uses camelCase; older draft spellings are not aliases.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsPersistParameters {
    /// One to ten normalized issuer names; semantic validation belongs to the client.
    pub issuer_domain_names: Vec<String>,
}

impl ChallengeObject {
    /// Decode the draft-02 fields without imposing them on other offered challenges.
    ///
    /// # Errors
    /// Rejects missing or incorrectly typed issuerDomainNames.
    pub fn dns_persist_parameters(&self) -> Result<DnsPersistParameters, serde_json::Error> {
        serde_json::from_value(serde_json::Value::Object(
            self.parameters.clone().into_iter().collect(),
        ))
    }
}
