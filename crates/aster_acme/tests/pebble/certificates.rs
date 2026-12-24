//! Certificate facts read from issued Pebble chains for scenario assertions.

use std::fmt::Write as _;

use aster_acme::crypto::jwk::Jwk;
use x509_parser::{pem::parse_x509_pem, prelude::FromDer as _};

/// Leaf certificate DER bytes from a PEM certificate chain.
pub fn leaf_der(chain: &[u8]) -> Vec<u8> {
    let (_, pem) = parse_x509_pem(chain).expect("leaf PEM block");
    pem.contents
}

/// Pebble management serial hex (lowercase, no leading zero bytes).
pub fn leaf_serial_hex(chain: &[u8]) -> String {
    let der = leaf_der(chain);
    let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(&der).expect("leaf DER");
    let bytes = leaf.raw_serial();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    bytes[first..].iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
        hex
    })
}

/// Leaf public key as a public JWK.
pub fn leaf_public_jwk(chain: &[u8]) -> Jwk {
    let der = leaf_der(chain);
    let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(&der).expect("leaf DER");
    Jwk::from_spki(leaf.public_key().raw).expect("leaf public key JWK")
}

/// Curve name of the leaf public key (`P-256`, `P-384`, `P-521`, `Ed25519`, or `RSA`).
pub fn leaf_key_curve(chain: &[u8]) -> String {
    let jwk = serde_json::to_value(leaf_public_jwk(chain)).expect("JWK JSON");
    jwk.get("crv")
        .and_then(|value| value.as_str())
        .map_or_else(|| "RSA".to_owned(), str::to_owned)
}

/// Sorted DNS names in the leaf SAN extension.
pub fn leaf_dns_names(chain: &[u8]) -> Vec<String> {
    let der = leaf_der(chain);
    let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(&der).expect("leaf DER");
    let names = leaf
        .subject_alternative_name()
        .expect("leaf SAN parseable")
        .expect("leaf carries SAN");
    let mut dns = names
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            x509_parser::extensions::GeneralName::DNSName(value) => Some((*value).to_owned()),
            _ => None,
        })
        .collect::<Vec<_>>();
    dns.sort();
    dns
}

/// True when the leaf validity interval contains `now`.
pub fn leaf_currently_valid(chain: &[u8]) -> bool {
    let der = leaf_der(chain);
    let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(&der).expect("leaf DER");
    let now = x509_parser::time::ASN1Time::now();
    leaf.validity().not_before <= now && now <= leaf.validity().not_after
}
