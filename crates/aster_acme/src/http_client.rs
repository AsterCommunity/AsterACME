//! Centralized Forge HTTP client policy for ACME traffic.

use std::time::Duration;

use aster_forge_http::HttpClient;

use crate::transport::TransportError;

/// Construct the reusable ACME HTTP connection pool with its security policy.
///
/// Redirects are disabled because ACME JWS binds an exact URL. TLS validation uses
/// reqwest's rustls platform roots; the rustls/AWS-LC backend is selected at compile
/// time by the workspace `aster_forge_http` features. Forge owns redirect/retry/pool construction;
/// ACME applies User-Agent and total deadlines per request; connecting is also bounded
/// by the shorter of that deadline and the pool's ten-second connect limit.
/// System proxy policy is retained.
///
/// `roots` adds server trust anchors without weakening certificate or hostname
/// verification. It is supplied only by the `integration-testing` pool constructor
/// for local ACME servers such as Pebble and stays empty on every production path.
///
/// # Errors
/// Reports reqwest client configuration failures. Request-specific agents are validated separately.
pub(crate) fn build(roots: &[reqwest::Certificate]) -> Result<HttpClient, TransportError> {
    let mut builder = HttpClient::builder()
        .without_read_timeout()
        .without_total_timeout()
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("AsterACME/", env!("CARGO_PKG_VERSION")));
    for certificate in roots {
        builder = builder.add_root_certificate(certificate.clone());
    }
    builder
        .build()
        .map_err(|_| TransportError::ClientConfiguration)
}

/// Shared validation for an explicit command User-Agent override.
///
/// # Errors
/// Rejects empty, oversized, non-ASCII, or control-character-containing header values.
pub(crate) fn validate_user_agent(user_agent: &str) -> Result<(), TransportError> {
    if user_agent.is_empty()
        || user_agent.len() > 512
        || !user_agent.bytes().all(|byte| (0x20..0x7f).contains(&byte))
    {
        Err(TransportError::InvalidUserAgent)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::http_client::*;
    use crate::transport::TransportOptions;

    #[test]
    fn user_agent_boundaries_are_checked_in_one_place() {
        for value in [
            String::new(),
            "bad\nagent".into(),
            "Aster客户端/1.0".into(),
            "bad\tagent".into(),
            "bad\u{7f}".into(),
            "x".repeat(513),
        ] {
            let options = TransportOptions {
                user_agent: Some(value),
                ..TransportOptions::default()
            };
            assert!(matches!(
                options.validate(),
                Err(TransportError::InvalidUserAgent)
            ));
        }
        let options = TransportOptions {
            user_agent: Some("Aster ACME integration/1.2".into()),
            ..TransportOptions::default()
        };
        assert!(options.validate().is_ok());
        assert!(build(&[]).is_ok());
    }

    #[cfg(feature = "integration-testing")]
    #[test]
    fn testing_roots_are_accepted_without_weakening_configuration() {
        // A self-signed throwaway certificate; only its parse/acceptance matters here.
        let key = rcgen::KeyPair::generate().expect("test key generation");
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("empty SAN list is valid");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let certificate = params
            .self_signed(&key)
            .expect("self-signed test certificate");
        let root = reqwest::Certificate::from_pem(certificate.pem().as_bytes())
            .expect("PEM root certificate");
        assert!(build(&[root]).is_ok());
        // The production shape stays a distinct call: no roots, platform validation.
        assert!(build(&[]).is_ok());
    }
}
