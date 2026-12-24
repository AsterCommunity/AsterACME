//! Real TLS handshakes and [RFC 8737](https://datatracker.ietf.org/doc/html/rfc8737) challenge certificate checks.
use crate::commands::cert::validation::tests::publications;
use crate::commands::cert::validation::tests::{execution, progress};
use crate::commands::cert::validation::tls_alpn::*;
use std::time::{Duration, Instant};

#[tokio::test]
async fn generates_one_critical_challenge_certificate_per_identifier() {
    let requirements = vec![ChallengeMaterial::TlsAlpn01(
        aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("Example.COM").unwrap(),
            authorization_digest: [7; 32],
        },
    )];
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let desired = validated_requirements(&requirements).unwrap();
    let map = desired
        .iter()
        .map(|(name, (digest, identifier))| {
            (
                name.clone(),
                certificate(identifier, digest, &provider).unwrap(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(map.len(), 1);
    let key = map.get("example.com").unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(key.cert[0].as_ref()).unwrap();
    assert!(cert.verify_signature(None).is_ok());
    assert!(cert.subject().iter_attributes().next().is_none());
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names.len(), 1);
    let extension = cert
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        .unwrap();
    assert!(extension.critical);
    assert_eq!(extension.value, [&[0x04, 0x20][..], &[7; 32][..]].concat());
}

#[tokio::test]
async fn rejects_mixed_methods_duplicates_and_wildcards() {
    let mut duplicate = vec![
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("example.com").unwrap(),
            authorization_digest: [1; 32],
        }),
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("example.com").unwrap(),
            authorization_digest: [2; 32],
        }),
    ];
    assert!(matches!(
        validated_requirements(&duplicate),
        Err(aster_acme::issuance::IssueError::Publication(
            aster_acme::issuance::PublicationError::Material { .. }
        ))
    ));
    duplicate.push(crate::commands::cert::validation::tests::http01(
        "example.com",
        crate::commands::cert::validation::tests::HTTP_TOKEN,
    ));
    assert!(matches!(
        validated_requirements(&duplicate),
        Err(aster_acme::issuance::IssueError::Publication(
            aster_acme::issuance::PublicationError::Material { .. }
        ))
    ));
    assert!(matches!(
        validated_requirements(&[ChallengeMaterial::TlsAlpn01(
            aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
                identifier: aster_acme::identifier::Identifier::new("*.example.com").unwrap(),
                authorization_digest: [1; 32],
            }
        )]),
        Err(aster_acme::issuance::IssueError::Publication(
            aster_acme::issuance::PublicationError::Material { target, .. }
        )) if target == "*.example.com"
    ));
    let solver = TlsAlpn::new(([127, 0, 0, 1], 0).into(), progress());
    assert!(
        solver
            .ready(&publications(&[]), &execution())
            .await
            .is_err()
    );
}

#[test]
fn resolver_incrementally_adds_material_and_rejects_digest_replacement() {
    let resolver = SniResolver::default();
    let first =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("one.example").unwrap(),
            authorization_digest: [1; 32],
        });
    let second =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("two.example").unwrap(),
            authorization_digest: [2; 32],
        });
    resolver.publish(std::slice::from_ref(&first)).unwrap();
    let original = resolver
        .certificates
        .read()
        .unwrap()
        .get("one.example")
        .unwrap()
        .certificate
        .clone();
    resolver.publish(&[first.clone(), second]).unwrap();
    let entries = resolver.certificates.read().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(Arc::ptr_eq(
        &original,
        &entries.get("one.example").unwrap().certificate
    ));
    drop(entries);
    let changed =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("one.example").unwrap(),
            authorization_digest: [9; 32],
        });
    assert!(resolver.publish(&[first, changed]).is_err());
    let entries = resolver.certificates.read().unwrap();
    assert_eq!(entries.get("one.example").unwrap().digest, [1; 32]);
    assert_eq!(entries.get("two.example").unwrap().digest, [2; 32]);
    assert!(resolver.publish(&[]).is_err());
    let too_many = (0..101)
        .map(|index| {
            ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
                identifier: aster_acme::identifier::Identifier::new(&format!("{index}.example"))
                    .unwrap(),
                authorization_digest: [u8::try_from(index).unwrap(); 32],
            })
        })
        .collect::<Vec<_>>();
    assert!(resolver.publish(&too_many).is_err());
}

#[tokio::test]
async fn occupied_socket_cancelled_or_expired_runs_leave_no_listener_or_challenge_material() {
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = occupied.local_addr().unwrap();
    let requirement =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("example.com").unwrap(),
            authorization_digest: [3; 32],
        });
    let solver = TlsAlpn::new(address, progress());
    assert!(matches!(
        solver
            .ready(
                &publications(std::slice::from_ref(&requirement)),
                &execution()
            )
            .await,
        Err(IssueError::Publication(
            aster_acme::issuance::PublicationError::Listener {
                kind: aster_acme::issuance::ListenerKind::TlsAlpn,
                failure: aster_acme::issuance::ListenerFailure::Bind { .. },
                ..
            }
        ))
    ));
    assert!(solver.listener.lock().await.is_none());
    assert!(solver.resolver.certificates.read().unwrap().is_empty());
    solver.shutdown().await;
    assert!(tokio::net::TcpStream::connect(address).await.is_ok());
    drop(occupied);
    let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
    drop(rebound);

    let cancelled = execution();
    cancelled.cancellation.cancel();
    let solver = TlsAlpn::new(([127, 0, 0, 1], 0).into(), progress());
    assert!(matches!(
        solver
            .ready(
                &publications(std::slice::from_ref(&requirement)),
                &cancelled
            )
            .await,
        Err(IssueError::Cancelled)
    ));
    assert!(solver.listener.lock().await.is_none());
    assert!(solver.resolver.certificates.read().unwrap().is_empty());
    let expired = ExecutionContext {
        deadline: aster_acme::solver::Deadline::At(
            Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
        ),
        ..execution()
    };
    assert!(matches!(
        solver
            .restore(&publications(&[requirement]), &expired)
            .await,
        Err(IssueError::TimedOut)
    ));
    assert!(solver.listener.lock().await.is_none());
    assert!(solver.resolver.certificates.read().unwrap().is_empty());
    solver.shutdown().await;
}

#[tokio::test]
async fn cancelling_an_active_tls_handshake_closes_listener_and_idle_connection() {
    let requirement =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("example.com").unwrap(),
            authorization_digest: [5; 32],
        });
    let cancellation = tokio_util::sync::CancellationToken::new();
    let execution = ExecutionContext {
        cancellation: cancellation.clone(),
        deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(30)),
    };
    let solver = TlsAlpn::new(([127, 0, 0, 1], 0).into(), progress());
    solver
        .ready(
            &publications(std::slice::from_ref(&requirement)),
            &execution,
        )
        .await
        .unwrap();
    let address = solver.listener.lock().await.as_ref().unwrap().addresses[0];
    let mut idle = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::task::yield_now().await;
    cancellation.cancel();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if solver.listener.lock().await.as_ref().unwrap().is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    solver.shutdown().await;
    let rebound = tokio::net::TcpListener::bind(address).await.unwrap();
    drop(rebound);
    let mut bytes = [0; 1];
    let read = tokio::time::timeout(
        Duration::from_secs(1),
        tokio::io::AsyncReadExt::read(&mut idle, &mut bytes),
    )
    .await
    .unwrap();
    assert!(match read {
        Ok(count) => count == 0,
        Err(_) => true,
    });
}

#[tokio::test]
async fn ip_identifiers_route_by_reverse_arpa_sni_and_serve_ipaddress_sans() {
    let requirements = vec![
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("192.0.2.1").unwrap(),
            authorization_digest: [4; 32],
        }),
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("2001:db8::1").unwrap(),
            authorization_digest: [6; 32],
        }),
    ];
    let solver = TlsAlpn::new(([127, 0, 0, 1], 0).into(), progress());
    solver
        .ready(&publications(&requirements), &execution())
        .await
        .unwrap();
    let address = solver.listener.lock().await.as_ref().unwrap().addresses[0];

    // RFC 8738 section 6 SNI forms route to certificates with one iPAddress SAN.
    assert_valid_ip_tls_alpn_certificate(address, "192.0.2.1", [4; 32]).await;
    assert_valid_ip_tls_alpn_certificate(address, "2001:db8::1", [6; 32]).await;

    // The textual address is never a routing key: RFC 6066 forbids IP
    // literals in SNI, so only the reverse name selects the certificate.
    assert_tls_client_rejected(address, "192.0.2.1", Some(ALPN)).await;
    assert_tls_client_rejected(address, "2001:db8::1", Some(ALPN)).await;

    // A digest change on a routed IP entry keeps the active challenge stable
    // and fails the publication exactly like DNS entries.
    let changed =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("192.0.2.1").unwrap(),
            authorization_digest: [7; 32],
        });
    assert!(
        solver
            .ready(&publications(std::slice::from_ref(&changed)), &execution())
            .await
            .is_err()
    );
    assert_valid_ip_tls_alpn_certificate(address, "192.0.2.1", [4; 32]).await;

    solver.shutdown().await;
    assert!(tokio::net::TcpListener::bind(address).await.is_ok());

    // Restart rebuilds IP challenge certificates from the same saved digests.
    let resumed = TlsAlpn::new(address, progress());
    resumed
        .restore(&publications(&requirements), &execution())
        .await
        .unwrap();
    assert_valid_ip_tls_alpn_certificate(address, "2001:db8::1", [6; 32]).await;
    resumed
        .cleanup(&publications(&requirements), &execution())
        .await
        .unwrap();
    assert!(tokio::net::TcpListener::bind(address).await.is_ok());
}

/// Decode an [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) iPAddress SAN into a typed address for comparisons.
fn ip_from_san(bytes: &[u8]) -> Option<std::net::IpAddr> {
    match bytes {
        [a, b, c, d] => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            *a, *b, *c, *d,
        ))),
        octets if octets.len() == 16 => {
            let mut segments = [0u16; 8];
            for (index, [high, low]) in octets.as_chunks::<2>().0.iter().enumerate() {
                segments[index] = u16::from_be_bytes([*high, *low]);
            }
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                segments[4],
                segments[5],
                segments[6],
                segments[7],
            )))
        }
        _ => None,
    }
}

async fn assert_valid_ip_tls_alpn_certificate(
    address: SocketAddr,
    ip_value: &str,
    digest: [u8; 32],
) {
    let sni = aster_acme::identifier::IpIdentifier::new(ip_value)
        .unwrap()
        .reverse_name();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream = tls_connect(address, &sni, client_config(Some(ALPN), seen.clone()))
        .await
        .unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(ALPN));
    drop(stream);
    let der = seen.lock().unwrap().last().unwrap().clone();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(cert.verify_signature(None).is_ok());
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names.len(), 1);
    let expected: std::net::IpAddr = ip_value.parse().unwrap();
    assert!(san
        .value
        .general_names
        .iter()
        .any(|name| matches!(name, x509_parser::extensions::GeneralName::IPAddress(bytes) if ip_from_san(bytes) == Some(expected))));
    let extension = cert
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        .unwrap();
    assert!(extension.critical);
    assert_eq!(extension.value, [&[0x04, 0x20][..], &digest[..]].concat());
}

#[tokio::test]
async fn tls_handshake_requires_matching_sni_and_acme_alpn_and_serves_per_domain_certificates() {
    let requirements = vec![
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("first.example").unwrap(),
            authorization_digest: [1; 32],
        }),
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("second.example").unwrap(),
            authorization_digest: [2; 32],
        }),
    ];
    let solver = TlsAlpn::new(([127, 0, 0, 1], 0).into(), progress());
    solver
        .ready(&publications(&requirements), &execution())
        .await
        .unwrap();
    let address = solver.listener.lock().await.as_ref().unwrap().addresses[0];

    for (domain, digest) in [("first.example", [1; 32]), ("second.example", [2; 32])] {
        assert_valid_tls_alpn_certificate(address, domain, digest).await;
    }

    let first = requirements[0].clone();
    let third =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("third.example").unwrap(),
            authorization_digest: [3; 32],
        });
    solver
        .ready(&publications(&[first.clone(), third.clone()]), &execution())
        .await
        .unwrap();
    assert_valid_tls_alpn_certificate(address, "third.example", [3; 32]).await;
    let changed =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("first.example").unwrap(),
            authorization_digest: [8; 32],
        });
    assert!(
        solver
            .ready(&publications(&[changed]), &execution())
            .await
            .is_err()
    );
    assert_valid_tls_alpn_certificate(address, "first.example", [1; 32]).await;

    assert_tls_client_rejected(address, "first.example", Some(b"http/1.1")).await;
    assert_tls_client_rejected(address, "unrequested.example", Some(ALPN)).await;
    assert_tls_client_rejected(address, "first.example", None).await;

    solver.shutdown().await;
    assert!(tokio::net::TcpListener::bind(address).await.is_ok());

    // A restarted invocation rebuilds ephemeral certificates from the same
    // persisted digest and binds the same saved socket without another CA ack.
    let resumed = TlsAlpn::new(address, progress());
    resumed
        .restore(&publications(&requirements), &execution())
        .await
        .unwrap();
    assert_valid_tls_alpn_certificate(address, "first.example", [1; 32]).await;
    resumed
        .cleanup(&publications(&requirements), &execution())
        .await
        .unwrap();
    assert!(tokio::net::TcpListener::bind(address).await.is_ok());
}

async fn assert_valid_tls_alpn_certificate(address: SocketAddr, domain: &str, digest: [u8; 32]) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream = tls_connect(address, domain, client_config(Some(ALPN), seen.clone()))
        .await
        .unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(ALPN));
    drop(stream);
    let der = seen.lock().unwrap().last().unwrap().clone();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(cert.verify_signature(None).is_ok());
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names.len(), 1);
    assert!(san.value.general_names.iter().any(|name| matches!(name, x509_parser::extensions::GeneralName::DNSName(value) if *value == domain)));
    let extension = cert
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        .unwrap();
    assert!(extension.critical);
    assert_eq!(extension.value, [&[0x04, 0x20][..], &digest[..]].concat());
}

async fn assert_tls_client_rejected(address: SocketAddr, domain: &str, alpn: Option<&[u8]>) {
    let config = client_config(alpn, Arc::new(std::sync::Mutex::new(Vec::new())));
    assert!(tls_connect(address, domain, config).await.is_err());
}

async fn tls_connect(
    address: SocketAddr,
    domain: &str,
    config: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, std::io::Error> {
    let stream = tokio::net::TcpStream::connect(address).await?;
    let name = rustls::pki_types::ServerName::try_from(domain.to_owned())
        .map_err(std::io::Error::other)?;
    tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(std::io::Error::other)
}

/// Loopback CA helper for [RFC 8738](https://datatracker.ietf.org/doc/html/rfc8738) scenarios: connect with the reverse-name
/// SNI the RFC mandates and require exactly one iPAddress SAN.
pub(crate) async fn verify_ip_challenge_certificate(
    address: SocketAddr,
    ip_value: &str,
    digest: [u8; 32],
) -> Result<(), String> {
    let ip =
        aster_acme::identifier::IpIdentifier::new(ip_value).map_err(|error| error.to_string())?;
    let expected = ip.address();
    let sni = ip.reverse_name();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream = tls_connect(address, &sni, client_config(Some(ALPN), seen.clone()))
        .await
        .map_err(|error| error.to_string())?;
    if stream.get_ref().1.alpn_protocol() != Some(ALPN) {
        return Err("TLS listener selected the wrong ALPN".into());
    }
    drop(stream);
    let certificates = seen
        .lock()
        .map_err(|_| "captured certificate lock poisoned")?;
    let (_, cert) = x509_parser::parse_x509_certificate(
        certificates.last().ok_or("TLS peer sent no certificate")?,
    )
    .map_err(|error| error.to_string())?;
    cert.verify_signature(None)
        .map_err(|error| error.to_string())?;
    let names = cert
        .subject_alternative_name()
        .map_err(|error| error.to_string())?
        .ok_or("missing SAN")?;
    if names.value.general_names.len() != 1
        || !names.value.general_names.iter().any(|name| {
            matches!(
                name,
                x509_parser::extensions::GeneralName::IPAddress(bytes)
                    if ip_from_san(bytes) == Some(expected)
            )
        })
    {
        return Err("challenge certificate SAN does not match the IP identifier".into());
    }
    let extension = cert
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        .ok_or("missing acmeIdentifier")?;
    if !extension.critical || extension.value != [&[0x04, 0x20][..], &digest[..]].concat() {
        return Err("acmeIdentifier criticality or digest does not match".into());
    }
    Ok(())
}

pub(crate) async fn verify_challenge_certificate(
    address: SocketAddr,
    domain: &str,
    digest: [u8; 32],
) -> Result<(), String> {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream = tls_connect(address, domain, client_config(Some(ALPN), seen.clone()))
        .await
        .map_err(|error| error.to_string())?;
    if stream.get_ref().1.alpn_protocol() != Some(ALPN) {
        return Err("TLS listener selected the wrong ALPN".into());
    }
    drop(stream);
    let certificates = seen
        .lock()
        .map_err(|_| "captured certificate lock poisoned")?;
    let (_, cert) = x509_parser::parse_x509_certificate(
        certificates.last().ok_or("TLS peer sent no certificate")?,
    )
    .map_err(|error| error.to_string())?;
    cert.verify_signature(None)
        .map_err(|error| error.to_string())?;
    let names = cert
        .subject_alternative_name()
        .map_err(|error| error.to_string())?
        .ok_or("missing SAN")?;
    if names.value.general_names.len() != 1 || !names.value.general_names.iter().any(|name| matches!(name, x509_parser::extensions::GeneralName::DNSName(value) if *value == domain)) {
        return Err("challenge certificate SAN does not match SNI".into());
    }
    let extension = cert
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        .ok_or("missing acmeIdentifier")?;
    if !extension.critical || extension.value != [&[0x04, 0x20][..], &digest[..]].concat() {
        return Err("acmeIdentifier criticality or digest does not match".into());
    }
    Ok(())
}

fn client_config(
    alpn: Option<&[u8]>,
    seen: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(ChallengeVerifier {
        provider: provider.clone(),
        seen,
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    if let Some(alpn) = alpn {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    Arc::new(config)
}

#[derive(Debug)]
struct ChallengeVerifier {
    provider: Arc<CryptoProvider>,
    seen: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl rustls::client::danger::ServerCertVerifier for ChallengeVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.seen
            .lock()
            .map_err(|_| rustls::Error::General("test certificate capture lock poisoned".into()))?
            .push(cert.as_ref().to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // This test verifier intentionally bypasses PKIX parsing because the
        // RFC-mandated unknown critical extension is rejected by generic PKIX.
        // Tests independently inspect the exact self-signed challenge cert.
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn listener_stopped_while_challenges_are_outstanding_reports_its_own_failure() {
    let requirement = |digest| {
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("example.com").unwrap(),
            authorization_digest: [digest; 32],
        })
    };
    let solver = TlsAlpn::new(([127, 0, 0, 1], 0).into(), progress());
    let first = execution();
    solver
        .ready(&publications(&[requirement(1)]), &first)
        .await
        .unwrap();
    // Ending the first invocation's context stops the listener task it started.
    first.cancellation.cancel();
    while !solver.listener.lock().await.as_ref().unwrap().is_finished() {
        tokio::task::yield_now().await;
    }
    let error = solver
        .ready(&publications(&[requirement(1)]), &execution())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        IssueError::Publication(aster_acme::issuance::PublicationError::Listener {
            kind: aster_acme::issuance::ListenerKind::TlsAlpn,
            failure: aster_acme::issuance::ListenerFailure::Stopped,
            ..
        })
    ));
    solver.shutdown().await;
}

#[test]
fn poisoned_challenge_table_still_publishes_and_clears_consistently() {
    let resolver = Arc::new(SniResolver::default());
    let first =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("example.com").unwrap(),
            authorization_digest: [1; 32],
        });
    resolver.publish(std::slice::from_ref(&first)).unwrap();
    // A writer that panics while holding the lock poisons it; the table itself
    // keeps the last completed write.
    let poisoner = resolver.clone();
    assert!(
        std::thread::spawn(move || {
            let _entries = poisoner.certificates.write().unwrap();
            panic!("injected panic while holding the challenge table");
        })
        .join()
        .is_err()
    );
    assert!(resolver.certificates.is_poisoned());
    let second =
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new("other.example").unwrap(),
            authorization_digest: [2; 32],
        });
    resolver.publish(&[first, second]).unwrap();
    let names = resolver
        .certificates
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(names, ["example.com", "other.example"]);
    // Whatever happens inside one publish, the table holds all of its new
    // entries or none of them.
    let batch = ["a.example", "b.example", "c.example"].map(|identifier| {
        ChallengeMaterial::TlsAlpn01(aster_acme::challenge::tls_alpn01::TlsAlpn01Response {
            identifier: aster_acme::identifier::Identifier::new(identifier).unwrap(),
            authorization_digest: [3; 32],
        })
    });
    let attempt =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| resolver.publish(&batch)));
    let names = resolver
        .certificates
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .len();
    assert!(
        names == 2 || names == 5,
        "a publish left a partial challenge table with {names} entries"
    );
    assert!(matches!(attempt, Ok(Ok(()))));
    resolver.clear();
    assert!(
        resolver
            .certificates
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
}
