//! TLS-ALPN-01 responder for [RFC 8737](https://datatracker.ietf.org/doc/html/rfc8737) and [RFC 8738](https://datatracker.ietf.org/doc/html/rfc8738).
//!
//! The responder creates short-lived, self-signed challenge certificates with
//! one SAN (dNSName, or iPAddress for [RFC 8738](https://datatracker.ietf.org/doc/html/rfc8738) IP identifiers) and the critical
//! `id-pe-acmeIdentifier` extension. It selects a certificate only when SNI and
//! `acme-tls/1` are both present; IP identifiers are keyed by their
//! IN-ADDR.ARPA/IP6.ARPA reverse name, the SNI form [RFC 8738 §6](https://datatracker.ietf.org/doc/html/rfc8738#section-6) mandates.
use crate::commands::cert::validation::{
    Arc, ChallengeKind, ChallengeSolver, IssueError, Progress, listener::Listener,
};
use crate::common::output::MessageKind;
use aster_acme::{
    challenge::ChallengeMaterial,
    issuance::{ListenerFailure, ListenerKind, PublicationError},
    solver::{
        ChallengePublication, CleanupOutcome, ExecutionContext, PublicationReport, ReadyOutcome,
    },
};
use async_trait::async_trait;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, crypto::CryptoProvider, sign::CertifiedKey};
use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    sync::{PoisonError, RwLock},
};
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

const ALPN: &[u8] = b"acme-tls/1";

pub(super) struct TlsAlpn {
    address: SocketAddr,
    progress: Arc<Progress>,
    listener: Mutex<Option<Listener>>,
    resolver: Arc<SniResolver>,
}

impl TlsAlpn {
    pub(super) fn new(address: SocketAddr, progress: Arc<Progress>) -> Self {
        Self {
            address,
            progress,
            listener: Mutex::new(None),
            resolver: Arc::new(SniResolver::default()),
        }
    }

    async fn publish(
        &self,
        requirements: &[ChallengeMaterial],
        execution: &ExecutionContext,
    ) -> Result<(), IssueError> {
        execution.check().map_err(IssueError::from)?;
        let mut listener = self.listener.lock().await;
        self.resolver.publish(requirements)?;
        if let Err(error) = execution.check() {
            self.resolver.clear();
            return Err(error.into());
        }
        if let Some(active) = listener.as_ref() {
            if active.is_finished() {
                return Err(PublicationError::Listener {
                    kind: ListenerKind::TlsAlpn,
                    address: self.address,
                    failure: ListenerFailure::Stopped,
                }
                .into());
            }
            return Ok(());
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| {
                IssueError::from(PublicationError::Runtime {
                    target: self.address.to_string(),
                    detail: "cannot configure TLS protocol versions",
                })
            })?
            .with_no_client_auth()
            .with_cert_resolver(self.resolver.clone());
        config.alpn_protocols = vec![ALPN.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let active = Listener::bind(
            ListenerKind::TlsAlpn,
            self.address,
            execution,
            move |stream| {
                let acceptor = acceptor.clone();
                async move {
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        // RFC 8737 carries no application data after the handshake.
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
                    }
                }
            },
        )
        .await;
        let active = match active {
            Ok(active) => active,
            Err(error) => {
                // A failed bind must not leave temporary private challenge keys resident.
                self.resolver.clear();
                return Err(error);
            }
        };
        self.progress.output.progress(
            MessageKind::Info,
            &format!(
                "TLS-ALPN-01 listener started at {}; public port 443 must reach these sockets",
                active.address_display()
            ),
        );
        tracing::debug!(listen_address = %active.address_display(), "Forward public TLS port 443 with original SNI to this listener; only acme-tls/1 is accepted");
        *listener = Some(active);
        Ok(())
    }
}

#[async_trait]
impl ChallengeSolver for TlsAlpn {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::TlsAlpn01
    }
    async fn ready(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        let requirements = publications
            .iter()
            .map(|publication| publication.requirement.clone())
            .collect::<Vec<_>>();
        self.publish(&requirements, execution).await?;
        Ok(PublicationReport::new(ReadyOutcome::Ready))
    }
    async fn restore(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<PublicationReport<Result<(), IssueError>>, IssueError> {
        let requirements = publications
            .iter()
            .map(|publication| publication.requirement.clone())
            .collect::<Vec<_>>();
        self.publish(&requirements, execution).await?;
        Ok(PublicationReport::new(Ok(())))
    }
    async fn cleanup(
        &self,
        publications: &[ChallengePublication],
        _: &ExecutionContext,
    ) -> Result<CleanupOutcome, IssueError> {
        self.shutdown().await;
        Ok(CleanupOutcome {
            completed: publications
                .iter()
                .map(|publication| publication.publication_id.clone())
                .collect(),
            failure: None,
            retry_at: None,
        })
    }
    async fn shutdown(&self) {
        let listener = self.listener.lock().await.take();
        if let Some(listener) = listener {
            let addresses = listener.address_display();
            listener.shutdown().await;
            self.progress.output.progress(
                MessageKind::Info,
                &format!("TLS-ALPN-01 listener stopped at {addresses}"),
            );
        }
        self.resolver.clear();
    }
}

struct Entry {
    digest: [u8; 32],
    certificate: Arc<CertifiedKey>,
}

#[derive(Default)]
struct SniResolver {
    /// Every write is one step over fully built values (`extend` of prepared
    /// entries, or `clear`), so a writer that panics leaves either the old or
    /// the new table, never half of a change. A poisoned lock therefore holds a
    /// consistent table, and every access recovers it with `into_inner`.
    certificates: RwLock<BTreeMap<String, Entry>>,
}

impl fmt::Debug for SniResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SniResolver")
            .finish_non_exhaustive()
    }
}

impl SniResolver {
    /// Validate and construct every new entry before changing the active table.
    /// Repeated publication keeps keys stable; conflicting digests never replace
    /// an active challenge and new SANs become visible to later handshakes.
    fn publish(&self, requirements: &[ChallengeMaterial]) -> Result<(), IssueError> {
        let desired = validated_requirements(requirements)?;
        let mut entries = self
            .certificates
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let mut additions = BTreeMap::new();
        for (sni, (digest, identifier)) in desired {
            if let Some(entry) = entries.get(&sni) {
                if entry.digest != digest {
                    return Err(IssueError::from(PublicationError::Material {
                        target: identifier.value(),
                        detail: "TLS-ALPN challenge digest changed",
                    }));
                }
            } else {
                additions.insert(
                    sni.clone(),
                    Entry {
                        digest,
                        certificate: certificate(&identifier, &digest, &provider)?,
                    },
                );
            }
        }
        if entries.len() + additions.len() > 100 {
            return Err(IssueError::from(PublicationError::Material {
                target: additions.keys().next().cloned().unwrap_or_default(),
                detail: "too many TLS-ALPN identifiers",
            }));
        }
        entries.extend(additions);
        Ok(())
    }

    fn clear(&self) {
        self.certificates
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

impl rustls::server::ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let has_alpn = hello
            .alpn()
            .is_some_and(|protocols| protocols.into_iter().any(|protocol| protocol == ALPN));
        if !has_alpn {
            return None;
        }
        let name = hello
            .server_name()?
            .trim_end_matches('.')
            .to_ascii_lowercase();
        self.certificates
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&name)
            .map(|entry| entry.certificate.clone())
    }
}

fn validated_requirements(
    requirements: &[ChallengeMaterial],
) -> Result<BTreeMap<String, ([u8; 32], aster_acme::identifier::Identifier)>, IssueError> {
    if requirements.is_empty() {
        return Err(IssueError::SolverContract(
            "TLS-ALPN received no challenge material",
        ));
    }
    if let Some(excess) = requirements.get(100) {
        return Err(IssueError::from(PublicationError::Material {
            target: excess.target(),
            detail: "TLS-ALPN publishes at most 100 identifiers at once",
        }));
    }
    let mut result = BTreeMap::new();
    for requirement in requirements {
        let ChallengeMaterial::TlsAlpn01(response) = requirement else {
            return Err(IssueError::from(PublicationError::Material {
                target: requirement.target(),
                detail: "TLS-ALPN received another validation method",
            }));
        };
        let (identifier, digest) = (response.identifier.clone(), &response.authorization_digest);
        let value = identifier.value();
        if identifier.is_wildcard() {
            return Err(IssueError::from(PublicationError::Material {
                target: value,
                detail: "TLS-ALPN does not support wildcard identifiers",
            }));
        }
        // RFC 8738 section 6: IP identifiers are keyed by their reverse name,
        // the only SNI form RFC 6066 allows a CA to send for an address.
        let sni = match &identifier {
            aster_acme::identifier::Identifier::Dns(dns) => dns.value(),
            aster_acme::identifier::Identifier::Ip(ip) => ip.reverse_name(),
        };
        if result.insert(sni, (*digest, identifier)).is_some() {
            return Err(IssueError::from(PublicationError::Material {
                target: value,
                detail: "duplicate TLS-ALPN identifier",
            }));
        }
    }
    Ok(result)
}

fn certificate(
    identifier: &aster_acme::identifier::Identifier,
    digest: &[u8; 32],
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, IssueError> {
    let mut params = CertificateParams::new(Vec::new()).map_err(|_| {
        IssueError::from(PublicationError::Material {
            target: identifier.value(),
            detail: "invalid TLS-ALPN identifier",
        })
    })?;
    params.subject_alt_names = vec![match identifier {
        aster_acme::identifier::Identifier::Dns(dns) => {
            let name = dns.value().as_str().try_into().map_err(|_: rcgen::Error| {
                IssueError::from(PublicationError::Material {
                    target: identifier.value(),
                    detail: "invalid TLS-ALPN DNS identifier",
                })
            })?;
            SanType::DnsName(name)
        }
        aster_acme::identifier::Identifier::Ip(ip) => SanType::IpAddress(ip.address()),
    }];
    params.distinguished_name = DistinguishedName::new();
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(7);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(digest));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| {
        IssueError::from(PublicationError::Runtime {
            target: identifier.value(),
            detail: "TLS-ALPN key generation failed",
        })
    })?;
    let certificate = params.self_signed(&key).map_err(|_| {
        IssueError::from(PublicationError::Runtime {
            target: identifier.value(),
            detail: "TLS-ALPN certificate generation failed",
        })
    })?;
    let private_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))
        .map_err(|_| {
            IssueError::from(PublicationError::Runtime {
                target: identifier.value(),
                detail: "TLS-ALPN private key generation failed",
            })
        })?;
    // CertifiedKey::from_der uses generic PKIX parsing, which rejects the
    // required critical ACME extension. The cert was self-signed by this exact
    // generated key, so package its public DER and signer directly.
    let certified = CertifiedKey::new(
        vec![CertificateDer::from(certificate.der().to_vec())],
        private_key,
    );
    Ok(Arc::new(certified))
}

impl fmt::Debug for TlsAlpn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsAlpn")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests;
