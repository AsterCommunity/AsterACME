//! Pebble container harness: TLS material, container lifecycle and readiness.

use std::{net::Ipv4Addr, time::Duration};

use aster_acme::transport::{HttpPool, TransportOptions};
use aster_acme_protocol::url::AcmeUrl;
use aster_forge_test::wait::wait_until;
use testcontainers::{
    GenericImage, ImageExt,
    core::{ContainerAsync, IntoContainerPort, Mount},
    runners::AsyncRunner,
};

/// The DNS identifier Pebble issues for in every scenario.
pub const SCENARIO_DOMAIN: &str = "e2e.pebble.test";
/// Pebble rejects **every** POST when `PEBBLE_WFE_NONCEREJECT=100`; there is
/// no "reject once" mode, so the rejection scenarios assert deterministic,
/// bounded failure rather than eventual success.
pub const NONCE_REJECT_PERCENT: (&str, &str) = ("PEBBLE_WFE_NONCEREJECT", "100");

/// One running Pebble instance with an already-injected transport.
pub struct Pebble {
    /// Keeps the container alive; removal happens when this handle drops.
    _container: ContainerAsync<GenericImage>,
    _certs_dir: tempfile::TempDir,
    /// Pool trusting the container's TLS certificate.
    pub pool: HttpPool,
    pub transport: TransportOptions,
    pub directory: AcmeUrl,
}

/// Starts a Pebble container with `extra_envs` and waits until its directory
/// answers over real TLS through the testing trust root.
///
/// # Errors
/// Returns a human-readable skip/failure reason when Docker is unavailable or
/// the container does not become ready.
pub async fn start(extra_envs: &[(&str, &str)]) -> Result<Pebble, String> {
    if !docker_installed() {
        return Err("Docker is not available; Pebble end-to-end tests are skipped".to_owned());
    }
    let (ca_pem, certs_dir) = generate_tls_material().map_err(|error| error.clone())?;
    // Deterministic success paths: Pebble rejects a random 5% of nonces by
    // default, which would only ever exercise the retry loop implicitly.
    let mut request = GenericImage::new("ghcr.io/letsencrypt/pebble", "latest")
        .with_exposed_port(IntoContainerPort::tcp(14000))
        .with_env_var("PEBBLE_VA_ALWAYS_VALID", "1")
        .with_env_var("PEBBLE_WFE_NONCEREJECT", "0");
    for &(name, value) in extra_envs {
        request = request.with_env_var(name, value);
    }
    let container = request
        .with_mount(Mount::bind_mount(
            certs_dir.path().display().to_string(),
            "/test/certs/localhost",
        ))
        .start()
        .await
        .map_err(|error| format!("failed to start Pebble container: {error}"))?;
    let port = container
        .get_host_port_ipv4(IntoContainerPort::tcp(14000))
        .await
        .map_err(|error| format!("failed to read Pebble port mapping: {error}"))?;
    let directory = AcmeUrl::new(format!("https://localhost:{port}/dir").as_str())
        .map_err(|error| format!("Pebble directory URL is invalid: {error}"))?;
    let root = reqwest::Certificate::from_pem(&ca_pem)
        .map_err(|error| format!("generated TLS root is not parseable: {error}"))?;
    let pool = HttpPool::testing_with_trusted_certificates([root]);
    let transport = TransportOptions::default();
    let ready = wait_until(Duration::from_secs(60), Duration::from_millis(200), || {
        let pool = pool.clone();
        let directory = directory.clone();
        let transport = transport.clone();
        async move { pool.discover(directory, transport).await.is_ok() }
    })
    .await;
    if !ready {
        return Err("Pebble directory did not become ready within 60 seconds".to_owned());
    }
    Ok(Pebble {
        _container: container,
        _certs_dir: certs_dir,
        pool,
        transport,
        directory,
    })
}

/// Starts Pebble or reports why the scenario cannot run, so environments
/// without Docker skip instead of failing.
pub async fn start_or_skip(extra_envs: &[(&str, &str)]) -> Option<Pebble> {
    let in_ci = std::env::var_os("CI").is_some_and(|value| value == "true");
    match start(extra_envs).await {
        Ok(pebble) => Some(pebble),
        Err(reason) if in_ci => {
            panic!("Pebble scenario cannot run in CI (skips hide regressions): {reason}")
        }
        Err(reason) => {
            eprintln!("skipping Pebble scenario: {reason}");
            None
        }
    }
}

/// True when the Docker CLI is installed. A present CLI with a broken daemon
/// or context is a real failure, not a skip: only a missing installation
/// (nothing to test with) and a missing default socket are environmental.
fn docker_installed() -> bool {
    match std::process::Command::new("docker")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => panic!("docker CLI probe failed unexpectedly: {error}"),
    }
}

/// Generates the Pebble TLS certificate pair and its CA in a temporary
/// directory matching the image's `/test/certs/localhost` layout. Returns the
/// CA PEM so the transport can trust exactly this root.
fn generate_tls_material() -> Result<(Vec<u8>, tempfile::TempDir), String> {
    let ca_key = rcgen::KeyPair::generate().map_err(|error| format!("CA key: {error}"))?;
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|error| format!("CA params: {error}"))?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "AsterACME Pebble e2e TLS root");
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|error| format!("CA certificate: {error}"))?;

    let server_key = rcgen::KeyPair::generate().map_err(|error| format!("server key: {error}"))?;
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .map_err(|error| format!("server params: {error}"))?;
    server_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "AsterACME Pebble e2e TLS server");
    server_params.subject_alt_names = vec![
        rcgen::SanType::DnsName(
            "localhost"
                .try_into()
                .map_err(|error| format!("SAN: {error}"))?,
        ),
        rcgen::SanType::IpAddress(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ];
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let server_cert = server_params
        .signed_by(&server_key, &issuer)
        .map_err(|error| format!("server certificate: {error}"))?;

    let certs_dir = tempfile::tempdir().map_err(|error| format!("temp dir: {error}"))?;
    std::fs::write(certs_dir.path().join("cert.pem"), server_cert.pem())
        .map_err(|error| format!("write cert.pem: {error}"))?;
    std::fs::write(certs_dir.path().join("key.pem"), server_key.serialize_pem())
        .map_err(|error| format!("write key.pem: {error}"))?;
    Ok((ca_cert.pem().into_bytes(), certs_dir))
}
