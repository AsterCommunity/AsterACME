//! Pebble container harness: TLS material, configuration, container lifecycle and readiness.

use std::{net::Ipv4Addr, time::Duration};

use aster_acme::{
    crypto::{JwsSigner, jwk::Jwk},
    transport::{HttpPool, TransportOptions},
};
use aster_acme_protocol::{
    jws::FlattenedJws, problem::Problem, problem::ProblemKind, url::AcmeUrl,
};
use aster_forge_test::wait::wait_until;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use testcontainers::{
    GenericImage, ImageExt,
    core::{ContainerAsync, IntoContainerPort, Mount},
    runners::AsyncRunner,
};

/// The DNS identifier Pebble issues for in every scenario.
pub const SCENARIO_DOMAIN: &str = "e2e.pebble.test";
/// Hostname mapped to the Docker host gateway for real HTTP-01 validation scenarios.
pub const CHALLENGE_HOST: &str = "challenge-host.pebble.test";
/// Pebble rejects **every** POST when `PEBBLE_WFE_NONCEREJECT=100`; there is
/// no "reject once" mode, so the rejection scenarios assert deterministic,
/// bounded failure rather than eventual success.
pub const NONCE_REJECT_PERCENT: (&str, &str) = ("PEBBLE_WFE_NONCEREJECT", "100");

/// External Account Binding credentials written into Pebble's configuration.
#[derive(Debug, Clone)]
pub struct EabConfig {
    /// Key identifier Pebble accepts in the EAB `kid` header.
    pub kid: String,
    /// Base64url HS256 key Pebble stores for that identifier.
    pub encoded_key: String,
}

/// Custom Pebble server configuration mounted as `/test/config/pebble-config.json`.
#[derive(Debug, Clone)]
pub struct Config {
    /// Seconds advertised on order polling and finalize responses.
    pub retry_after_order: u64,
    /// Seconds advertised on pending authorization responses.
    pub retry_after_authz: u64,
    /// When set, every new account must present EAB credentials for this key.
    pub eab: Option<EabConfig>,
    /// Inside-container HTTP port Pebble's VA connects to for HTTP-01.
    pub http_port: u16,
    /// Whether Pebble's VA shortcuts validation to valid.
    pub va_always_valid: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            retry_after_order: 5,
            retry_after_authz: 3,
            eab: None,
            http_port: 5002,
            va_always_valid: true,
        }
    }
}

/// Identity member in a raw JWS protected header.
pub enum RawIdentity<'a> {
    /// Authenticate as an existing account URL.
    Kid(&'a AcmeUrl),
    /// Authenticate with an embedded public key.
    Jwk(&'a Jwk),
}

/// Minimal raw HTTP response used for CA-side negative paths.
pub struct RawResponse {
    /// HTTP status code.
    pub status: u16,
    /// Complete response body.
    pub body: Vec<u8>,
}

impl RawResponse {
    /// Parse the response body as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("raw ACME response is JSON")
    }

    /// Parse an ACME problem document from the response body.
    pub fn problem_kind(&self) -> ProblemKind {
        serde_json::from_slice::<Problem>(&self.body)
            .expect("raw ACME error is a problem document")
            .kind
    }
}

/// One running Pebble instance with an already-injected transport.
pub struct Pebble {
    /// Keeps the container alive; removal happens when this handle drops.
    _container: ContainerAsync<GenericImage>,
    _certs_dir: tempfile::TempDir,
    _config_dir: tempfile::TempDir,
    /// Pool trusting the container's TLS certificate.
    pub pool: HttpPool,
    pub transport: TransportOptions,
    pub directory: AcmeUrl,
    /// Active server configuration used for this instance.
    pub config: Config,
    /// Base URL of Pebble's HTTPS management interface.
    pub management_url: String,
    raw: reqwest::Client,
}

impl Pebble {
    /// Fetch one JSON document from the management interface.
    pub async fn management_json(&self, path: &str) -> serde_json::Value {
        let url = format!("{}{path}", self.management_url);
        let response = self.raw.get(&url).send().await.expect("management request");
        assert!(
            response.status().is_success(),
            "management endpoint {path} returned {}",
            response.status()
        );
        response.json().await.expect("management JSON response")
    }

    /// Fetch the management status JSON for one certificate serial in hex.
    pub async fn certificate_status(&self, serial_hex: &str) -> serde_json::Value {
        self.management_json(&format!("/cert-status-by-serial/{serial_hex}"))
            .await
    }

    /// Fetch a fresh replay nonce from the advertised endpoint.
    pub async fn nonce(&self, new_nonce: &AcmeUrl) -> String {
        let response = self
            .raw
            .get(new_nonce.as_str())
            .send()
            .await
            .expect("nonce request");
        let status = response.status();
        let nonce = response
            .headers()
            .get("Replay-Nonce")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if !status.is_success() {
            let body = response.bytes().await.expect("nonce error body");
            panic!(
                "nonce endpoint {} returned {status}: {}",
                new_nonce.as_str(),
                String::from_utf8_lossy(&body)
            );
        }
        nonce.expect("Replay-Nonce header")
    }

    /// Send a raw ACME JWS POST. `identity` populates the protected header,
    /// while `signer` produces the signature; passing a different signer
    /// exercises the CA's signature verification failure.
    pub async fn raw_post(
        &self,
        url: &AcmeUrl,
        identity: RawIdentity<'_>,
        signer: &dyn JwsSigner,
        nonce: &str,
        payload: &[u8],
    ) -> RawResponse {
        let protected = match identity {
            RawIdentity::Kid(kid) => serde_json::json!({
                "alg": signer.algorithm().jws_algorithm(),
                "kid": kid.as_str(),
                "nonce": nonce,
                "url": url.as_str(),
            }),
            RawIdentity::Jwk(jwk) => serde_json::json!({
                "alg": signer.algorithm().jws_algorithm(),
                "jwk": jwk,
                "nonce": nonce,
                "url": url.as_str(),
            }),
        };
        let protected =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).expect("header JSON"));
        let payload = URL_SAFE_NO_PAD.encode(payload);
        let signature = signer
            .sign(format!("{protected}.{payload}").as_bytes())
            .expect("raw JWS signature");
        let body = serde_json::to_vec(&FlattenedJws {
            protected,
            payload,
            signature: URL_SAFE_NO_PAD.encode(signature),
        })
        .expect("JWS JSON");
        let response = self
            .raw
            .post(url.as_str())
            .header("Content-Type", "application/jose+json")
            .body(body)
            .send()
            .await
            .expect("raw ACME POST");
        let status = response.status().as_u16();
        let body = response.bytes().await.expect("raw ACME body").to_vec();
        RawResponse { status, body }
    }
}

/// Starts a Pebble container with `extra_envs` and a generated configuration
/// mounted at `/test/config/pebble-config.json`.
///
/// # Errors
/// Returns a human-readable skip/failure reason when Docker is unavailable or
/// the container does not become ready.
pub async fn start_with(extra_envs: &[(&str, &str)], config: Config) -> Result<Pebble, String> {
    if !docker_installed() {
        return Err("Docker is not available; Pebble end-to-end tests are skipped".to_owned());
    }
    let (ca_pem, certs_dir) = generate_tls_material().map_err(|error| error.clone())?;
    let config_dir = write_config(&config)?;
    // Deterministic success paths: Pebble rejects a random 5% of nonces by
    // default, which would only ever exercise the retry loop implicitly.
    let mut request = GenericImage::new("ghcr.io/letsencrypt/pebble", "latest")
        .with_exposed_port(IntoContainerPort::tcp(14000))
        .with_exposed_port(IntoContainerPort::tcp(15000))
        .with_cmd(["-config", "/test/config/pebble-config.json"])
        .with_host(CHALLENGE_HOST, testcontainers::core::Host::HostGateway)
        .with_env_var("PEBBLE_WFE_NONCEREJECT", "0");
    if config.va_always_valid {
        request = request.with_env_var("PEBBLE_VA_ALWAYS_VALID", "1");
    }
    for &(name, value) in extra_envs {
        request = request.with_env_var(name, value);
    }
    let container = request
        .with_mount(Mount::bind_mount(
            certs_dir.path().display().to_string(),
            "/test/certs/localhost",
        ))
        .with_mount(Mount::bind_mount(
            config_dir.path().display().to_string(),
            "/test/config",
        ))
        .start()
        .await
        .map_err(|error| format!("failed to start Pebble container: {error}"))?;
    let port = container
        .get_host_port_ipv4(IntoContainerPort::tcp(14000))
        .await
        .map_err(|error| format!("failed to read Pebble port mapping: {error}"))?;
    let management_port = container
        .get_host_port_ipv4(IntoContainerPort::tcp(15000))
        .await
        .map_err(|error| format!("failed to read Pebble management port mapping: {error}"))?;
    let directory = AcmeUrl::new(format!("https://localhost:{port}/dir").as_str())
        .map_err(|error| format!("Pebble directory URL is invalid: {error}"))?;
    let root = reqwest::Certificate::from_pem(&ca_pem)
        .map_err(|error| format!("generated TLS root is not parseable: {error}"))?;
    let raw = reqwest::Client::builder()
        .user_agent("AsterACME-Pebble-e2e")
        .timeout(Duration::from_secs(15))
        .https_only(true)
        .add_root_certificate(root.clone())
        .build()
        .map_err(|error| format!("raw test HTTP client failed: {error}"))?;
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
        _config_dir: config_dir,
        pool,
        transport,
        directory,
        config,
        management_url: format!("https://localhost:{management_port}"),
        raw,
    })
}

/// Starts Pebble or reports why the scenario cannot run, so environments
/// without Docker skip instead of failing.
pub async fn start_or_skip(extra_envs: &[(&str, &str)]) -> Option<Pebble> {
    start_or_skip_with(extra_envs, Config::default()).await
}

/// Starts a configured Pebble or reports why the scenario cannot run.
pub async fn start_or_skip_with(extra_envs: &[(&str, &str)], config: Config) -> Option<Pebble> {
    let in_ci = std::env::var_os("CI").is_some_and(|value| value == "true");
    match start_with(extra_envs, config).await {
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

fn write_config(config: &Config) -> Result<tempfile::TempDir, String> {
    let config_dir = tempfile::tempdir().map_err(|error| format!("config temp dir: {error}"))?;
    let mut document = serde_json::json!({
        "pebble": {
            "listenAddress": "0.0.0.0:14000",
            "managementListenAddress": "0.0.0.0:15000",
            "certificate": "test/certs/localhost/cert.pem",
            "privateKey": "test/certs/localhost/key.pem",
            "httpPort": config.http_port,
            "tlsPort": 5001,
            "ocspResponderURL": "",
            "externalAccountBindingRequired": config.eab.is_some(),
            "domainBlocklist": ["blocked-domain.example"],
            "retryAfter": {
                "authz": config.retry_after_authz,
                "order": config.retry_after_order,
            },
            "keyAlgorithm": "ecdsa",
            "profiles": {
                "default": {
                    "description": "The profile you know and love",
                    "validityPeriod": 7_776_000,
                },
                "shortlived": {
                    "description": "A short-lived cert profile, without actual enforcement",
                    "validityPeriod": 518_400,
                },
            },
        },
    });
    if let Some(eab) = &config.eab {
        document["pebble"]["externalAccountMACKeys"] =
            serde_json::json!({ eab.kid.as_str(): eab.encoded_key.as_str() });
    }
    let encoded = serde_json::to_vec_pretty(&document)
        .map_err(|error| format!("serialize Pebble config: {error}"))?;
    std::fs::write(config_dir.path().join("pebble-config.json"), encoded)
        .map_err(|error| format!("write Pebble config: {error}"))?;
    Ok(config_dir)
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
