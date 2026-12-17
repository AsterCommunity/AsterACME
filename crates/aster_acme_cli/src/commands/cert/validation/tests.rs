//! CLI policy does not become protocol logic; persisted definitions are authoritative.
use crate::commands::cert::validation::provider::provider_configuration;
use crate::commands::cert::validation::*;
use aster_acme::{challenge::ChallengeMaterial, solver::ExecutionContext};
use clap::Parser;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub(super) fn execution() -> ExecutionContext {
    ExecutionContext {
        cancellation: CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(2)),
    }
}
pub(in crate::commands::cert) const THUMBPRINT: &str =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
pub(in crate::commands::cert) const HTTP_TOKEN: &str = "abcdefghijklmnopqrstuvwxyz012345";

/// HTTP-01 material derived exactly as issuance derives it.
pub(in crate::commands::cert) fn http01(host: &str, token: &str) -> ChallengeMaterial {
    ChallengeMaterial::Http01(
        aster_acme::challenge::http01::Http01Response::derive(
            &aster_acme::identifier::Identifier::new(host).unwrap(),
            &aster_acme::challenge::ChallengeToken::new(token).unwrap(),
            THUMBPRINT,
        )
        .unwrap(),
    )
}

/// Test-only reading of a solver's ready outcome.
pub(in crate::commands::cert) trait ReadyOutcomeExt {
    fn is_ready(&self) -> bool;
}

impl ReadyOutcomeExt for aster_acme::solver::ReadyOutcome {
    fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }
}

pub(super) fn progress() -> Arc<Progress> {
    Arc::new(Progress::new(crate::common::session::OutputSession::new(
        true,
    )))
}

#[tokio::test]
async fn manual_http_scripts_first_expose_material_then_confirm_without_dns_bypass() {
    let requirements = [http01("example.com", HTTP_TOKEN)];
    for yes in [false, true] {
        let manual = manual::Manual {
            reusable: Vec::new(),
            prompt: std::sync::Mutex::new(None),
            method: ChallengeKind::Http01,
            saved: false,
            interactive: false,
            yes,
            progress: progress(),
        };
        assert!(
            !manual
                .ready(&publications(&requirements), &execution())
                .await
                .unwrap()
                .outcome
                .is_ready()
        );
    }
    let manual = manual::Manual {
        reusable: Vec::new(),
        prompt: std::sync::Mutex::new(None),
        method: ChallengeKind::Http01,
        saved: true,
        interactive: false,
        yes: true,
        progress: progress(),
    };
    assert!(
        manual
            .ready(&publications(&requirements), &execution())
            .await
            .unwrap()
            .outcome
            .is_ready()
    );
    let cancelled = execution();
    cancelled.cancellation.cancel();
    assert!(
        manual
            .ready(&publications(&requirements), &cancelled)
            .await
            .is_err()
    );
}

#[test]
fn webroot_arguments_are_scoped_and_resume_cannot_override_saved_configuration() {
    use crate::app::Args;
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "-d",
            "example.com",
            "-c",
            "webroot",
            "-w",
            "/srv/www"
        ])
        .is_ok()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "-d",
            "example.com",
            "-c",
            "webroot"
        ])
        .is_ok()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "-d",
            "example.com",
            "-c",
            "webroot",
            "--webroot",
            "/srv/www"
        ])
        .is_ok()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "-d",
            "example.com",
            "-c",
            "manual_http"
        ])
        .is_ok()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "--resume",
            "web",
            "--webroot",
            "/srv/www"
        ])
        .is_err()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "cert",
            "renew",
            "web",
            "--webroot",
            "/srv/www"
        ])
        .is_err()
    );
    assert!(
        configuration(
            ValidationMethod::ManualDns,
            Some(std::path::Path::new("/tmp")),
            None
        )
        .is_err()
    );
    let temp = tempfile::tempdir().unwrap();
    let value = configuration(ValidationMethod::Webroot, Some(temp.path()), None).unwrap();
    let config: WebrootConfig = serde_json::from_value(value).unwrap();
    assert_eq!(config.root, temp.path().canonicalize().unwrap());
}

#[tokio::test]
async fn webroot_honors_cancellation_and_keeps_material_when_cleanup_cannot_finish() {
    let temp = tempfile::tempdir().unwrap();
    let handler = webroot::Webroot {
        workers: crate::commands::cert::validation::webroot::workers::Workers::default(),
        root: temp.path().into(),
        operation: "a".repeat(43),
        progress: progress(),
    };
    let requirements = [http01("example.com", HTTP_TOKEN)];
    assert!(
        handler
            .ready(&publications(&requirements), &execution())
            .await
            .unwrap()
            .outcome
            .is_ready()
    );
    let cancelled = execution();
    cancelled.cancellation.cancel();
    assert!(
        handler
            .cleanup(&publications(&requirements), &cancelled)
            .await
            .is_err()
    );
    assert!(
        temp.path()
            .join(requirements_path(&requirements[0]))
            .is_file()
    );
    assert!(
        handler
            .cleanup(&publications(&requirements), &execution())
            .await
            .unwrap()
            .failure
            .is_none()
    );
}
fn requirements_path(requirement: &ChallengeMaterial) -> String {
    let ChallengeMaterial::Http01(response) = requirement else {
        panic!("expected HTTP");
    };
    response.path().trim_start_matches('/').to_owned()
}

#[test]
fn execution_limit_precedence_is_cli_then_config_then_builtin() {
    fn args(extra: &[&str]) -> crate::commands::cert::args::RunArgs {
        let mut command_line = vec!["aster-acme", "cert", "issue", "--resume", "web"];
        command_line.extend_from_slice(extra);
        let crate::app::Command::Cert {
            command: crate::commands::cert::args::CertCommand::Issue(args),
        } = crate::app::Args::parse_from(command_line).command
        else {
            panic!("expected issue");
        };
        args.run
    }
    fn limits(
        run: &crate::commands::cert::args::RunArgs,
        config: &crate::config::Config,
    ) -> (u64, u32, u64) {
        let limits = config.limits(&run.input().limits);
        (
            limits.operation_timeout.as_secs(),
            limits.max_polls,
            limits.poll_interval.as_secs(),
        )
    }
    let defaults = crate::config::Config::default();
    assert_eq!(limits(&args(&[]), &defaults), (600, 30, 5));
    let config = crate::config::Config {
        operation_timeout: Some(120),
        max_polls: Some(12),
        ..defaults
    };
    assert_eq!(limits(&args(&[]), &config), (120, 12, 5));
    assert_eq!(
        limits(&args(&["--operation-timeout", "90"]), &config),
        (90, 12, 5)
    );
    assert_eq!(limits(&args(&["--max-polls", "10"]), &config), (120, 10, 5));
    assert_eq!(
        limits(
            &args(&["--operation-timeout", "90", "--max-polls", "10"]),
            &config
        ),
        (90, 10, 5)
    );
    for flag in ["--timeout", "--wait-timeout"] {
        assert!(
            crate::app::Args::try_parse_from([
                "aster-acme",
                "cert",
                "issue",
                "--resume",
                "web",
                flag,
                "30"
            ])
            .is_err()
        );
    }
}

#[test]
fn poll_interval_cli_overrides_config_and_does_not_leak_into_read_only_commands() {
    fn run(extra: &[&str]) -> crate::commands::cert::args::RunArgs {
        let mut command_line = vec!["aster-acme", "cert", "issue", "--resume", "web"];
        command_line.extend_from_slice(extra);
        let crate::app::Command::Cert {
            command: crate::commands::cert::args::CertCommand::Issue(options),
        } = crate::app::Args::parse_from(command_line).command
        else {
            panic!("expected issue");
        };
        options.run
    }
    fn limits(
        run: &crate::commands::cert::args::RunArgs,
        config: &crate::config::Config,
    ) -> (u64, u32, u64) {
        let limits = config.limits(&run.input().limits);
        (
            limits.operation_timeout.as_secs(),
            limits.max_polls,
            limits.poll_interval.as_secs(),
        )
    }
    let config = crate::config::Config {
        poll_interval: Some(8),
        ..crate::config::Config::default()
    };
    assert_eq!(limits(&run(&[]), &crate::config::Config::default()).2, 5);
    assert_eq!(limits(&run(&[]), &config).2, 8);
    assert_eq!(limits(&run(&["--poll-interval", "12"]), &config).2, 12);
    for value in ["0", "301", "-1", "slow"] {
        assert!(
            crate::app::Args::try_parse_from([
                "aster-acme",
                "cert",
                "renew",
                "web",
                "--poll-interval",
                value
            ])
            .is_err()
        );
    }
    assert!(
        crate::app::Args::try_parse_from([
            "aster-acme",
            "cert",
            "renew",
            "--all",
            "--poll-interval",
            "5"
        ])
        .is_ok()
    );
    for command in ["show", "list", "remove", "revoke"] {
        assert!(
            crate::app::Args::try_parse_from([
                "aster-acme",
                "cert",
                command,
                "--poll-interval",
                "5"
            ])
            .is_err()
        );
    }
}

mod flow;

#[test]
fn standalone_configuration_defaults_persist_and_reject_irrelevant_flags() {
    let value = configuration(ValidationMethod::Standalone, None, None).unwrap();
    let saved: StandaloneConfig = serde_json::from_value(value).unwrap();
    assert_eq!(saved.listen_address.to_string(), "0.0.0.0:80");
    for address in ["127.0.0.1:8080", "[::]:80"] {
        let value = configuration(
            ValidationMethod::Standalone,
            None,
            Some(address.parse().unwrap()),
        )
        .unwrap();
        assert_eq!(
            serde_json::from_value::<StandaloneConfig>(value)
                .unwrap()
                .listen_address
                .to_string(),
            address
        );
    }
    assert!(
        configuration(
            ValidationMethod::Standalone,
            None,
            Some("127.0.0.1:0".parse().unwrap())
        )
        .is_err()
    );
    assert!(
        configuration(
            ValidationMethod::Standalone,
            Some(std::path::Path::new("/tmp")),
            None
        )
        .is_err()
    );
    for method in [
        ValidationMethod::ManualDns,
        ValidationMethod::DnsPersist,
        ValidationMethod::ManualHttp,
        ValidationMethod::Webroot,
    ] {
        assert!(configuration(method, None, Some("127.0.0.1:8080".parse().unwrap())).is_err());
    }
}

#[test]
fn standalone_arguments_expose_only_new_issuance_and_preserve_saved_settings() {
    for address in ["127.0.0.1:8080", "[::]:80"] {
        assert!(
            crate::app::Args::try_parse_from([
                "aster-acme",
                "cert",
                "issue",
                "-c",
                "standalone",
                "-d",
                "example.com",
                "--listen-address",
                address
            ])
            .is_ok()
        );
    }
    for address in ["localhost:80", "0.0.0.0", "127.0.0.1:65536"] {
        assert!(
            crate::app::Args::try_parse_from([
                "aster-acme",
                "cert",
                "issue",
                "-c",
                "standalone",
                "-d",
                "example.com",
                "--listen-address",
                address
            ])
            .is_err()
        );
    }
    for args in [
        vec![
            "aster-acme",
            "cert",
            "issue",
            "--resume",
            "web",
            "--listen-address",
            "127.0.0.1:8080",
        ],
        vec![
            "aster-acme",
            "cert",
            "renew",
            "web",
            "--listen-address",
            "127.0.0.1:8080",
        ],
    ] {
        assert!(crate::app::Args::try_parse_from(args).is_err());
    }
}

#[test]
fn tls_alpn_configuration_defaults_to_public_port_443_and_is_immutable_on_resume() {
    let value = configuration(ValidationMethod::TlsAlpn, None, None).unwrap();
    let saved: StandaloneConfig = serde_json::from_value(value).unwrap();
    assert_eq!(saved.listen_address.to_string(), "0.0.0.0:443");
    assert!(
        configuration(
            ValidationMethod::TlsAlpn,
            None,
            Some("127.0.0.1:0".parse().unwrap())
        )
        .is_err()
    );
    let value = configuration(
        ValidationMethod::TlsAlpn,
        None,
        Some("127.0.0.1:8443".parse().unwrap()),
    )
    .unwrap();
    assert_eq!(
        serde_json::from_value::<StandaloneConfig>(value)
            .unwrap()
            .listen_address
            .to_string(),
        "127.0.0.1:8443"
    );
    assert!(
        crate::app::Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "-d",
            "example.com",
            "-c",
            "tls_alpn"
        ])
        .is_ok()
    );
    assert!(
        crate::app::Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "-d",
            "example.com",
            "-c",
            "tls_alpn",
            "--listen-address",
            "127.0.0.1:8443"
        ])
        .is_ok()
    );
    assert!(
        crate::app::Args::try_parse_from([
            "aster-acme",
            "cert",
            "issue",
            "--resume",
            "example.com",
            "--listen-address",
            "127.0.0.1:8443"
        ])
        .is_err()
    );
}

#[test]
fn old_dns_bypass_flags_are_not_retained_as_compatibility_aliases() {
    for flag in ["--skip-dns-check", "--skip-local-dns", "--force", "-f"] {
        assert!(
            crate::app::Args::try_parse_from([
                "aster-acme",
                "cert",
                "issue",
                "--resume",
                "web",
                flag
            ])
            .is_err()
        );
    }
}

#[test]
fn poll_budget_defaults_and_cli_bounds_apply_to_both_issue_and_renew() {
    for command in ["issue", "renew"] {
        for value in ["0", "1001", "-1", "many"] {
            let mut args = vec!["aster-acme", "cert", command, "--max-polls", value];
            if command == "issue" {
                args.extend(["--resume", "web"]);
            }
            assert!(crate::app::Args::try_parse_from(args).is_err());
        }
        let mut args = vec!["aster-acme", "cert", command, "--max-polls", "10"];
        if command == "issue" {
            args.extend(["--resume", "web"]);
        }
        let crate::app::Command::Cert { command } = crate::app::Args::parse_from(args).command
        else {
            panic!("expected cert");
        };
        match command {
            crate::commands::cert::args::CertCommand::Issue(args) => {
                assert_eq!(args.run.max_polls, Some(10));
            }
            crate::commands::cert::args::CertCommand::Renew(args) => {
                assert_eq!(args.run.max_polls, Some(10));
            }
            _ => panic!("wrong command"),
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn webroot_rejects_replaced_directory_components_and_removes_only_inside_pinned_root() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let handler = webroot::Webroot {
        workers: crate::commands::cert::validation::webroot::workers::Workers::default(),
        root: temp.path().into(),
        operation: "b".repeat(43),
        progress: progress(),
    };
    let requirement = [http01("example.com", HTTP_TOKEN)];
    handler
        .ready(&publications(&requirement), &execution())
        .await
        .unwrap();
    let pinned = temp.path().join(".well-known");
    let moved = temp.path().join("moved");
    std::fs::rename(&pinned, &moved).unwrap();
    std::os::unix::fs::symlink(outside.path(), &pinned).unwrap();
    assert!(
        handler
            .cleanup(&publications(&requirement), &execution())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    assert!(
        moved
            .join(
                requirements_path(&requirement[0])
                    .strip_prefix(".well-known/")
                    .unwrap()
            )
            .is_file()
    );
}

#[test]
fn only_saved_noninteractive_validation_methods_are_eligible_for_automatic_renewal() {
    for (method, eligible) in [
        (ValidationMethod::Webroot, true),
        (ValidationMethod::Standalone, true),
        (ValidationMethod::TlsAlpn, true),
        (ValidationMethod::DnsPersist, true),
        (ValidationMethod::DnsProvider, true),
        (ValidationMethod::ManualDns, false),
        (ValidationMethod::ManualHttp, false),
    ] {
        assert_eq!(method.automatic(), eligible, "{}", method.as_str());
    }
    let mut record: aster_acme::issuance::IssueRecord = serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"example.com",
        "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
        "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],"phase":"completed","new_order_intent_saved":true,"authorizations":[],"finalize_submitted":"submitted"
    })).unwrap();
    for method in [
        ValidationMethod::Webroot,
        ValidationMethod::Standalone,
        ValidationMethod::TlsAlpn,
        ValidationMethod::ManualDns,
        ValidationMethod::DnsPersist,
        ValidationMethod::ManualHttp,
    ] {
        record.solver_id = method.as_str().into();
        record.challenge = method.kind();
        assert_eq!(
            ValidationMethod::from_record(&record).unwrap().automatic(),
            method.automatic()
        );
    }
    record.solver_id = "future-dns-provider".into();
    assert!(ValidationMethod::from_record(&record).is_err());
}

#[tokio::test]
async fn retained_material_can_only_skip_confirmation_for_unchanged_persistent_publication() {
    let temporary = http01("example.com", HTTP_TOKEN);
    let persistent = ChallengeMaterial::DnsPersist01(aster_acme::challenge::dns_persist::DnsPersistRecord {
        name:aster_acme::identifier::DnsName::new("_validation-persist.example.com").unwrap(),
        value:"ca.example; accounturi=https://ca.example/hash/sha-256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
    });
    for (requirement, expected) in [(temporary, false), (persistent.clone(), true)] {
        let solver = manual::Manual {
            reusable: vec![requirement.clone()],
            method: requirement.kind(),
            saved: false,
            interactive: false,
            yes: false,
            progress: progress(),
            prompt: std::sync::Mutex::new(None),
        };
        assert_eq!(
            solver
                .ready(
                    &publications(std::slice::from_ref(&requirement)),
                    &execution()
                )
                .await
                .unwrap()
                .outcome
                .is_ready(),
            expected
        );
        let cancelled = execution();
        cancelled.cancellation.cancel();
        assert!(matches!(
            solver
                .ready(&publications(&[requirement]), &cancelled)
                .await,
            Err(IssueError::Cancelled)
        ));
        assert!(
            !solver
                .ready(&publications(&[]), &execution())
                .await
                .unwrap()
                .outcome
                .is_ready()
        );
    }
    let mut changed = persistent.clone();
    if let ChallengeMaterial::DnsPersist01(record) = &mut changed {
        record.value.push_str("; policy=wildcard");
    }
    let solver = manual::Manual {
        reusable: vec![persistent],
        method: ChallengeKind::DnsPersist01,
        saved: true,
        interactive: false,
        yes: false,
        progress: progress(),
        prompt: std::sync::Mutex::new(None),
    };
    assert!(
        !solver
            .ready(&publications(&[changed]), &execution())
            .await
            .unwrap()
            .outcome
            .is_ready()
    );
}

/// Build receipt-free publication fixtures while keeping each test's material explicit.
pub(crate) fn publications(
    requirements: &[ChallengeMaterial],
) -> Vec<aster_acme::solver::ChallengePublication> {
    requirements
        .iter()
        .enumerate()
        .map(
            |(index, requirement)| aster_acme::solver::ChallengePublication {
                identifier: aster_acme::identifier::Identifier::Dns(
                    aster_acme::identifier::DnsIdentifier::new("example.com").unwrap(),
                ),
                publication_id: format!("test-publication-{index}").parse().unwrap(),
                requirement: requirement.clone(),
                receipt: None,
                plan: None,
            },
        )
        .collect()
}
mod method_golden;

#[test]
fn an_unknown_saved_implementation_is_an_unusable_validation_configuration() {
    use aster_acme::issuance::{IssueError, PublicationError};
    assert!(matches!(
        ValidationMethod::from_saved("retired_solver"),
        Err(IssueError::Publication(PublicationError::Configuration {
            field: "solver_id",
            ..
        }))
    ));
}

#[tokio::test]
async fn an_unknown_provider_for_a_new_request_names_the_profile_and_keeps_the_cause() {
    use aster_acme::issuance::{IssueError, PublicationError};
    let temp = tempfile::tempdir().unwrap();
    let error = crate::commands::cert::validation::provider::bound_provider_configuration(
        Some("missing"),
        temp.path(),
    )
    .await
    .unwrap_err();
    match error.downcast_ref::<IssueError>() {
        Some(IssueError::Publication(PublicationError::Provider { profile, detail })) => {
            assert_eq!(profile, "missing");
            assert_ne!(detail, "");
        }
        other => panic!("expected a provider profile failure, got {other:?}"),
    }
}

/// Saved settings are read again on every resume and renewal; a damaged one
/// names the setting to repair.
#[test]
fn unusable_saved_validation_settings_name_the_setting() {
    use aster_acme::issuance::PublicationError;
    let zero_port = serde_json::json!({"listen_address": "127.0.0.1:0"});
    let unknown = serde_json::json!({"unknown": true});
    for (solver, challenge, config, setting) in [
        ("webroot", "dns-01", serde_json::json!({}), "solver_id"),
        ("standalone", "http-01", unknown.clone(), "solver_config"),
        (
            "standalone",
            "http-01",
            zero_port.clone(),
            "solver_config.listen_address",
        ),
        ("tls_alpn", "tls-alpn-01", unknown.clone(), "solver_config"),
        (
            "tls_alpn",
            "tls-alpn-01",
            zero_port,
            "solver_config.listen_address",
        ),
        ("manual_dns", "dns-01", unknown.clone(), "solver_config"),
        ("webroot", "http-01", unknown, "solver_config"),
        (
            "webroot",
            "http-01",
            serde_json::json!({"root": "relative/www"}),
            "solver_config.root",
        ),
    ] {
        let record: IssueRecord = serde_json::from_value(serde_json::json!({
            "key_algorithm":"ecdsa-p256","challenge":challenge,"solver_config":config,"solver_id":solver,"operation_id":"a".repeat(43),"name":"example.com",
            "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
            "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],"phase":"creating_order","new_order_intent_saved":false,"authorizations":[],"finalize_submitted":"not_submitted"
        })).unwrap();
        let error = adapter(&record, false, false, progress()).err();
        assert!(
            matches!(
                &error,
                Some(IssueError::Publication(PublicationError::Configuration { field, .. }))
                    if *field == setting
            ),
            "{solver} {config}: {error:?}"
        );
    }
}
