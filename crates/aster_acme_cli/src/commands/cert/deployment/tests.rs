//! Deployment regression and resource lifecycle tests.
use crate::commands::cert::deployment::automatic::{after_issuance, retry_due};
use crate::commands::cert::deployment::command::execute;
use crate::commands::cert::deployment::configuration::{
    canonical_file_path, parse_command, select_targets,
};
use crate::commands::cert::deployment::*;
use crate::commands::cert::progress::Progress;
use crate::commands::cert::test_support::RenewNow as _;
use crate::common::error::CliResult;
use aster_acme::storage::issuance::IssueStore as _;
use aster_acme::storage::query::{IssueQuery, IssueView};
use aster_acme::{
    deployment::{DeploymentIntent, DeploymentPhase},
    issuance::CertificateName,
};
use aster_acme_cli_storage::issuance::{
    CliIssueStore, DeploymentBinding, DeploymentDefinition, DeploymentTarget,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

mod backoff;
mod binding;
mod hardening;
mod lifecycle;
mod pkcs12;
mod reliability;
mod retry;
mod run;

struct Fixture {
    temp: tempfile::TempDir,
    store: CliIssueStore,
    account: aster_acme::account::AccountRecord,
    name: CertificateName,
    progress: Progress,
}

async fn managed_candidates(store: &CliIssueStore) -> Vec<aster_acme::issuance::Generation> {
    store
        .query(IssueQuery {
            view: IssueView::Managed,
            in_use: Some(true),
            ..IssueQuery::default()
        })
        .await
        .unwrap()
}

impl Fixture {
    async fn generation(&self) -> String {
        self.store
            .query(IssueQuery {
                name: Some(self.name.clone()),
                in_use: Some(true),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .remove(0)
            .record
            .generation_name()
    }
    async fn new() -> Self {
        use aster_acme::storage::account::{AccountKeyStore, AccountStore, KeyAccess};

        let temp = tempfile::tempdir().unwrap();
        let directory =
            aster_acme_protocol::url::AcmeUrl::new("https://ca.example/directory").unwrap();
        let accounts =
            aster_acme_cli_storage::account::CliAccountStore::open(temp.path(), "default").unwrap();
        let signer = accounts
            .signer(&directory, "default", KeyAccess::Create(None))
            .await
            .unwrap();
        let thumb = signer.jwk().unwrap().thumbprint().unwrap();
        let mut account = accounts.load(&directory, &thumb).await.unwrap().unwrap();
        account.state = aster_acme_core::account::AccountRecordState::Registered;
        account.last_status = Some(aster_acme_core::protocol::AccountStatus::Valid);
        account.account_url =
            Some(aster_acme_protocol::url::AcmeUrl::new("https://ca.example/account/1").unwrap());
        accounts.save(&account).await.unwrap();
        let store = CliIssueStore::new(temp.path().into());
        let fixture = Self {
            temp,
            store,
            account,
            name: CertificateName::new("web").unwrap(),
            progress: Progress::new(crate::common::session::OutputSession::new(true)),
        };
        fixture.complete(false).await;
        fixture
    }

    async fn complete(&self, renewal: bool) -> aster_acme::issuance::IssueRecord {
        use aster_acme::{
            crypto::key_algorithm::KeyAlgorithm,
            identifier::{DnsIdentifier, Identifier},
            issuance::IssueRequest,
        };
        let session = if renewal {
            self.store
                .renew_now(&self.name, &self.account)
                .await
                .unwrap()
        } else {
            self.store
                .create(
                    &IssueRequest {
                        chain_selection: None,
                        name: self.name.clone(),
                        identifiers: vec![Identifier::Dns(
                            DnsIdentifier::new("example.com").unwrap(),
                        )],
                        profile: None,
                        account_name: "default".into(),
                        challenge: aster_acme::challenge::ChallengeKind::Dns01,
                        solver_id: "manual_dns".into(),
                        solver_config: serde_json::json!({}),
                        key_algorithm: KeyAlgorithm::EcdsaP256,
                    },
                    &self.account,
                )
                .await
                .unwrap()
        };
        let mut record = session.generation().await.unwrap().record;
        let path = self
            .temp
            .path()
            .join("certs")
            .join(self.name.as_str())
            .join(record.generation_name());
        let key = zeroize::Zeroizing::new(std::fs::read(path.join("private-key.pk8")).unwrap());
        let key = rcgen::KeyPair::try_from(key.as_slice()).unwrap();
        let issuer = rcgen::Issuer::new(
            rcgen::CertificateParams::new(Vec::<String>::new()).unwrap(),
            rcgen::KeyPair::generate().unwrap(),
        );
        let params = rcgen::CertificateParams::new(vec!["example.com".into()]).unwrap();
        let leaf = params.signed_by(&key, &issuer).unwrap().pem();
        record.lifecycle = aster_acme::issuance::IssueLifecycle::Promoting {
            order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        };
        session.complete(&record, leaf.as_bytes()).await.unwrap()
    }

    async fn pending(&self, name: &str) {
        use aster_acme::storage::issuance::IssueStore;
        use aster_acme::{
            crypto::key_algorithm::KeyAlgorithm,
            identifier::{DnsIdentifier, Identifier},
            issuance::IssueRequest,
        };
        self.store
            .create(
                &IssueRequest {
                    chain_selection: None,
                    name: CertificateName::new(name).unwrap(),
                    identifiers: vec![Identifier::Dns(
                        DnsIdentifier::new("pending.example.com").unwrap(),
                    )],
                    profile: None,
                    account_name: "default".into(),
                    challenge: aster_acme::challenge::ChallengeKind::Dns01,
                    solver_id: "manual_dns".into(),
                    solver_config: serde_json::json!({}),
                    key_algorithm: KeyAlgorithm::EcdsaP256,
                },
                &self.account,
            )
            .await
            .unwrap();
    }

    async fn add(&self, id: &str, command: Vec<String>, retries: u8) -> PathBuf {
        let target = self.temp.path().join(id);
        std::fs::create_dir(&target).unwrap();
        self.store
            .add_deployment(
                &self.name,
                DeploymentDefinition {
                    permissions: aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
                    name: Some(id.into()),
                    target: DeploymentTarget::Directory {
                        path: target.clone(),
                    },
                    reload_command: command,
                    timeout_seconds: 1,
                    max_retries: retries,
                },
            )
            .await
            .unwrap();
        target
    }

    async fn automatic(&self, store: &CliIssueStore) -> Vec<DeploymentBinding> {
        let generation = store
            .query(IssueQuery {
                name: Some(self.name.clone()),
                in_use: Some(true),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .remove(0)
            .record
            .generation_name();
        after_issuance(
            store,
            &self.name,
            &generation,
            &aster_acme::solver::ExecutionContext {
                cancellation: tokio_util::sync::CancellationToken::new(),
                deadline: aster_acme::solver::Deadline::At(
                    std::time::Instant::now() + Duration::from_secs(30),
                ),
            },
            &crate::common::session::OutputSession::new(true),
        )
        .await
        .0
    }

    async fn status(&self, id: &str) -> DeploymentBinding {
        self.store
            .deployments(&self.name)
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.id == id)
            .unwrap()
    }
}

fn as_definition(binding: DeploymentBinding) -> DeploymentDefinition {
    DeploymentDefinition {
        permissions: aster_acme_cli_storage::issuance::DeploymentPermissions::default(),
        name: Some(binding.id),
        target: binding.target,
        reload_command: binding.reload_command,
        timeout_seconds: binding.timeout_seconds,
        max_retries: binding.max_retries,
    }
}

/// Manual deployment's execution: cancellable, without a time budget.
pub(in crate::commands::cert::deployment) fn unbounded() -> aster_acme::solver::ExecutionContext {
    aster_acme::solver::ExecutionContext {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: aster_acme::solver::Deadline::Unbounded,
    }
}

/// Test-only event application on a storage session.
pub(in crate::commands::cert::deployment) async fn apply(
    session: &mut aster_acme_cli_storage::issuance::DeploymentSession,
    event: aster_acme::deployment::DeploymentEvent,
) -> Result<(), aster_acme::issuance::IssueError> {
    session.apply(event).await.map(drop)
}

pub(in crate::commands::cert::deployment) fn publishing(
    generation: &str,
) -> aster_acme::deployment::DeploymentEvent {
    aster_acme::deployment::DeploymentEvent::PublishStarted {
        generation: generation.to_owned(),
    }
}

/// A publication failure observed at `at`; pass a past time for one that is due.
pub(in crate::commands::cert::deployment) fn publish_failed(
    error: &str,
    at: time::OffsetDateTime,
) -> aster_acme::deployment::DeploymentEvent {
    aster_acme::deployment::DeploymentEvent::PublishFailed {
        error: error.to_owned(),
        at,
    }
}

pub(in crate::commands::cert::deployment) async fn reload_failed(
    session: &mut aster_acme_cli_storage::issuance::DeploymentSession,
    generation: &str,
    attempt: u8,
    error: &str,
) {
    use aster_acme::deployment::{DeploymentEvent, ReloadPlan};
    session
        .apply(DeploymentEvent::PublishStarted {
            generation: generation.to_owned(),
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::Published {
            reload: ReloadPlan::Configured,
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::ReloadStarted {
            attempt: std::num::NonZeroU8::new(attempt).unwrap(),
        })
        .await
        .unwrap();
    session
        .apply(DeploymentEvent::ReloadFailed {
            error: error.to_owned(),
        })
        .await
        .unwrap();
}

/// Test helper: read the live binding then run one target exactly like the executor.
pub(in crate::commands::cert::deployment) async fn run_one(
    store: &CliIssueStore,
    name: &CertificateName,
    id: &str,
    intent: DeploymentIntent<'_>,
    progress: Option<&Progress>,
    execution: &aster_acme::solver::ExecutionContext,
    output: Option<&crate::common::session::OutputSession>,
) -> CliResult<crate::commands::cert::report::DeploymentExecution> {
    let observed = store.deployment(name, id).await?;
    crate::commands::cert::deployment::publication::run_one_observed(
        store, name, id, &observed, intent, progress, execution, output,
    )
    .await
}

pub(crate) fn child_command(mode: &str) -> Vec<String> {
    vec![
        std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        "--exact".into(),
        "commands::cert::deployment::tests::reload_child".into(),
        "--ignored".into(),
        "--nocapture".into(),
        mode.into(),
    ]
}

async fn manage_binding(
    fixture: &Fixture,
    arguments: &[&str],
) -> CliResult<crate::commands::cert::report::CertificateReport> {
    use clap::Parser as _;
    let mut words = vec![
        "aster-acme",
        "cert",
        "deploy",
        arguments[0],
        "web",
        "--json",
        "--data-dir",
    ];
    words.push(fixture.temp.path().to_str().unwrap());
    words.extend_from_slice(&arguments[1..]);
    let parsed = crate::app::Args::try_parse_from(words).unwrap();
    let crate::app::Command::Cert {
        command: crate::commands::cert::args::CertCommand::Deploy(args),
    } = parsed.command
    else {
        panic!("expected deploy");
    };
    execute(
        args,
        &crate::common::context::CommandContext::new(true),
        tokio_util::sync::CancellationToken::new(),
    )
    .await
}

#[test]
#[ignore = "subprocess reload fixture only"]
#[expect(
    clippy::zombie_processes,
    reason = "fixture models a successful parent leaving a descendant for the reload owner to terminate"
)]
fn reload_child() {
    match std::env::args().next_back().unwrap().as_str() {
        "failure" => std::process::exit(7),
        "timeout" => std::thread::sleep(Duration::from_secs(30)),
        "success" => {}
        "output-success" => {
            println!("reload stdout message");
            eprintln!("reload stderr message");
        }
        "output-failure" => {
            println!("failure stdout");
            eprintln!("failure stderr");
            std::process::exit(7);
        }
        "output-timeout" => {
            println!("output before timeout");
            std::thread::sleep(Duration::from_secs(30));
        }
        value if value.starts_with("verify-publication:") => {
            let target = Path::new(value.trim_start_matches("verify-publication:"));
            for name in ["cert.pem", "fullchain.pem", "ca.pem", "private-key.pem"] {
                assert_eq!(
                    std::fs::read(target.join(name)).unwrap(),
                    std::fs::read(target.join(format!("expected-{name}"))).unwrap()
                );
                let metadata = std::fs::symlink_metadata(target.join(name)).unwrap();
                assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            }
            assert!(std::fs::read_dir(target).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".aster-acme-deploy-")
            }));
            std::fs::write(target.join("reload-observed"), b"complete set").unwrap();
        }
        "large-output" => {
            use std::io::Write as _;
            let out = std::thread::spawn(|| {
                let _ = std::io::stdout().write_all(&vec![b'o'; 256 * 1024]);
            });
            let err = std::thread::spawn(|| {
                let _ = std::io::stderr().write_all(&vec![b'e'; 256 * 1024]);
            });
            out.join().unwrap();
            err.join().unwrap();
        }
        value if value.starts_with("heartbeat:") => {
            heartbeat_child(value.trim_start_matches("heartbeat:"));
        }
        value if value.starts_with("tree-success:") || value.starts_with("tree-inherited:") => {
            let file = value
                .strip_prefix("tree-success:")
                .or_else(|| value.strip_prefix("tree-inherited:"))
                .unwrap();
            let mut command = child_command(&format!("heartbeat:{file}"));
            let program = command.remove(0);
            let mut child = std::process::Command::new(program);
            child.args(command);
            if value.starts_with("tree-success:") {
                child
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
            }
            let _child = child.spawn().unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !Path::new(file).exists() {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        value if value.starts_with("tree:") || value.starts_with("tree-wait-inherited:") => {
            // Unlike tree-inherited, this parent stays alive while the child
            // holds its pipes, exercising timeout rather than successful exit.
            let inherited = value.starts_with("tree-wait-inherited:");
            let file = value
                .strip_prefix("tree-wait-inherited:")
                .or_else(|| value.strip_prefix("tree:"))
                .unwrap();
            let mut command = child_command(&format!("heartbeat:{file}"));
            let program = command.remove(0);
            let mut process = std::process::Command::new(program);
            process.args(command);
            if !inherited {
                process
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
            }
            let mut child = process.spawn().unwrap();
            println!("descendant started");
            let _ = child.wait();
        }
        _ => panic!("unknown reload fixture mode"),
    }
}

fn heartbeat_child(file: &str) {
    // This lock is held for the entire infinite fixture lifetime.
    // The kernel releases it on process termination, independently
    // of whether the heartbeat happened to receive CPU time.
    let lifetime = std::fs::File::create(Path::new(file).with_extension("alive")).unwrap();
    lifetime.lock().unwrap();
    std::fs::write(
        Path::new(file).with_extension("pid"),
        std::process::id().to_string(),
    )
    .unwrap();
    let mut beat = 0_u64;
    loop {
        std::fs::write(file, beat.to_string()).unwrap();
        beat = beat.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// The fixture never unlocks voluntarily. Acquiring this kernel lock is an
/// exit notification, unlike observing an unchanged heartbeat after a sleep.
pub(in crate::commands::cert::deployment) async fn assert_descendant_exited(heartbeat: &Path) {
    let pid = std::fs::read_to_string(heartbeat.with_extension("pid")).unwrap();
    let lifetime = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(heartbeat.with_extension("alive"))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match lifetime.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("cannot observe descendant {pid} termination: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("descendant {pid} still owns its lifetime lock"));
}

#[tokio::test]
#[ignore = "PTY interaction fixture only"]
async fn interactive_selection_child() {
    use clap::Parser as _;
    let fixture = Fixture::new().await;
    fixture.pending("z-pending").await;
    let action_value = std::env::var("ASTER_DEPLOY_TEST_ACTION").unwrap_or_else(|_| "run".into());
    let action = if action_value == "add-bare" {
        "add"
    } else if action_value == "show-named" {
        "show"
    } else {
        action_value.as_str()
    };
    if action != "add" {
        fixture
            .add("nginx", child_command("output-success"), 0)
            .await;
    }
    let root = fixture.temp.path().to_str().unwrap();
    let command = shlex::try_join(child_command("success").iter().map(String::as_str)).unwrap();
    let target = fixture.temp.path().join("interactive target");
    std::fs::create_dir(&target).unwrap();
    let mut words = vec!["aster-acme", "cert", "deploy", action, "--data-dir", root];
    if action == "update" {
        words.push("--clear-reload");
    }
    if action_value == "show-named" {
        words.push("web");
    }
    if action_value == "add-bare" {
        println!("TEST_TARGET={}", target.display());
    }
    if action == "add" && action_value != "add-bare" {
        words.extend([
            "--target",
            target.to_str().unwrap(),
            "--reload-cmd",
            &command,
        ]);
    }
    let parsed = crate::app::Args::try_parse_from(words).unwrap();
    let crate::app::Command::Cert {
        command: crate::commands::cert::args::CertCommand::Deploy(args),
    } = parsed.command
    else {
        panic!("expected deploy");
    };
    let cli = crate::common::context::CommandContext::new(false);
    match execute(args, &cli, tokio_util::sync::CancellationToken::new()).await {
        Ok(report) => {
            let text = crate::commands::cert::render::render(
                &report,
                crate::common::session::Format::plain(false),
            )
            .unwrap();
            println!("{text}");
        }
        Err(error) if error.is::<crate::common::terminal::Canceled>() => {
            println!("selection cancelled");
        }
        Err(error) => panic!("unexpected selection error: {error}"),
    }
}

/// Incomplete Darwin process-group cleanup may override a cancellation diagnosis.
/// This matcher is only diagnostic evidence: callers also assert `ReloadUncertain`
/// and independently acquire the descendant lifetime lock before accepting exit.
fn cancellation_or_darwin_cleanup(message: &str) -> bool {
    message.contains("cancelled") || (cfg!(target_os = "macos") && message.contains("(os error 1)"))
}

#[test]
fn cancellation_diagnostics_accept_only_cancelled_or_the_known_darwin_barrier() {
    assert!(cancellation_or_darwin_cleanup(
        "reload cancelled after process startup"
    ));
    assert_eq!(
        cancellation_or_darwin_cleanup("Operation not permitted (os error 1)"),
        cfg!(target_os = "macos")
    );
    assert!(!cancellation_or_darwin_cleanup("unrelated wait failure"));
    assert!(!cancellation_or_darwin_cleanup(
        "Permission denied (os error 13)"
    ));
}
