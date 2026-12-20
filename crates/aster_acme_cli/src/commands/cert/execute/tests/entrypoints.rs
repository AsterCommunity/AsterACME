//! Parsed command entrypoints retain exact identities before a rejected transport.
use crate::commands::cert::execute;
use crate::commands::cert::report::CertificateReport;
use crate::common::context::CommandContext;
use aster_acme::storage::account::{AccountKeyStore, AccountStore, KeyAccess};
use aster_acme::storage::issuance::IssueStore;
use aster_acme::storage::query::IssueQuery;
use aster_acme_cli_storage::{account::CliAccountStore, issuance::CliIssueStore};
use clap::Parser;
use std::path::Path;

fn command(root: &Path, args: &[&str]) -> crate::commands::cert::args::CertCommand {
    let mut words = vec!["aster-acme".to_owned(), "cert".into()];
    words.extend(args.iter().map(|arg| (*arg).to_owned()));
    words.extend([
        "--data-dir".into(),
        root.display().to_string(),
        "--json".into(),
    ]);
    let crate::app::Command::Cert { command } = crate::app::Args::parse_from(words).command else {
        panic!("expected certificate command");
    };
    command
}

async fn seed_account(root: &Path) {
    let store = CliAccountStore::open(root, "default").unwrap();
    // Production CLI rejects plain HTTP before contacting this loopback address.
    let directory = aster_acme_protocol::url::AcmeUrl::new("http://127.0.0.1:1/directory").unwrap();
    let signer = store
        .signer(&directory, "default", KeyAccess::Create(None))
        .await
        .unwrap();
    let thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
    let mut record = store.load(&directory, &thumbprint).await.unwrap().unwrap();
    record.state = aster_acme_core::account::AccountRecordState::Registered;
    record.last_status = Some(aster_acme_core::protocol::AccountStatus::Valid);
    record.account_url =
        Some(aster_acme_protocol::url::AcmeUrl::new("http://127.0.0.1:1/account").unwrap());
    store.save(&record).await.unwrap();
}

/// The operation ID of the one generation a list report shows.
fn only_listed(report: crate::common::error::CliResult<CertificateReport>) -> String {
    let Ok(CertificateReport::List(listing)) = report else {
        panic!("expected list");
    };
    let ([row], 0) = (listing.generations.as_slice(), listing.unreadable.len()) else {
        panic!("expected one listed generation");
    };
    row.generation.record.operation_id.clone()
}

#[tokio::test]
async fn issue_resume_and_show_entrypoints_preserve_fixed_material_on_transport_rejection() {
    let temp = tempfile::tempdir().unwrap();
    seed_account(temp.path()).await;
    let cli = CommandContext::new(true);
    let store = CliIssueStore::new(temp.path().into());
    assert!(
        execute::execute(
            command(
                temp.path(),
                &[
                    "issue",
                    "-n",
                    "web",
                    "-d",
                    "example.com",
                    "-c",
                    "manual_http"
                ]
            ),
            &cli
        )
        .await
        .is_err()
    );
    let record = store
        .query(IssueQuery::default())
        .await
        .unwrap()
        .pop()
        .unwrap()
        .record;
    assert_eq!(record.name.as_str(), "web");
    assert!(matches!(
        record.lifecycle,
        aster_acme::issuance::IssueLifecycle::Planned
    ));
    let generation = temp.path().join("certs/web").join(record.generation_name());
    let before = ["private-key.pk8", "request.der", "operation.toml"]
        .map(|file| std::fs::read(generation.join(file)).unwrap());
    assert!(
        execute::execute(
            command(
                temp.path(),
                &[
                    "issue",
                    "--resume",
                    "web",
                    "--operation",
                    &record.operation_id
                ]
            ),
            &cli
        )
        .await
        .is_err()
    );
    assert_eq!(store.query(IssueQuery::default()).await.unwrap().len(), 1);
    for (file, bytes) in ["private-key.pk8", "request.der", "operation.toml"]
        .into_iter()
        .zip(before)
    {
        assert_eq!(std::fs::read(generation.join(file)).unwrap(), bytes);
    }
    for extra in [
        vec!["show", "web"],
        vec!["show", "web", "--history"],
        vec!["show", "web", "--operation", &record.operation_id],
    ] {
        let CertificateReport::Show {
            record: shown,
            verified,
            ..
        } = execute::execute(command(temp.path(), &extra), &cli)
            .await
            .unwrap()
        else {
            panic!("expected show");
        };
        assert_eq!(shown.generation.record.operation_id, record.operation_id);
        assert!(!verified);
    }
    assert!(
        execute::execute(command(temp.path(), &["show", "web", "--verify"]), &cli)
            .await
            .is_err()
    );
    for extra in [vec!["list"], vec!["list", "-n", "web", "--history"]] {
        assert_eq!(
            only_listed(execute::execute(command(temp.path(), &extra), &cli).await),
            record.operation_id
        );
    }
    assert!(
        execute::execute(
            command(temp.path(), &["issue", "--resume", "missing"]),
            &cli
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn dns_provider_issue_resolves_profile_and_targets_before_transport_failure() {
    let temp = tempfile::tempdir().unwrap();
    seed_account(temp.path()).await;
    let registry = crate::commands::provider::runtime::registry().unwrap();
    let backend = registry
        .require(aster_acme_dns::backend::ADPP_BACKEND_ID)
        .unwrap();
    let mut profile = aster_acme_cli_storage::provider::ProviderProfile::new(
        std::env::current_exe().unwrap(),
        Vec::new(),
        vec![],
    )
    .unwrap();
    profile.backend_id = backend.descriptor().id.into();
    profile.backend_config_version = backend.descriptor().config_version;
    aster_acme_cli_storage::provider::ProviderProfileStore::new(temp.path().into())
        .add("prod".into(), profile)
        .await
        .unwrap();
    let cli = CommandContext::new(true);
    let result = execute::execute(
        command(
            temp.path(),
            &[
                "issue",
                "-a",
                "default",
                "-d",
                "example.com",
                "-c",
                "dns_provider",
                "--provider",
                "prod",
                "--dns-target",
                "example.com=verify.validation.net",
            ],
        ),
        &cli,
    )
    .await;
    let Err(error) = result else {
        panic!("the test CA endpoint must reject the request");
    };
    assert!(!error.to_string().contains("provider profile"));
    let record = CliIssueStore::new(temp.path().into())
        .query(IssueQuery::default())
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(
        record.record.solver_config["dns_targets"]["example.com"],
        "verify.validation.net."
    );
    assert_eq!(
        record.record.solver_config["backend_id"],
        aster_acme_dns::backend::ADPP_BACKEND_ID
    );
}

#[tokio::test]
async fn automatic_issue_names_and_similar_recovery_do_not_allocate_duplicate_generations() {
    let temp = tempfile::tempdir().unwrap();
    seed_account(temp.path()).await;
    let cli = CommandContext::new(true);
    let store = CliIssueStore::new(temp.path().into());
    for extra in [vec![], vec!["--if-similar-order"], vec![]] {
        let mut args = vec!["issue", "-d", "example.com", "-c", "manual_http"];
        args.extend(extra);
        assert!(
            execute::execute(command(temp.path(), &args), &cli)
                .await
                .is_err()
        );
        let records = store.query(IssueQuery::default()).await.unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].record.name.as_str().starts_with("example.com-"));
    }
    let record = store
        .query(IssueQuery::default())
        .await
        .unwrap()
        .pop()
        .unwrap();
    // Terminal records stay inspectable but cannot be selected for resume.
    let session = store
        .open(&record.record.name, &record.record.operation_id)
        .await
        .unwrap();
    let mut rejected = session.generation().await.unwrap().record;
    rejected.lifecycle = aster_acme::issuance::IssueLifecycle::CreationFailed {
        failure: aster_acme::issuance::RequestFailure {
            status: 400,
            problem: None,
            retry_at: None,
        },
    };
    session.save(&rejected).await.unwrap();
    drop(session);
    assert!(
        execute::execute(
            command(
                temp.path(),
                &[
                    "issue",
                    "--resume",
                    record.record.name.as_str(),
                    "--operation",
                    &record.record.operation_id
                ]
            ),
            &cli
        )
        .await
        .is_err()
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "End-to-end rekey, resume and conflict flow against an unreachable CA"
)]
#[tokio::test]
async fn renew_with_a_different_key_type_issues_immediately_and_keeps_its_own_key_on_resume() {
    use aster_acme::crypto::key_algorithm::KeyAlgorithm;
    use aster_acme::issuance::IssueRequest;

    let temp = tempfile::tempdir().unwrap();
    seed_account(temp.path()).await;
    let cli = CommandContext::new(true);
    let store = CliIssueStore::new(temp.path().into());
    let account = {
        let ca = aster_acme_protocol::url::AcmeUrl::new("http://127.0.0.1:1/directory").unwrap();
        let accounts = CliAccountStore::open(temp.path(), "default").unwrap();
        let signer = accounts
            .signer(&ca, "default", KeyAccess::Existing)
            .await
            .unwrap();
        let thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
        accounts.load(&ca, &thumbprint).await.unwrap().unwrap()
    };
    // Seed one completed P-256 generation whose saved renewal is in the future.
    let request = IssueRequest {
        chain_selection: None,
        challenge: aster_acme::challenge::ChallengeKind::Http01,
        solver_id: "manual_http".into(),
        solver_config: serde_json::Value::Object(serde_json::Map::default()),
        name: aster_acme::issuance::CertificateName::new("web").unwrap(),
        identifiers: vec![aster_acme::identifier::Identifier::Dns(
            aster_acme::identifier::DnsIdentifier::new("example.com").unwrap(),
        )],
        profile: None,
        key_algorithm: KeyAlgorithm::EcdsaP256,
        account_name: "default".into(),
    };
    let session = store.create(&request, &account).await.unwrap();
    let mut record = session.generation().await.unwrap().record;
    let generation = temp.path().join("certs/web").join(record.generation_name());
    let old_key = std::fs::read(generation.join("private-key.pk8")).unwrap();
    let key = rcgen::KeyPair::try_from(old_key.as_slice()).unwrap();
    let chain = rcgen::CertificateParams::new(vec!["example.com".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    record.lifecycle = aster_acme::issuance::IssueLifecycle::Promoting {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    session.complete(&record, chain.as_bytes()).await.unwrap();
    drop(session);
    // Plain renew is NotDue and creates nothing.
    let report = execute::execute(command(temp.path(), &["renew", "web"]), &cli)
        .await
        .unwrap();
    assert!(matches!(
        report,
        CertificateReport::Result {
            result: crate::commands::cert::report::CertificateResult::NotDue(_),
            ..
        }
    ));
    assert_eq!(store.query(IssueQuery::default()).await.unwrap().len(), 1);
    // The CA is unreachable, so issuance fails while the new generation is retained.
    assert!(
        execute::execute(
            command(temp.path(), &["renew", "web", "-k", "ecdsa-p384"]),
            &cli
        )
        .await
        .is_err()
    );
    let records = store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(records.len(), 2);
    let rekeyed = records
        .iter()
        .find(|candidate| candidate.record.operation_id != record.operation_id)
        .expect("new generation");
    assert_eq!(rekeyed.record.key_algorithm, KeyAlgorithm::EcdsaP384);
    assert_eq!(
        rekeyed.record.renewal_of.as_ref().unwrap().operation_id,
        record.operation_id
    );
    let next_generation = temp
        .path()
        .join("certs/web")
        .join(rekeyed.record.generation_name());
    let next_key = std::fs::read(next_generation.join("private-key.pk8")).unwrap();
    KeyAlgorithm::EcdsaP384.validate_key(&next_key).unwrap();
    // Repeating the same request (without CA) resumes that generation, creating no third one.
    assert!(
        execute::execute(
            command(temp.path(), &["renew", "web", "-k", "ecdsa-p384"]),
            &cli
        )
        .await
        .is_err()
    );
    assert_eq!(store.query(IssueQuery::default()).await.unwrap().len(), 2);
    // A plain renew without -k also resumes the P-384 generation with its own
    // key (--now only because the failed attempts put in_use in local backoff).
    let error = execute::execute(command(temp.path(), &["renew", "web", "--now"]), &cli)
        .await
        .err()
        .expect("the unreachable CA fails the resumed generation");
    assert!(
        !matches!(
            error.downcast_ref::<aster_acme::issuance::IssueError>(),
            Some(aster_acme::issuance::IssueError::RenewalAdmission(_))
        ),
        "{error}"
    );
    let resumed = store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(resumed.len(), 2);
    assert!(resumed.iter().any(|candidate| {
        candidate.record.operation_id == rekeyed.record.operation_id
            && candidate.record.key_algorithm == KeyAlgorithm::EcdsaP384
    }));
    assert_eq!(
        std::fs::read(next_generation.join("private-key.pk8")).unwrap(),
        next_key
    );
    let in_use = || async {
        store
            .query(IssueQuery {
                name: Some(aster_acme::issuance::CertificateName::new("web").unwrap()),
                in_use: Some(true),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .pop()
            .unwrap()
    };
    let retry_before = in_use().await.record.renewal_retry;
    // A different algorithm is refused while the P-384 renewal is unfinished.
    // `--now` would make any counted failure write a retry checkpoint, so this
    // also shows the conflict is not accounted as a failed renewal attempt.
    let error = execute::execute(
        command(temp.path(), &["renew", "web", "-k", "ecdsa-p521", "--now"]),
        &cli,
    )
    .await
    .err()
    .expect("unfinished renewal must block another key type");
    assert!(
        matches!(
            error.downcast_ref::<aster_acme::issuance::IssueError>(),
            Some(aster_acme::issuance::IssueError::RenewalAdmission(
                aster_acme::renewal::admission::AdmissionError::KeyAlgorithmConflict {
                    pending: KeyAlgorithm::EcdsaP384,
                    requested: KeyAlgorithm::EcdsaP521,
                }
            ))
        ),
        "{error}"
    );
    assert_eq!(store.query(IssueQuery::default()).await.unwrap().len(), 2);
    // The refused key change leaves the old in_use generation's schedule,
    // retry checkpoint and material intact.
    let current = in_use().await;
    assert_eq!(current.record.renewal_retry, retry_before);
    assert_eq!(current.record.operation_id, record.operation_id);
    assert_eq!(current.record.key_algorithm, KeyAlgorithm::EcdsaP256);
    assert!(current.record.renewal.is_some());
    // The old generation's material is unchanged.
    assert_eq!(
        std::fs::read(generation.join("private-key.pk8")).unwrap(),
        old_key
    );
}
