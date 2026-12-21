//! Batch policy and renewal accounting driven through real transactions over a
//! real data directory.

use crate::commands::cert::renewal::*;
use crate::commands::cert::test_support::RenewNow as _;
use aster_acme::storage::account::KeyAccess;
use aster_acme::storage::query::IssueQuery;
use aster_acme_cli_storage::issuance::ValidationMethod;

pub(crate) struct LocalFixture {
    _temp: tempfile::TempDir,
    pub(crate) settings: CliSettings,
    pub(crate) store: CliIssueStore,
    account: aster_acme::account::AccountRecord,
    run: crate::commands::cert::execute::RunInput,
    pub(crate) cli: crate::common::context::CommandContext,
}

impl LocalFixture {
    /// A registered account at an unreachable CA: any transaction that needs
    /// the network fails at discovery.
    pub(crate) async fn create() -> Self {
        Self::with_ca("https://127.0.0.1:1", 1).await
    }

    /// `budget` is both the request and the operation timeout, in seconds.
    async fn with_ca(base: &str, budget: u64) -> Self {
        use aster_acme::storage::account::{AccountKeyStore, AccountStore};

        let temp = tempfile::tempdir().unwrap();
        let directory =
            aster_acme_protocol::url::AcmeUrl::new(&format!("{base}/directory")).unwrap();
        let accounts =
            aster_acme_cli_storage::account::CliAccountStore::open(temp.path(), "default").unwrap();
        let signer = accounts
            .signer(&directory, "default", KeyAccess::Create(None))
            .await
            .unwrap();
        let thumb = signer.jwk().unwrap().thumbprint().unwrap();
        let mut account = accounts.load(&directory, &thumb).await.unwrap().unwrap();
        account.last_status = Some(aster_acme_core::protocol::AccountStatus::Valid);
        account.lifecycle = aster_acme_core::account::AccountLifecycle::Active {
            url: aster_acme_protocol::url::AcmeUrl::new(&format!("{base}/account")).unwrap(),
        };
        accounts.save(&account).await.unwrap();
        let run = crate::commands::cert::args::RunArgs {
            max_polls: Some(30),
            poll_interval: None,
            yes: false,

            operation_timeout: Some(budget),
            http: crate::common::args::HttpArgs {
                request_timeout: Some(budget),
                ..crate::common::args::HttpArgs::default()
            },
            local: crate::common::args::LocalArgs {
                data_dir: Some(temp.path().into()),
                json: true,
            },
        };
        let settings = CliSettings::load(run.local.data_dir.as_deref())
            .await
            .unwrap();
        let store = CliIssueStore::new(temp.path().into());
        Self {
            _temp: temp,
            settings,
            store,
            account,
            run: run.input(),
            cli: crate::common::context::CommandContext::new(true),
        }
    }

    async fn seed(&self, name: &str, complete: bool) -> IssueRecord {
        use aster_acme::{
            crypto::key_algorithm::KeyAlgorithm,
            issuance::{CertificateName, IssueRequest},
        };
        let request = IssueRequest {
            chain_selection: None,
            challenge: aster_acme::challenge::ChallengeKind::Dns01,
            solver_id: "manual_dns".into(),
            solver_config: serde_json::Value::Object(serde_json::Map::default()),
            name: CertificateName::new(name).unwrap(),
            identifiers: vec![aster_acme::identifier::Identifier::Dns(
                aster_acme::identifier::DnsIdentifier::new("example.com").unwrap(),
            )],
            profile: None,
            key_algorithm: KeyAlgorithm::EcdsaP256,
            account_name: "default".into(),
        };
        let session = self.store.create(&request, &self.account).await.unwrap();
        if complete {
            self.issue(session.as_ref()).await
        } else {
            session.generation().await.unwrap().record
        }
    }

    /// Issue the session's fixed key with a local leaf and promote it to `in_use`.
    async fn issue(
        &self,
        session: &dyn aster_acme::storage::issuance::IssueSession,
    ) -> IssueRecord {
        use rcgen::{CertificateParams, Issuer, KeyPair};
        let mut record = session.generation().await.unwrap().record;
        let key = self
            .settings
            .data_dir
            .join("certs")
            .join(record.name.as_str())
            .join(record.generation_name())
            .join("private-key.pk8");
        let bytes = zeroize::Zeroizing::new(std::fs::read(key).unwrap());
        let key = KeyPair::try_from(bytes.as_slice()).unwrap();
        let issuer = Issuer::new(
            CertificateParams::new(Vec::<String>::new()).unwrap(),
            KeyPair::generate().unwrap(),
        );
        let mut params = CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(89);
        let leaf = params.signed_by(&key, &issuer).unwrap().pem();
        record.lifecycle = aster_acme::issuance::IssueLifecycle::Promoting {
            order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        };
        session.complete(&record, leaf.as_bytes()).await.unwrap()
    }
}

#[tokio::test]
async fn real_transactions_keep_not_due_material_unchanged_skip_unissued_and_continue_after_missing_account()
 {
    use aster_acme::storage::account::AccountKeyStore;
    let fixture = LocalFixture::create().await;
    let broken = fixture.seed("a-missing-account", true).await;
    fixture.seed("b-not-due", true).await;
    fixture.seed("c-not-issued", false).await;
    let session = fixture
        .store
        .open(&broken.name, &broken.operation_id)
        .await
        .unwrap();
    // Change only the snapshot passed to the transaction: failure must not mutate any generation.
    drop(session);
    let mut records = aster_acme::storage::query::IssueView::Managed
        .project(fixture.store.query(IssueQuery::default()).await.unwrap())
        .unwrap();
    records[0].record.account_name = "missing".into();
    // The announcement comes from the same checks as the run: the missing
    // account fails in both, and the preview writes nothing.
    let host = fixture.host();
    let work = preview(&host, RenewalTiming::Scheduled, &records).await;
    assert_eq!(
        work,
        crate::commands::cert::report::RenewalWork {
            scheduled: 0,
            not_due: 1,
            failed: 1,
            unreadable: vec![],
        }
    );
    let early = preview(&host, RenewalTiming::Now, &records).await;
    assert_eq!(
        early,
        crate::commands::cert::report::RenewalWork {
            scheduled: 1,
            not_due: 0,
            failed: 1,
            unreadable: vec![],
        }
    );
    let before = records
        .iter()
        .map(|record| {
            let folder = fixture
                .settings
                .data_dir
                .join("certs")
                .join(record.record.name.as_str())
                .join(record.record.generation_name());
            (
                folder.clone(),
                std::fs::read(folder.join("operation.toml")).unwrap(),
                std::fs::read(folder.join("private-key.pk8")).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let token = CancellationToken::new();
    let batch = BatchRun {
        mode: BatchMode::Manual(RenewalTiming::Scheduled),
        cancellation: &token,
    };
    let report = run_batch(&host, batch, records).await;
    assert_eq!(report.summary().failed, work.failed);
    assert_eq!(report.summary().not_due, work.not_due);
    assert_eq!(report.summary().failed, 1);
    assert_eq!(report.summary().not_due, 1);
    assert_eq!(report.summary().skipped, 1);
    assert!(matches!(
        report.entries[1].result,
        RenewalResult::Outcome(CertificateResult::NotDue(_))
    ));
    for (folder, journal, key) in before {
        assert_eq!(
            std::fs::read(folder.join("operation.toml")).unwrap(),
            journal
        );
        assert_eq!(std::fs::read(folder.join("private-key.pk8")).unwrap(), key);
    }
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        3
    );
    let accounts = aster_acme_cli_storage::account::CliAccountStore::open(
        &fixture.settings.data_dir,
        "default",
    )
    .unwrap();
    assert!(
        accounts
            .signer(
                &fixture.account.directory_url,
                "default",
                KeyAccess::Existing
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn now_failure_is_reported_per_item_and_preserves_the_previous_in_use_certificate() {
    let fixture = LocalFixture::create().await;
    let old = fixture.seed("web", true).await;
    let token = CancellationToken::new();
    let host = fixture.host();
    let batch = BatchRun {
        mode: BatchMode::Manual(RenewalTiming::Now),
        cancellation: &token,
    };
    let report = run_batch(
        &host,
        batch,
        fixture.store.query(IssueQuery::default()).await.unwrap(),
    )
    .await;
    assert_eq!(report.summary().failed, 1);
    let records = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records.iter().filter(|record| record.in_use()).count(), 1);
    assert!(
        records
            .iter()
            .any(|record| record.in_use() && record.record.operation_id == old.operation_id)
    );
    assert!(records.iter().any(|record| {
        record.record.unfinished()
            && record
                .record
                .renewal_of
                .as_ref()
                .is_some_and(|previous| previous.operation_id == old.operation_id)
    }));
}

#[tokio::test]
async fn certificate_lock_timeout_is_one_failure_and_does_not_stop_the_next_due_check() {
    let fixture = LocalFixture::create().await;
    let locked = fixture.seed("a-locked", true).await;
    fixture.seed("b-not-due", true).await;
    let lease = fixture
        .store
        .open(&locked.name, &locked.operation_id)
        .await
        .unwrap();
    let records = aster_acme::storage::query::IssueView::Managed
        .project(fixture.store.query(IssueQuery::default()).await.unwrap())
        .unwrap();
    let token = CancellationToken::new();
    let host = fixture.host();
    let batch = BatchRun {
        mode: BatchMode::Manual(RenewalTiming::Scheduled),
        cancellation: &token,
    };
    let report = run_batch(&host, batch, records).await;
    assert_eq!(report.summary().failed, 1);
    assert_eq!(report.summary().not_due, 1);
    assert_eq!(
        report.disposition(),
        crate::commands::cert::report::BatchDisposition::PartialFailure
    );
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        lease.generation().await.unwrap().record.operation_id,
        locked.operation_id
    );
    assert!(
        lease
            .generation()
            .await
            .unwrap()
            .record
            .renewal_retry
            .is_none(),
        "lease contention must not count as a failed renewal"
    );
}

#[tokio::test]
async fn missing_account_before_session_creation_gets_one_persisted_backoff() {
    let fixture = LocalFixture::create().await;
    let current = fixture.seed("missing-account", true).await;
    std::fs::rename(
        fixture.settings.data_dir.join("accounts"),
        fixture.settings.data_dir.join("accounts-offline"),
    )
    .unwrap();
    let token = CancellationToken::new();
    let host = fixture.host();
    let batch = BatchRun {
        mode: BatchMode::Manual(RenewalTiming::Now),
        cancellation: &token,
    };
    let transaction = Transaction {
        host: &host,
        renewal: RenewalRun::Batch(batch),
    };
    assert!(transaction.run(&current).await.is_err());
    let saved = fixture
        .store
        .observe(&current.name, &current.operation_id)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert_eq!(saved.renewal_retry.as_ref().unwrap().failures, 1);
    assert!(
        saved
            .renewal_retry
            .as_ref()
            .unwrap()
            .retry_at
            .is_some_and(|at| at > time::OffsetDateTime::now_utc())
    );
    // A second worker that already selected the old snapshot cannot increment again.
    assert!(transaction.run(&current).await.is_err());
    let saved = fixture
        .store
        .observe(&current.name, &current.operation_id)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap()
        .record;
    assert_eq!(saved.renewal_retry.as_ref().unwrap().failures, 1);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn unreadable_account_key_and_fixed_csr_failures_are_checkpointed_before_session_opens() {
    for corrupt_account in [true, false] {
        let fixture = LocalFixture::create().await;
        let current = fixture.seed("preparation", true).await;
        if corrupt_account {
            std::fs::write(
                fixture
                    .settings
                    .data_dir
                    .join("accounts/default/account-key.pk8"),
                b"broken account key",
            )
            .unwrap();
        } else {
            let attempt = fixture
                .store
                .renew_now(&current.name, &fixture.account)
                .await
                .unwrap();
            let pending = attempt.generation().await.unwrap().record;
            drop(attempt);
            std::fs::write(
                fixture
                    .settings
                    .data_dir
                    .join("certs/preparation")
                    .join(pending.generation_name())
                    .join("request.der"),
                b"broken fixed CSR",
            )
            .unwrap();
        }
        let token = CancellationToken::new();
        let host = fixture.host();
        let batch = BatchRun {
            mode: BatchMode::Manual(RenewalTiming::Now),
            cancellation: &token,
        };
        let transaction = Transaction {
            host: &host,
            renewal: RenewalRun::Batch(batch),
        };
        assert!(transaction.run(&current).await.is_err());
        let saved = fixture
            .store
            .observe(&current.name, &current.operation_id)
            .await
            .unwrap()
            .generation()
            .await
            .unwrap();
        assert_eq!(saved.record.renewal_retry.as_ref().unwrap().failures, 1);
        assert!(saved.in_use());
    }
}

#[tokio::test]
async fn daemon_skips_manual_methods_and_only_allowed_methods_enter_existing_transaction() {
    for method in [
        ValidationMethod::ManualDns,
        ValidationMethod::DnsPersist,
        ValidationMethod::DnsProvider,
        ValidationMethod::ManualHttp,
        ValidationMethod::Webroot,
        ValidationMethod::Standalone,
        ValidationMethod::TlsAlpn,
    ] {
        let fixture = LocalFixture::create().await;
        let record = fixture.seed_with_validation("web", true, method).await;
        fixture.make_due(&record).await;
        let report = fixture.daemon_run_once().await;
        let records = fixture.store.query(IssueQuery::default()).await.unwrap();
        if crate::commands::cert::validation::automatic(method) {
            assert_eq!(
                report.summary().failed,
                1,
                "{} should enter the transaction and fail at its unreachable fixture CA",
                method.as_str()
            );
            if method == ValidationMethod::DnsProvider {
                let RenewalResult::Failed { message, .. } = &report.entries[0].result else {
                    panic!("DNS provider renewal should fail during CA execution");
                };
                assert!(
                    !message.contains("provider backend") && !message.contains("provider profile")
                );
            }
            let renewal = records
                .iter()
                .find(|candidate| candidate.record.unfinished())
                .expect(
                    "eligible method must persist its fixed renewal generation before CA discovery",
                );
            assert_eq!(
                renewal.record.renewal_of.as_ref().unwrap().operation_id,
                record.operation_id
            );
        } else {
            assert_eq!(report.summary().skipped, 1);
            assert!(matches!(
                report.entries[0].result,
                RenewalResult::Skipped(SkipReason::ManualValidation)
            ));
            assert_eq!(
                records.len(),
                1,
                "manual validation must not create a renewal generation"
            );
        }
    }
}

impl LocalFixture {
    async fn seed_with_validation(
        &self,
        name: &str,
        complete: bool,
        method: ValidationMethod,
    ) -> IssueRecord {
        use aster_acme::{
            crypto::key_algorithm::KeyAlgorithm,
            issuance::{CertificateName, IssueRequest},
        };
        let root = self.settings.data_dir.join("webroot");
        std::fs::create_dir_all(&root).unwrap();
        let listen = std::net::SocketAddr::from((
            [127, 0, 0, 1],
            if method == ValidationMethod::TlsAlpn {
                443
            } else {
                8080
            },
        ));
        let config = if method == ValidationMethod::DnsProvider {
            aster_acme_cli_storage::provider::ProviderProfileStore::new(
                self.settings.data_dir.clone(),
            )
            .add(
                "test-provider".into(),
                aster_acme_cli_storage::provider::ProviderProfile::new(
                    std::env::current_exe().unwrap(),
                    Vec::new(),
                    Vec::new(),
                )
                .unwrap(),
            )
            .await
            .unwrap();
            crate::commands::cert::validation::provider::bound_provider_configuration(
                Some("test-provider"),
                &self.settings.data_dir,
            )
            .await
            .unwrap()
        } else {
            crate::commands::cert::validation::configuration(
                method,
                (method == ValidationMethod::Webroot).then_some(root.as_path()),
                matches!(
                    method,
                    ValidationMethod::Standalone | ValidationMethod::TlsAlpn
                )
                .then_some(listen),
            )
            .unwrap()
        };
        let req = IssueRequest {
            chain_selection: None,
            challenge: method.kind(),
            solver_id: method.as_str().into(),
            solver_config: config,
            name: CertificateName::new(name).unwrap(),
            identifiers: vec![aster_acme::identifier::Identifier::Dns(
                aster_acme::identifier::DnsIdentifier::new("example.com").unwrap(),
            )],
            profile: None,
            key_algorithm: KeyAlgorithm::EcdsaP256,
            account_name: "default".into(),
        };
        let session = self.store.create(&req, &self.account).await.unwrap();
        if complete {
            self.issue(session.as_ref()).await
        } else {
            session.generation().await.unwrap().record
        }
    }
}

impl LocalFixture {
    /// What this fixture's renewal transactions share.
    fn host(&self) -> Host<'_> {
        Host {
            settings: &self.settings,
            store: &self.store,
            run: &self.run,
            cli: &self.cli,
        }
    }

    /// Move the renewal time into the past, as time passing would.
    async fn make_due(&self, record: &IssueRecord) {
        let session = self
            .store
            .observe(&record.name, &record.operation_id)
            .await
            .unwrap();
        let mut due = session.generation().await.unwrap().record;
        due.renewal.as_mut().unwrap().renew_at =
            time::OffsetDateTime::now_utc() - time::Duration::seconds(1);
        session.save(&due).await.unwrap();
    }

    /// `daemon run-once` over this data directory; returns its renewal stage.
    async fn daemon_run_once(&self) -> RenewalBatch {
        self.daemon_cycle().await.renewals
    }

    /// `daemon run-once` over this data directory.
    async fn daemon_cycle(&self) -> crate::commands::daemon::DaemonReport {
        let args = crate::commands::daemon::RunOnceArgs {
            local: crate::common::args::LocalArgs {
                data_dir: Some(self.settings.data_dir.clone()),
                json: true,
            },
            http: crate::common::args::HttpArgs {
                request_timeout: Some(1),
                ..crate::common::args::HttpArgs::default()
            },
            operation_timeout: Some(1),
            poll_interval: None,
            max_polls: Some(30),
        };
        let crate::commands::daemon::DaemonExecution::Cycle(report) =
            crate::commands::daemon::execute(
                crate::commands::daemon::DaemonCommand::RunOnce(args),
                &self.cli,
            )
            .await
            .unwrap()
        else {
            panic!("run-once must return a completed cycle");
        };
        report
    }

    /// `cert renew ARGS` through the parsed command entry.
    async fn renew_command(
        &self,
        args: &[&str],
    ) -> CliResult<crate::commands::cert::report::CertificateReport> {
        let mut words = vec!["aster-acme".to_owned(), "cert".into(), "renew".into()];
        words.extend(args.iter().map(|arg| (*arg).to_owned()));
        words.extend([
            "--data-dir".into(),
            self.settings.data_dir.display().to_string(),
            "--json".into(),
            "--request-timeout".into(),
            "1".into(),
            "--operation-timeout".into(),
            "1".into(),
        ]);
        let crate::app::Command::Cert { command } =
            <crate::app::Args as clap::Parser>::parse_from(words).command
        else {
            panic!("expected certificate command");
        };
        crate::commands::cert::execute::execute(command, &self.cli).await
    }
}

mod batch;
pub(crate) mod cleanup;
mod inspection;
mod isolation;
mod key_change;
mod provider_registry;

#[test]
fn renewal_modes_bind_timing_key_choice_and_cancellation_together() {
    use aster_acme::crypto::key_algorithm::KeyAlgorithm;
    let cancellation = CancellationToken::new();
    let key = KeyAlgorithm::EcdsaP384;
    let single = RenewalRun::Single {
        timing: RenewalTiming::Now,
        key_algorithm: Some(key),
    };
    let (RunMode::Single(foreground), request) = single.prepare("current") else {
        panic!("single run needs its own interrupt handler")
    };
    assert_eq!(request.expected_in_use, "current");
    assert_eq!(request.key_algorithm, Some(key));
    assert_eq!(request.timing, RenewalTiming::Now);
    let batch = |mode| {
        RenewalRun::Batch(BatchRun {
            mode,
            cancellation: &cancellation,
        })
    };
    let (RunMode::Batch(manual), request) =
        batch(BatchMode::Manual(RenewalTiming::Now)).prepare("current")
    else {
        panic!("manual batch must share its token")
    };
    assert_eq!(request.key_algorithm, None);
    assert_eq!(request.timing, RenewalTiming::Now);
    let (RunMode::Batch(daemon), request) = batch(BatchMode::Automatic).prepare("current") else {
        panic!("daemon must share its token")
    };
    assert_eq!(request.key_algorithm, None);
    assert_eq!(request.timing, RenewalTiming::Scheduled);
    cancellation.cancel();
    assert!(manual.is_cancelled() && daemon.is_cancelled());
    assert!(!foreground.is_cancelled());
}
