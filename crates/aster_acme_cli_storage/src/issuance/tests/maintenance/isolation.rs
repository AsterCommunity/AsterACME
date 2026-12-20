use crate::issuance::tests::maintenance::*;
use aster_acme::maintenance::{StageKind, Unreadable};
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy)]
enum Broken {
    Configuration,
    Journal,
}

impl Broken {
    const ALL: [Self; 2] = [Self::Configuration, Self::Journal];

    fn file(self) -> StoreFile {
        match self {
            Self::Configuration => StoreFile::Configuration,
            Self::Journal => StoreFile::Journal,
        }
    }
}

async fn corrupt(f: &Fixture, name: &str, broken: Broken) -> IssueRecord {
    let record = completed(f, name).await;
    let slot = f.store.slot(&record.name);
    match broken {
        Broken::Configuration => fs::write(slot.join("cert.toml"), "not valid toml = [").unwrap(),
        Broken::Journal => fs::write(
            slot.join(record.generation_name()).join("operation.toml"),
            "not valid toml = [",
        )
        .unwrap(),
    }
    record
}

fn assert_corrupt(error: &IssueError, file: StoreFile) {
    assert!(
        matches!(
            error,
            IssueError::Store(CertStoreError::Corrupt { file: actual, .. }) if *actual == file
        ),
        "unexpected error: {error:?}"
    );
}

#[derive(Debug, Default)]
struct Captured {
    renew: Vec<String>,
    deploy: Vec<String>,
    unreadable: Vec<(String, StageKind, StoreFile)>,
}

struct Tasks(Arc<Mutex<Captured>>);

fn note_unreadable(captured: &mut Captured, unreadable: Vec<Unreadable>, expected: StageKind) {
    for failed in unreadable {
        assert_eq!(failed.stage, expected);
        let file = match &failed.error {
            IssueError::Store(CertStoreError::Corrupt { file, .. }) => *file,
            other => panic!("unexpected unreadable error: {other:?}"),
        };
        captured
            .unreadable
            .push((failed.name.as_str().to_owned(), failed.stage, file));
    }
}

#[async_trait::async_trait(?Send)]
impl aster_acme::maintenance::AutomaticTasks for Tasks {
    type Renewals = ();
    type Deployments = ();

    async fn renew(
        &self,
        candidates: Vec<aster_acme::issuance::Generation>,
        unreadable: Vec<Unreadable>,
        _: &CancellationToken,
    ) {
        let mut captured = self.0.lock().unwrap();
        captured.renew = candidates
            .iter()
            .map(|generation| generation.record.name.as_str().to_owned())
            .collect();
        note_unreadable(&mut captured, unreadable, StageKind::Renewal);
    }

    async fn deploy(
        &self,
        candidates: Vec<aster_acme::issuance::Generation>,
        unreadable: Vec<Unreadable>,
        _: &CancellationToken,
    ) {
        let mut captured = self.0.lock().unwrap();
        captured.deploy = candidates
            .iter()
            .map(|generation| generation.record.name.as_str().to_owned())
            .collect();
        note_unreadable(&mut captured, unreadable, StageKind::Deployment);
    }
}

async fn cycle_with_tasks(f: &Fixture) -> (aster_acme::maintenance::Report, Captured) {
    let captured = Arc::new(Mutex::new(Captured::default()));
    let tasks = Tasks(Arc::clone(&captured));
    let report = aster_acme::maintenance::run_cycle(
        &f.store,
        &HttpPool::default(),
        &options(),
        &CancellationToken::new(),
        None,
        &tasks,
    )
    .await
    .unwrap();
    let captured = captured.lock().unwrap();
    (
        report.ari,
        Captured {
            renew: captured.renew.clone(),
            deploy: captured.deploy.clone(),
            unreadable: captured.unreadable.clone(),
        },
    )
}

#[tokio::test]
async fn ari_stage_reports_an_unreadable_certificate_and_refreshes_the_healthy_one() {
    for broken in Broken::ALL {
        let f = fixture().await;
        let healthy = completed(&f, "healthy").await;
        let missing = corrupt(&f, "broken", broken).await;
        directory(&f, true).await;
        ari(&f, &healthy, response()).await;
        let report = cycle(&f).await;
        assert_eq!(report.entries.len(), 2, "{broken:?}");
        let first = &report.entries[0];
        assert_eq!(first.name, missing.name);
        assert!(first.operation_id.is_none());
        match &first.outcome {
            aster_acme::maintenance::Outcome::Unreadable { stage, error } => {
                assert_eq!(*stage, StageKind::Ari);
                assert_corrupt(error, broken.file());
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(matches!(
            report.entries[1].outcome,
            aster_acme::maintenance::Outcome::Refresh(
                aster_acme::renewal::refresh::RefreshStatus::Refreshed
            )
        ));
        assert_eq!(count(&f, "/ari/").await, 1);
    }
}

#[tokio::test]
async fn renewal_stage_skips_the_unreadable_certificate_and_renews_the_healthy_one() {
    for broken in Broken::ALL {
        let f = fixture().await;
        let healthy = completed(&f, "healthy").await;
        let missing = corrupt(&f, "broken", broken).await;
        let mut due = read(&f, &healthy).await;
        let now = OffsetDateTime::now_utc();
        due.renewal.as_mut().unwrap().renew_at = now - time::Duration::seconds(1);
        due.renewal.as_mut().unwrap().next_check_at = Some(now + time::Duration::days(1));
        save(&f, &due).await;
        let (_, captured) = cycle_with_tasks(&f).await;
        assert_eq!(captured.renew, ["healthy"], "{broken:?}");
        let renewal_unreadable = captured
            .unreadable
            .iter()
            .filter(|(_, stage, _)| *stage == StageKind::Renewal)
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            renewal_unreadable,
            [("broken".to_owned(), StageKind::Renewal, broken.file())],
            "{broken:?}"
        );
        assert_eq!(missing.name.as_str(), "broken");
    }
}

#[tokio::test]
async fn deployment_stage_skips_the_unreadable_certificate_and_retries_the_healthy_one() {
    for broken in Broken::ALL {
        let f = fixture().await;
        let healthy = completed(&f, "healthy").await;
        let missing = corrupt(&f, "broken", broken).await;
        let now = OffsetDateTime::now_utc();
        let mut saved = read(&f, &healthy).await;
        saved.renewal.as_mut().unwrap().next_check_at = Some(now + time::Duration::days(1));
        save(&f, &saved).await;
        let slot = f.store.slot(&healthy.name);
        let mut config = crate::issuance::selection(&slot).unwrap();
        config
            .cert
            .deployments
            .push(crate::issuance::DeploymentBinding {
                permissions: crate::issuance::DeploymentPermissions::default(),
                id: "service".into(),
                target: crate::issuance::DeploymentTarget::Directory {
                    path: f.temp.path().join("deployed"),
                },
                reload_command: Vec::new(),
                timeout_seconds: 30,
                max_retries: 0,
                checkpoint: aster_acme::deployment::DeploymentCheckpoint {
                    generation: None,
                    pending_generation: None,
                    phase: aster_acme::deployment::DeploymentPhase::Configured,
                    attempts: 0,
                    backoff: aster_acme_core::retry::Backoff::default(),
                    last_error: None,
                },
            });
        crate::issuance::write_selection(&slot, &config).unwrap();
        let (_, captured) = cycle_with_tasks(&f).await;
        assert_eq!(captured.deploy, ["healthy"], "{broken:?}");
        let deployment_unreadable = captured
            .unreadable
            .iter()
            .filter(|(_, stage, _)| *stage == StageKind::Deployment)
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            deployment_unreadable,
            [("broken".to_owned(), StageKind::Deployment, broken.file())],
            "{broken:?}"
        );
        assert_eq!(missing.name.as_str(), "broken");
    }
}
