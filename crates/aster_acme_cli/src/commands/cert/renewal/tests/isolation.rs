use crate::commands::cert::renewal::tests::LocalFixture;
use crate::commands::cert::report::RenewalResult;
use aster_acme::maintenance::{Outcome, StageKind};
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use aster_acme_cli_storage::issuance::{
    DeploymentDefinition, DeploymentPermissions, DeploymentTarget,
};

#[tokio::test]
async fn daemon_cycle_reports_an_unreadable_certificate_in_every_stage_and_keeps_healthy_work() {
    for (broken_file, journal) in [
        (StoreFile::Configuration, false),
        (StoreFile::Journal, true),
    ] {
        let fixture = LocalFixture::create().await;
        let healthy = fixture.seed("b-healthy", true).await;
        fixture.make_due(&healthy).await;
        let target = fixture.settings.data_dir.join("site");
        std::fs::create_dir_all(&target).unwrap();
        fixture
            .store
            .add_deployment(
                &healthy.name,
                DeploymentDefinition {
                    permissions: DeploymentPermissions::default(),
                    name: Some("service".into()),
                    target: DeploymentTarget::Directory { path: target },
                    reload_command: Vec::new(),
                    timeout_seconds: 1,
                    max_retries: 0,
                },
            )
            .await
            .unwrap();
        let broken = fixture.seed("a-broken", true).await;
        let slot = fixture
            .settings
            .data_dir
            .join("certs")
            .join(broken.name.as_str());
        if journal {
            std::fs::write(
                slot.join(broken.generation_name()).join("operation.toml"),
                "not valid toml = [",
            )
            .unwrap();
        } else {
            std::fs::write(slot.join("cert.toml"), "not valid toml = [").unwrap();
        }
        let report = fixture.daemon_cycle().await;

        let ari = report
            .ari
            .entries
            .iter()
            .find(|entry| entry.name == broken.name)
            .unwrap();
        match &ari.outcome {
            Outcome::Unreadable { stage, error } => {
                assert_eq!(*stage, StageKind::Ari);
                assert!(matches!(
                    error,
                    aster_acme::issuance::IssueError::Store(CertStoreError::Corrupt {
                        file,
                        ..
                    }) if *file == broken_file
                ));
            }
            other => panic!("unexpected ARI outcome: {other:?}"),
        }

        let renewal = report
            .renewals
            .entries
            .iter()
            .find(|entry| entry.name == broken.name.as_str())
            .unwrap();
        match &renewal.result {
            RenewalResult::Failed { message, hint } => {
                assert!(
                    message.contains("certificate configuration")
                        || message.contains("issuance journal")
                );
                assert!(hint.is_some());
            }
            other => panic!(
                "unexpected renewal result: {:?}",
                std::mem::discriminant(other)
            ),
        }
        assert!(
            report
                .renewals
                .entries
                .iter()
                .any(|entry| entry.name == healthy.name.as_str())
        );

        let deployment = report
            .deployment_retries
            .iter()
            .find(|entry| entry.name == broken.name.as_str())
            .unwrap();
        assert!(deployment.events.iter().any(|event| {
            event.message.contains("could not be read")
                && event.message.contains(broken.name.as_str())
        }));
        assert!(!report.ari.entries.is_empty());
    }
}
