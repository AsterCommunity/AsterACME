mod failed;
use crate::commands::cert::removal::*;
use aster_acme::issuance::{CertificateName, IssueRequest};
use aster_acme::storage::account::{AccountKeyStore, AccountStore};
use aster_acme_cli_storage::account::CliAccountStore;
use aster_acme_core::{account::AccountRecordState, protocol::AccountStatus};
use aster_acme_protocol::url::AcmeUrl;

#[tokio::test]
async fn local_removal_requires_confirmation_preserves_cancelled_files_and_needs_no_account() {
    let temp = tempfile::tempdir().unwrap();
    let directory = AcmeUrl::new("https://127.0.0.1:1/directory").unwrap();
    let accounts = CliAccountStore::open(temp.path(), "default").unwrap();
    let signer = accounts
        .signer(
            &directory,
            "default",
            aster_acme::storage::account::KeyAccess::Create(None),
        )
        .await
        .unwrap();
    let thumb = signer.jwk().unwrap().thumbprint().unwrap();
    let mut account = accounts.load(&directory, &thumb).await.unwrap().unwrap();
    account.state = AccountRecordState::Registered;
    account.last_status = Some(AccountStatus::Valid);
    account.account_url = Some(AcmeUrl::new("https://127.0.0.1:1/account").unwrap());
    let store = CliIssueStore::new(temp.path().into());
    let name = CertificateName::new("example.com").unwrap();
    let session = store
        .create(
            &IssueRequest {
                chain_selection: None,
                challenge: aster_acme::challenge::ChallengeKind::Dns01,
                solver_id: "manual_dns".into(),
                solver_config: serde_json::Value::Object(serde_json::Map::default()),
                key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
                profile: None,
                name: name.clone(),
                identifiers: vec![aster_acme::identifier::Identifier::Dns(
                    aster_acme::identifier::DnsIdentifier::new("example.com").unwrap(),
                )],
                account_name: "default".into(),
            },
            &account,
        )
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    let key = temp
        .path()
        .join("certs/example.com")
        .join(record.generation_name())
        .join("private-key.pk8");
    let before = std::fs::read(&key).unwrap();
    drop(session);
    // Local certificate removal must also work after its account was removed.
    accounts
        .remove(&accounts.metadata().await.unwrap().unwrap())
        .await
        .unwrap();
    let target = || SavedTargetArgs {
        identity: crate::commands::cert::args::CertificateNameArgs {
            name: Some("example.com".into()),
            named_name: None,
        },
        operation: None,
    };
    let local = || LocalArgs {
        data_dir: Some(temp.path().into()),
        json: true,
    };
    let error = execute(
        target(),
        None,
        false,
        local(),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("use --yes"));
    assert_eq!(std::fs::read(&key).unwrap(), before);
    assert_eq!(store.query(IssueQuery::default()).await.unwrap().len(), 1);
    execute(
        target(),
        None,
        true,
        local(),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    assert!(!key.exists());
    assert_eq!(store.query(IssueQuery::default()).await.unwrap().len(), 0);
    assert!(
        execute(
            target(),
            None,
            true,
            local(),
            &crate::common::context::CommandContext::new(true)
        )
        .await
        .is_err()
    );
    assert!(!temp.path().join("accounts/default/account.toml").exists());
}

#[tokio::test]
async fn interrupted_all_removal_reruns_after_its_in_use_generation_is_gone() {
    let temp = tempfile::tempdir().unwrap();
    let directory = AcmeUrl::new("https://127.0.0.1:1/directory").unwrap();
    let accounts = CliAccountStore::open(temp.path(), "default").unwrap();
    let signer = accounts
        .signer(
            &directory,
            "default",
            aster_acme::storage::account::KeyAccess::Create(None),
        )
        .await
        .unwrap();
    let thumb = signer.jwk().unwrap().thumbprint().unwrap();
    let mut account = accounts.load(&directory, &thumb).await.unwrap().unwrap();
    account.state = AccountRecordState::Registered;
    account.last_status = Some(AccountStatus::Valid);
    account.account_url = Some(AcmeUrl::new("https://127.0.0.1:1/account").unwrap());
    let store = CliIssueStore::new(temp.path().into());
    let session = store
        .create(
            &IssueRequest {
                chain_selection: None,
                challenge: aster_acme::challenge::ChallengeKind::Dns01,
                solver_id: "manual_dns".into(),
                solver_config: serde_json::Value::Object(serde_json::Map::default()),
                key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
                profile: None,
                name: CertificateName::new("example.com").unwrap(),
                identifiers: vec![aster_acme::identifier::Identifier::Dns(
                    aster_acme::identifier::DnsIdentifier::new("example.com").unwrap(),
                )],
                account_name: "default".into(),
            },
            &account,
        )
        .await
        .unwrap();
    let record = session.generation().await.unwrap().record;
    drop(session);
    let slot = temp.path().join("certs/example.com");
    std::fs::remove_dir_all(slot.join(record.generation_name())).unwrap();
    let marker = slot.join(".removing");
    std::fs::write(&marker, b"all\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let target = SavedTargetArgs {
        identity: crate::commands::cert::args::CertificateNameArgs {
            name: Some("example.com".into()),
            named_name: None,
        },
        operation: None,
    };
    let local = LocalArgs {
        data_dir: Some(temp.path().into()),
        json: true,
    };
    execute(
        target,
        Some(RemovalScope::All),
        true,
        local,
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    assert!(!slot.exists());
}
