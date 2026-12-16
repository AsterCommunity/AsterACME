use crate::app::{Args, Command};
use crate::commands::account::args::AccountCommand;
use crate::common::args::{HttpArgs, LocalArgs};
use aster_acme::storage::account::KeyAccess;
use aster_acme::storage::query::AccountQuery;
use aster_acme_core::account::{AccountRecordState, DeactivationState};
use aster_acme_protocol::url::AcmeUrl;
use clap::Parser;

#[tokio::test]
async fn remove_requires_confirmation_clears_matching_default_and_never_connects() {
    use crate::commands::account::{args::RemoveArgs, execute, render};
    use aster_acme::storage::account::AccountKeyStore;
    use aster_acme_cli_storage::account::CliAccountStore;
    use std::time::Duration;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca = AcmeUrl::new(&format!(
        "https://{}/directory",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    crate::config::load(temp.path()).await.unwrap();
    crate::config::persist(
        temp.path().join("config.toml"),
        Some("personal".into()),
        None,
    )
    .await
    .unwrap();
    let store = CliAccountStore::open(temp.path(), "personal", Duration::from_secs(1)).unwrap();
    store
        .signer(&ca, "personal", KeyAccess::Create(None))
        .await
        .unwrap();
    let args = |yes| RemoveArgs {
        yes,
        deactivate: false,
        network_only_http: HttpArgs::default(),
        target: crate::commands::account::args::LocalTargetArgs {
            identity: crate::commands::account::args::NameArgs {
                positional_name: Some("personal".into()),
                ..crate::commands::account::args::NameArgs::default()
            },
            local: LocalArgs {
                data_dir: Some(temp.path().into()),
                json: true,
            },
        },
    };
    let before = std::fs::read(temp.path().join("accounts/personal/account-key.pk8")).unwrap();
    assert!(
        execute::execute(
            AccountCommand::Remove(args(false)),
            &crate::common::context::CommandContext::new(true)
        )
        .await
        .err()
        .unwrap()
        .to_string()
        .contains("--yes")
    );
    assert_eq!(
        std::fs::read(temp.path().join("accounts/personal/account-key.pk8")).unwrap(),
        before
    );
    let report = execute::execute(
        AccountCommand::Remove(args(true)),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    assert_eq!(render::tests::json_value(&report)["removed_locally"], true);
    assert_eq!(
        render::tests::json_value(&report)["ca_request_performed"],
        false
    );
    assert!(!temp.path().join("accounts/personal").exists());
    assert_eq!(
        crate::config::load(temp.path())
            .await
            .unwrap()
            .default_account,
        None
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn deactivate_requires_confirmation_and_retains_identity_on_discovery_failure() {
    use crate::commands::account::{args::RemoveArgs, execute};
    use aster_acme::storage::account::{AccountKeyStore, AccountStore};

    use aster_acme_cli_storage::account::CliAccountStore;
    use std::time::Duration;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca = AcmeUrl::new(&format!(
        "https://{}/directory",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    crate::config::load(temp.path()).await.unwrap();
    let store = CliAccountStore::open(temp.path(), "default", Duration::from_secs(1)).unwrap();
    let thumb = store
        .signer(&ca, "default", KeyAccess::Create(None))
        .await
        .unwrap()
        .jwk()
        .unwrap()
        .thumbprint()
        .unwrap();
    let mut record = store.load(&ca, &thumb).await.unwrap().unwrap();
    record.state = AccountRecordState::Registered;
    record.account_url = Some(AcmeUrl::new("https://ca.example/account/1").unwrap());
    store.save(&record).await.unwrap();
    let paths = [
        temp.path().join("config.toml"),
        temp.path().join("accounts/default/account.toml"),
        temp.path().join("accounts/default/account-key.pk8"),
    ];
    let before = paths.each_ref().map(|path| std::fs::read(path).unwrap());
    let args = |yes| RemoveArgs {
        yes,
        deactivate: true,
        network_only_http: crate::common::args::HttpArgs {
            request_timeout: Some(1),
            ..Default::default()
        },
        target: crate::commands::account::args::LocalTargetArgs {
            identity: crate::commands::account::args::NameArgs {
                positional_name: None,
                name: Some("default".into()),
            },
            local: LocalArgs {
                data_dir: Some(temp.path().into()),
                json: true,
            },
        },
    };
    let error = execute::execute(
        AccountCommand::Remove(args(false)),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(
        error.contains("cannot be undone")
            && error.contains("--yes")
            && error.contains("default")
            && error.contains("https://ca.example/account/1")
    );
    assert_eq!(
        paths.each_ref().map(|path| std::fs::read(path).unwrap()),
        before
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    let peer = tokio::spawn(async move {
        let (stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop(stream);
    });
    assert!(
        execute::execute(
            AccountCommand::Remove(args(true)),
            &crate::common::context::CommandContext::new(true)
        )
        .await
        .is_err()
    );
    peer.await.unwrap();
    assert_eq!(
        store.load(&ca, &thumb).await.unwrap().unwrap().deactivation,
        DeactivationState::NotRequested
    );
    assert_eq!(std::fs::read(&paths[2]).unwrap(), before[2]);
}

#[tokio::test]
async fn confirmed_deactivation_is_local_and_cannot_be_switched_to_active_use() {
    use crate::commands::account::{args::RemoveArgs, execute, render};
    use aster_acme::storage::account::{AccountKeyStore, AccountStore};

    use aster_acme_cli_storage::account::CliAccountStore;
    use std::time::Duration;
    let ca = AcmeUrl::new("https://unreachable.invalid/directory").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "old", Duration::from_secs(1)).unwrap();
    let thumb = store
        .signer(&ca, "old", KeyAccess::Create(None))
        .await
        .unwrap()
        .jwk()
        .unwrap()
        .thumbprint()
        .unwrap();
    let mut record = store.load(&ca, &thumb).await.unwrap().unwrap();
    record.state = AccountRecordState::Registered;
    record.account_url = Some(AcmeUrl::new("https://unreachable.invalid/account/1").unwrap());
    record.last_status = Some(aster_acme_core::protocol::AccountStatus::Deactivated);
    record.deactivation = DeactivationState::Confirmed;
    store.save(&record).await.unwrap();
    let report = execute::execute(
        AccountCommand::Remove(RemoveArgs {
            yes: true,
            deactivate: true,
            network_only_http: HttpArgs::default(),
            target: crate::commands::account::args::LocalTargetArgs {
                identity: crate::commands::account::args::NameArgs {
                    positional_name: None,
                    name: Some("old".into()),
                },
                local: LocalArgs {
                    data_dir: Some(temp.path().into()),
                    json: true,
                },
            },
        }),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    assert_eq!(render::tests::json_value(&report)["verified"], false);
    assert_eq!(render::tests::json_value(&report)["deactivated"], true);
    assert!(
        execute::execute(
            AccountCommand::Default(crate::commands::account::args::LocalTargetArgs {
                identity: crate::commands::account::args::NameArgs {
                    positional_name: Some("old".into()),
                    ..crate::commands::account::args::NameArgs::default()
                },
                local: LocalArgs {
                    data_dir: Some(temp.path().into()),
                    json: true
                }
            }),
            &crate::common::context::CommandContext::new(true)
        )
        .await
        .is_err()
    );
    // `remove --deactivate` deletes the local identity entirely: the CA-side
    // deactivation is already confirmed, so nothing can be switched back on.
    let listed = aster_acme_cli_storage::inventory::query_accounts(
        temp.path().into(),
        AccountQuery::default(),
    )
    .await
    .unwrap();
    assert!(listed.is_empty());
    assert!(!temp.path().join("accounts/old").exists());
}

#[tokio::test]
async fn confirmed_rotation_is_committed_locally_even_when_directory_is_unreachable() {
    use aster_acme::storage::account::{AccountKeyStore, AccountRotationStore};
    use aster_acme_cli_storage::account::CliAccountStore;
    let temp = tempfile::tempdir().unwrap();
    let directory = AcmeUrl::new("https://127.0.0.1:1/directory").unwrap();
    let store =
        CliAccountStore::open(temp.path(), "work", std::time::Duration::from_secs(1)).unwrap();
    let key = store
        .signer(&directory, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let mut record = store.metadata().await.unwrap().unwrap();
    record.state = AccountRecordState::Registered;
    record.last_status = Some(aster_acme_core::protocol::AccountStatus::Valid);
    record.account_url = Some(AcmeUrl::new("https://127.0.0.1:1/account").unwrap());
    store.save(&record).await.unwrap();
    let session = store.rotation(&directory).await.unwrap();
    let next = session.stage(None).await.unwrap();
    let thumb = next.jwk().unwrap().thumbprint().unwrap();
    assert_ne!(key.jwk().unwrap().thumbprint().unwrap(), thumb);
    record.key_rotation = Some(aster_acme_core::account::KeyRotation {
        new_thumbprint: thumb.clone(),
        phase: aster_acme_core::account::KeyRotationPhase::Confirmed,
    });
    session.save(&record).await.unwrap();
    drop(session);
    let parsed = Args::try_parse_from([
        "aster-acme",
        "account",
        "rotate-key",
        "work",
        "--yes",
        "--json",
        "--data-dir",
        temp.path().to_str().unwrap(),
    ])
    .unwrap();
    let Command::Account { command } = parsed.command else {
        panic!("account");
    };
    let report = crate::commands::account::execute::execute(
        command,
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    let crate::commands::account::report::AccountReport::KeyRotated { record, .. } = report else {
        panic!("rotation");
    };
    assert_eq!(record.key_thumbprint, thumb);
    assert!(record.key_rotation.is_none());
    assert_eq!(
        store.metadata().await.unwrap().unwrap().key_thumbprint,
        thumb
    );
}
