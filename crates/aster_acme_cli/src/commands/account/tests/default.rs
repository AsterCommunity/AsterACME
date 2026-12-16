use crate::commands::account::args::AccountCommand;
use aster_acme::storage::account::KeyAccess;
use aster_acme_core::account::AccountRecordState;
use aster_acme_protocol::url::AcmeUrl;

#[tokio::test]
async fn default_without_a_name_in_automation_fails_without_selecting_the_default() {
    use crate::commands::account::{args::AccountArgs, execute};
    let temp = tempfile::tempdir().unwrap();
    let error = execute::execute(
        AccountCommand::Default(crate::commands::account::args::LocalTargetArgs {
            identity: crate::commands::account::args::NameArgs {
                positional_name: None,
                ..crate::commands::account::args::NameArgs::default()
            },
            local: AccountArgs {
                local: crate::common::args::LocalArgs {
                    data_dir: Some(temp.path().into()),
                    json: true,
                },
                ..AccountArgs::default()
            }
            .into(),
        }),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("default <NAME>"));
    assert!(!temp.path().join("accounts").exists());
}

#[tokio::test]
async fn switch_edits_config_and_uses_the_named_accounts_ca_offline() {
    use crate::commands::account::{args::AccountArgs, execute, report::AccountReport};
    use aster_acme::storage::account::{AccountKeyStore, AccountStore};

    use aster_acme_cli_storage::account::CliAccountStore;
    use std::time::Duration;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    std::fs::write(
        &path,
        "# user config\nversion=1\n[config]\ndefault_account='default' # selected\n",
    )
    .unwrap();
    let ca = AcmeUrl::new("https://custom.invalid/directory").unwrap();
    let store = CliAccountStore::open(temp.path(), "work", Duration::from_secs(1)).unwrap();
    let thumb = store
        .signer(&ca, "work", KeyAccess::Create(None))
        .await
        .unwrap()
        .jwk()
        .unwrap()
        .thumbprint()
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let options = || AccountArgs {
        local: crate::common::args::LocalArgs {
            data_dir: Some(temp.path().into()),
            ..Default::default()
        },
        ..AccountArgs::default()
    };
    assert!(
        execute::execute(
            AccountCommand::Default(crate::commands::account::args::LocalTargetArgs {
                identity: crate::commands::account::args::NameArgs {
                    positional_name: Some("work".into()),
                    ..crate::commands::account::args::NameArgs::default()
                },
                local: options().into()
            }),
            &crate::common::context::CommandContext::new(true)
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let mut record = store.load(&ca, &thumb).await.unwrap().unwrap();
    record.state = AccountRecordState::Registered;
    record.account_url = Some(AcmeUrl::new("https://custom.invalid/account/1").unwrap());
    store.save(&record).await.unwrap();
    let result = execute::execute(
        AccountCommand::Default(crate::commands::account::args::LocalTargetArgs {
            identity: crate::commands::account::args::NameArgs {
                positional_name: Some("work".into()),
                ..crate::commands::account::args::NameArgs::default()
            },
            local: options().into(),
        }),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    assert!(matches!(result, AccountReport::Switched { directory, .. } if directory == ca));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# selected") && text.contains("# user config"));
    assert_eq!(
        crate::config::load(temp.path())
            .await
            .unwrap()
            .default_account
            .as_deref(),
        Some("work")
    );
    let result = execute::execute(
        AccountCommand::Show {
            verify: false,
            profiles: false,
            options: options().into(),
        },
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    assert!(
        matches!(result, AccountReport::Local(local) if local.name == "work" && local.directory == ca)
    );
    let mut wrong_ca = options();
    wrong_ca.selection.ca_directory = Some("https://another.invalid/directory".into());
    assert!(
        execute::execute(
            AccountCommand::Show {
                verify: false,
                profiles: false,
                options: wrong_ca.into()
            },
            &crate::common::context::CommandContext::new(true)
        )
        .await
        .is_err()
    );
}
