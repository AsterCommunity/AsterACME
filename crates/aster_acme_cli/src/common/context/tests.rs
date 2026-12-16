use crate::commands::account::args::AccountArgs;
use crate::commands::account::{
    args::{AccountCommand, CaArgs, NameArgs, RegisterArgs},
    execute,
};
use crate::common::args::{HttpArgs, LocalArgs};
use crate::common::context::*;
use aster_acme::storage::account::{AccountKeyStore, AccountStore};

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "One restart scenario: register, reload, override, then reject"
)]
async fn explicit_account_user_agent_survives_restart_and_temporary_override() {
    let temp = tempfile::tempdir().unwrap();
    let ca = "http://127.0.0.1:1/directory";
    let register = RegisterArgs {
        identity: NameArgs {
            name: Some("work".into()),
            ..NameArgs::default()
        },
        http: HttpArgs {
            user_agent: Some("AsterDrive/0.3.7".into()),
            ..HttpArgs::default()
        },
        ca: CaArgs {
            ca_directory: Some(ca.into()),
            ..CaArgs::default()
        },
        local: LocalArgs {
            data_dir: Some(temp.path().into()),
            json: true,
        },
        ..RegisterArgs::default()
    };
    // Discovery fails, but validated explicit intent must already be durable.
    assert!(
        execute::execute(
            AccountCommand::Register(register),
            &CommandContext::new(true)
        )
        .await
        .is_err()
    );
    let account_path = temp.path().join("accounts/work/account.toml");
    let text = std::fs::read_to_string(&account_path).unwrap();
    assert!(text.contains("user_agent = \"AsterDrive/0.3.7\""));
    let config = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    assert!(!config.contains("user_agent"));
    assert!(!config.contains("one-command"));
    let options = AccountArgs {
        local: crate::common::args::LocalArgs {
            data_dir: Some(temp.path().into()),
            ..Default::default()
        },
        selection: crate::common::context::AccountSelection {
            name: Some("work".into()),
            ..Default::default()
        },
        ..AccountArgs::default()
    };
    let context = CliSettings::load(options.local.data_dir.as_deref())
        .await
        .unwrap()
        .account(&options.selection)
        .await
        .unwrap();
    assert_eq!(
        context
            .transport_options(&options.http)
            .unwrap()
            .user_agent
            .as_deref(),
        Some("AsterDrive/0.3.7")
    );
    let override_options = AccountArgs {
        http: crate::common::args::HttpArgs {
            user_agent: Some("temporary/2".into()),
            ..Default::default()
        },
        ..AccountArgs::default()
    };
    assert_eq!(
        context
            .transport_options(&override_options.http)
            .unwrap()
            .user_agent
            .as_deref(),
        Some("temporary/2")
    );
    let invalid = AccountArgs {
        http: crate::common::args::HttpArgs {
            user_agent: Some("bad\nagent".into()),
            ..Default::default()
        },
        ..AccountArgs::default()
    };
    assert!(context.transport_options(&invalid.http).is_err());
    let key = context
        .store
        .signer(
            &context.directory,
            "work",
            aster_acme::storage::account::KeyAccess::Existing,
        )
        .await
        .unwrap();
    let record = context
        .store
        .load(
            &context.directory,
            &key.jwk().unwrap().thumbprint().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.user_agent.as_deref(), Some("AsterDrive/0.3.7"));
    assert_eq!(std::fs::read_to_string(&account_path).unwrap(), text);
}

#[tokio::test]
async fn default_user_agent_is_not_written_to_account_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let default_options = AccountArgs {
        local: crate::common::args::LocalArgs {
            data_dir: Some(temp.path().into()),
            ..Default::default()
        },
        selection: crate::common::context::AccountSelection {
            name: Some("plain".into()),
            ca_directory: Some("http://127.0.0.1:1/directory".into()),
        },
        ..AccountArgs::default()
    };
    let plain = CliSettings::load(default_options.local.data_dir.as_deref())
        .await
        .unwrap()
        .account(&default_options.selection)
        .await
        .unwrap();
    plain
        .store
        .signer(
            &plain.directory,
            "plain",
            aster_acme::storage::account::KeyAccess::Create(None),
        )
        .await
        .unwrap();
    assert_eq!(
        plain
            .transport_options(&default_options.http)
            .unwrap()
            .user_agent,
        None
    );
    assert!(
        !std::fs::read_to_string(temp.path().join("accounts/plain/account.toml"))
            .unwrap()
            .contains("user_agent")
    );
}
