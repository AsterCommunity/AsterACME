use crate::app::{Args, Command};
use crate::commands::account::args::AccountCommand;
use clap::Parser;

#[test]
fn all_single_account_commands_share_positional_and_named_targets() {
    use crate::commands::account::args::AccountArgs;
    for command in [
        "show",
        "default",
        "register",
        "recover",
        "remove",
        "update",
        "rotate-key",
    ] {
        for target in [vec!["work"], vec!["--name", "work"]] {
            let mut argv = vec!["aster-acme", "account", command];
            argv.extend(target);
            argv.push("--json");
            let parsed = Args::try_parse_from(argv).unwrap();
            let Command::Account { command } = parsed.command else {
                panic!("expected account");
            };
            let options: AccountArgs = match command {
                AccountCommand::Show { options, .. } | AccountCommand::Recover(options) => {
                    options.into()
                }
                AccountCommand::Default(options) => options.into(),
                AccountCommand::Remove(options) => options.into(),
                AccountCommand::Register(options) => options.into(),
                AccountCommand::Update(options) => options.network.into(),
                AccountCommand::RotateKey(options) => options.network.into(),
                AccountCommand::List(_) => panic!("list has no target"),
            };
            assert_eq!(options.selection.name.as_deref(), Some("work"));
            assert!(options.local.json);
        }
        let conflict =
            Args::try_parse_from(["aster-acme", "account", command, "work", "--name", "other"]);
        assert!(matches!(
            conflict.err().unwrap().kind(),
            clap::error::ErrorKind::ArgumentConflict
        ));
        for invalid in ["", "../bad", "space name", &"x".repeat(65)] {
            assert!(Args::try_parse_from(["aster-acme", "account", command, invalid]).is_err());
            assert!(
                Args::try_parse_from(["aster-acme", "account", command, "--name", invalid])
                    .is_err()
            );
        }
    }
    assert!(Args::try_parse_from(["aster-acme", "account", "list", "work"]).is_err());
    assert!(Args::try_parse_from(["aster-acme", "account", "list", "--name", "work"]).is_err());
    assert!(Args::try_parse_from(["aster-acme", "version", "work"]).is_err());
    assert!(Args::try_parse_from(["aster-acme", "version", "--json"]).is_ok());
}

#[tokio::test]
async fn existing_account_commands_reject_missing_names_before_prompts_keys_or_http() {
    let temp = tempfile::tempdir().unwrap();
    crate::config::load(temp.path()).await.unwrap();
    for command in [
        "show",
        "recover",
        "default",
        "remove",
        "update",
        "rotate-key",
    ] {
        let parsed = Args::try_parse_from([
            "aster-acme",
            "account",
            command,
            "missing",
            "--data-dir",
            temp.path().to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        let Command::Account { command } = parsed.command else {
            panic!("expected account");
        };
        let error = crate::commands::account::execute::execute(
            command,
            &crate::common::context::CommandContext::new(true),
        )
        .await
        .err()
        .unwrap();
        assert!(
            error
                .to_string()
                .contains("No local account named 'missing'"),
            "{error}"
        );
        assert!(!error.to_string().contains("confirmation"));
        assert!(!temp.path().join("accounts/missing").exists());
    }
}
