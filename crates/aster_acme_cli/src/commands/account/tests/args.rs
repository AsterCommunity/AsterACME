use crate::app::{Args, Command};
use crate::commands::account::args::AccountCommand;
use clap::Parser;

#[test]
fn list_http_options_require_explicit_verification() {
    for command in [
        vec!["aster-acme", "account", "list", "--request-timeout", "1"],
        vec!["aster-acme", "account", "list", "--user-agent", "client"],
    ] {
        assert!(Args::try_parse_from(command).is_err());
    }
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "account",
            "list",
            "--verify",
            "--request-timeout",
            "1",
            "--json"
        ])
        .is_ok()
    );
}

#[test]
fn list_and_deactivate_expose_only_their_own_arguments() {
    assert!(Args::try_parse_from(["aster-acme", "account", "list", "--json"]).is_ok());
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "account",
            "remove",
            "--name",
            "work",
            "--yes",
            "--json"
        ])
        .is_ok()
    );
    for flags in [
        vec!["--contact", "you@example.com"],
        vec!["--accept-terms"],
        vec!["--eab-kid", "id"],
        vec!["--verify"],
    ] {
        let mut command = vec!["aster-acme", "account", "remove"];
        command.extend(flags);
        assert!(Args::try_parse_from(command).is_err());
    }
    for flag in [
        "--name",
        "--ca",
        "--ca-directory",
        "--user-agent",
        "--request-timeout",
        "--yes",
        "--accept-terms",
    ] {
        assert!(Args::try_parse_from(["aster-acme", "account", "list", flag, "value"]).is_err());
    }
}

#[test]
fn command_specific_options_are_rejected_by_unrelated_commands() {
    for command in ["recover", "show", "default"] {
        for arguments in [
            vec!["--accept-terms"],
            vec!["--auto-accept-new-terms"],
            vec!["--yes"],
            vec!["--contact", "you@example.com"],
            vec!["--eab-kid", "id"],
            vec!["--eab-key-file", "key"],
        ] {
            let mut argv = vec!["aster-acme", "account", command];
            argv.extend(arguments);
            assert!(Args::try_parse_from(argv).is_err());
        }
    }
    for flag in [
        "--user-agent",
        "--request-timeout",
        "--name",
        "--ca",
        "--ca-directory",
    ] {
        assert!(
            Args::try_parse_from(["aster-acme", "account", "default", "work", flag, "value"])
                .is_err()
        );
    }
    for flag in ["--user-agent", "--request-timeout"] {
        let value = if flag == "--request-timeout" {
            "10"
        } else {
            "client/1"
        };
        assert!(Args::try_parse_from(["aster-acme", "account", "show", flag, value]).is_err());
        assert!(
            Args::try_parse_from(["aster-acme", "account", "show", "--verify", flag, value])
                .is_ok()
        );
    }
    for old in ["--directory", "--server", "--ca-url", "--config"] {
        assert!(Args::try_parse_from(["aster-acme", "account", "register", old, "value"]).is_err());
    }
    for ca in ["letsencrypt", "zerossl", "google"] {
        assert!(Args::try_parse_from(["aster-acme", "account", "register", "--ca", ca]).is_ok());
        assert!(
            Args::try_parse_from([
                "aster-acme",
                "account",
                "register",
                "--ca",
                ca,
                "--ca-directory",
                "https://custom.example/directory"
            ])
            .is_err()
        );
    }
}

#[test]
fn terms_delegation_flags_are_update_only_explicit_and_combinable() {
    for flag in ["--auto-accept-new-terms", "--clear-auto-accept-new-terms"] {
        let parsed =
            Args::try_parse_from(["aster-acme", "account", "update", "work", flag, "--json"])
                .unwrap();
        let Command::Account { command } = parsed.command else {
            panic!("expected account command");
        };
        let AccountCommand::Update(args) = command else {
            panic!("expected update command");
        };
        assert_eq!(
            args.auto_accept_new_terms,
            flag == "--auto-accept-new-terms"
        );
        assert_eq!(
            args.clear_auto_accept_new_terms,
            flag == "--clear-auto-accept-new-terms"
        );
        for command in ["show", "recover", "default", "remove", "rotate-key", "list"] {
            assert!(
                Args::try_parse_from(["aster-acme", "account", command, flag]).is_err(),
                "{command} must reject {flag}"
            );
        }
    }
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "account",
            "register",
            "--clear-auto-accept-new-terms"
        ])
        .is_err(),
        "only update can revoke the delegation"
    );
    // Granting and revoking the delegation stay mutually exclusive, in both
    // argument orders.
    for argv in [
        vec![
            "aster-acme",
            "account",
            "update",
            "work",
            "--auto-accept-new-terms",
            "--clear-auto-accept-new-terms",
        ],
        vec![
            "aster-acme",
            "account",
            "update",
            "work",
            "--clear-auto-accept-new-terms",
            "--auto-accept-new-terms",
        ],
    ] {
        let conflict = Args::try_parse_from(argv).err().unwrap();
        assert_eq!(conflict.kind(), clap::error::ErrorKind::ArgumentConflict);
    }
    // Scopes combine freely: every terms flag pairs with every contact and
    // profile switch in a single invocation.
    for terms in [
        vec![],
        vec!["--auto-accept-new-terms"],
        vec!["--clear-auto-accept-new-terms"],
    ] {
        for other in [
            vec!["-m", "you@example.com"],
            vec!["--clear-contacts"],
            vec!["--profile", "classic"],
            vec!["--clear-profile"],
        ] {
            let mut argv = vec!["aster-acme", "account", "update", "work", "--yes"];
            argv.extend(terms.clone());
            argv.extend(other.clone());
            Args::try_parse_from(argv.clone())
                .unwrap_or_else(|error| panic!("scopes must combine: {argv:?}: {error}"));
        }
    }
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "account",
            "update",
            "work",
            "-m",
            "you@example.com",
            "--profile",
            "classic",
            "--yes"
        ])
        .is_ok(),
        "contact and profile keep combining"
    );
}

#[test]
fn verify_is_an_explicit_show_only_option() {
    let args = Args::try_parse_from(["aster-acme", "account", "show", "--verify"]).unwrap();
    assert!(matches!(
        args.command,
        Command::Account { command } if matches!(command, AccountCommand::Show { verify: true, .. })
    ));
    let args = Args::try_parse_from(["aster-acme", "account", "show"]).unwrap();
    assert!(matches!(
        args.command,
        Command::Account { command } if matches!(command, AccountCommand::Show { verify: false, .. })
    ));
    for command in ["register", "recover", "default"] {
        assert!(Args::try_parse_from(["aster-acme", "account", command, "--verify"]).is_err());
    }
}

#[test]
fn parser_requires_commands_and_bounds_timeout_and_eab_pairs() {
    assert!(Args::try_parse_from(["aster-acme"]).is_err());
    for request_timeout in ["0", "301", "-1", "x"] {
        assert!(
            Args::try_parse_from([
                "aster-acme",
                "account",
                "register",
                "--request-timeout",
                request_timeout
            ])
            .is_err()
        );
    }
    for request_timeout in ["1", "300"] {
        assert!(
            Args::try_parse_from([
                "aster-acme",
                "account",
                "register",
                "--request-timeout",
                request_timeout
            ])
            .is_ok()
        );
    }
    assert!(
        Args::try_parse_from(["aster-acme", "account", "register", "--eab-kid", "id"]).is_err()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "account",
            "register",
            "--eab-key-file",
            "file"
        ])
        .is_err()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "account",
            "register",
            "--auto-accept-new-terms",
            "--ca-directory",
            "https://custom.example/directory",
            "--user-agent",
            "my client"
        ])
        .is_ok()
    );
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "account",
            "default",
            "work",
            "--data-dir",
            "data"
        ])
        .is_ok()
    );
    assert!(Args::try_parse_from(["aster-acme", "account", "default"]).is_ok());
}
