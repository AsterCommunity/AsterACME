use crate::app::{Args, Command};
use clap::{CommandFactory, Parser};

#[test]
fn confirmation_and_bypass_flags_exist_only_on_their_own_commands() {
    let root = Args::command();
    for (group, commands) in [
        (
            "account",
            vec![
                "list",
                "show",
                "default",
                "register",
                "recover",
                "update",
                "rotate-key",
                "remove",
            ],
        ),
        ("cert", vec!["issue", "renew", "list", "show"]),
    ] {
        for name in commands {
            let command = root
                .find_subcommand(group)
                .unwrap()
                .find_subcommand(name)
                .unwrap();
            let longs = command
                .get_arguments()
                .filter_map(clap::Arg::get_long)
                .collect::<Vec<_>>();
            assert_eq!(
                longs.contains(&"yes"),
                matches!(
                    (group, name),
                    ("account", "register" | "update" | "rotate-key" | "remove")
                        | ("cert", "issue" | "renew")
                ),
                "{group} {name}"
            );
            assert!(!longs.contains(&"skip-dns-check"));
            assert_eq!(
                longs.contains(&"accept-terms"),
                (group, name) == ("account", "register")
            );
            assert!(longs.contains(&"json") && longs.contains(&"data-dir"));
            if let Some(yes) = command
                .get_arguments()
                .find(|arg| arg.get_long() == Some("yes"))
            {
                assert_eq!(yes.get_short(), Some('y'));
            }
            assert!(!longs.contains(&"config") && !longs.contains(&"solver"));
        }
    }
}

#[test]
fn account_contact_and_certificate_target_short_options_are_consistent() {
    for command in ["register", "update"] {
        assert!(
            Args::try_parse_from([
                "aster-acme",
                "account",
                command,
                "work",
                "-m",
                "a@example.com",
                "-y"
            ])
            .is_ok()
        );
    }
    for target in [
        vec!["example.com"],
        vec!["-n", "example.com"],
        vec!["--name", "example.com"],
    ] {
        assert!(
            Args::try_parse_from(["aster-acme", "cert", "show"].into_iter().chain(target)).is_ok()
        );
    }
    assert!(
        Args::try_parse_from([
            "aster-acme",
            "cert",
            "show",
            "example.com",
            "-n",
            "other.example"
        ])
        .is_err()
    );
    for invalid in ["../escape", "a/b", ""] {
        assert!(Args::try_parse_from(["aster-acme", "cert", "show", invalid]).is_err());
        assert!(
            Args::try_parse_from([
                "aster-acme",
                "cert",
                "issue",
                "-d",
                "example.com",
                "-a",
                invalid
            ])
            .is_err()
        );
    }
}

#[test]
fn json_and_yes_do_not_imply_terms_force_or_other_confirmation() {
    let parsed = Args::try_parse_from([
        "aster-acme",
        "account",
        "register",
        "work",
        "--yes",
        "--json",
    ])
    .unwrap();
    let Command::Account { command } = parsed.command else {
        panic!("expected account");
    };
    let crate::commands::account::args::AccountCommand::Register(args) = command else {
        panic!("expected register");
    };
    assert!(args.yes);
    assert!(!args.accept_terms);
    assert!(!args.auto_accept_new_terms);
    let parsed = Args::try_parse_from([
        "aster-acme",
        "cert",
        "issue",
        "-d",
        "example.com",
        "--json",
        "-c",
        "manual_dns",
    ])
    .unwrap();
    let Command::Cert { command } = parsed.command else {
        panic!("expected cert");
    };
    let crate::commands::cert::args::CertCommand::Issue(args) = command else {
        panic!("expected issue");
    };
    assert!(!args.run.yes);
}

#[test]
fn account_key_choices_share_certificate_spellings_and_only_apply_to_registration_or_rotation() {
    use crate::commands::account::args::AccountCommand;
    use aster_acme::crypto::key_algorithm::KeyAlgorithm;
    for algorithm in KeyAlgorithm::ALL.iter().copied() {
        for command in ["register", "rotate-key"] {
            let args =
                Args::try_parse_from(["aster-acme", "account", command, "-k", algorithm.as_str()])
                    .unwrap();
            let Command::Account { command } = args.command else {
                panic!("expected account");
            };
            let choice = match command {
                AccountCommand::Register(args) => args.key_algorithm,
                AccountCommand::RotateKey(args) => args.key_algorithm,
                _ => panic!("wrong command"),
            };
            assert_eq!(choice, Some(algorithm));
        }
    }
    for command in ["register", "rotate-key"] {
        for unsupported in ["rsa-1024", "ec-256", "ES256", "unknown"] {
            assert!(
                Args::try_parse_from(["aster-acme", "account", command, "--key-type", unsupported])
                    .is_err()
            );
        }
    }
    for command in ["show", "list", "recover", "default", "remove", "update"] {
        assert!(
            Args::try_parse_from(["aster-acme", "account", command, "--key-type", "ecdsa-p256"])
                .is_err()
        );
    }
}

#[test]
fn data_directory_uses_the_documented_environment_variable() {
    let command = Args::command();
    let command = command
        .find_subcommand("cert")
        .and_then(|cert| cert.find_subcommand("list"))
        .expect("cert list composes the shared local arguments");
    let arg = command
        .get_arguments()
        .find(|argument| argument.get_long() == Some("data-dir"))
        .expect("shared local arguments expose --data-dir");
    assert_eq!(
        arg.get_env(),
        Some(std::ffi::OsStr::new("ASTER_ACME_DATA_DIR"))
    );
}
