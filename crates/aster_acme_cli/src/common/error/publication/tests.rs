//! Each publication and prompt failure gets its own recovery hint, identical in
//! human and JSON output, and never one chosen from the message text.
use crate::common::error::render;
use crate::common::session::Format;
use aster_acme::issuance::{
    InteractionPurpose, IssueError, ListenerFailure, ListenerKind, PublicationError,
};

/// Render the error both ways and return (human text, JSON message, JSON hint).
fn rendered(error: &IssueError) -> (String, String, String) {
    let human = render(error, Format::plain(false)).unwrap();
    let json: serde_json::Value =
        serde_json::from_str(&render(error, Format::plain(true)).unwrap()).unwrap();
    let hint = json["error"]["hint"].as_str().unwrap().to_owned();
    assert!(human.contains(&format!("Hint: {hint}")), "{human}");
    (
        human,
        json["error"]["message"].as_str().unwrap().to_owned(),
        hint,
    )
}

fn listener(kind: ListenerKind, port: u16, failure: ListenerFailure) -> IssueError {
    PublicationError::Listener {
        kind,
        address: ([0, 0, 0, 0], port).into(),
        failure,
    }
    .into()
}

#[test]
fn stopped_standalone_listener_points_to_its_address_and_port_not_the_webroot() {
    let (_, message, hint) = rendered(&listener(
        ListenerKind::Standalone,
        8080,
        ListenerFailure::Stopped,
    ));
    assert_eq!(
        message,
        "validation publication failed: HTTP-01 standalone listener on 0.0.0.0:8080 stopped unexpectedly"
    );
    assert_eq!(
        hint,
        "Check that 0.0.0.0:8080 is the intended HTTP-01 standalone listen address, that no other process uses port 8080, that this process may bind it, and that public port 80 reaches it. Saved challenge material is retained; resume with cert issue --resume <CERTIFICATE>."
    );
    assert!(!hint.contains("webroot"));
}

#[test]
fn tls_alpn_listener_failures_name_port_443_and_their_cause() {
    for (failure, message) in [
        (
            ListenerFailure::Bind {
                detail: "Address already in use".into(),
            },
            "cannot bind: Address already in use",
        ),
        (
            ListenerFailure::Address {
                detail: "bad descriptor".into(),
            },
            "cannot read its bound address: bad descriptor",
        ),
        (ListenerFailure::Stopped, "stopped unexpectedly"),
    ] {
        let (_, rendered_message, hint) = rendered(&listener(ListenerKind::TlsAlpn, 443, failure));
        assert_eq!(
            rendered_message,
            format!("validation publication failed: TLS-ALPN-01 listener on 0.0.0.0:443 {message}")
        );
        assert_eq!(
            hint,
            "Check that 0.0.0.0:443 is the intended TLS-ALPN-01 listen address, that no other process uses port 443, that this process may bind it, and that public port 443 reaches it. Saved challenge material is retained; resume with cert issue --resume <CERTIFICATE>."
        );
    }
}

#[test]
fn corrupted_tls_alpn_challenge_state_is_not_a_listen_address_problem() {
    let (_, message, hint) = rendered(&listener(
        ListenerKind::TlsAlpn,
        443,
        ListenerFailure::ChallengeTable,
    ));
    assert_eq!(
        message,
        "validation publication failed: TLS-ALPN-01 listener on 0.0.0.0:443 challenge table is unavailable"
    );
    assert_eq!(
        hint,
        "The TLS-ALPN-01 challenge state in this process was corrupted by an internal failure; the listen address needs no change. Run cert issue --resume <CERTIFICATE> again."
    );
}

#[test]
fn webroot_failures_keep_the_webroot_and_isolation_guidance() {
    let (_, message, hint) = rendered(
        &PublicationError::Webroot {
            detail: "Permission denied (os error 13)".into(),
        }
        .into(),
    );
    assert_eq!(
        message,
        "validation publication failed: webroot challenge file failed: Permission denied (os error 13)"
    );
    assert_eq!(
        hint,
        "Inspect the webroot file state and the exact path reported in the error. Retain any isolated cleanup entry until ownership can be verified, then correct the webroot state and retry/resume."
    );
}

#[test]
fn provider_profile_failures_name_the_saved_profile() {
    let (_, message, hint) = rendered(
        &PublicationError::Provider {
            profile: "cloudflare-prod".into(),
            detail: "not found".into(),
        }
        .into(),
    );
    assert_eq!(
        message,
        "validation publication failed: cannot load DNS provider profile 'cloudflare-prod': not found"
    );
    assert_eq!(
        hint,
        "Inspect provider show 'cloudflare-prod' and the permissions of its private TOML file, then resume the saved request with cert issue --resume <CERTIFICATE>. Publication receipts are retained."
    );
}

#[test]
fn prompt_failures_are_not_publication_failures_and_offer_noninteractive_resume() {
    let (_, message, hint) = rendered(&IssueError::Interaction {
        purpose: InteractionPurpose::ValidationConfirmation,
        detail: "terminal failed: broken pipe".into(),
    });
    assert_eq!(
        message,
        "validation confirmation prompt failed: terminal failed: broken pipe"
    );
    assert_eq!(
        hint,
        "The saved request is unchanged. Inspect its validation requirements with cert show <CERTIFICATE>, publish them, then run cert issue --resume <CERTIFICATE> --yes, or resume in an interactive terminal."
    );

    let (_, message, hint) = rendered(&IssueError::Interaction {
        purpose: InteractionPurpose::ChainSelection,
        detail: "prompt process failed".into(),
    });
    assert_eq!(
        message,
        "certificate chain selection prompt failed: prompt process failed"
    );
    assert_eq!(
        hint,
        "The certificate is issued and awaiting publication. Resume with cert issue --resume <CERTIFICATE> --chain <CHAIN> or --default-chain to choose without a prompt."
    );
}

/// Every `cert ...` command a hint suggests, with placeholders filled in;
/// `X or --flag` yields a second command with the last option replaced.
fn suggested_commands(hint: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    for start in hint.match_indices("cert ").map(|(index, _)| index) {
        let mut words = hint[start..]
            .split_whitespace()
            .map(|word| word.trim_end_matches(['.', ',', ';']))
            .peekable();
        let mut command = vec!["aster-acme".to_owned()];
        command.extend(words.by_ref().take(2).map(str::to_owned));
        let mut last_option = command.len();
        while let Some(word) = words.next() {
            match word {
                "or" if words.peek().is_some_and(|next| next.starts_with("--")) => {
                    let mut alternative = command[..last_option].to_vec();
                    alternative.extend(words.next().map(str::to_owned));
                    commands.push(alternative);
                }
                option if option.starts_with("--") => {
                    last_option = command.len();
                    command.push(option.to_owned());
                }
                placeholder if placeholder.starts_with('<') => command.push(
                    match placeholder {
                        "<CERTIFICATE>" => "web",
                        "<CHAIN>" => "ISRG Root X1",
                        other => panic!("unexpected placeholder {other}"),
                    }
                    .to_owned(),
                ),
                _ => break,
            }
        }
        commands.push(command);
    }
    commands
}

#[test]
fn every_suggested_command_parses() {
    let hints = [
        crate::common::error::publication::publication_hint(&PublicationError::Listener {
            kind: ListenerKind::Standalone,
            address: ([0, 0, 0, 0], 80).into(),
            failure: ListenerFailure::Stopped,
        }),
        crate::common::error::publication::publication_hint(&PublicationError::Listener {
            kind: ListenerKind::TlsAlpn,
            address: ([0, 0, 0, 0], 443).into(),
            failure: ListenerFailure::ChallengeTable,
        }),
        crate::common::error::publication::publication_hint(&PublicationError::Provider {
            profile: "prod".into(),
            detail: String::new(),
        }),
        crate::common::error::publication::interaction_hint(
            InteractionPurpose::ValidationConfirmation,
        )
        .to_owned(),
        crate::common::error::publication::interaction_hint(InteractionPurpose::ChainSelection)
            .to_owned(),
    ];
    let mut parsed = 0;
    for hint in hints {
        for command in suggested_commands(&hint) {
            assert!(
                <crate::app::Args as clap::Parser>::try_parse_from(&command).is_ok(),
                "{command:?} from {hint}"
            );
            parsed += 1;
        }
    }
    // Listener, table, provider, show + resume --yes, --chain and --default-chain.
    assert_eq!(parsed, 7);
}
