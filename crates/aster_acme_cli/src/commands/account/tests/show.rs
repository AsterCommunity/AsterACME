use crate::commands::account::args::AccountCommand;
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::storage::account::KeyAccess;
use aster_acme_core::account::AccountRecordState;
use aster_acme_protocol::url::AcmeUrl;

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "The test checks all local stages against the same offline store"
)]
async fn show_reads_all_local_stages_without_connecting_or_changing_metadata() {
    use crate::commands::account::{args::AccountArgs, execute, render, report::AccountReport};
    use aster_acme::account::AccountRecord;
    use aster_acme::storage::account::{AccountKeyStore, AccountStore};
    use aster_acme_cli_storage::account::CliAccountStore;
    use std::time::Duration;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let directory = AcmeUrl::new(&format!(
        "https://{}/directory",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "work", Duration::from_secs(1)).unwrap();
    let signer = store
        .signer(&directory, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
    // Offline inspection is metadata-only, even if the operator lost the key.
    std::fs::remove_file(temp.path().join("accounts/work/account-key.pk8")).unwrap();
    for (state, expected) in [
        (None, "registration_pending"),
        (
            Some(AccountRecordState::RegistrationPending),
            "registration_pending",
        ),
        (Some(AccountRecordState::Registered), "registered"),
    ] {
        if let Some(state) = state {
            let account_url = match state {
                AccountRecordState::Registered => {
                    Some(AcmeUrl::new("https://ca.example/account/1").unwrap())
                }
                AccountRecordState::RegistrationPending => None,
            };
            store
                .save(&AccountRecord {
                    key_algorithm: KeyAlgorithm::EcdsaP256,
                    user_agent: None,
                    times: aster_acme::account::AccountTimes::default(),
                    account_id: "a".repeat(43),
                    directory_url: directory.clone(),
                    key_thumbprint: thumbprint.clone(),
                    account_url,
                    contacts: vec!["mailto:you@example.com".into()],
                    server_contacts: None,
                    last_status: None,
                    deactivation: aster_acme_core::account::DeactivationState::NotRequested,
                    key_rotation: None,
                    accepted_terms_url: None,
                    preferred_profile: (state == AccountRecordState::Registered)
                        .then(|| "classic".into()),
                    auto_accept_terms_updates: false,
                    state,
                })
                .await
                .unwrap();
        }
        let before = store.load(&directory, &thumbprint).await.unwrap();
        let report = execute::execute(
            AccountCommand::Show {
                verify: false,
                profiles: false,
                options: AccountArgs {
                    selection: crate::common::context::AccountSelection {
                        ca_directory: Some(directory.as_str().into()),
                        name: Some("work".into()),
                    },
                    local: crate::common::args::LocalArgs {
                        data_dir: Some(temp.path().into()),
                        ..Default::default()
                    }, // Invalid HTTP-only settings must not interfere with local inspection.
                    http: crate::common::args::HttpArgs {
                        user_agent: Some("bad\nheader".into()),
                        ..Default::default()
                    },
                    ..AccountArgs::default()
                }
                .into(),
            },
            &crate::common::context::CommandContext::new(true),
        )
        .await
        .unwrap();
        assert!(matches!(report, AccountReport::Local(_)));
        let value = render::tests::json_value(&report);
        assert_eq!(value["local_state"], expected);
        let expected_profile = if expected == "registered" {
            Some("classic")
        } else {
            None
        };
        assert_eq!(
            value["preferred_profile"],
            serde_json::json!(expected_profile)
        );
        let text = render::render(&report, crate::common::session::Format::plain(false)).unwrap();
        assert!(
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(&format!(
                    "Default profile: {}",
                    expected_profile.unwrap_or("(none; the CA default applies)")
                ))
        );
        assert_eq!(value["ca_query"]["account_refreshed"], false);
        assert!(value.get("verified").is_none());
        assert!(value.get("source").is_none());
        assert!(value["status"].is_null());
        assert!(
            !render::render(&report, crate::common::session::Format::plain(true))
                .unwrap()
                .contains('\x1b')
        );
        assert!(
            render::render(&report, crate::common::session::Format::plain(false))
                .unwrap()
                .contains("not performed (local data only)")
        );
        assert_eq!(store.load(&directory, &thumbprint).await.unwrap(), before);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn show_verify_attempts_network_and_retains_local_data_on_failure() {
    use crate::commands::account::{args::AccountArgs, execute};
    use aster_acme::storage::account::{AccountKeyStore, AccountStore};

    use aster_acme_cli_storage::account::CliAccountStore;
    use std::time::Duration;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let directory = AcmeUrl::new(&format!(
        "https://{}/directory",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let store = CliAccountStore::open(temp.path(), "default", Duration::from_secs(1)).unwrap();
    let jwk = store
        .signer(&directory, "default", KeyAccess::Create(None))
        .await
        .unwrap()
        .jwk()
        .unwrap();
    let connection = tokio::spawn(async move {
        let (stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        // Terminate the TLS handshake to exercise the network error path deterministically.
        drop(stream);
    });
    assert!(
        execute::execute(
            AccountCommand::Show {
                verify: true,
                profiles: false,
                options: AccountArgs {
                    selection: crate::common::context::AccountSelection {
                        ca_directory: Some(directory.as_str().into()),
                        ..Default::default()
                    },
                    local: crate::common::args::LocalArgs {
                        data_dir: Some(temp.path().into()),
                        ..Default::default()
                    },
                    http: crate::common::args::HttpArgs {
                        request_timeout: Some(1),
                        ..Default::default()
                    },
                    ..AccountArgs::default()
                }
                .into()
            },
            &crate::common::context::CommandContext::new(true)
        )
        .await
        .is_err()
    );
    connection.await.unwrap();
    assert_eq!(
        store
            .signer(&directory, "default", KeyAccess::Existing)
            .await
            .unwrap()
            .jwk()
            .unwrap(),
        jwk
    );
    assert!(
        store
            .load(&directory, &jwk.thumbprint().unwrap())
            .await
            .unwrap()
            .is_some()
    );
}
