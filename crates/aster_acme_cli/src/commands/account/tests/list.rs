use crate::commands::account::args::AccountCommand;
use crate::common::args::{HttpArgs, LocalArgs};
use aster_acme::storage::account::KeyAccess;
use aster_acme_core::account::AccountRecordState;
use aster_acme_protocol::url::AcmeUrl;

#[tokio::test]
async fn list_verification_continues_after_failures_and_returns_each_result() {
    use crate::commands::account::{args::ListArgs, execute, render};
    use aster_acme::storage::account::AccountKeyStore;
    use aster_acme_cli_storage::account::CliAccountStore;
    use std::time::Duration;
    let temp = tempfile::tempdir().unwrap();
    let mut peers = Vec::new();
    for name in ["alpha", "zebra"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let directory = AcmeUrl::new(&format!(
            "https://{}/directory",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let store = CliAccountStore::open(temp.path(), name, Duration::from_secs(1)).unwrap();
        store
            .signer(&directory, name, KeyAccess::Create(None))
            .await
            .unwrap();
        peers.push(tokio::spawn(async move {
            let (stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            drop(stream);
        }));
    }
    let report = execute::execute(
        AccountCommand::List(ListArgs {
            verify: true,
            http: HttpArgs {
                request_timeout: Some(1),
                ..HttpArgs::default()
            },
            local: LocalArgs {
                data_dir: Some(temp.path().into()),
                json: true,
            },
        }),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    for peer in peers {
        peer.await.unwrap();
    }
    assert!(report.has_failures());
    let value = render::tests::json_value(&report);
    assert_eq!(value["ca_query"]["refreshed"], 0);
    assert_eq!(value["verification"].as_array().unwrap().len(), 2);
    assert_eq!(value["verification"][0]["name"], "alpha");
    assert_eq!(value["verification"][1]["name"], "zebra");
    for result in value["verification"].as_array().unwrap() {
        assert!(result["error"].is_string());
    }
    assert!(
        render::render(&report, crate::common::session::Format::plain(false))
            .unwrap()
            .contains("verification failed")
    );
}

#[tokio::test]
async fn list_is_offline_sorted_marks_default_and_never_loads_keys() {
    use crate::commands::account::{execute, render};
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
    crate::config::persist(temp.path().join("config.toml"), Some("alpha".into()), None)
        .await
        .unwrap();
    for name in ["zebra", "alpha"] {
        let store = CliAccountStore::open(temp.path(), name, Duration::from_secs(1)).unwrap();
        let thumb = store
            .signer(&ca, name, KeyAccess::Create(None))
            .await
            .unwrap()
            .jwk()
            .unwrap()
            .thumbprint()
            .unwrap();
        if name == "alpha" {
            let mut record = store.load(&ca, &thumb).await.unwrap().unwrap();
            record.state = AccountRecordState::Registered;
            record.account_url = Some(AcmeUrl::new("https://ca.example/account/1").unwrap());
            store.save(&record).await.unwrap();
        }
        // Listing metadata remains useful even when a key needs restoration.
        std::fs::remove_file(temp.path().join(format!("accounts/{name}/account-key.pk8"))).unwrap();
    }
    let report = execute::execute(
        AccountCommand::List(
            LocalArgs {
                data_dir: Some(temp.path().into()),
                json: true,
            }
            .into(),
        ),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    let value = render::tests::json_value(&report);
    assert_eq!(value["ca_query"]["refreshed"], 0);
    assert_eq!(value["accounts"][0]["name"], "alpha");
    assert_eq!(value["accounts"][0]["is_default"], true);
    assert_eq!(value["accounts"][1]["local_state"], "registration_pending");
    assert!(
        render::render(&report, crate::common::session::Format::plain(false))
            .unwrap()
            .contains("* alpha")
    );
    assert!(
        !render::render(&report, crate::common::session::Format::plain(true))
            .unwrap()
            .contains('\x1b')
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn empty_list_is_actionable_and_stale_default_is_explicit() {
    use crate::commands::account::{execute, render};
    let temp = tempfile::tempdir().unwrap();
    let report = execute::execute(
        AccountCommand::List(
            LocalArgs {
                data_dir: Some(temp.path().into()),
                json: false,
            }
            .into(),
        ),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .unwrap();
    assert_eq!(
        render::tests::json_value(&report)["accounts"],
        serde_json::json!([])
    );
    assert!(
        render::render(&report, crate::common::session::Format::plain(false))
            .unwrap()
            .contains("No local accounts")
    );
    assert!(!temp.path().join("accounts").exists());
}
