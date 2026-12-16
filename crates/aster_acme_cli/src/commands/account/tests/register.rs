use crate::commands::account::args::AccountCommand;
use aster_acme::storage::account::KeyAccess;
use aster_acme_protocol::url::AcmeUrl;

#[tokio::test]
async fn existing_registration_requires_confirmation_before_any_mutation_or_http() {
    use crate::commands::account::{args::AccountArgs, execute};
    use aster_acme::storage::account::AccountKeyStore;
    use aster_acme_cli_storage::account::CliAccountStore;
    use std::time::Duration;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let directory = AcmeUrl::new(&format!(
        "https://{}/directory",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    crate::config::load(temp.path()).await.unwrap();
    let store = CliAccountStore::open(temp.path(), "default", Duration::from_secs(1)).unwrap();
    store
        .signer(&directory, "default", KeyAccess::Create(None))
        .await
        .unwrap();
    let config_path = temp.path().join("config.toml");
    let record_path = temp.path().join("accounts/default/account.toml");
    let key_path = temp.path().join("accounts/default/account-key.pk8");
    let before = [&config_path, &record_path, &key_path].map(|path| std::fs::read(path).unwrap());
    let options = || AccountArgs {
        local: crate::common::args::LocalArgs {
            data_dir: Some(temp.path().into()),
            json: true,
        },
        register: crate::commands::account::args::RegisterInput {
            contact: vec!["change@example.com".into()],
            accept_terms: true,
            ..Default::default()
        },
        http: crate::common::args::HttpArgs {
            request_timeout: Some(1),
            ..Default::default()
        },
        ..AccountArgs::default()
    };
    let error = execute::execute(
        AccountCommand::Register(options().into()),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("already exists"));
    assert!(error.to_string().contains("--yes"));
    assert_eq!(
        [&config_path, &record_path, &key_path].map(|path| std::fs::read(path).unwrap()),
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
    let mut confirmed = options();
    confirmed.yes = true;
    let error = execute::execute(
        AccountCommand::Register(confirmed.into()),
        &crate::common::context::CommandContext::new(true),
    )
    .await
    .err()
    .unwrap();
    assert!(!error.to_string().contains("Reuse requires confirmation"));
    peer.await.unwrap();
    assert_eq!(std::fs::read(key_path).unwrap(), before[2]);
}

#[tokio::test]
async fn registration_saves_explicit_contact_before_discovery_failure() {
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
    let peer = tokio::spawn(async move {
        let (stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop(stream);
    });
    let temp = tempfile::tempdir().unwrap();
    assert!(
        execute::execute(
            AccountCommand::Register(
                AccountArgs {
                    local: crate::common::args::LocalArgs {
                        data_dir: Some(temp.path().into()),
                        ..Default::default()
                    },
                    selection: crate::common::context::AccountSelection {
                        ca_directory: Some(directory.as_str().into()),
                        ..Default::default()
                    },
                    register: crate::commands::account::args::RegisterInput {
                        contact: vec!["you@example.com".into()],
                        accept_terms: true,
                        ..Default::default()
                    },
                    http: crate::common::args::HttpArgs {
                        request_timeout: Some(1),
                        ..Default::default()
                    },
                    ..AccountArgs::default()
                }
                .into()
            ),
            &crate::common::context::CommandContext::new(true)
        )
        .await
        .is_err()
    );
    peer.await.unwrap();
    let config = crate::config::load(temp.path()).await.unwrap();
    assert_eq!(config.contact, ["you@example.com"]);
    let store = CliAccountStore::open(temp.path(), "default", Duration::from_secs(1)).unwrap();
    let thumb = store
        .signer(&directory, "default", KeyAccess::Existing)
        .await
        .unwrap()
        .jwk()
        .unwrap()
        .thumbprint()
        .unwrap();
    let record = store.load(&directory, &thumb).await.unwrap().unwrap();
    assert_eq!(record.contacts, ["mailto:you@example.com"]);
    assert_eq!(record.server_contacts, None);
    let config_text = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    assert!(
        config_text
            .starts_with("# Managed by aster-acme. DO NOT EDIT version.\nversion = 1\n\n[config]")
    );
    let account_text =
        std::fs::read_to_string(temp.path().join("accounts/default/account.toml")).unwrap();
    assert!(
        account_text.starts_with(
            "# Managed by aster-acme. DO NOT EDIT this file.\nversion = 1\n\n[account]"
        )
    );
}

#[test]
fn registration_normalizes_cli_and_config_contacts_with_cli_precedence() {
    use crate::commands::account::{args::AccountArgs, execute::registration_options};
    let configured = vec!["config@example.com".into()];
    let options = registration_options(AccountArgs::default(), configured.clone()).unwrap();
    assert_eq!(options.contacts, ["mailto:config@example.com"]);
    let options = registration_options(
        AccountArgs {
            register: crate::commands::account::args::RegisterInput {
                contact: vec!["cli@example.com".into(), "mailto:second@example.com".into()],
                ..Default::default()
            },
            ..AccountArgs::default()
        },
        configured,
    )
    .unwrap();
    assert_eq!(
        options.contacts,
        ["mailto:cli@example.com", "mailto:second@example.com"]
    );
    let options = registration_options(
        AccountArgs {
            register: crate::commands::account::args::RegisterInput {
                auto_accept_new_terms: true,
                ..Default::default()
            },
            ..AccountArgs::default()
        },
        Vec::new(),
    )
    .unwrap();
    assert!(options.terms_accepted);
    assert!(options.auto_accept_terms_updates);
    assert!(registration_options(AccountArgs::default(), vec!["invalid".into()]).is_err());
}
