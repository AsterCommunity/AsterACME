use crate::commands::account::mutation::tests::{harness, record, stored};
use crate::commands::account::mutation::*;
use crate::common::args::HttpArgs;
use crate::common::context::CommandContext;
use aster_acme::storage::account::KeyAccess;
use aster_acme_cli_storage::account::CliAccountStore;
use aster_acme_protocol::url::AcmeUrl;
use wiremock::MockServer;

#[tokio::test]
async fn save_persists_advertised_selection() {
    let (_server, context, signer, _transport, _directory, _handles) = harness().await;
    save_profile_preference(
        &context,
        signer.as_ref(),
        Some("shortlived".into()),
        Some(&std::collections::BTreeMap::from([
            (
                "classic".to_owned(),
                "https://ca.example/classic".to_owned(),
            ),
            (
                "shortlived".to_owned(),
                "https://ca.example/shortlived".to_owned(),
            ),
        ])),
        true,
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    assert_eq!(
        stored(&context, &signer).await.preferred_profile.as_deref(),
        Some("shortlived")
    );
}

#[tokio::test]
async fn unadvertised_profile_is_rejected_with_available_names_and_store_untouched() {
    let (_server, context, signer, _transport, _directory, _handles) = harness().await;
    let error = save_profile_preference(
        &context,
        signer.as_ref(),
        Some("premium".into()),
        Some(&std::collections::BTreeMap::from([
            (
                "classic".to_owned(),
                "https://ca.example/classic".to_owned(),
            ),
            (
                "shortlived".to_owned(),
                "https://ca.example/shortlived".to_owned(),
            ),
        ])),
        true,
        &CommandContext::new(true),
    )
    .await
    .err()
    .unwrap();
    let text = error.to_string();
    assert!(text.contains("premium"), "{text}");
    assert!(
        text.contains("classic") && text.contains("shortlived"),
        "{text}"
    );
    assert_eq!(
        stored(&context, &signer).await.preferred_profile,
        None,
        "a rejected change never half-persists"
    );
}

#[tokio::test]
async fn clear_is_local_and_sets_none() {
    let (_server, context, signer, _transport, _directory, _handles) = harness().await;
    save_profile_preference(
        &context,
        signer.as_ref(),
        Some("classic".into()),
        Some(&std::collections::BTreeMap::from([
            (
                "classic".to_owned(),
                "https://ca.example/classic".to_owned(),
            ),
            (
                "shortlived".to_owned(),
                "https://ca.example/shortlived".to_owned(),
            ),
        ])),
        true,
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    save_profile_preference(
        &context,
        signer.as_ref(),
        None,
        Some(&std::collections::BTreeMap::from([
            (
                "classic".to_owned(),
                "https://ca.example/classic".to_owned(),
            ),
            (
                "shortlived".to_owned(),
                "https://ca.example/shortlived".to_owned(),
            ),
        ])),
        true,
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    assert_eq!(stored(&context, &signer).await.preferred_profile, None);
}

#[tokio::test]
async fn unreachable_directory_blocks_change_without_silent_accept() {
    // A fresh server with zero mounts: discovery fails, nothing changes.
    let server = MockServer::start().await;
    let temp = tempfile::tempdir().unwrap();
    let store = Arc::new(CliAccountStore::open(temp.path(), "work").unwrap());
    let directory = AcmeUrl::new(&format!("{}/directory", server.uri())).unwrap();
    let signer = store
        .signer(&directory, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
    let account_url = AcmeUrl::new(&format!("{}/acct/1", server.uri())).unwrap();
    let record = record(&directory, &thumbprint, account_url);
    store.save(&record).await.unwrap();
    let options = AccountArgs {
        selection: crate::common::context::AccountSelection {
            name: Some("work".into()),
            ca_directory: Some(directory.as_str().to_owned()),
        },
        local: crate::common::args::LocalArgs {
            data_dir: Some(temp.path().into()),
            json: true,
        },
        ..AccountArgs::default()
    };
    let context = CliSettings::load(options.local.data_dir.as_deref())
        .await
        .unwrap()
        .account(&options.selection)
        .await
        .unwrap();
    // The hoisted validation in update discovers the
    // directory before anything else; with no mount the profile change
    // fails before any contact mutation or persistence.
    let args = crate::commands::account::args::UpdateArgs {
        network: crate::commands::account::args::NetworkArgs {
            identity: crate::commands::account::args::NameArgs {
                name: Some("work".into()),
                ..Default::default()
            },
            ca: crate::commands::account::args::CaArgs {
                ca_directory: Some(directory.as_str().to_owned()),
                ..Default::default()
            },
            http: HttpArgs::default(),
            local: crate::common::args::LocalArgs {
                data_dir: Some(temp.path().into()),
                json: true,
            },
        },
        profile: Some("shortlived".into()),
        yes: true,
        ..Default::default()
    };
    let error = match update(
        args,
        &context,
        aster_acme::transport::TransportOptions {
            allow_loopback_http: true,
            ..aster_acme::transport::TransportOptions::default()
        },
        &CommandContext::new(true),
    )
    .await
    {
        Err(error) => error.to_string(),
        Ok(_) => panic!("profile change must fail without advertisement"),
    };
    assert!(error.contains("404"), "{error}");
    assert_eq!(
        store.metadata().await.unwrap(),
        Some(record),
        "a refused change never persists"
    );
}

/// The review regression: contacts submission lands CA-observed contacts
/// in storage; the profile save must preserve that fresh server state
/// instead of reverting to the pre-update snapshot.
#[tokio::test]
async fn profile_save_preserves_server_contacts_landed_by_contact_update() {
    let (_server, context, signer, _transport, _directory, _handles) = harness().await;
    let stale = stored(&context, &signer).await;
    let mut fresh = stale.clone();
    fresh.server_contacts = Some(vec!["mailto:new@example.com".into()]);
    context.store.save(&fresh).await.unwrap();

    save_profile_preference(
        &context,
        signer.as_ref(),
        Some("shortlived".into()),
        Some(&std::collections::BTreeMap::from([
            (
                "classic".to_owned(),
                "https://ca.example/classic".to_owned(),
            ),
            (
                "shortlived".to_owned(),
                "https://ca.example/shortlived".to_owned(),
            ),
        ])),
        true,
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    let final_record = stored(&context, &signer).await;
    assert_eq!(
        final_record.preferred_profile.as_deref(),
        Some("shortlived")
    );
    assert_eq!(
        final_record.server_contacts.as_deref(),
        Some(["mailto:new@example.com".to_owned()].as_slice()),
        "profile save must not revert CA-observed contacts"
    );
}

#[tokio::test]
async fn profile_save_rejects_a_mismatched_key_algorithm_without_writing() {
    let (_server, context, signer, _transport, _directory, _handles) = harness().await;
    // Simulate metadata replaced after the signer was loaded. Ordinary
    // AccountStore::save rejects algorithm changes, so edit only this fixture.
    let path = context
        .config_path
        .parent()
        .unwrap()
        .join("accounts/work/account.toml");
    let mut document = std::fs::read_to_string(&path)
        .unwrap()
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    document["account"]["key_algorithm"] = toml_edit::value("ecdsa-p384");
    let before = document.to_string();
    std::fs::write(&path, &before).unwrap();
    let error = save_profile_preference(
        &context,
        signer.as_ref(),
        None,
        None,
        true,
        &CommandContext::new(true),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        error.downcast_ref::<AccountError>(),
        Some(AccountError::IdentityMismatch(
            aster_acme::account::MismatchKind::KeyAlgorithm
        ))
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}

#[test]
fn profile_menu_without_an_advertisement_fails_before_prompting() {
    for advertised in [None, Some(std::collections::BTreeMap::new())] {
        let error =
            interactive_profile_selection(None, advertised.as_ref(), &CommandContext::new(true))
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not advertise certificate profiles")
        );
        assert!(error.to_string().contains("--clear-profile"));
        assert!(!error.is::<crate::common::terminal::Canceled>());
    }
}

#[tokio::test]
async fn profile_save_reloads_metadata_after_acquiring_its_lease() {
    let (_server, context, signer, _transport, _directory, _handles) = harness().await;
    let mut fresh = stored(&context, &signer).await;
    fresh.preferred_profile = Some("classic".into());
    fresh.accepted_terms_url = Some("newer consent".into());
    let thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
    let lease = context
        .store
        .lock_account(&context.directory, &thumbprint)
        .await
        .unwrap();
    let cli = CommandContext::new(true);
    let (change, ()) = tokio::join!(
        save_profile_preference(&context, signer.as_ref(), None, None, true, &cli),
        async {
            AccountStore::save(context.store.as_ref(), &fresh, &lease)
                .await
                .unwrap();
            drop(lease);
        }
    );
    let change = change.unwrap();
    assert_eq!(change.previous.as_deref(), Some("classic"));
    assert_eq!(change.current, None);
    let saved = stored(&context, &signer).await;
    assert_eq!(saved.preferred_profile, None);
    assert_eq!(saved.accepted_terms_url, fresh.accepted_terms_url);
}
