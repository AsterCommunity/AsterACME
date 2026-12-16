use crate::commands::account::mutation::*;
use crate::common::args::HttpArgs;
#[cfg(unix)]
use crate::common::context::CommandContext;
use aster_acme::storage::account::KeyAccess;
use aster_acme_cli_storage::account::CliAccountStore;
use aster_acme_protocol::url::AcmeUrl;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod combined;
mod contacts;
mod profile;
mod terms;

pub(crate) fn record(
    directory: &AcmeUrl,
    thumbprint: &str,
    account_url: Option<AcmeUrl>,
) -> aster_acme::account::AccountRecord {
    aster_acme::account::AccountRecord {
        key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm::EcdsaP256,
        user_agent: None,
        times: aster_acme::account::AccountTimes::default(),
        account_id: aster_acme::account::AccountRecord::stable_id(directory, thumbprint),
        directory_url: directory.clone(),
        key_thumbprint: thumbprint.to_owned(),
        account_url,
        contacts: Vec::new(),
        server_contacts: None,
        last_status: None,
        deactivation: aster_acme_core::account::DeactivationState::NotRequested,
        key_rotation: None,
        accepted_terms_url: None,
        preferred_profile: None,
        auto_accept_terms_updates: false,
        state: aster_acme_core::account::AccountRecordState::Registered,
    }
}

/// Registered loopback account bound to a wiremock directory. `terms`
/// controls the advertised `meta.termsOfService`.
pub(crate) struct HarnessHandles {
    _temp: tempfile::TempDir,
}

pub(crate) async fn account_fixture(
    server: &MockServer,
) -> (
    CliContext,
    Arc<dyn aster_acme::crypto::JwsSigner>,
    aster_acme::transport::TransportOptions,
    HarnessHandles,
) {
    let temp = tempfile::tempdir().unwrap();
    let store =
        Arc::new(CliAccountStore::open(temp.path(), "work", Duration::from_secs(1)).unwrap());
    let directory = AcmeUrl::new(&format!("{}/directory", server.uri())).unwrap();
    let signer = store
        .signer(&directory, "work", KeyAccess::Create(None))
        .await
        .unwrap();
    let thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
    let account_url = AcmeUrl::new(&format!("{}/acct/1", server.uri())).unwrap();
    let record = record(&directory, &thumbprint, Some(account_url));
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
    let transport = aster_acme::transport::TransportOptions {
        allow_loopback_http: true,
        ..aster_acme::transport::TransportOptions::default()
    };
    (context, signer, transport, HarnessHandles { _temp: temp })
}

pub(crate) async fn harness() -> (
    MockServer,
    CliContext,
    Arc<dyn aster_acme::crypto::JwsSigner>,
    aster_acme::transport::TransportOptions,
    AcmeUrl,
    HarnessHandles,
) {
    harness_with_terms(None).await
}

pub(crate) async fn harness_with_terms(
    terms: Option<&str>,
) -> (
    MockServer,
    CliContext,
    Arc<dyn aster_acme::crypto::JwsSigner>,
    aster_acme::transport::TransportOptions,
    AcmeUrl,
    HarnessHandles,
) {
    let server = MockServer::start().await;
    let (context, signer, transport, handles) = account_fixture(&server).await;
    let mut meta = serde_json::json!({"profiles": {
        "classic": "https://ca.example/classic",
        "shortlived": "https://ca.example/shortlived"
    }});
    if let Some(terms) = terms {
        meta["termsOfService"] = serde_json::json!(terms);
    }
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "newNonce": format!("{}/nonce", server.uri()),
            "newAccount": format!("{}/new-account", server.uri()),
            "newOrder": format!("{}/orders", server.uri()),
            "meta": meta
        })))
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(204).insert_header("Replay-Nonce", "initial"))
        .mount(&server)
        .await;
    let directory = context.directory.clone();
    (server, context, signer, transport, directory, handles)
}

pub(crate) async fn stored(
    context: &CliContext,
    signer: &Arc<dyn aster_acme::crypto::JwsSigner>,
) -> aster_acme::account::AccountRecord {
    let thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
    context
        .store
        .load(&context.directory, &thumbprint)
        .await
        .unwrap()
        .expect("registered account record")
}

pub(crate) fn report_json(report: &AccountReport) -> serde_json::Value {
    crate::commands::account::render::tests::json_value(report)
}

/// Update args bound to the harness account, JSON mode, no scopes selected.
pub(crate) fn update_args(context: &CliContext) -> crate::commands::account::args::UpdateArgs {
    crate::commands::account::args::UpdateArgs {
        network: crate::commands::account::args::NetworkArgs {
            identity: crate::commands::account::args::NameArgs {
                name: Some("work".into()),
                ..Default::default()
            },
            ca: crate::commands::account::args::CaArgs {
                ca_directory: Some(context.directory.as_str().to_owned()),
                ..Default::default()
            },
            http: HttpArgs::default(),
            local: crate::common::args::LocalArgs {
                data_dir: Some(context.config_path.parent().unwrap().to_path_buf()),
                json: true,
            },
        },
        ..Default::default()
    }
}

pub(crate) fn report_text(report: &AccountReport) -> String {
    crate::commands::account::render::render(report, crate::common::session::Format::plain(false))
        .unwrap()
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "native PTY account-update fixture"]
#[expect(
    clippy::too_many_lines,
    reason = "PTY fixture keeps setup, prompts, finish result and durable state assertions together"
)]
async fn terminal_update_consent_child() {
    let mode = std::env::var("ASTER_ACCOUNT_TERMS_TEST_MODE").unwrap();
    let (server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v2")).await;
    let combined = mode.starts_with("update-combined-");
    let profile_cancel = combined && mode.contains("-profile-");
    let profile_clear = mode == "update-combined-profile-clear-deny";
    let menu = mode.starts_with("update-menu-");
    let profile_only = mode == "update-profile-deny";
    let profile_menu = mode == "update-menu-profile";
    let conflict = mode == "update-combined-conflict";
    let revoke = mode.starts_with("update-revoke-");
    let cancelled = mode.ends_with("-deny") || mode.ends_with("-cancel");
    if revoke || conflict {
        let mut saved = stored(&context, &signer).await;
        saved.auto_accept_terms_updates = revoke;
        saved.accepted_terms_url = Some("https://ca.example/terms/v1".into());
        context.store.save(&saved).await.unwrap();
    }
    if profile_cancel {
        let mut saved = stored(&context, &signer).await;
        saved.preferred_profile = Some("classic".into());
        context.store.save(&saved).await.unwrap();
    }
    let before = stored(&context, &signer).await;
    if conflict {
        println!(
            "ACCOUNT_UPDATE_RECORD={}",
            context
                .config_path
                .parent()
                .unwrap()
                .join("accounts/work/account.toml")
                .display()
        );
    }
    Mock::given(method("POST"))
        .and(path("/acct/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"status": "valid", "contact": ["mailto:new@example.com"]}),
        ))
        .expect(u64::from(combined))
        .mount(&server)
        .await;
    let mut args = update_args(&context);
    args.network.local.json = false;
    args.auto_accept_new_terms = !menu && !profile_only && !revoke;
    args.clear_auto_accept_new_terms = revoke;
    args.yes = menu || mode == "update-combined-yes";
    if combined {
        args.contact = vec!["new@example.com".into()];
    }
    if combined || profile_only {
        if profile_clear {
            args.clear_profile = true;
        } else {
            args.profile = Some("shortlived".into());
        }
    }
    let cli = CommandContext::new(false);
    let result = update(args, &context, transport, &cli).await;
    let status = match result {
        Err(error) => {
            assert!(cancelled || conflict);
            let (message, _) = crate::common::error::diagnostic(error.as_ref());
            if conflict {
                assert!(message.contains("Accepted CA terms changed"), "{message}");
            }
            assert_eq!(
                message.contains("Contacts were updated at the CA"),
                combined
            );
            assert_eq!(
                message.contains("the default profile was saved"),
                combined && !profile_cancel
            );
            crate::finish(Err(error), &cli)
        }
        Ok(report) => {
            assert!(!cancelled && !conflict);
            let json = report_json(&report);
            assert_eq!(json["contacts"].is_object(), combined);
            assert_eq!(json["profile"].is_object(), combined || profile_menu);
            if profile_menu {
                assert!(json["terms"].is_null());
            } else {
                assert_eq!(
                    json["terms"]["accepted_terms_url"],
                    if revoke {
                        "https://ca.example/terms/v1"
                    } else {
                        "https://ca.example/terms/v2"
                    }
                );
            }
            crate::finish(
                Ok(crate::dispatch::CommandReport::Account(Box::new(report))),
                &cli,
            )
        }
    };
    assert_eq!(
        status,
        if conflict {
            std::process::ExitCode::FAILURE
        } else if cancelled {
            std::process::ExitCode::from(130)
        } else {
            std::process::ExitCode::SUCCESS
        }
    );
    let saved = stored(&context, &signer).await;
    assert_eq!(saved.contacts.is_empty(), !combined);
    assert_eq!(
        saved.preferred_profile.as_deref(),
        if profile_cancel {
            before.preferred_profile.as_deref()
        } else {
            (combined || profile_menu).then_some("shortlived")
        }
    );
    assert_eq!(
        saved.auto_accept_terms_updates,
        if revoke {
            cancelled
        } else {
            !cancelled && !conflict && !profile_menu
        }
    );
    assert_eq!(
        saved.accepted_terms_url.as_deref(),
        if conflict {
            Some("https://ca.example/terms/v3")
        } else if revoke {
            Some("https://ca.example/terms/v1")
        } else {
            (!cancelled && !profile_menu).then_some("https://ca.example/terms/v2")
        }
    );
    if cancelled && !combined {
        assert_eq!(saved, before);
    }
    if revoke {
        assert!(server.received_requests().await.unwrap().is_empty());
    }
    if profile_menu {
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.path(), "/directory");
    }
    println!("ACCOUNT_UPDATE_DONE {mode}");
}
