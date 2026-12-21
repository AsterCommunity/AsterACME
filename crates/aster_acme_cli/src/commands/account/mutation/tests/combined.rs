use crate::commands::account::mutation::tests::{
    account_fixture, harness, harness_with_terms, report_json, report_text, stored, update_args,
};
use crate::commands::account::mutation::*;
use crate::common::args::HttpArgs;
use crate::common::context::CommandContext;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// End-to-end `update`: contact replacement (kid-signed POST to the CA)
/// followed by the profile save must land both — and the profile save
/// must preserve the CA-observed contacts (the review regression).
#[tokio::test]
async fn update_applies_contacts_then_profile_preserving_server_state() {
    let (server, context, signer, transport, _directory, _handles) = harness().await;
    let _thumbprint = signer.jwk().unwrap().thumbprint().unwrap();
    Mock::given(method("HEAD"))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(204).insert_header("Replay-Nonce", "initial"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/acct/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "valid",
            // ACME account objects carry the singular `contact` field.
            "contact": ["mailto:new@example.com"]
        })))
        .mount(&server)
        .await;
    let args = crate::commands::account::args::UpdateArgs {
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
        contact: vec!["mailto:new@example.com".into()],
        clear_contacts: false,
        profile: Some("shortlived".into()),
        clear_profile: false,
        auto_accept_new_terms: false,
        clear_auto_accept_new_terms: false,
        yes: true,
    };
    // Loopback CA: inject the loopback-permitting transport through the
    // same seam the production path uses for its resolved transport.
    let report = update(args, &context, transport, &CommandContext::new(true))
        .await
        .unwrap();
    // The combined invocation reports both scopes: the CA-committed contact
    // evidence and the local profile preference.
    let json = report_json(&report);
    assert_eq!(json["name"], "work");
    assert!(json["contacts"].is_object(), "{json}");
    assert_eq!(
        json["contacts"]["contacts"],
        serde_json::json!(["mailto:new@example.com"])
    );
    assert_eq!(json["profile"]["current"], "shortlived");
    assert_eq!(json["terms"], serde_json::Value::Null);
    assert!(report_text(&report).contains("Updated contacts for"));
    assert!(report_text(&report).contains("default profile"));
    let record = stored(&context, &signer).await;
    assert_eq!(record.preferred_profile.as_deref(), Some("shortlived"));
    // Contacts: the local intent is kept and the CA-observed value stored.
    assert_eq!(record.contacts, ["mailto:new@example.com"]);
    assert_eq!(
        record.server_contacts.as_deref(),
        Some(["mailto:new@example.com".to_owned()].as_slice())
    );
}

#[test]
fn menu_scopes_name_exactly_one_change_and_cancel_without_one() {
    use crate::commands::account::interaction::UpdateScope;
    use crate::commands::account::mutation::{
        ContactChange, ProfileChange, TermsDelegation, UpdateScopes,
    };
    assert_eq!(
        UpdateScopes::from_menu(Some(UpdateScope::Contacts)).unwrap(),
        UpdateScopes {
            contacts: Some(ContactChange::Prompt),
            profile: None,
            terms: None,
        }
    );
    assert_eq!(
        UpdateScopes::from_menu(Some(UpdateScope::Profile)).unwrap(),
        UpdateScopes {
            contacts: None,
            profile: Some(ProfileChange::Choose),
            terms: None,
        }
    );
    assert_eq!(
        UpdateScopes::from_menu(Some(UpdateScope::TermsDelegation)).unwrap(),
        UpdateScopes {
            contacts: None,
            profile: None,
            terms: Some(TermsDelegation::Toggle),
        }
    );
    assert!(
        UpdateScopes::from_menu(None)
            .unwrap_err()
            .is::<crate::common::terminal::Canceled>()
    );
}

#[test]
fn flags_combine_scopes_and_none_names_no_scope() {
    use crate::commands::account::mutation::{
        ContactChange, ProfileChange, TermsDelegation, UpdateScopes,
    };
    let parse = |words: &[&str]| {
        let crate::app::Command::Account {
            command: crate::commands::account::args::AccountCommand::Update(args),
        } = <crate::app::Args as clap::Parser>::try_parse_from(
            ["aster-acme", "account", "update"]
                .into_iter()
                .chain(words.iter().copied()),
        )
        .unwrap()
        .command
        else {
            panic!("expected account update");
        };
        UpdateScopes::from_flags(&args)
    };
    assert_eq!(parse(&[]), None);
    assert_eq!(
        parse(&[
            "--clear-contacts",
            "--profile",
            "short",
            "--auto-accept-new-terms"
        ]),
        Some(UpdateScopes {
            contacts: Some(ContactChange::Clear),
            profile: Some(ProfileChange::Set("short".into())),
            terms: Some(TermsDelegation::Enable),
        })
    );
    assert_eq!(
        parse(&[
            "-m",
            "a@example.org",
            "--clear-profile",
            "--clear-auto-accept-new-terms"
        ]),
        Some(UpdateScopes {
            contacts: Some(ContactChange::Replace(vec!["a@example.org".into()])),
            profile: Some(ProfileChange::Clear),
            terms: Some(TermsDelegation::Disable),
        })
    );
}

#[tokio::test]
async fn update_without_an_explicit_scope_lists_every_option() {
    let (_server, context, _signer, transport, _directory, _handles) =
        harness_with_terms(None).await;
    let args = crate::commands::account::args::UpdateArgs {
        network: crate::commands::account::args::NetworkArgs {
            identity: crate::commands::account::args::NameArgs::default(),
            ca: crate::commands::account::args::CaArgs::default(),
            http: HttpArgs::default(),
            local: crate::common::args::LocalArgs {
                data_dir: None,
                json: true,
            },
        },
        ..Default::default()
    };
    let error = update(args, &context, transport, &CommandContext::new(true))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("--contact/--clear-contacts")
            && error.contains("--profile/--clear-profile")
            && error.contains("--auto-accept-new-terms")
            && error.contains("--clear-auto-accept-new-terms"),
        "{error}"
    );
}

#[tokio::test]
async fn local_preferences_recheck_account_state_after_preflight() {
    use aster_acme_core::account::AccountLifecycle;
    let (_server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v2")).await;
    let snapshot = stored(&context, &signer).await;
    let cli = CommandContext::new(true);
    let preflight = update_preflight(&context, transport, false, true, None, &cli)
        .await
        .unwrap();
    let url = snapshot.lifecycle.url().unwrap().clone();
    for lifecycle in [
        AccountLifecycle::Deactivating { url: url.clone() },
        AccountLifecycle::Deactivated { url },
    ] {
        let mut changed = snapshot.clone();
        changed.lifecycle = lifecycle;
        context.store.save(&changed).await.unwrap();
        let error = apply_terms_change(&context, &signer, &snapshot, true, true, &preflight, &cli)
            .await
            .err()
            .unwrap();
        assert!(matches!(
            (&changed.lifecycle, error.downcast_ref::<AccountError>()),
            (
                AccountLifecycle::Deactivating { .. },
                Some(AccountError::DeactivationUncertain)
            ) | (
                AccountLifecycle::Deactivated { .. },
                Some(AccountError::AccountNotActive)
            )
        ));
        assert_eq!(stored(&context, &signer).await, changed);
        let error = save_profile_preference(&context, signer.as_ref(), None, None, true, &cli)
            .await
            .err()
            .unwrap();
        assert!(matches!(
            (&changed.lifecycle, error.downcast_ref::<AccountError>()),
            (
                AccountLifecycle::Deactivating { .. },
                Some(AccountError::DeactivationUncertain)
            ) | (
                AccountLifecycle::Deactivated { .. },
                Some(AccountError::AccountNotActive)
            )
        ));
        assert_eq!(stored(&context, &signer).await, changed);
    }
}

#[tokio::test]
async fn combined_revocation_never_accepts_directory_terms() {
    for advertised in [None, Some("https://ca.example/terms/v2")] {
        for previous in [false, true] {
            for accepted in [None, Some("https://ca.example/terms/v1")] {
                for clear_profile in [false, true] {
                    for contacts in [false, true] {
                        let (server, context, signer, transport, _directory, _handles) =
                            harness_with_terms(advertised).await;
                        let mut saved = stored(&context, &signer).await;
                        saved.auto_accept_terms_updates = previous;
                        saved.accepted_terms_url = accepted.map(str::to_owned);
                        saved.preferred_profile = Some("classic".into());
                        context.store.save(&saved).await.unwrap();
                        Mock::given(method("POST"))
                            .and(path("/acct/1"))
                            .respond_with(ResponseTemplate::new(200).set_body_json(
                                serde_json::json!({"status": "valid", "contact": []}),
                            ))
                            .expect(u64::from(contacts))
                            .mount(&server)
                            .await;
                        let report = update(
                            crate::commands::account::args::UpdateArgs {
                                clear_contacts: contacts,
                                profile: (!clear_profile).then(|| "shortlived".into()),
                                clear_profile,
                                clear_auto_accept_new_terms: true,
                                yes: true,
                                ..update_args(&context)
                            },
                            &context,
                            transport,
                            &CommandContext::new(true),
                        )
                        .await
                        .unwrap();
                        let after = stored(&context, &signer).await;
                        assert!(!after.auto_accept_terms_updates);
                        assert_eq!(after.accepted_terms_url, saved.accepted_terms_url);
                        assert_eq!(
                            after.preferred_profile.as_deref(),
                            (!clear_profile).then_some("shortlived")
                        );
                        let json = report_json(&report);
                        assert_eq!(json["terms"]["directory_checked"], false);
                        assert_eq!(
                            json["terms"]["advertised_terms_url"],
                            serde_json::Value::Null
                        );
                        assert_eq!(
                            json["terms"]["previous_auto_accept_terms_updates"],
                            previous
                        );
                        assert_eq!(json["contacts"].is_object(), contacts);
                        assert_eq!(
                            json["terms"]["accepted_terms_url"],
                            serde_json::json!(accepted)
                        );
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn clearing_profile_and_revoking_terms_work_offline() {
    let server = MockServer::start().await;
    let (context, signer, transport, _handles) = account_fixture(&server).await;
    let mut before = stored(&context, &signer).await;
    before.preferred_profile = Some("classic".into());
    before.auto_accept_terms_updates = true;
    before.accepted_terms_url = Some("https://ca.example/terms/v1".into());
    context.store.save(&before).await.unwrap();
    let report = update(
        crate::commands::account::args::UpdateArgs {
            clear_profile: true,
            clear_auto_accept_new_terms: true,
            yes: true,
            ..update_args(&context)
        },
        &context,
        transport,
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    let saved = stored(&context, &signer).await;
    assert_eq!(saved.preferred_profile, None);
    assert!(!saved.auto_accept_terms_updates);
    assert_eq!(saved.accepted_terms_url, before.accepted_terms_url);
    assert!(server.received_requests().await.unwrap().is_empty());
    let json = report_json(&report);
    assert_eq!(json["profile"]["previous"], "classic");
    assert_eq!(json["terms"]["directory_checked"], false);
}

#[tokio::test]
async fn terms_save_failure_preserves_every_preceding_scope() {
    // The directory may advertise arbitrary terms strings. A value larger
    // than the account-file limit deterministically fails the final save.
    let terms = "x".repeat(256 * 1024);
    for contacts in [false, true] {
        for profile in [false, true] {
            let (server, context, signer, transport, _directory, _handles) =
                harness_with_terms(Some(&terms)).await;
            Mock::given(method("POST"))
                .and(path("/acct/1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"status": "valid", "contact": ["mailto:new@example.com"]}),
                ))
                .expect(u64::from(contacts))
                .mount(&server)
                .await;
            let error = update(
                crate::commands::account::args::UpdateArgs {
                    contact: if contacts {
                        vec!["new@example.com".into()]
                    } else {
                        vec![]
                    },
                    profile: profile.then(|| "shortlived".into()),
                    auto_accept_new_terms: true,
                    yes: true,
                    ..update_args(&context)
                },
                &context,
                transport,
                &CommandContext::new(true),
            )
            .await
            .err()
            .unwrap();
            let (message, _) = crate::common::error::diagnostic(error.as_ref());
            assert_eq!(
                message.contains("Contacts were updated at the CA"),
                contacts,
                "{message}"
            );
            assert_eq!(
                message.contains("the default profile was saved"),
                profile,
                "{message}"
            );
            assert!(
                message.contains("the terms delegation update did not complete"),
                "{message}"
            );
            assert!(message.contains("size limit"), "{message}");
            assert!(
                message.contains("Could not confirm that the terms delegation was saved"),
                "{message}"
            );
            assert!(!message.contains("was not saved"), "{message}");
            assert_eq!(
                crate::common::error::exit_status(error.as_ref()),
                crate::common::session::ExitStatus::Failed
            );
            let after = stored(&context, &signer).await;
            assert_eq!(after.contacts.is_empty(), !contacts);
            assert_eq!(
                after.preferred_profile.as_deref(),
                profile.then_some("shortlived")
            );
            assert!(!after.auto_accept_terms_updates);
            assert_eq!(after.accepted_terms_url, None);
        }
    }
}

#[tokio::test]
async fn profile_save_failure_keeps_contact_evidence_and_does_not_apply_terms() {
    // Profile names have no protocol length cap. The file limit rejects
    // this advertised name after the contact update has committed.
    let profile = "p".repeat(256 * 1024);
    for contacts in [false, true] {
        let (server, context, signer, transport, _directory, _handles) = harness().await;
        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "newNonce": format!("{}/nonce", server.uri()),
                "newAccount": format!("{}/new-account", server.uri()),
                "newOrder": format!("{}/orders", server.uri()),
                "meta": {
                    "profiles": std::collections::BTreeMap::from([(profile.clone(), "description")]),
                    "termsOfService": "https://ca.example/terms/v2"
                }
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/acct/1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"status": "valid", "contact": ["mailto:new@example.com"]}),
            ))
            .expect(u64::from(contacts))
            .mount(&server)
            .await;
        let error = update(
            crate::commands::account::args::UpdateArgs {
                contact: if contacts {
                    vec!["new@example.com".into()]
                } else {
                    vec![]
                },
                profile: Some(profile.clone()),
                auto_accept_new_terms: true,
                yes: true,
                ..update_args(&context)
            },
            &context,
            transport,
            &CommandContext::new(true),
        )
        .await
        .err()
        .unwrap();
        let (message, _) = crate::common::error::diagnostic(error.as_ref());
        assert_eq!(
            message.contains("Contacts were updated at the CA"),
            contacts,
            "{message}"
        );
        assert!(
            message.contains("the profile preference update did not complete"),
            "{message}"
        );
        assert!(message.contains("size limit"), "{message}");
        assert!(
            message.contains("Could not confirm that the profile preference was saved"),
            "{message}"
        );
        assert!(!message.contains("was not saved"), "{message}");
        let after = stored(&context, &signer).await;
        assert_eq!(after.contacts.is_empty(), !contacts);
        assert_eq!(after.preferred_profile, None);
        assert!(!after.auto_accept_terms_updates);
        assert_eq!(after.accepted_terms_url, None);
    }
}

/// Contacts + terms in one invocation: the CA-committed contact evidence
/// and the local delegation both stay in the report, with exactly one
/// account POST for the contact update.
#[tokio::test]
async fn combined_contacts_and_terms_report_both_outcomes() {
    let (server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v2")).await;
    Mock::given(method("POST"))
        .and(path("/acct/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "valid",
            "contact": ["mailto:new@example.com"]
        })))
        .mount(&server)
        .await;
    let report = update(
        crate::commands::account::args::UpdateArgs {
            contact: vec!["mailto:new@example.com".into()],
            auto_accept_new_terms: true,
            yes: true,
            ..update_args(&context)
        },
        &context,
        transport,
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    let json = report_json(&report);
    assert!(json["contacts"].is_object(), "{json}");
    assert_eq!(
        json["contacts"]["contacts"],
        serde_json::json!(["mailto:new@example.com"])
    );
    assert_eq!(json["terms"]["auto_accept_terms_updates"], true);
    assert_eq!(
        json["terms"]["accepted_terms_url"],
        "https://ca.example/terms/v2"
    );
    assert_eq!(json["terms"]["ca_account_update_sent"], false);
    let text = report_text(&report);
    assert!(
        text.contains("Updated contacts for") && text.contains("now accepts"),
        "{text}"
    );
    assert!(
        text.contains("the terms delegation itself sent no CA account request"),
        "{text}"
    );
    assert!(!text.contains("no CA account request was sent"), "{text}");
    let record = stored(&context, &signer).await;
    assert_eq!(record.contacts, ["mailto:new@example.com"]);
    assert!(record.auto_accept_terms_updates);
    let posts = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.method == "POST")
        .count();
    assert_eq!(posts, 1, "the contact update is the only CA account POST");
}

#[tokio::test]
async fn all_three_scopes_apply_and_report_together() {
    let (server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v3")).await;
    Mock::given(method("POST"))
        .and(path("/acct/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "valid",
            "contact": ["mailto:new@example.com"]
        })))
        .mount(&server)
        .await;
    let report = update(
        crate::commands::account::args::UpdateArgs {
            contact: vec!["mailto:new@example.com".into()],
            profile: Some("shortlived".into()),
            auto_accept_new_terms: true,
            yes: true,
            ..update_args(&context)
        },
        &context,
        transport,
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    let json = report_json(&report);
    assert!(json["contacts"].is_object(), "{json}");
    assert_eq!(json["profile"]["current"], "shortlived");
    assert_eq!(json["terms"]["auto_accept_terms_updates"], true);
    assert_eq!(
        json["terms"]["accepted_terms_url"],
        "https://ca.example/terms/v3"
    );
    let record = stored(&context, &signer).await;
    assert_eq!(record.contacts, ["mailto:new@example.com"]);
    assert_eq!(record.preferred_profile.as_deref(), Some("shortlived"));
    assert!(record.auto_accept_terms_updates);
    assert_eq!(
        record.accepted_terms_url.as_ref().unwrap().as_str(),
        "https://ca.example/terms/v3"
    );
}

/// The directory-backed preflight runs before every mutation: an
/// unadvertised profile fails the whole invocation, leaving the terms
/// delegation and the CA account untouched.
#[tokio::test]
async fn an_unadvertised_profile_blocks_the_entire_update_before_any_mutation() {
    let (server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v2")).await;
    let before = stored(&context, &signer).await;
    let error = update(
        crate::commands::account::args::UpdateArgs {
            contact: vec!["mailto:new@example.com".into()],
            profile: Some("premium".into()),
            auto_accept_new_terms: true,
            yes: true,
            ..update_args(&context)
        },
        &context,
        transport,
        &CommandContext::new(true),
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("premium"), "{error}");
    assert_eq!(stored(&context, &signer).await, before);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| request.method == "GET"),
        "only directory reads happened; no account POST reached the CA"
    );
}
