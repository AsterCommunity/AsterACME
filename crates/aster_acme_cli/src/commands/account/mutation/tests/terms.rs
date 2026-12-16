use crate::commands::account::mutation::tests::{
    account_fixture, harness_with_terms, report_json, report_text, stored, update_args,
};
use crate::commands::account::mutation::*;
use crate::common::args::HttpArgs;
use crate::common::context::CommandContext;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn enabling_terms_delegation_accepts_current_terms_without_a_ca_write() {
    let (server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v2")).await;
    let before = server.received_requests().await.unwrap().len();
    let args = crate::commands::account::args::UpdateArgs {
        auto_accept_new_terms: true,
        yes: true,
        ..update_args(&context)
    };
    let report = update_with_transport(
        args,
        &context,
        transport.clone(),
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    let json = report_json(&report);
    assert_eq!(json["name"], "work");
    assert_eq!(json["contacts"], serde_json::Value::Null);
    assert_eq!(json["terms"]["auto_accept_terms_updates"], true);
    assert_eq!(json["terms"]["previous_auto_accept_terms_updates"], false);
    assert_eq!(
        json["terms"]["accepted_terms_url"],
        "https://ca.example/terms/v2"
    );
    assert_eq!(
        json["terms"]["advertised_terms_url"],
        "https://ca.example/terms/v2"
    );
    assert_eq!(json["terms"]["directory_checked"], true);
    assert_eq!(json["terms"]["ca_account_update_sent"], false);
    let text = report_text(&report);
    assert!(
        text.contains("now accepts")
            && text.contains("the terms delegation itself sent no CA account request"),
        "{text}"
    );
    let record = stored(&context, &signer).await;
    assert!(record.auto_accept_terms_updates);
    assert_eq!(
        record.accepted_terms_url.as_ref().unwrap().as_str(),
        "https://ca.example/terms/v2"
    );
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests[before..]
            .iter()
            .all(|request| request.method == "GET" && request.url.path() == "/directory"),
        "enabling only reads the directory; no CA account request"
    );

    let report = update_with_transport(
        crate::commands::account::args::UpdateArgs {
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
    assert_eq!(json["terms"]["previous_auto_accept_terms_updates"], true);
    assert_eq!(json["terms"]["auto_accept_terms_updates"], true);
    assert!(report_text(&report).contains("already accepts"));
}

#[tokio::test]
async fn enabling_records_the_updated_terms_url() {
    let (_server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v2")).await;
    let mut saved = stored(&context, &signer).await;
    saved.accepted_terms_url = Some("https://ca.example/terms/v1".to_owned());
    context.store.save(&saved).await.unwrap();
    let report = update_with_transport(
        crate::commands::account::args::UpdateArgs {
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
    let record = stored(&context, &signer).await;
    assert_eq!(
        record.accepted_terms_url.as_ref().unwrap().as_str(),
        "https://ca.example/terms/v2"
    );
    assert_eq!(
        report_json(&report)["terms"]["accepted_terms_url"],
        "https://ca.example/terms/v2"
    );
}

#[tokio::test]
async fn enabling_without_advertised_terms_reports_no_url_accepted() {
    let (server, context, signer, transport, _directory, _handles) = harness_with_terms(None).await;
    let report = update_with_transport(
        crate::commands::account::args::UpdateArgs {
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
    let record = stored(&context, &signer).await;
    assert!(record.auto_accept_terms_updates);
    assert_eq!(record.accepted_terms_url, None);
    let json = report_json(&report);
    assert_eq!(
        json["terms"]["advertised_terms_url"],
        serde_json::Value::Null
    );
    assert_eq!(json["terms"]["directory_checked"], true);
    assert_eq!(json["terms"]["auto_accept_terms_updates"], true);
    let text = report_text(&report);
    assert!(text.contains("publishes no terms today"), "{text}");
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| request.method == "GET")
    );
}

#[tokio::test]
async fn enabling_without_terms_retains_the_previously_accepted_url() {
    let (_server, context, signer, transport, _directory, _handles) =
        harness_with_terms(None).await;
    let mut saved = stored(&context, &signer).await;
    saved.accepted_terms_url = Some("https://ca.example/terms/old".to_owned());
    context.store.save(&saved).await.unwrap();
    let report = update_with_transport(
        crate::commands::account::args::UpdateArgs {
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
    let record = stored(&context, &signer).await;
    assert!(record.auto_accept_terms_updates);
    assert_eq!(
        record.accepted_terms_url.as_ref().unwrap().as_str(),
        "https://ca.example/terms/old"
    );
    let json = report_json(&report);
    assert_eq!(
        json["terms"]["advertised_terms_url"],
        serde_json::Value::Null
    );
    assert_eq!(
        json["terms"]["accepted_terms_url"],
        "https://ca.example/terms/old"
    );
    assert_eq!(json["terms"]["directory_checked"], true);
    let text = report_text(&report);
    assert!(text.contains("any saved URL is retained"), "{text}");
}

#[tokio::test]
async fn enabling_fails_closed_when_the_directory_cannot_confirm_terms() {
    for combined in [false, true] {
        let server = MockServer::start().await;
        let (context, signer, transport, _handles) = account_fixture(&server).await;
        let before = stored(&context, &signer).await;
        let error = update_with_transport(
            crate::commands::account::args::UpdateArgs {
                clear_contacts: combined,
                profile: combined.then(|| "shortlived".into()),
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
        let (error, _) = crate::common::error::diagnostic(error.as_ref());
        assert!(
            error.contains("could not be read to confirm its current terms"),
            "{error}"
        );
        assert_eq!(stored(&context, &signer).await, before);
        assert!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| request.method == "GET")
        );
    }
}

#[tokio::test]
async fn disabling_terms_delegation_is_local_and_retains_the_accepted_url() {
    let (server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v1")).await;
    let mut saved = stored(&context, &signer).await;
    saved.auto_accept_terms_updates = true;
    saved.accepted_terms_url = Some("https://ca.example/terms/v1".to_owned());
    context.store.save(&saved).await.unwrap();
    let before = server.received_requests().await.unwrap().len();
    let report = update_with_transport(
        crate::commands::account::args::UpdateArgs {
            clear_auto_accept_new_terms: true,
            yes: true,
            ..update_args(&context)
        },
        &context,
        transport.clone(),
        &CommandContext::new(true),
    )
    .await
    .unwrap();
    let record = stored(&context, &signer).await;
    assert!(!record.auto_accept_terms_updates);
    assert_eq!(
        record.accepted_terms_url.as_ref().unwrap().as_str(),
        "https://ca.example/terms/v1"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        before,
        "disabling never contacts the CA"
    );
    let json = report_json(&report);
    assert_eq!(json["terms"]["auto_accept_terms_updates"], false);
    assert_eq!(json["terms"]["previous_auto_accept_terms_updates"], true);
    assert_eq!(json["terms"]["directory_checked"], false);
    assert_eq!(
        json["terms"]["advertised_terms_url"],
        serde_json::Value::Null
    );
    assert_eq!(json["terms"]["ca_account_update_sent"], false);
    let text = report_text(&report);
    assert!(
        text.contains("no longer accepts") && text.contains("retained"),
        "{text}"
    );

    let report = update_with_transport(
        crate::commands::account::args::UpdateArgs {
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
    assert!(report_text(&report).contains("was already set"));
}

#[tokio::test]
async fn terms_delegation_requires_confirmation_in_automation() {
    let (_server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v1")).await;
    let before = stored(&context, &signer).await;
    let error = update_with_transport(
        crate::commands::account::args::UpdateArgs {
            auto_accept_new_terms: true,
            yes: false,
            ..update_args(&context)
        },
        &context,
        transport,
        &CommandContext::new(true),
    )
    .await
    .err()
    .unwrap();
    let (error, _) = crate::common::error::diagnostic(error.as_ref());
    assert!(
        error.contains("requires confirmation") && error.contains("--yes"),
        "{error}"
    );
    assert_eq!(stored(&context, &signer).await, before);
}

#[tokio::test]
async fn terms_delegation_preserves_metadata_saved_after_its_snapshot() {
    let (_server, context, signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v1")).await;
    let stale = stored(&context, &signer).await;
    let cli = CommandContext::new(true);
    let preflight = update_preflight(&context, transport, false, true, None, &cli)
        .await
        .unwrap();
    let mut fresh = stale.clone();
    fresh.preferred_profile = Some("shortlived".into());
    fresh.server_contacts = Some(vec!["mailto:new@example.com".into()]);
    context.store.save(&fresh).await.unwrap();
    apply_terms_change(&context, &signer, &stale, true, true, &preflight, &cli)
        .await
        .unwrap();
    let record = stored(&context, &signer).await;
    assert!(record.auto_accept_terms_updates);
    assert_eq!(record.preferred_profile.as_deref(), Some("shortlived"));
    assert_eq!(
        record.server_contacts.as_deref(),
        Some(["mailto:new@example.com".to_owned()].as_slice())
    );
}

#[tokio::test]
async fn terms_preflight_preserves_rate_limit_diagnostics_before_any_mutation() {
    for combined in [false, true] {
        let server = MockServer::start().await;
        let (context, signer, transport, _handles) = account_fixture(&server).await;
        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "60")
                    .insert_header("Content-Type", "application/problem+json")
                    .set_body_json(
                        serde_json::json!({"type": "urn:ietf:params:acme:error:rateLimited"}),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;
        let before = stored(&context, &signer).await;
        let error = update_with_transport(
            crate::commands::account::args::UpdateArgs {
                clear_contacts: combined,
                profile: combined.then(|| "shortlived".into()),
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
        let (message, hint) = crate::common::error::diagnostic(error.as_ref());
        assert!(
            message.contains("Cannot enable automatic terms updates"),
            "{message}"
        );
        assert!(hint.unwrap().contains("60 seconds"));
        assert_eq!(stored(&context, &signer).await, before);
        assert!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|r| r.method == "GET")
        );
    }
}

#[tokio::test]
async fn terms_changes_never_overwrite_a_concurrent_delegation_change() {
    for target in [false, true] {
        for snapshot_enabled in [false, true] {
            for saved_enabled in [false, true] {
                for advertised in [None, Some("terms")] {
                    let (_server, context, signer, transport, _directory, _handles) =
                        harness_with_terms(advertised).await;
                    let mut snapshot = stored(&context, &signer).await;
                    snapshot.auto_accept_terms_updates = snapshot_enabled;
                    snapshot.accepted_terms_url = advertised.map(str::to_owned);
                    context.store.save(&snapshot).await.unwrap();
                    let cli = CommandContext::new(true);
                    let preflight = update_preflight(&context, transport, false, true, None, &cli)
                        .await
                        .unwrap();
                    let mut changed = snapshot.clone();
                    changed.auto_accept_terms_updates = saved_enabled;
                    context.store.save(&changed).await.unwrap();
                    let result = apply_terms_change(
                        &context, &signer, &snapshot, target, true, &preflight, &cli,
                    )
                    .await;
                    if snapshot_enabled == saved_enabled {
                        result.unwrap();
                        assert_eq!(
                            stored(&context, &signer).await.auto_accept_terms_updates,
                            target
                        );
                    } else {
                        let error = result.err().unwrap();
                        assert!(error.to_string().contains("delegation changed"));
                        assert_eq!(stored(&context, &signer).await, changed);
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn terms_change_preserves_conflicting_consent_saved_after_preflight() {
    for (snapshot_url, saved_url, advertised, conflict) in [
        (Some("old"), Some("newer"), Some("advertised"), true),
        (None, Some("newer"), Some("advertised"), true),
        (Some("old"), None, Some("advertised"), true),
        (Some("old"), Some("advertised"), Some("advertised"), false),
        (Some("old"), Some("old"), Some("advertised"), false),
        (Some("old"), Some("newer"), None, true),
        (Some("old"), Some("old"), None, false),
        (None, Some("newer"), None, true),
        (Some("old"), None, None, true),
    ] {
        let (_server, context, signer, transport, _directory, _handles) =
            harness_with_terms(advertised).await;
        let mut snapshot = stored(&context, &signer).await;
        snapshot.accepted_terms_url = snapshot_url.map(str::to_owned);
        context.store.save(&snapshot).await.unwrap();
        let cli = CommandContext::new(true);
        let preflight = update_preflight(&context, transport, false, true, None, &cli)
            .await
            .unwrap();
        let mut fresh = snapshot.clone();
        fresh.accepted_terms_url = saved_url.map(str::to_owned);
        fresh.preferred_profile = Some("classic".into());
        context.store.save(&fresh).await.unwrap();
        let result =
            apply_terms_change(&context, &signer, &snapshot, true, true, &preflight, &cli).await;
        if conflict {
            let error = result.err().unwrap();
            assert!(error.to_string().contains("Accepted CA terms changed"));
            assert_eq!(stored(&context, &signer).await, fresh);
        } else {
            result.unwrap();
            let saved = stored(&context, &signer).await;
            assert!(saved.auto_accept_terms_updates);
            assert_eq!(
                saved.accepted_terms_url.as_deref(),
                advertised.or(saved_url)
            );
            assert_eq!(saved.preferred_profile, fresh.preferred_profile);
        }
    }
}

#[tokio::test]
async fn update_rejects_terms_delegation_for_an_unregistered_account_before_http() {
    let server = MockServer::start().await;
    let (context, signer, transport, _handles) = account_fixture(&server).await;
    let mut saved = stored(&context, &signer).await;
    saved.state = aster_acme_core::account::AccountRecordState::RegistrationPending;
    context.store.save(&saved).await.unwrap();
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
        auto_accept_new_terms: true,
        yes: true,
        ..Default::default()
    };
    let error = update_with_transport(args, &context, transport, &CommandContext::new(true))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("no registered account exists"), "{error}");
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "the account gate precedes discovery"
    );
}
