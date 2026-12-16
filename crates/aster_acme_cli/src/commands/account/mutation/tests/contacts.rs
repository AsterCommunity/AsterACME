use crate::commands::account::mutation::tests::{
    account_fixture, harness, harness_with_terms, stored, update_args,
};
use crate::commands::account::mutation::*;
use crate::common::context::CommandContext;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn contact_discovery_failure_reports_no_submission_and_leaves_record_unchanged() {
    let server = MockServer::start().await;
    let (context, signer, transport, _handles) = account_fixture(&server).await;
    let before = stored(&context, &signer).await;
    let error = update_with_transport(
        crate::commands::account::args::UpdateArgs {
            clear_contacts: true,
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
    assert!(message.contains("Contacts were not submitted"), "{message}");
    assert_eq!(stored(&context, &signer).await, before);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method != "POST")
    );
}

#[tokio::test]
async fn contact_acceptance_with_failed_local_save_reports_remote_evidence() {
    let (server, context, _signer, transport, _directory, _handles) =
        harness_with_terms(Some("https://ca.example/terms/v2")).await;
    let metadata = context
        .config_path
        .parent()
        .unwrap()
        .join("accounts/work/account.toml");
    let retained = metadata.with_extension("retained.toml");
    let response_metadata = metadata.clone();
    let response_retained = retained.clone();
    Mock::given(method("POST"))
        .and(path("/acct/1"))
        .respond_with(move |_: &wiremock::Request| {
            // The CA received the POST. Make the subsequent real-file save
            // fail without deleting the already persisted contact intent.
            std::fs::rename(&response_metadata, &response_retained).unwrap();
            std::fs::create_dir(&response_metadata).unwrap();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status":"valid", "contact":["mailto:accepted@example.com"]
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
    let error = update_with_transport(
        crate::commands::account::args::UpdateArgs {
            contact: vec!["accepted@example.com".into()],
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
    .err()
    .unwrap();
    assert!(matches!(
        error.downcast_ref::<aster_acme::account::ContactUpdateError>(),
        Some(aster_acme::account::ContactUpdateError::Persistence(_))
    ));
    let json: serde_json::Value = serde_json::from_str(
        &crate::common::error::render(error.as_ref(), crate::common::session::Format::plain(true))
            .unwrap(),
    )
    .unwrap();
    let message = json["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("Contacts were updated at the CA"),
        "{message}"
    );
    assert!(message.contains("local persistence"), "{message}");
    assert!(!message.contains("not changed"), "{message}");
    assert_eq!(
        crate::common::error::exit_status(error.as_ref()),
        crate::common::session::ExitStatus::Failed
    );
    let record: toml::Value = toml::from_str(&std::fs::read_to_string(retained).unwrap()).unwrap();
    assert_eq!(
        record["account"]["contacts"].as_array().unwrap()[0].as_str(),
        Some("mailto:accepted@example.com")
    );
    assert!(record["account"].get("preferred_profile").is_none());
    assert_eq!(
        record["account"]["auto_accept_terms_updates"].as_bool(),
        Some(false)
    );
}

#[tokio::test]
async fn rejected_or_uncertain_contact_updates_never_apply_later_scopes() {
    for (status, problem, rejected) in [
        (400, true, true),
        (400, false, false),
        (503, false, false),
        (429, true, false),
    ] {
        let (server, context, signer, transport, _directory, _handles) = harness().await;
        Mock::given(method("POST"))
            .and(path("/acct/1"))
            .respond_with(if problem {
                ResponseTemplate::new(status)
                    .insert_header("Retry-After", "60")
                    .set_body_json(
                        serde_json::json!({"type":"urn:ietf:params:acme:error:unauthorized"}),
                    )
            } else {
                ResponseTemplate::new(status)
            })
            .expect(1)
            .mount(&server)
            .await;
        let error = update_with_transport(
            crate::commands::account::args::UpdateArgs {
                clear_contacts: true,
                profile: Some("shortlived".into()),
                clear_auto_accept_new_terms: true,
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
        assert_eq!(
            message.contains("explicitly rejected"),
            rejected,
            "{message}"
        );
        assert_eq!(
            message.contains("result at the CA is unknown"),
            !rejected,
            "{message}"
        );
        if !rejected {
            assert!(
                hint.as_ref()
                    .unwrap()
                    .contains("do not automatically replay")
            );
        }
        if status == 429 {
            assert!(hint.unwrap().contains("60 seconds"));
        }
        let saved = stored(&context, &signer).await;
        assert_eq!(saved.preferred_profile, None);
        assert!(!saved.auto_accept_terms_updates);
        assert_eq!(saved.accepted_terms_url, None);
    }
}
