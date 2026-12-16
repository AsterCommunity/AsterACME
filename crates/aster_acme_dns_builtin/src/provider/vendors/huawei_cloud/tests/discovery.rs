//! Configuration, IAM project and zone discovery, pagination and saved scopes.
use crate::provider::vendors::huawei_cloud::tests::{
    PROJECT, auto_project_factory, checkpoint, config, factory, fail_with, http, initial, listing,
    record, reply, row, settings, zone,
};
use crate::provider::vendors::huawei_cloud::{BACKEND_ID, HuaweiCloudBackend, operation::Factory};
use aster_acme_dns::{
    ProviderErrorCode, SideEffect, backend::DnsBackend, operation::OperationFactory,
    operation::ProviderAction, operation::ProviderEvent, operation::RecoveryState,
};
use serde_json::{Value, json};

#[test]
fn descriptor_is_explicitly_best_effort_and_keys_are_sensitive() {
    let backend = HuaweiCloudBackend;
    let binding = |custom: Value| backend.configure(&settings(custom)).map(|c| c.binding);
    assert_eq!(
        binding(json!({"access_key_id":"AccessKey","access_key_secret":"SecretKey","project_id":PROJECT}))
            .unwrap(),
        format!("cn-north-4:{PROJECT}:best-effort")
    );
    let descriptor = backend.descriptor();
    assert_eq!(descriptor.id, BACKEND_ID);
    assert_eq!(
        serde_json::to_value(descriptor.mutation_model).unwrap(),
        "best_effort_rrsets"
    );
    assert!(
        descriptor
            .fields
            .iter()
            .filter(|field| field.name.starts_with("access_"))
            .all(|field| field.sensitive)
    );
    assert_eq!(
        binding(json!({"access_key_id":"AccessKey", "access_key_secret":"SecretKey"})).unwrap(),
        "cn-north-4:auto:best-effort"
    );
    // Uppercase project IDs have one binding representation.
    assert_eq!(
        binding(
            json!({"access_key_id":"AccessKey","access_key_secret":"SecretKey",
            "project_id":PROJECT.to_ascii_uppercase()})
        )
        .unwrap(),
        format!("cn-north-4:{PROJECT}:best-effort")
    );
}

#[test]
fn huawei_configuration_boundaries_reject_invalid_regions_and_projects() {
    let backend = HuaweiCloudBackend;
    for custom in [
        json!({"access_key_id":"AccessKey","access_key_secret":"SecretKey","region":""}),
        json!({"access_key_id":"AccessKey","access_key_secret":"SecretKey","region":"CN-NORTH-4"}),
        json!({"access_key_id":"AccessKey","access_key_secret":"SecretKey","region":"cn north"}),
        json!({"access_key_id":"AccessKey","access_key_secret":"SecretKey","project_id":"bad"}),
    ] {
        assert!(backend.configure(&settings(custom)).is_err());
    }
}

#[test]
fn uppercase_saved_and_configured_project_ids_resume_as_the_same_project() {
    let mut config = config();
    config.project_id = Some("0123456789abcdef0123456789abcdef".into());
    let factory = Factory { config };
    let saved = RecoveryState {
        version: 1,
        data: json!({
            "phase":"project_resolved",
            "project_id":"0123456789ABCDEF0123456789ABCDEF"
        }),
    };
    assert!(
        factory
            .start(ProviderAction::Present(record()), Some(saved))
            .is_ok()
    );
}

#[test]
fn missing_project_id_discovers_the_unique_region_project_and_persists_it_before_dns() {
    let mut op = auto_project_factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    let request = http(op.advance(ProviderEvent::Start).unwrap(), "GET");
    assert!(
        request
            .url
            .starts_with("https://iam.myhuaweicloud.com/v3/projects?")
    );
    assert!(request.url.contains("name=cn-north-4"));
    assert!(
        !request
            .headers
            .iter()
            .any(|(name, _)| name == "x-project-id")
    );
    let saved = checkpoint(
        reply(
            op.as_mut(),
            200,
            json!({"projects":[{"id":"0123456789abcdef0123456789abcdef","name":"cn-north-4"}]}),
        )
        .unwrap(),
        "resolved",
    );
    assert!(saved.data.get("zone").is_none());
    let request = http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    assert!(request.headers.iter().any(|(name, value)| {
        name == "x-project-id" && value == "0123456789abcdef0123456789abcdef"
    }));
    let mut resumed = auto_project_factory()
        .start(ProviderAction::Present(record()), Some(saved.clone()))
        .unwrap();
    let request = http(resumed.advance(ProviderEvent::Start).unwrap(), "GET");
    assert!(
        request
            .url
            .starts_with("https://dns.cn-north-4.myhuaweicloud.com/")
    );
    assert!(
        request
            .headers
            .iter()
            .any(|(name, value)| name == "x-project-id"
                && value == "0123456789abcdef0123456789abcdef")
    );
}

#[test]
fn missing_project_id_rejects_zero_or_ambiguous_iam_matches() {
    for projects in [
        json!([]),
        json!([{"id":"0123456789abcdef0123456789abcdef","name":"cn-north-4"},
               {"id":"fedcba9876543210fedcba9876543210","name":"cn-north-4"}]),
    ] {
        let mut op = auto_project_factory()
            .start(ProviderAction::Present(record()), None)
            .unwrap();
        http(op.advance(ProviderEvent::Start).unwrap(), "GET");
        let error = reply(op.as_mut(), 200, json!({"projects":projects}))
            .err()
            .map(fail_with)
            .unwrap();
        assert_eq!(error.code, ProviderErrorCode::RecordConflict);
        assert_eq!(error.side_effect, SideEffect::None);
    }
}

#[test]
fn marker_pagination_discovers_longest_zone_and_fully_reads_the_rrset() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    http(op.advance(ProviderEvent::Start).unwrap(), "GET");
    let next = "https://dns.cn-north-4.myhuaweicloud.com/v2/zones?marker=first";
    let page = http(
        reply(
            op.as_mut(),
            200,
            json!({"zones":[{"id":"parent", "name":"net."}], "links":{"next":next}}),
        )
        .unwrap(),
        "GET",
    );
    assert!(page.url.contains("marker=first"));
    let saved = checkpoint(
        reply(op.as_mut(), 200, json!({"zones":[zone()]})).unwrap(),
        "resolved",
    );
    assert_eq!(saved.data["zone"]["id"], "zone-child");
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    let next =
        "https://dns.cn-north-4.myhuaweicloud.com/v2/zones/zone-child/recordsets?marker=second";
    let page = http(
        reply(
            op.as_mut(),
            200,
            json!({"recordsets":[], "links":{"next":next}}),
        )
        .unwrap(),
        "GET",
    );
    assert!(page.url.contains("marker=second"));
    let state = checkpoint(
        reply(
            op.as_mut(),
            200,
            listing(vec![row(&["user"], "description")]),
        )
        .unwrap(),
        "present_intent",
    );
    assert_eq!(state.data["phase"]["recordset_id"], "recordset-1");
}

#[test]
fn invalid_saved_scopes_pagination_duplicates_and_unrecognized_errors_fail_closed() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    let state = initial(op.as_mut());
    for (pointer, value) in [
        ("/zone/id", json!("../invalid")),
        ("/zone/name", json!("other.net.")),
        ("/phase/state", json!("future")),
        ("/project_id", json!("bad")),
    ] {
        let mut changed = state.clone();
        *changed.data.pointer_mut(pointer).unwrap() = value;
        assert!(
            factory()
                .start(ProviderAction::Present(record()), Some(changed))
                .is_err()
        );
    }
    for next in [
        "https://evil.example/?marker=one",
        "https://dns.cn-north-4.myhuaweicloud.com/v2/zones",
        "not a URL",
    ] {
        let mut op = factory()
            .start(ProviderAction::Present(record()), None)
            .unwrap();
        http(op.advance(ProviderEvent::Start).unwrap(), "GET");
        assert!(
            reply(
                op.as_mut(),
                200,
                json!({"zones":[zone()], "links":{"next":next}})
            )
            .is_err()
        );
    }
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    assert!(
        reply(
            op.as_mut(),
            200,
            listing(vec![row(&["user"], ""), row(&["user"], "")])
        )
        .is_err()
    );
}
