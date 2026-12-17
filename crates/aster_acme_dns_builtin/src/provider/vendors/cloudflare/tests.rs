use crate::provider::{
    common::tests::{fail, invariant, refused, saved_zone},
    vendors::cloudflare::{BACKEND_ID, CloudflareBackend},
};
use aster_acme_dns::{
    CleanupRequest, CleanupStatus, DnsRecord, ProviderErrorCode, PublicationReceipt,
    RecordOwnership, SideEffect,
    backend::{BackendImplementation, BackendSettings, DnsBackend, MutationModel},
    operation::{
        HttpFailure, HttpRequest, HttpResponse, OperationError, OperationFactory, ProviderAction,
        ProviderEffect, ProviderEvent, ProviderOperation, ProviderOutcome, RecoveryState,
        RequestKind,
    },
};
use serde_json::{Value, json};
use std::sync::Arc;

mod legacy;

pub(super) const ZONE: &str = "0123456789abcdef0123456789abcdef";
pub(super) const REC: &str = "11111111111111111111111111111111";
const TOKEN: &str = "sensitive-sentinel";

pub(super) fn settings(custom: Value) -> BackendSettings {
    let Value::Object(custom) = custom else {
        panic!("settings are a JSON object")
    };
    BackendSettings::Native { custom }
}

pub(super) fn factory(zone: Option<&str>) -> Arc<dyn OperationFactory> {
    let mut custom = json!({"api_token": TOKEN});
    if let Some(zone) = zone {
        custom["zone_id"] = json!(zone);
    }
    let configured = CloudflareBackend.configure(&settings(custom)).unwrap();
    let BackendImplementation::Native(factory) = configured.implementation else {
        panic!("Cloudflare is a native backend")
    };
    factory
}

pub(super) fn record() -> DnsRecord {
    DnsRecord {
        publication_id: "publication-1".parse().unwrap(),
        challenge_name: "_acme-challenge.example.com.".into(),
        cname_chain: vec!["_acme-challenge.example.com.".into()],
        name: "_acme-challenge.example.com.".into(),
        value: "txt-value".into(),
        ttl_seconds: 120.into(),
    }
}

fn respond(status: u16, body: &Value) -> ProviderEvent {
    ProviderEvent::Http(Ok(HttpResponse {
        status,
        headers: vec![("CF-Ray".into(), b"8f1a2b3c4d5e6f70-SJC".to_vec())],
        body: serde_json::to_vec(body).unwrap(),
    }))
}

pub(super) fn ok(result: Value) -> ProviderEvent {
    let mut body = json!({"success": true, "errors": []});
    body["result"] = result;
    respond(200, &body)
}

pub(super) fn page(result: Value, page: u32, total: u32) -> ProviderEvent {
    let mut body = json!({"success": true, "errors": [],
        "result_info": {"page": page, "per_page": 50, "total_count": total}});
    body["result"] = result;
    respond(200, &body)
}

fn rejected(status: u16, code: u64) -> ProviderEvent {
    respond(
        status,
        &json!({"success": false, "errors": [{"code": code, "message": "raw provider text"}], "result": null}),
    )
}

pub(super) fn zone_body() -> Value {
    json!({"id": ZONE, "name": "example.com"})
}

pub(super) fn remote(comment: Option<&str>, value: &str) -> Value {
    json!({"id": REC, "name": "_acme-challenge.example.com", "type": "TXT",
        "content": value, "ttl": 120, "comment": comment})
}

pub(super) fn http(effect: ProviderEffect, method: &str, path: &str) -> HttpRequest {
    let ProviderEffect::Http(request) = effect else {
        panic!("expected {method} {path}")
    };
    assert_eq!(request.method.as_str(), method);
    assert_eq!(
        request.kind == RequestKind::Mutation,
        matches!(method, "POST" | "DELETE")
    );
    assert!(
        request.url.contains(path),
        "{} does not contain {path}",
        request.url
    );
    assert!(
        request
            .headers
            .iter()
            .any(|(key, value)| key == "Authorization" && value == &format!("Bearer {TOKEN}"))
    );
    request
}

pub(super) fn checkpoint(effect: ProviderEffect, state: &str) -> RecoveryState {
    let ProviderEffect::Checkpoint(saved) = effect else {
        panic!("expected {state} checkpoint")
    };
    assert_eq!(saved.data["phase"]["state"], state);
    assert!(!saved.data.to_string().contains(TOKEN));
    saved
}

pub(super) fn step(op: &mut dyn ProviderOperation, event: ProviderEvent) -> ProviderEffect {
    op.advance(event).unwrap()
}

fn receipt(effect: ProviderEffect) -> PublicationReceipt {
    let ProviderEffect::Complete(ProviderOutcome::Presented(receipt)) = effect else {
        panic!("expected receipt")
    };
    receipt
}

/// Pinned zone: resolve, list, intent, create; returns the `created` checkpoint.
fn create(op: &mut dyn ProviderOperation) -> RecoveryState {
    http(
        step(op, ProviderEvent::Start),
        "GET",
        &format!("/zones/{ZONE}"),
    );
    checkpoint(step(op, ok(zone_body())), "resolved");
    http(
        step(op, ProviderEvent::CheckpointSaved),
        "GET",
        "/dns_records?type=TXT&name=_acme-challenge.example.com&per_page=50&page=1",
    );
    checkpoint(step(op, page(json!([]), 1, 0)), "create_intent");
    let post = http(
        step(op, ProviderEvent::CheckpointSaved),
        "POST",
        "/dns_records",
    );
    let body: Value = serde_json::from_slice(&post.body).unwrap();
    assert_eq!(
        body,
        json!({"type": "TXT", "name": "_acme-challenge.example.com", "content": "txt-value",
            "ttl": 120, "comment": "asteracme-publication-1"})
    );
    checkpoint(step(op, ok(json!({"id": REC}))), "created")
}

fn cleanup_request(receipt: PublicationReceipt) -> ProviderAction {
    ProviderAction::Cleanup(CleanupRequest {
        record: record(),
        receipt,
    })
}

#[test]
fn creates_after_intent_reads_back_the_marker_and_deletes_only_that_record() {
    let factory = factory(Some(ZONE));
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    let created = create(op.as_mut());
    // The create response alone is not a receipt: read the exact record back.
    http(
        step(op.as_mut(), ProviderEvent::CheckpointSaved),
        "GET",
        &format!("/dns_records/{REC}"),
    );
    let receipt = receipt(step(
        op.as_mut(),
        ok(remote(Some("asteracme-publication-1"), "txt-value")),
    ));
    assert_eq!(receipt.record_id, REC);
    assert_eq!(receipt.ownership, RecordOwnership::Created);
    assert_eq!(receipt.effective_ttl_seconds, Some(120));

    let mut cleanup = factory
        .start(cleanup_request(receipt.clone()), Some(created))
        .unwrap();
    http(
        step(cleanup.as_mut(), ProviderEvent::Start),
        "GET",
        &format!("/dns_records/{REC}"),
    );
    checkpoint(
        step(
            cleanup.as_mut(),
            ok(remote(Some("asteracme-publication-1"), "txt-value")),
        ),
        "delete_intent",
    );
    http(
        step(cleanup.as_mut(), ProviderEvent::CheckpointSaved),
        "DELETE",
        &format!("/zones/{ZONE}/dns_records/{REC}"),
    );
    assert!(matches!(
        step(cleanup.as_mut(), ok(json!({"id": REC}))),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::Removed))
    ));

    // A changed comment or value never authorizes the delete.
    for changed in [
        remote(Some("asteracme-other"), "txt-value"),
        remote(None, "txt-value"),
        remote(Some("asteracme-publication-1"), "other"),
    ] {
        let mut cleanup = factory
            .start(
                cleanup_request(receipt.clone()),
                Some(RecoveryState {
                    version: 1,
                    data: json!({"zone": {"id": ZONE, "name": "example.com."},
                        "phase": {"state": "created", "id": REC}}),
                }),
            )
            .unwrap();
        step(cleanup.as_mut(), ProviderEvent::Start);
        let error = fail(cleanup.advance(ok(changed)));
        assert_eq!(error.code, ProviderErrorCode::RecordNotOwned);
        assert_eq!(error.side_effect, SideEffect::None);
    }
}

#[test]
fn automatic_discovery_looks_up_each_candidate_from_the_full_owner_down() {
    let factory = factory(None);
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    // `_acme-challenge.example.com` misses, `example.com` hits: two requests, never `com`.
    http(
        step(op.as_mut(), ProviderEvent::Start),
        "GET",
        "/zones?name=_acme-challenge.example.com&status=active&per_page=50&page=1",
    );
    http(
        step(op.as_mut(), page(json!([]), 1, 0)),
        "GET",
        "/zones?name=example.com&status=active&per_page=50&page=1",
    );
    let saved = checkpoint(
        step(op.as_mut(), page(json!([zone_body()]), 1, 1)),
        "resolved",
    );
    assert_eq!(
        saved.data["zone"],
        json!({"id": ZONE, "name": "example.com."})
    );

    let mut missing = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    step(missing.as_mut(), ProviderEvent::Start);
    step(missing.as_mut(), page(json!([]), 1, 0));
    assert_eq!(
        fail(missing.advance(page(json!([]), 1, 0))).code,
        ProviderErrorCode::ZoneNotFound
    );

    // Two answers for one exact name, a different name, or inconsistent paging never
    // resolve a zone.
    for (answer, code) in [
        (
            page(
                json!([zone_body(), {"id": "e".repeat(32), "name": "EXAMPLE.com"}]),
                1,
                2,
            ),
            ProviderErrorCode::ZoneAmbiguous,
        ),
        (
            page(json!([{"id": ZONE, "name": "other.example.com"}]), 1, 1),
            ProviderErrorCode::InternalError,
        ),
        (
            page(json!([zone_body()]), 1, 2),
            ProviderErrorCode::InternalError,
        ),
        (
            page(json!([zone_body()]), 2, 1),
            ProviderErrorCode::InternalError,
        ),
    ] {
        let mut op = factory
            .start(ProviderAction::Present(record()), None)
            .unwrap();
        step(op.as_mut(), ProviderEvent::Start);
        step(op.as_mut(), page(json!([]), 1, 0));
        assert_eq!(fail(op.advance(answer)).code, code);
    }
}

#[test]
fn a_pinned_zone_must_contain_the_owner_and_answer_with_its_own_id() {
    let factory = factory(Some(ZONE));
    let mut elsewhere = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    step(elsewhere.as_mut(), ProviderEvent::Start);
    let error = fail(elsewhere.advance(ok(json!({"id": ZONE, "name": "example.net"}))));
    assert_eq!(error.code, ProviderErrorCode::ZoneNotFound);

    let mut other = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    step(other.as_mut(), ProviderEvent::Start);
    let error = fail(other.advance(ok(json!({"id": "e".repeat(32), "name": "example.com"}))));
    assert_eq!(error.code, ProviderErrorCode::InternalError);
}

#[test]
fn lost_create_response_reconciles_the_marker_and_never_repeats_the_post() {
    let factory = factory(Some(ZONE));
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    create(op.as_mut());
    let intent = RecoveryState {
        version: 1,
        data: json!({"zone": {"id": ZONE, "name": "example.com."},
            "phase": {"state": "create_intent"}}),
    };
    let mut resumed = factory
        .start(ProviderAction::Present(record()), Some(intent.clone()))
        .unwrap();
    http(
        step(resumed.as_mut(), ProviderEvent::Start),
        "GET",
        "/dns_records?",
    );
    checkpoint(
        step(
            resumed.as_mut(),
            page(
                json!([remote(Some("asteracme-publication-1"), "txt-value")]),
                1,
                1,
            ),
        ),
        "created",
    );

    // Without a visible marker the outcome stays unknown: wait, re-read, then give up.
    let mut unknown = factory
        .start(ProviderAction::Present(record()), Some(intent))
        .unwrap();
    step(unknown.as_mut(), ProviderEvent::Start);
    for _ in 0..6 {
        assert!(matches!(
            step(
                unknown.as_mut(),
                page(json!([remote(None, "txt-value")]), 1, 1)
            ),
            ProviderEffect::WaitUntil(_)
        ));
        http(
            step(unknown.as_mut(), ProviderEvent::Timer),
            "GET",
            "/dns_records?",
        );
    }
    let error = fail(unknown.advance(page(json!([]), 1, 0)));
    assert_eq!(error.code, ProviderErrorCode::RecordNotOwned);
    assert_eq!(error.side_effect, SideEffect::Unknown);
}

#[test]
fn an_unmarked_value_is_borrowed_but_another_publication_is_never_borrowed() {
    let factory = factory(Some(ZONE));
    let resolved = RecoveryState {
        version: 1,
        data: json!({"zone": {"id": ZONE, "name": "example.com."}, "phase": {"state": "resolved"}}),
    };
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(resolved.clone()))
        .unwrap();
    step(op.as_mut(), ProviderEvent::Start);
    checkpoint(
        step(
            op.as_mut(),
            page(json!([remote(Some("operator note"), "txt-value")]), 1, 1),
        ),
        "preexisting",
    );
    let receipt = receipt(step(op.as_mut(), ProviderEvent::CheckpointSaved));
    assert_eq!(receipt.ownership, RecordOwnership::Preexisting);
    // Cleanup of a borrowed value retains it without any request.
    let mut cleanup = factory.start(cleanup_request(receipt), None).unwrap();
    assert!(matches!(
        step(cleanup.as_mut(), ProviderEvent::Start),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::Retained))
    ));

    let mut other = factory
        .start(ProviderAction::Present(record()), Some(resolved))
        .unwrap();
    step(other.as_mut(), ProviderEvent::Start);
    checkpoint(
        step(
            other.as_mut(),
            page(
                json!([remote(Some("asteracme-other-publication"), "txt-value")]),
                1,
                1,
            ),
        ),
        "preexisting",
    );
    let error = fail(other.advance(ProviderEvent::CheckpointSaved));
    assert_eq!(error.code, ProviderErrorCode::RecordConflict);
}

#[test]
fn api_errors_follow_the_shared_table_with_safe_context_only() {
    let factory = factory(Some(ZONE));
    let start = || {
        let mut op = factory
            .start(ProviderAction::Present(record()), None)
            .unwrap();
        step(op.as_mut(), ProviderEvent::Start);
        op
    };
    let error = fail(start().advance(rejected(403, 9109)));
    assert_eq!(error.code, ProviderErrorCode::AuthorizationDenied);
    assert_eq!(error.side_effect, SideEffect::None);
    assert_eq!(error.provider_code.as_deref(), Some("9109"));
    assert_eq!(error.request_id.as_deref(), Some("8f1a2b3c4d5e6f70-SJC"));
    assert_eq!(error.http_status, Some(403));
    assert!(!error.to_string().contains("raw provider text"));
    assert!(!error.to_string().contains(TOKEN));

    // A rate limit without Retry-After keeps the shared 60-second floor.
    let error = fail(start().advance(rejected(429, 10000)));
    assert_eq!(error.code, ProviderErrorCode::RateLimited);
    assert_eq!(error.retry_after_seconds, Some(60));

    // Other 4xx rejections follow the status table instead of claiming a conflict.
    let error = fail(start().advance(rejected(400, 1004)));
    assert_eq!(error.code, ProviderErrorCode::InternalError);

    // A transport failure keeps the runner's side-effect evidence.
    let error = fail(start().advance(ProviderEvent::Http(Err(HttpFailure {
        code: ProviderErrorCode::ProviderTimeout,
        side_effect: SideEffect::None,
    }))));
    assert_eq!(error.code, ProviderErrorCode::ProviderTimeout);
}

#[test]
fn create_rejection_is_saved_and_only_unproved_failures_stay_unknown() {
    let factory = factory(Some(ZONE));
    let intent = || {
        let mut op = factory
            .start(ProviderAction::Present(record()), None)
            .unwrap();
        step(op.as_mut(), ProviderEvent::Start);
        step(op.as_mut(), ok(zone_body()));
        step(op.as_mut(), ProviderEvent::CheckpointSaved);
        step(op.as_mut(), page(json!([]), 1, 0));
        step(op.as_mut(), ProviderEvent::CheckpointSaved);
        op
    };
    // `success: false` proves the create was refused.
    let mut op = intent();
    let rejected_state = checkpoint(step(op.as_mut(), rejected(400, 1004)), "rejected");
    let error = fail(op.advance(ProviderEvent::CheckpointSaved));
    assert_eq!(error.side_effect, SideEffect::None);
    // A later attempt lists again before any second create.
    let mut again = factory
        .start(ProviderAction::Present(record()), Some(rejected_state))
        .unwrap();
    http(
        step(again.as_mut(), ProviderEvent::Start),
        "GET",
        "/dns_records?",
    );
    checkpoint(step(again.as_mut(), page(json!([]), 1, 0)), "create_intent");

    // A server error or an unparsable body proves nothing about the write.
    for event in [
        rejected(502, 1000),
        ProviderEvent::Http(Ok(HttpResponse {
            status: 400,
            headers: vec![],
            body: b"not json".to_vec(),
        })),
        ok(json!({"id": "not-a-record-id"})),
    ] {
        let error = fail(intent().advance(event));
        assert_eq!(error.side_effect, SideEffect::Unknown);
    }
}

#[test]
fn cleanup_absence_requires_the_structured_missing_record_error() {
    let factory = factory(Some(ZONE));
    let created = RecoveryState {
        version: 1,
        data: json!({"zone": {"id": ZONE, "name": "example.com."},
            "phase": {"state": "created", "id": REC}}),
    };
    let receipt = PublicationReceipt {
        record_id: REC.into(),
        effective_ttl_seconds: Some(120),
        ownership: RecordOwnership::Created,
    };
    let mut op = factory
        .start(cleanup_request(receipt.clone()), Some(created.clone()))
        .unwrap();
    step(op.as_mut(), ProviderEvent::Start);
    assert!(matches!(
        step(op.as_mut(), rejected(404, 81044)),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::AlreadyAbsent))
    ));
    for other in [rejected(404, 7003), rejected(400, 81044)] {
        let mut op = factory
            .start(cleanup_request(receipt.clone()), Some(created.clone()))
            .unwrap();
        step(op.as_mut(), ProviderEvent::Start);
        assert!(op.advance(other).is_err());
    }
    // A created receipt without the saved record behind it is never deleted.
    assert!(matches!(
        factory.start(cleanup_request(receipt), None),
        Err(OperationError::Provider(error)) if error.code == ProviderErrorCode::RecordNotOwned
    ));
}

#[test]
fn token_file_is_read_through_the_host_before_any_request() {
    let path = if cfg!(windows) {
        r"C:\absolute\token"
    } else {
        "/absolute/token"
    };
    let configured = CloudflareBackend
        .configure(&settings(json!({"token_file": path, "zone_id": ZONE})))
        .unwrap();
    let BackendImplementation::Native(factory) = configured.implementation else {
        panic!("native")
    };
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    let ProviderEffect::ReadSecret(read) = step(op.as_mut(), ProviderEvent::Start) else {
        panic!("expected the token file read")
    };
    assert_eq!(read, std::path::PathBuf::from(path));
    http(
        step(op.as_mut(), ProviderEvent::Secret(TOKEN.into())),
        "GET",
        &format!("/zones/{ZONE}"),
    );
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    step(op.as_mut(), ProviderEvent::Start);
    let error = fail(op.advance(ProviderEvent::Secret("has space".into())));
    assert_eq!(error.code, ProviderErrorCode::CredentialsUnavailable);
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    invariant(op.advance(ProviderEvent::Timer));
}

#[test]
fn the_marker_fits_the_free_plan_comment_cap() {
    // "asteracme-" plus 90 characters is exactly the 100-character comment cap.
    let factory = factory(Some(ZONE));
    let mut publication = record();
    publication.publication_id = "a".repeat(90).parse().unwrap();
    assert!(
        factory
            .start(ProviderAction::Present(publication.clone()), None)
            .is_ok()
    );
    publication.publication_id = "a".repeat(91).parse().unwrap();
    assert!(
        factory
            .start(ProviderAction::Present(publication), None)
            .is_err()
    );
}

#[test]
fn configuration_is_decoded_once_into_binding_and_factory() {
    let descriptor = CloudflareBackend.descriptor();
    assert_eq!(descriptor.id, BACKEND_ID);
    assert_eq!(descriptor.mutation_model, MutationModel::IndividualRecords);
    let binding = |custom| {
        CloudflareBackend
            .configure(&settings(custom))
            .map(|c| c.binding)
    };
    assert_eq!(binding(json!({"api_token": TOKEN})).unwrap(), "auto");
    assert_eq!(
        binding(json!({"api_token": TOKEN, "zone_id": ZONE.to_ascii_uppercase()})).unwrap(),
        ZONE
    );
    for invalid in [
        json!({}),
        json!({"api_token": TOKEN, "token_file": "/absolute/token"}),
        json!({"api_token": "has space"}),
        json!({"token_file": "relative/token"}),
        json!({"api_token": TOKEN, "zone_id": "not-hex"}),
        json!({"api_token": TOKEN, "unknown": true}),
    ] {
        let error = binding(invalid).unwrap_err();
        assert_eq!(error.code, ProviderErrorCode::InvalidRequest);
        assert!(!error.to_string().contains(TOKEN));
    }
    assert!(
        CloudflareBackend
            .configure(&BackendSettings::External {
                executable: "/bin/provider".into(),
                args: vec![],
            })
            .is_err()
    );
}

#[test]
fn requested_ttls_follow_the_documented_range_and_automatic_reads_as_300() {
    for (requested, sent) in [
        (30, Some(60_u64)),
        (60, Some(60)),
        (120, Some(120)),
        (100_000, Some(86400)),
        (0, None),
    ] {
        let mut publication = record();
        publication.ttl_seconds = requested.into();
        let factory = factory(Some(ZONE));
        let resolved = RecoveryState {
            version: 1,
            data: json!({"zone": {"id": ZONE, "name": "example.com."}, "phase": {"state": "resolved"}}),
        };
        let mut op = factory
            .start(ProviderAction::Present(publication.clone()), Some(resolved))
            .unwrap();
        step(op.as_mut(), ProviderEvent::Start);
        step(op.as_mut(), page(json!([]), 1, 0));
        let post = http(
            step(op.as_mut(), ProviderEvent::CheckpointSaved),
            "POST",
            "/dns_records",
        );
        let body: Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body.get("ttl").and_then(Value::as_u64), sent);
        assert_eq!(publication.ttl_seconds, requested.into());
    }
    let factory = factory(Some(ZONE));
    let created = RecoveryState {
        version: 1,
        data: json!({"zone": {"id": ZONE, "name": "example.com."},
            "phase": {"state": "created", "id": REC}}),
    };
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(created))
        .unwrap();
    step(op.as_mut(), ProviderEvent::Start);
    let mut automatic = remote(Some("asteracme-publication-1"), "txt-value");
    automatic["ttl"] = json!(1);
    assert_eq!(
        receipt(step(op.as_mut(), ok(automatic))).effective_ttl_seconds,
        Some(300)
    );
}

#[test]
fn a_saved_zone_id_that_is_not_a_cloudflare_id_is_refused_as_saved_state() {
    // The shared shape accepts `zone-a`; Cloudflare zone IDs are 32 hex digits.
    let error = refused(factory(Some(ZONE)).start(
        ProviderAction::Present(record()),
        Some(saved_zone("zone-a", "example.com.")),
    ));
    assert!(matches!(error, OperationError::Invariant(_)), "{error:?}");
}
