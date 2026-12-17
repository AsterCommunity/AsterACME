//! Checkpoints exactly as v0.1.0-alpha.4 wrote them (`git show v0.1.0-alpha.4:` the
//! Cloudflare `operation.rs`, `fn checkpoint`): `{"<phase>": true}` plus `zone_id` for a
//! discovered zone, version 1.
use crate::provider::vendors::cloudflare::tests::{
    REC, ZONE, checkpoint, factory, http, ok, page, record, remote, step, zone_body,
};
use aster_acme_dns::{
    CleanupRequest, CleanupStatus, PublicationReceipt, RecordOwnership,
    operation::{
        HttpResponse, LocalFailure, OperationError, ProviderAction, ProviderEffect, ProviderEvent,
        ProviderOperation, ProviderOutcome, RecoveryState,
    },
};
use serde_json::{Value, json};

fn alpha4(phase: &str, discovered: bool) -> RecoveryState {
    let mut data = json!({ phase: true });
    if discovered {
        data["zone_id"] = json!(ZONE);
    }
    RecoveryState { version: 1, data }
}

fn cleanup() -> ProviderAction {
    ProviderAction::Cleanup(CleanupRequest {
        record: record(),
        receipt: PublicationReceipt {
            record_id: REC.into(),
            effective_ttl_seconds: None,
            ownership: RecordOwnership::Created,
        },
    })
}

/// Resolve the zone again (pinned read or lookup by name) and return the rewritten
/// checkpoint.
fn resume(
    action: ProviderAction,
    phase: &str,
    discovered: bool,
) -> (Value, Box<dyn ProviderOperation>) {
    let factory = factory((!discovered).then_some(ZONE));
    let mut op = factory
        .start(action, Some(alpha4(phase, discovered)))
        .unwrap();
    let request = step(op.as_mut(), ProviderEvent::Start);
    let zone = if discovered {
        http(request, "GET", "/zones?name=_acme-challenge.example.com&");
        let parent = step(op.as_mut(), page(json!([]), 1, 0));
        http(parent, "GET", "/zones?name=example.com&");
        page(json!([zone_body()]), 1, 1)
    } else {
        http(request, "GET", &format!("/zones/{ZONE}"));
        ok(zone_body())
    };
    let ProviderEffect::Checkpoint(saved) = step(op.as_mut(), zone) else {
        panic!("the converted phase is saved with the zone")
    };
    assert_eq!(
        saved.data["zone"],
        json!({"id": ZONE, "name": "example.com."})
    );
    (saved.data["phase"].clone(), op)
}

#[test]
fn every_alpha4_phase_resumes_with_and_without_a_saved_zone() {
    for discovered in [false, true] {
        let (phase, mut op) = resume(
            ProviderAction::Present(record()),
            "zone_resolved",
            discovered,
        );
        assert_eq!(phase, json!({"state": "resolved"}));
        http(
            step(op.as_mut(), ProviderEvent::CheckpointSaved),
            "GET",
            "/dns_records?",
        );

        let (phase, mut op) = resume(
            ProviderAction::Present(record()),
            "create_rejected",
            discovered,
        );
        assert_eq!(phase, json!({"state": "rejected"}));
        http(
            step(op.as_mut(), ProviderEvent::CheckpointSaved),
            "GET",
            "/dns_records?",
        );

        // A lost create response is reconciled by listing for the marker.
        let (phase, mut op) = resume(
            ProviderAction::Present(record()),
            "create_intent",
            discovered,
        );
        assert_eq!(phase, json!({"state": "create_intent"}));
        step(op.as_mut(), ProviderEvent::CheckpointSaved);
        checkpoint(
            step(
                op.as_mut(),
                page(
                    json!([remote(Some("asteracme-publication-1"), "txt-value")]),
                    1,
                    1,
                ),
            ),
            "created",
        );

        // alpha.4 handed out the created receipt under `create_intent`.
        let (phase, mut op) = resume(cleanup(), "create_intent", discovered);
        assert_eq!(phase, json!({"state": "created", "id": REC}));
        http(
            step(op.as_mut(), ProviderEvent::CheckpointSaved),
            "GET",
            &format!("/dns_records/{REC}"),
        );
        checkpoint(
            step(
                op.as_mut(),
                ok(remote(Some("asteracme-publication-1"), "txt-value")),
            ),
            "delete_intent",
        );

        let (phase, mut op) = resume(cleanup(), "delete_intent", discovered);
        assert_eq!(phase, json!({"state": "delete_intent", "id": REC}));
        step(op.as_mut(), ProviderEvent::CheckpointSaved);
        assert!(matches!(
            step(
                op.as_mut(),
                ProviderEvent::Http(Ok(HttpResponse {
                    status: 404,
                    headers: vec![],
                    body: br#"{"success":false,"errors":[{"code":81044}]}"#.to_vec(),
                }))
            ),
            ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::AlreadyAbsent))
        ));
    }
}

#[test]
fn alpha4_checkpoints_that_cannot_be_trusted_are_refused() {
    // Cleanup has started: presenting again is a host bug.
    let factory_pinned = factory(Some(ZONE));
    assert!(matches!(
        factory_pinned.start(
            ProviderAction::Present(record()),
            Some(alpha4("delete_intent", false))
        ),
        Err(OperationError::Invariant(_))
    ));
    for data in [
        json!({"zone_resolved": true, "create_intent": true}),
        json!({"zone_resolved": false}),
        json!({"unknown_phase": true}),
        json!({"zone_resolved": true, "zone_id": "not-hex"}),
        json!({"zone_resolved": true, "extra": 1}),
    ] {
        assert!(
            factory_pinned
                .start(
                    ProviderAction::Present(record()),
                    Some(RecoveryState { version: 1, data })
                )
                .is_err()
        );
    }
    // A discovered zone that now has another ID is not the zone the checkpoint saved.
    let auto = factory(None);
    let mut moved = auto
        .start(
            ProviderAction::Present(record()),
            Some(alpha4("create_intent", true)),
        )
        .unwrap();
    step(moved.as_mut(), ProviderEvent::Start);
    step(moved.as_mut(), page(json!([]), 1, 0));
    // A local configuration refusal; the runner reports it as `unknown` on resume.
    assert!(matches!(
        moved.advance(page(
            json!([{"id": "e".repeat(32), "name": "example.com"}]),
            1,
            1,
        )),
        Err(OperationError::Local(LocalFailure::Configuration(_)))
    ));
}
