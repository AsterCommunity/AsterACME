//! Checkpoints exactly as v0.1.0-alpha.4 wrote them (`git show v0.1.0-alpha.4:` the Huawei
//! `operation.rs`, `enum Checkpoint` and `fn checkpoint`): seven `phase`-tagged variants,
//! with `resolved_project_id` added beside the tag.
use crate::provider::vendors::huawei_cloud::tests::{
    PROJECT, auto_project_factory, checkpoint, factory, http, listing, marker, record, reply, row,
    zone,
};
use aster_acme_dns::{
    CleanupRequest, CleanupStatus, PublicationReceipt, RecordOwnership,
    operation::{
        OperationFactory, ProviderAction, ProviderEffect, ProviderEvent, ProviderOutcome,
        RecoveryState,
    },
};
use serde_json::{Value, json};

fn alpha4(mut data: Value) -> RecoveryState {
    data["resolved_project_id"] = json!(PROJECT);
    RecoveryState { version: 1, data }
}

fn zone_fields(phase: &str) -> Value {
    json!({"phase": phase, "zone_id": "zone-child", "zone_name": "validation.net."})
}

fn with(mut base: Value, extra: Value) -> Value {
    let Value::Object(extra) = extra else {
        panic!("extra fields are a JSON object")
    };
    for (key, value) in extra {
        base[key] = value;
    }
    base
}

fn cleanup() -> ProviderAction {
    ProviderAction::Cleanup(CleanupRequest {
        record: record(),
        receipt: PublicationReceipt {
            record_id: "recordset-1".into(),
            effective_ttl_seconds: Some(300),
            ownership: RecordOwnership::Created,
        },
    })
}

#[test]
fn each_alpha4_variant_resumes_where_it_stopped() {
    let mark = marker("publication-1", "our-value");

    // project_resolved: the zone is discovered next, with the saved project.
    let mut op = auto_project_factory()
        .start(
            ProviderAction::Present(record()),
            Some(alpha4(
                json!({"phase": "project_resolved", "project_id": PROJECT}),
            )),
        )
        .unwrap();
    let request = http(op.advance(ProviderEvent::Start).unwrap(), "GET");
    assert!(request.url.contains("/v2/zones?"));
    assert!(
        request
            .headers
            .iter()
            .any(|(name, value)| name == "x-project-id" && value == PROJECT)
    );
    checkpoint(
        reply(op.as_mut(), 200, json!({"zones": [zone()]})).unwrap(),
        "resolved",
    );

    // zone_resolved and rejected: read the RRset before any write.
    for phase in ["zone_resolved", "rejected"] {
        let mut op = factory()
            .start(
                ProviderAction::Present(record()),
                Some(alpha4(zone_fields(phase))),
            )
            .unwrap();
        let request = http(op.advance(ProviderEvent::Start).unwrap(), "GET");
        assert!(request.url.contains("/v2/zones/zone-child/recordsets?"));
        checkpoint(
            reply(op.as_mut(), 200, listing(vec![])).unwrap(),
            "present_intent",
        );
    }

    // present_intent: a lost write is reconciled by its marker.
    let intent = with(
        zone_fields("present_intent"),
        json!({"recordset_id": null, "original_description": ""}),
    );
    let mut op = factory()
        .start(ProviderAction::Present(record()), Some(alpha4(intent)))
        .unwrap();
    http(op.advance(ProviderEvent::Start).unwrap(), "GET");
    let saved = checkpoint(
        reply(op.as_mut(), 200, listing(vec![row(&["our-value"], &mark)])).unwrap(),
        "presented",
    );
    assert_eq!(saved.data["phase"]["ownership"], "created");

    // presented (created): cleanup is backed by the saved RRset.
    let presented = with(
        zone_fields("presented"),
        json!({"recordset_id": "recordset-1", "original_description": "user", "created": true}),
    );
    let mut op = factory()
        .start(cleanup(), Some(alpha4(presented.clone())))
        .unwrap();
    http(op.advance(ProviderEvent::Start).unwrap(), "GET");
    checkpoint(
        reply(op.as_mut(), 200, listing(vec![row(&["our-value"], &mark)])).unwrap(),
        "cleanup_intent",
    );
    // presented (not created) never backs a created receipt.
    let borrowed = with(presented, json!({"created": false}));
    assert!(factory().start(cleanup(), Some(alpha4(borrowed))).is_err());

    // cleanup_intent: absence after an unconfirmed write reads as already absent.
    let cleanup_intent = with(
        zone_fields("cleanup_intent"),
        json!({"recordset_id": "recordset-1", "original_description": mark}),
    );
    let mut op = factory()
        .start(cleanup(), Some(alpha4(cleanup_intent)))
        .unwrap();
    http(op.advance(ProviderEvent::Start).unwrap(), "GET");
    let saved = checkpoint(reply(op.as_mut(), 200, listing(vec![])).unwrap(), "cleaned");
    assert_eq!(saved.data["phase"]["status"], "already_absent");

    // cleaned: terminal, and its status bytes are unchanged.
    for status in [
        ("removed", CleanupStatus::Removed),
        ("retained", CleanupStatus::Retained),
        ("already_absent", CleanupStatus::AlreadyAbsent),
    ] {
        let mut op = factory()
            .start(
                cleanup(),
                Some(alpha4(
                    json!({"phase": "cleaned", "recordset_id": "recordset-1",
                    "status": status.0}),
                )),
            )
            .unwrap();
        assert!(matches!(
            op.advance(ProviderEvent::Start).unwrap(),
            ProviderEffect::Complete(ProviderOutcome::Cleaned(found)) if found == status.1
        ));
    }
}

#[test]
fn alpha4_checkpoints_without_one_consistent_project_are_refused() {
    let mut inconsistent = alpha4(json!({"phase": "project_resolved", "project_id": PROJECT}));
    inconsistent.data["resolved_project_id"] = json!("fedcba9876543210fedcba9876543210");
    let mut unresolved = alpha4(zone_fields("zone_resolved"));
    unresolved
        .data
        .as_object_mut()
        .unwrap()
        .remove("resolved_project_id");
    let mut other_project = alpha4(zone_fields("zone_resolved"));
    other_project.data["resolved_project_id"] = json!("fedcba9876543210fedcba9876543210");
    let mut unknown_key = alpha4(zone_fields("zone_resolved"));
    unknown_key.data["extra"] = json!(1);
    for state in [inconsistent, unresolved, other_project, unknown_key] {
        assert!(
            factory()
                .start(ProviderAction::Present(record()), Some(state))
                .is_err()
        );
    }
    // A saved project the configuration does not name is still used on resume.
    let mut resumed = auto_project_factory()
        .start(
            ProviderAction::Present(record()),
            Some(alpha4(zone_fields("zone_resolved"))),
        )
        .unwrap();
    let request = http(resumed.advance(ProviderEvent::Start).unwrap(), "GET");
    assert!(
        request
            .headers
            .iter()
            .any(|(name, value)| name == "x-project-id" && value == PROJECT)
    );
}
