//! Writes: zone facts read before the first create, and requests built before intents.
use crate::provider::common::individual::{
    lifecycle::IndividualFactory,
    tests::{FakeApi, advance_http, checkpoint, record, respond, saved_phase},
};
use aster_acme_dns::{
    CleanupRequest, PublicationReceipt, RecordOwnership,
    operation::{OperationFactory, ProviderAction, ProviderEffect, ProviderEvent},
};
use serde_json::json;
use std::sync::Arc;

#[test]
fn create_reads_the_zone_first_and_passes_its_facts_through_unchanged() {
    let api = Arc::new(FakeApi::reading_zone());
    let factory = IndividualFactory(api.clone());
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    advance_http(op.as_mut(), ProviderEvent::Start, "discover", false);
    checkpoint(respond(op.as_mut(), json!({})), "resolved");
    advance_http(op.as_mut(), ProviderEvent::CheckpointSaved, "list", false);
    // Nothing is saved before the zone read: the intent waits for a buildable create.
    let ProviderEffect::Http(read) = respond(op.as_mut(), json!({})) else {
        panic!("expected the zone read before the create intent")
    };
    assert_eq!(read.headers, vec![("x-test-action".into(), "zone".into())]);
    checkpoint(respond(op.as_mut(), json!({"facts": 42})), "create_intent");
    advance_http(op.as_mut(), ProviderEvent::CheckpointSaved, "create", true);
    assert_eq!(
        api.pending_create.lock().unwrap().as_ref().unwrap()["facts"],
        42
    );
}

#[test]
fn every_resumed_create_reads_the_zone_before_creating() {
    // Facts are never saved, so a create resumed from any saved phase reads them first.
    for phase in ["resolved", "rejected"] {
        let api = Arc::new(FakeApi::reading_zone());
        let factory = IndividualFactory(api.clone());
        let mut op = factory
            .start(
                ProviderAction::Present(record()),
                Some(saved_phase(json!({ "state": phase }))),
            )
            .unwrap();
        advance_http(op.as_mut(), ProviderEvent::Start, "list", false);
        let ProviderEffect::Http(read) = respond(op.as_mut(), json!({})) else {
            panic!("{phase}: expected the zone read")
        };
        assert_eq!(read.headers, vec![("x-test-action".into(), "zone".into())]);
        checkpoint(respond(op.as_mut(), json!({"facts": 7})), "create_intent");
        advance_http(op.as_mut(), ProviderEvent::CheckpointSaved, "create", true);
        assert_eq!(
            api.pending_create.lock().unwrap().as_ref().unwrap()["facts"],
            7
        );
    }
}

#[test]
fn a_present_that_finds_its_record_and_any_cleanup_never_read_the_zone() {
    let api = Arc::new(FakeApi::reading_zone());
    let factory = IndividualFactory(api.clone());
    *api.remote.lock().unwrap() = Some(json!({
        "id":"123", "relative":"_acme-challenge", "kind":"TXT", "value":"challenge-value",
        "marker":"asteracme-publication-test", "ttl":300, "enabled":true, "default_line":true
    }));
    let created = saved_phase(json!({"state":"created","id":"123"}));
    let mut present = factory
        .start(ProviderAction::Present(record()), Some(created.clone()))
        .unwrap();
    advance_http(present.as_mut(), ProviderEvent::Start, "inspect", false);
    assert!(matches!(
        respond(present.as_mut(), json!({})),
        ProviderEffect::Complete(_)
    ));
    let cleanup = CleanupRequest {
        record: record(),
        receipt: PublicationReceipt {
            record_id: "123".into(),
            ownership: RecordOwnership::Created,
            effective_ttl_seconds: Some(300),
        },
    };
    let mut op = factory
        .start(ProviderAction::Cleanup(cleanup), Some(created))
        .unwrap();
    advance_http(op.as_mut(), ProviderEvent::Start, "inspect", false);
    checkpoint(respond(op.as_mut(), json!({})), "delete_intent");
    advance_http(op.as_mut(), ProviderEvent::CheckpointSaved, "delete", true);
}

#[test]
fn a_write_that_cannot_be_built_saves_no_intent() {
    let api = Arc::new(FakeApi::new());
    *api.unbuildable_writes.lock().unwrap() = true;
    let factory = IndividualFactory(api.clone());
    let mut present = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    advance_http(present.as_mut(), ProviderEvent::Start, "discover", false);
    checkpoint(respond(present.as_mut(), json!({})), "resolved");
    advance_http(
        present.as_mut(),
        ProviderEvent::CheckpointSaved,
        "list",
        false,
    );
    assert!(
        present
            .advance(ProviderEvent::Http(Ok(FakeApi::response(&json!({})))))
            .is_err()
    );

    *api.remote.lock().unwrap() = Some(json!({
        "id":"123", "relative":"_acme-challenge", "kind":"TXT", "value":"challenge-value",
        "marker":"asteracme-publication-test", "ttl":300, "enabled":true, "default_line":true
    }));
    let cleanup = CleanupRequest {
        record: record(),
        receipt: PublicationReceipt {
            record_id: "123".into(),
            ownership: RecordOwnership::Created,
            effective_ttl_seconds: Some(300),
        },
    };
    let mut op = factory
        .start(
            ProviderAction::Cleanup(cleanup),
            Some(saved_phase(json!({"state":"created","id":"123"}))),
        )
        .unwrap();
    advance_http(op.as_mut(), ProviderEvent::Start, "inspect", false);
    assert!(
        op.advance(ProviderEvent::Http(Ok(FakeApi::response(&json!({})))))
            .is_err()
    );
    assert!(api.delete_ids.lock().unwrap().is_empty());
}

#[test]
fn a_remark_that_cannot_be_built_saves_no_intent() {
    let api = Arc::new(FakeApi::remarking_after_create());
    let factory = IndividualFactory(api.clone());
    // A created record without its marker yet: the next step is the remark.
    *api.remote.lock().unwrap() = Some(json!({
        "id":"123", "relative":"_acme-challenge", "kind":"TXT", "value":"challenge-value",
        "ttl":300, "enabled":true, "default_line":true
    }));
    let remark_intent = saved_phase(json!({"state":"remark_intent","id":"123"}));
    let mut op = factory
        .start(
            ProviderAction::Present(record()),
            Some(remark_intent.clone()),
        )
        .unwrap();
    advance_http(op.as_mut(), ProviderEvent::Start, "inspect", false);
    checkpoint(respond(op.as_mut(), json!({})), "remark_intent");
    advance_http(op.as_mut(), ProviderEvent::CheckpointSaved, "remark", true);

    *api.unbuildable_writes.lock().unwrap() = true;
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(remark_intent))
        .unwrap();
    advance_http(op.as_mut(), ProviderEvent::Start, "inspect", false);
    assert!(
        op.advance(ProviderEvent::Http(Ok(FakeApi::response(&json!({})))))
            .is_err()
    );
}
