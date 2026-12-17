//! Publication: merging values, reconciling lost writes and confirming by read-back.
use crate::provider::vendors::huawei_cloud::tests::{
    checkpoint, factory, fail_with, http, initial, intent, listing, marker, receipt, record, reply,
    row,
};
use crate::provider::vendors::huawei_cloud::txt::txt_encode;
use aster_acme_dns::{
    CleanupRequest, ProviderErrorCode, RecordOwnership, SideEffect, operation::HttpFailure,
    operation::OperationFactory, operation::ProviderAction, operation::ProviderEffect,
    operation::ProviderEvent,
};
use serde_json::{Value, json};

#[test]
fn publication_merges_current_values_and_cleanup_preserves_later_values() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    intent(op.as_mut(), vec![row(&["user-value"], "user description")]);
    let request = http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "PUT");
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(
        body["records"],
        json!([txt_encode("our-value"), txt_encode("user-value")])
    );
    assert_eq!(
        body["description"],
        format!("user description;{}", marker("publication-1", "our-value"))
    );
    checkpoint(
        reply(
            op.as_mut(),
            200,
            row(
                &["our-value", "user-value"],
                &format!("user description;{}", marker("publication-1", "our-value")),
            ),
        )
        .unwrap(),
        "present_intent",
    );
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    let saved = checkpoint(
        reply(
            op.as_mut(),
            200,
            listing(vec![row(
                &["our-value", "user-value"],
                &format!("user description;{}", marker("publication-1", "our-value")),
            )]),
        )
        .unwrap(),
        "presented",
    );
    let receipt = receipt(op.as_mut());
    assert_eq!(receipt.record_id, "recordset-1");
    assert_eq!(receipt.ownership, RecordOwnership::Created);
    let request = CleanupRequest {
        receipt,
        record: record(),
    };
    let mut cleanup = factory()
        .start(ProviderAction::Cleanup(request), Some(saved))
        .unwrap();
    http(cleanup.advance(ProviderEvent::Start).unwrap(), "GET");
    checkpoint(
        reply(
            cleanup.as_mut(),
            200,
            listing(vec![row(
                &["our-value", "user-value", "later-value"],
                &format!("user description;{}", marker("publication-1", "our-value")),
            )]),
        )
        .unwrap(),
        "cleanup_intent",
    );
    let update = http(
        cleanup.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "PUT",
    );
    let body: Value = serde_json::from_slice(&update.body).unwrap();
    assert_eq!(
        body["records"],
        json!([txt_encode("later-value"), txt_encode("user-value")])
    );
    assert_eq!(body["description"], "user description");
}

#[test]
fn lost_create_reconciles_marker_and_unknown_unmarked_value_never_becomes_owned() {
    let mut first = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(first.as_mut());
    let saved = intent(first.as_mut(), vec![]);
    http(
        first.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "POST",
    );
    assert_eq!(
        first
            .advance(ProviderEvent::Http(Err(HttpFailure {
                code: ProviderErrorCode::ProviderTimeout,
                side_effect: SideEffect::Unknown,
            })))
            .err()
            .map(fail_with)
            .unwrap()
            .side_effect,
        SideEffect::Unknown
    );
    let mut recovered = factory()
        .start(ProviderAction::Present(record()), Some(saved.clone()))
        .unwrap();
    http(recovered.advance(ProviderEvent::Start).unwrap(), "GET");
    checkpoint(
        reply(
            recovered.as_mut(),
            200,
            listing(vec![row(
                &["our-value"],
                &marker("publication-1", "our-value"),
            )]),
        )
        .unwrap(),
        "presented",
    );
    assert_eq!(
        receipt(recovered.as_mut()).ownership,
        RecordOwnership::Created
    );
    for values in [vec![], vec![row(&["our-value"], "operator")]] {
        let mut recovered = factory()
            .start(ProviderAction::Present(record()), Some(saved.clone()))
            .unwrap();
        http(recovered.advance(ProviderEvent::Start).unwrap(), "GET");
        assert_eq!(
            reply(recovered.as_mut(), 200, listing(values))
                .err()
                .map(fail_with)
                .unwrap()
                .code,
            ProviderErrorCode::RecordNotOwned
        );
    }
}

#[test]
fn preexisting_same_value_is_retained_and_foreign_marker_is_rejected() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    checkpoint(
        reply(op.as_mut(), 200, listing(vec![row(&["our-value"], "user")])).unwrap(),
        "presented",
    );
    assert_eq!(receipt(op.as_mut()).ownership, RecordOwnership::Preexisting);
    let mut foreign = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(foreign.as_mut());
    http(
        foreign.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "GET",
    );
    assert_eq!(
        reply(
            foreign.as_mut(),
            200,
            listing(vec![row(&["our-value"], &marker("other", "our-value"))])
        )
        .err()
        .map(fail_with)
        .unwrap()
        .code,
        ProviderErrorCode::RecordConflict
    );
}

#[test]
fn a_description_without_room_for_the_marker_is_a_conflict_before_any_write_intent() {
    let mut operation = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(operation.as_mut());
    http(
        operation.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "GET",
    );
    let result = reply(
        operation.as_mut(),
        200,
        listing(vec![row(&["user-value"], &"x".repeat(250))]),
    );
    // The operator's text would be truncated: refused as a remote conflict, not saved.
    let failure = result.err().map(fail_with).unwrap();
    assert_eq!(failure.code, ProviderErrorCode::RecordConflict);
    assert_eq!(failure.side_effect, SideEffect::None);
}

#[test]
fn pending_rrset_is_polled_without_claiming_success_or_sending_writes() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    let mut pending = row(&["user"], "");
    pending["status"] = json!("PENDING_UPDATE");
    for _ in 0..8 {
        assert!(matches!(
            reply(op.as_mut(), 200, listing(vec![pending.clone()])).unwrap(),
            ProviderEffect::WaitUntil(_)
        ));
        http(op.advance(ProviderEvent::Timer).unwrap(), "GET");
    }
    assert_eq!(
        reply(op.as_mut(), 200, listing(vec![pending]))
            .err()
            .map(fail_with)
            .unwrap()
            .code,
        ProviderErrorCode::ProviderUnavailable
    );
}

#[test]
fn stale_read_cannot_protect_an_external_write_and_the_backend_does_not_send_fake_cas() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    intent(op.as_mut(), vec![row(&["operator-before-read"], "")]);
    // The cloud can receive another client's change after our last observation.
    let concurrent = row(&["operator-before-read", "external-after-read"], "");
    assert!(
        concurrent["records"]
            .as_array()
            .unwrap()
            .contains(&json!(txt_encode("external-after-read")))
    );
    let put = http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "PUT");
    let payload: Value = serde_json::from_slice(&put.body).unwrap();
    assert!(
        !payload["records"]
            .as_array()
            .unwrap()
            .contains(&json!(txt_encode("external-after-read")))
    );
    assert!(
        !put.headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("if-match"))
    );
    assert!(payload.get("revision").is_none());
    // This is the concrete lost-update window documented for best_effort_rrsets.
}

#[test]
fn successful_write_is_not_a_receipt_until_active_remote_readback_matches() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    intent(op.as_mut(), vec![]);
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "POST");
    let mut pending = row(&["our-value"], &marker("publication-1", "our-value"));
    pending["status"] = json!("PENDING_CREATE");
    checkpoint(
        reply(op.as_mut(), 202, pending.clone()).unwrap(),
        "present_intent",
    );
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    assert!(matches!(
        reply(op.as_mut(), 200, listing(vec![pending])).unwrap(),
        ProviderEffect::WaitUntil(_)
    ));
    http(op.advance(ProviderEvent::Timer).unwrap(), "GET");
    checkpoint(
        reply(
            op.as_mut(),
            200,
            listing(vec![row(
                &["our-value"],
                &marker("publication-1", "our-value"),
            )]),
        )
        .unwrap(),
        "presented",
    );
    assert_eq!(receipt(op.as_mut()).effective_ttl_seconds, Some(300));
}

#[test]
fn malformed_marker_notes_remain_operator_metadata_and_never_prove_ownership() {
    for description in ["asteracme-another", "asteracme-another=truncated"] {
        let mut op = factory()
            .start(ProviderAction::Present(record()), None)
            .unwrap();
        initial(op.as_mut());
        http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
        let result = reply(
            op.as_mut(),
            200,
            listing(vec![row(&["our-value"], description)]),
        )
        .unwrap();
        checkpoint(result, "presented");
        assert_eq!(receipt(op.as_mut()).ownership, RecordOwnership::Preexisting);
    }
}
