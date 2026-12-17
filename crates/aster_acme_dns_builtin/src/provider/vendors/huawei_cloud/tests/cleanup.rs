//! Cleanup: removing only this publication's value and confirming its absence.
use crate::provider::vendors::huawei_cloud::tests::{
    checkpoint, factory, http, initial, intent, listing, marker, presented_checkpoint, record,
    reply, row,
};
use crate::provider::vendors::huawei_cloud::txt::txt_encode;
use aster_acme_dns::{
    CleanupRequest, CleanupStatus, operation::OperationFactory, operation::ProviderAction,
    operation::ProviderEffect, operation::ProviderEvent, operation::ProviderOutcome,
};
use serde_json::{Value, json};

#[test]
fn cleanup_last_value_deletes_only_after_checkpoint_then_confirms_absence_and_is_terminal() {
    let (state, receipt) =
        presented_checkpoint(&["our-value"], &marker("publication-1", "our-value"));
    let request = CleanupRequest {
        record: record(),
        receipt,
    };
    let mut op = factory()
        .start(ProviderAction::Cleanup(request.clone()), Some(state))
        .unwrap();
    http(op.advance(ProviderEvent::Start).unwrap(), "GET");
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
        "cleanup_intent",
    );
    let delete = http(
        op.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "DELETE",
    );
    assert!(
        delete
            .url
            .ends_with("/zones/zone-child/recordsets/recordset-1")
    );
    // The acknowledged delete is saved as `cleanup_written` before the confirming read.
    checkpoint(
        reply(op.as_mut(), 202, json!({})).unwrap(),
        "cleanup_written",
    );
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    let state = checkpoint(reply(op.as_mut(), 200, listing(vec![])).unwrap(), "cleaned");
    assert!(matches!(
        op.advance(ProviderEvent::CheckpointSaved).unwrap(),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::Removed))
    ));
    let mut restored = factory()
        .start(ProviderAction::Cleanup(request), Some(state.clone()))
        .unwrap();
    assert!(matches!(
        restored.advance(ProviderEvent::Start).unwrap(),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::Removed))
    ));
    assert!(
        factory()
            .start(ProviderAction::Present(record()), Some(state))
            .is_err()
    );
}

#[test]
fn cleanup_rejects_changed_id_tuple_marker_or_receipt_without_a_mutation() {
    let mark = marker("publication-1", "our-value");
    let (state, receipt) = presented_checkpoint(&["our-value"], &mark);
    let request = CleanupRequest {
        record: record(),
        receipt: receipt.clone(),
    };
    for (field, replacement) in [
        ("id", json!("replacement")),
        ("description", json!("user")),
        ("zone_id", json!("other-zone")),
        ("status", json!("DISABLE")),
    ] {
        let mut op = factory()
            .start(
                ProviderAction::Cleanup(request.clone()),
                Some(state.clone()),
            )
            .unwrap();
        http(op.advance(ProviderEvent::Start).unwrap(), "GET");
        let mut set = row(&["our-value"], &mark);
        set[field] = replacement;
        assert!(reply(op.as_mut(), 200, listing(vec![set])).is_err());
    }
    assert!(
        factory()
            .start(ProviderAction::Cleanup(request.clone()), None)
            .is_err()
    );
    let mut malformed = request.clone();
    malformed.receipt.record_id = "bad/id".into();
    // The receipt is saved state: a malformed one is a broken invariant, not input to fix.
    assert!(matches!(
        factory().start(ProviderAction::Cleanup(malformed), Some(state.clone())),
        Err(aster_acme_dns::operation::OperationError::Invariant(_))
    ));
    let mut changed = request;
    changed.receipt.record_id = "different".into();
    assert!(
        factory()
            .start(ProviderAction::Cleanup(changed), Some(state))
            .is_err()
    );
}

#[test]
fn root_and_wildcard_can_share_rrset_with_separate_markers_and_cleanup_preserves_the_other() {
    let first_marker = marker("publication-1", "our-value");
    let other_marker = marker("publication-2", "wildcard-value");
    let mut wildcard = record();
    wildcard.publication_id = "publication-2".parse().unwrap();
    wildcard.value = "wildcard-value".into();
    let mut op = factory()
        .start(ProviderAction::Present(wildcard), None)
        .unwrap();
    initial(op.as_mut());
    intent(op.as_mut(), vec![row(&["our-value"], &first_marker)]);
    let put = http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "PUT");
    let body: Value = serde_json::from_slice(&put.body).unwrap();
    assert_eq!(
        body["description"],
        format!("{first_marker};{other_marker}")
    );
    assert_eq!(
        body["records"],
        json!([txt_encode("our-value"), txt_encode("wildcard-value")])
    );
    assert!(body.get("ttl").is_none());
    let (state, receipt) = presented_checkpoint(&["our-value"], &first_marker);
    let mut cleanup = factory()
        .start(
            ProviderAction::Cleanup(CleanupRequest {
                record: record(),
                receipt,
            }),
            Some(state),
        )
        .unwrap();
    http(cleanup.advance(ProviderEvent::Start).unwrap(), "GET");
    checkpoint(
        reply(
            cleanup.as_mut(),
            200,
            listing(vec![row(
                &["our-value", "wildcard-value"],
                &format!("{first_marker};{other_marker}"),
            )]),
        )
        .unwrap(),
        "cleanup_intent",
    );
    let put = http(
        cleanup.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "PUT",
    );
    let body: Value = serde_json::from_slice(&put.body).unwrap();
    assert_eq!(body["description"], other_marker);
    assert_eq!(body["records"], json!([txt_encode("wildcard-value")]));
}
