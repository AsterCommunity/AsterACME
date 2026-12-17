use crate::provider::common::individual::api::{IndividualApi, Zone};
use crate::provider::common::{
    individual::lifecycle::IndividualFactory,
    tests::{cleanup, fail, http, receipt, record, refused, reply, response, saved, saved_zone},
};
use crate::provider::vendors::tencent_cloud::{Keys, payload};
use aster_acme_dns::{
    CleanupStatus, ProviderErrorCode, RecordOwnership, SideEffect,
    operation::{
        HttpFailure, OperationError, OperationFactory, ProviderAction, ProviderEffect,
        ProviderEvent, ProviderOperation, ProviderOutcome, RecoveryState,
    },
};
use serde_json::{Value, json};
use std::sync::Arc;

fn keys() -> Keys {
    Keys {
        secret_id: "AKID-example".into(),
        secret_key: "dummysecret".into(),
    }
}
fn factory() -> IndividualFactory<Keys> {
    IndividualFactory(Arc::new(keys()))
}

fn ok(mut value: Value) -> Value {
    value["RequestId"] = json!("request");
    json!({"Response":value})
}

fn row(id: u64, marker: Option<&str>) -> Value {
    json!({"RecordId":id,"Name":"target","Type":"TXT","Value":"challenge-value",
        "Remark":marker,"TTL":600,"Status":"ENABLE","LineId":"0"})
}

fn list(records: Vec<Value>) -> Value {
    ok(
        json!({"RecordCountInfo":{"TotalCount":records.len(),"ListCount":records.len()},"RecordList":Value::Array(records)}),
    )
}

fn inspected() -> Value {
    ok(
        json!({"RecordInfo":{"DomainId":42,"Id":123,"SubDomain":"target","RecordType":"TXT",
        "Value":"challenge-value","Remark":"asteracme-publication-1","TTL":600,"Enabled":1,"RecordLineId":"0"}}),
    )
}

fn resolved() -> RecoveryState {
    RecoveryState {
        version: 1,
        data: json!({"zone":{"id":"42","name":"child.validation.net."},"phase":{"state":"resolved"}}),
    }
}

fn start(machine: &mut dyn ProviderOperation) {
    let request = http(
        machine.advance(ProviderEvent::Start).unwrap(),
        "x-tc-action",
        "DescribeRecordList",
        false,
    );
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["Domain"], "child.validation.net");
    assert_eq!(body["DomainId"], 42);
    assert_eq!(body["SubDomain"], "target");
    assert_eq!(body["ErrorOnEmpty"], "no");
}

fn reconcile_failure(
    machine: &mut dyn ProviderOperation,
    records: &[Value],
) -> aster_acme_dns::ProviderError {
    let mut result = reply(machine, &list(records.to_owned()));
    loop {
        match result {
            Err(error) => return fail(Err(error)),
            Ok(ProviderEffect::WaitUntil(_)) => {
                let ProviderEffect::Http(request) = machine.advance(ProviderEvent::Timer).unwrap()
                else {
                    panic!("reconciliation timer must issue another list request")
                };
                assert!(request.headers.iter().any(|(name, value)| {
                    name == "x-tc-action" && value == "DescribeRecordList"
                }));
                result = reply(machine, &list(records.to_owned()));
            }
            Ok(_) => panic!("unexpected reconciliation result"),
        }
    }
}

fn intent(machine: &mut dyn ProviderOperation) -> RecoveryState {
    create_intent(machine, 600)
}

fn create_intent(machine: &mut dyn ProviderOperation, ttl: u32) -> RecoveryState {
    start(machine);
    let cp = saved(reply(machine, &list(vec![])).unwrap(), "create_intent");
    let request = http(
        machine.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "x-tc-action",
        "CreateTXTRecord",
        true,
    );
    assert_eq!(request.method.as_str(), "POST");
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["Domain"], "child.validation.net");
    assert_eq!(body["Remark"], "asteracme-publication-1");
    assert_eq!(body["RecordLine"], "默认");
    assert_eq!(body["TTL"], ttl);
    assert_eq!(body["Status"], "ENABLE");
    assert_eq!(body["RecordLineId"], "0");
    assert!(body.get("RecordType").is_none());
    cp
}

fn at(timestamp: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(timestamp).unwrap()
}

#[test]
fn tc3_signs_the_exact_json_bytes_with_utc_date_scope() {
    // Independent Python hashlib/hmac reference, with non-ASCII and JSON escape bytes.
    let body = r#"{"Value":"前 +/=\"end"}"#.as_bytes();
    let authorization = keys().authorization(
        "dnspod.tencentcloudapi.com",
        "dnspod",
        "CreateTXTRecord",
        at(1_551_113_065),
        body,
    );
    assert_eq!(
        authorization,
        "TC3-HMAC-SHA256 Credential=AKID-example/2019-02-25/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=07ec967d2f8162c47e6d81785393aad535d8148fe19de841c78ed6c686fbac5c"
    );
    assert_ne!(
        authorization,
        keys().authorization(
            "dnspod.tencentcloudapi.com",
            "dnspod",
            "CreateTXTRecord",
            at(1_551_113_065),
            &[body, b"\n"].concat()
        )
    );
}

#[test]
fn paginated_discovery_prefers_longest_label_suffix_and_rejects_ambiguity_or_invalid_pages() {
    let factory = factory();
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    let first = http(
        op.advance(ProviderEvent::Start).unwrap(),
        "x-tc-action",
        "DescribeDomainList",
        false,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&first.body).unwrap()["Offset"],
        0
    );
    let mut first = vec![
        json!({"DomainId":11,"Name":"validation.net"}),
        json!({"DomainId":12,"Name":"ild.validation.net"}),
    ];
    first.extend((100..198).map(|id| json!({"DomainId":id,"Name":format!("zone{id}.net")})));
    let second = http(
        reply(
            op.as_mut(),
            &ok(json!({"DomainCountInfo":{"DomainTotal":101},"DomainList":first})),
        )
        .unwrap(),
        "x-tc-action",
        "DescribeDomainList",
        false,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&second.body).unwrap()["Offset"],
        100
    );
    let cp = saved(reply(op.as_mut(), &ok(json!({"DomainCountInfo":{"DomainTotal":101},"DomainList":[{"DomainId":42,"Name":"CHILD.validation.net"}]}))).unwrap(), "resolved");
    assert_eq!(cp, resolved());

    for (total, zones, expected) in [
        (
            2,
            json!([{"DomainId":42,"Name":"child.validation.net"},{"DomainId":43,"Name":"child.validation.net"}]),
            ProviderErrorCode::ZoneAmbiguous,
        ),
        (
            1,
            json!([{"DomainId":52,"Name":"ild.validation.net"}]),
            ProviderErrorCode::ZoneNotFound,
        ),
        (1, json!([]), ProviderErrorCode::InternalError),
        (10_001, json!([]), ProviderErrorCode::InternalError),
    ] {
        let mut op = factory
            .start(ProviderAction::Present(record()), None)
            .unwrap();
        op.advance(ProviderEvent::Start).unwrap();
        assert_eq!(
            fail(reply(
                op.as_mut(),
                &ok(json!({"DomainCountInfo":{"DomainTotal":total},"DomainList":zones}))
            ))
            .code,
            expected
        );
    }
}

#[test]
fn matching_remark_recovers_lost_create_with_the_exact_id() {
    let factory = factory();
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(resolved()))
        .unwrap();
    let cp = intent(op.as_mut());
    assert_eq!(
        fail(op.advance(ProviderEvent::Http(Err(HttpFailure {
            code: ProviderErrorCode::ProviderTimeout,
            side_effect: SideEffect::Unknown,
        }))))
        .side_effect,
        SideEffect::Unknown
    );
    for rows in [
        vec![],
        vec![row(123, None)],
        vec![row(123, Some("asteracme-other"))],
        vec![row(123, Some("asteracme-publication-1")), row(124, None)],
    ] {
        let mut op = factory
            .start(ProviderAction::Present(record()), Some(cp.clone()))
            .unwrap();
        start(op.as_mut());
        assert_eq!(
            reconcile_failure(op.as_mut(), &rows).side_effect,
            SideEffect::Unknown
        );
    }
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(cp))
        .unwrap();
    start(op.as_mut());
    let created = saved(
        reply(
            op.as_mut(),
            &list(vec![row(123, Some("asteracme-publication-1"))]),
        )
        .unwrap(),
        "created",
    );
    let inspect = http(
        op.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "x-tc-action",
        "DescribeRecord",
        false,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&inspect.body).unwrap(),
        json!({"Domain":"child.validation.net","DomainId":42,"RecordId":123})
    );
    let receipt = receipt(reply(op.as_mut(), &inspected()).unwrap());
    assert_eq!(receipt.ownership, RecordOwnership::Created);
    assert_eq!(receipt.effective_ttl_seconds, Some(600));
    assert_eq!(created.data["phase"]["id"], "123");
}

#[test]
fn cleanup_rechecks_the_saved_id_and_publication_marker() {
    let factory = factory();
    let mut created = resolved();
    created.data["phase"] = json!({"state":"created","id":"123"});
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(created.clone()))
        .unwrap();
    let _inspect = http(
        op.advance(ProviderEvent::Start).unwrap(),
        "x-tc-action",
        "DescribeRecord",
        false,
    );
    let receipt = receipt(reply(op.as_mut(), &inspected()).unwrap());
    for (field, value) in [
        ("Remark", json!(null)),
        ("DomainId", json!(41)),
        ("Value", json!("edited")),
        ("RecordLineId", json!("1")),
    ] {
        let mut op = factory
            .start(
                ProviderAction::Cleanup(cleanup(receipt.clone())),
                Some(created.clone()),
            )
            .unwrap();
        http(
            op.advance(ProviderEvent::Start).unwrap(),
            "x-tc-action",
            "DescribeRecord",
            false,
        );
        let mut edited = inspected();
        edited["Response"]["RecordInfo"][field] = value;
        fail(reply(op.as_mut(), &edited));
    }
    let mut op = factory
        .start(
            ProviderAction::Cleanup(cleanup(receipt.clone())),
            Some(created.clone()),
        )
        .unwrap();
    http(
        op.advance(ProviderEvent::Start).unwrap(),
        "x-tc-action",
        "DescribeRecord",
        false,
    );
    let deleting = saved(reply(op.as_mut(), &inspected()).unwrap(), "delete_intent");
    let delete = http(
        op.advance(ProviderEvent::CheckpointSaved).unwrap(),
        "x-tc-action",
        "DeleteRecord",
        true,
    );
    let delete_body: Value = serde_json::from_slice(&delete.body).unwrap();
    assert_eq!(delete_body["Domain"], "child.validation.net");
    assert_eq!(delete_body["DomainId"], 42);
    assert_eq!(delete_body["RecordId"], 123);
    assert!(matches!(
        reply(op.as_mut(), &ok(json!({}))).unwrap(),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::Removed))
    ));
    let mut op = factory
        .start(ProviderAction::Cleanup(cleanup(receipt)), Some(deleting))
        .unwrap();
    op.advance(ProviderEvent::Start).unwrap();
    assert!(matches!(
        reply(
            op.as_mut(),
            &json!({"Response":{"Error":{"Code":"ResourceNotFound.NoDataOfRecord"}}})
        )
        .unwrap(),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::AlreadyAbsent))
    ));
}

#[test]
fn unmarked_values_are_retained_and_other_publications_cannot_be_borrowed() {
    let factory = factory();
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(resolved()))
        .unwrap();
    start(op.as_mut());
    let existing = saved(
        reply(op.as_mut(), &list(vec![row(13, Some("operator remark"))])).unwrap(),
        "preexisting",
    );
    let receipt = receipt(op.advance(ProviderEvent::CheckpointSaved).unwrap());
    assert_eq!(receipt.ownership, RecordOwnership::Preexisting);
    let mut cleanup = factory
        .start(ProviderAction::Cleanup(cleanup(receipt)), Some(existing))
        .unwrap();
    assert!(matches!(
        cleanup.advance(ProviderEvent::Start).unwrap(),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(CleanupStatus::Retained))
    ));

    for rows in [
        vec![row(123, Some("asteracme-another"))],
        vec![row(123, None), row(124, None)],
        vec![row(123, Some("asteracme-publication-1"))],
    ] {
        let mut op = factory
            .start(ProviderAction::Present(record()), Some(resolved()))
            .unwrap();
        start(op.as_mut());
        match reply(op.as_mut(), &list(rows)) {
            Ok(checkpoint) => {
                saved(checkpoint, "preexisting");
                assert_eq!(
                    fail(op.advance(ProviderEvent::CheckpointSaved)).code,
                    ProviderErrorCode::RecordConflict
                );
            }
            Err(failure) => assert_eq!(fail(Err(failure)).code, ProviderErrorCode::RecordNotOwned),
        }
    }
}

#[test]
fn http_200_structured_throttling_is_durable_and_unrecognized_failures_are_uncertain() {
    let factory = factory();
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(resolved()))
        .unwrap();
    intent(op.as_mut());
    let reply_body = json!({"Response":{"Error":{"Code":"RequestLimitExceeded.UinLimitExceeded","Message":"dummysecret"}}});
    let mut http_failure = response(200, &reply_body);
    http_failure.headers = vec![
        ("retry-after".into(), b"17".to_vec()),
        ("Retry-After".into(), b"79".to_vec()),
    ];
    let rejection = saved(
        op.advance(ProviderEvent::Http(Ok(http_failure))).unwrap(),
        "rejected",
    );
    let failure = fail(op.advance(ProviderEvent::CheckpointSaved));
    assert_eq!(failure.code, ProviderErrorCode::RateLimited);
    assert_eq!(failure.side_effect, SideEffect::None);
    assert_eq!(failure.retry_after_seconds, Some(79));
    assert!(!format!("{failure:?}").contains("dummysecret"));
    let mut op = factory
        .start(ProviderAction::Present(record()), Some(rejection))
        .unwrap();
    intent(op.as_mut());

    for (status, body) in [
        (500, reply_body),
        (200, json!(["dummysecret"])),
        (200, json!({"Response":{"Error":{"Code":"dummysecret"}}})),
        (404, json!({})),
    ] {
        let failure = payload(
            &response(status, &body),
            aster_acme_dns::operation::RequestKind::Mutation,
        )
        .unwrap_err();
        assert_eq!(failure.side_effect, SideEffect::Unknown);
        assert!(!format!("{failure:?}").contains("dummysecret"));
    }
}

#[test]
fn documented_create_conflict_and_throttle_codes_have_definitive_classification() {
    assert_eq!(
        super::classify(Some("RequestLimitExceeded.RequestLimitExceeded"))
            .unwrap()
            .0,
        ProviderErrorCode::RateLimited
    );
    assert_eq!(
        super::classify(Some("InvalidParameter.DomainRecordExist"))
            .unwrap()
            .0,
        ProviderErrorCode::RecordConflict
    );
}

#[test]
fn vendor_error_fields_are_parsed_and_redacted_at_the_tencent_boundary() {
    let body = json!({
        "Response": {
            "Error": {"Code":"RequestLimitExceeded.RequestLimitExceeded", "Message":"secret text"},
            "RequestId":"req-1234567890123456"
        }
    });
    let failure = payload(
        &response(200, &body),
        aster_acme_dns::operation::RequestKind::Mutation,
    )
    .unwrap_err();
    assert_eq!(failure.code, ProviderErrorCode::RateLimited);
    assert_eq!(
        failure.provider_code.as_deref(),
        Some("RequestLimitExceeded.RequestLimitExceeded")
    );
    assert_eq!(failure.request_id.as_deref(), Some("req-1234567890123456"));
    assert!(!failure.to_string().contains("secret text"));
    assert_eq!(
        crate::provider::common::native::safe_provider_code("dummysecret", &[]),
        None
    );
}

#[test]
fn service_default_ttl_sends_the_all_plan_minimum_and_requested_seconds_are_clamped() {
    for (requested, ttl) in [
        (0, 600),
        (1, 600),
        (60, 600),
        (3600, 3600),
        (700_000, 604_800),
    ] {
        let mut record = record();
        record.ttl_seconds = requested.into();
        let mut op = factory()
            .start(ProviderAction::Present(record), Some(resolved()))
            .unwrap();
        create_intent(op.as_mut(), ttl);
    }
}

#[test]
fn the_longest_publication_marker_fits_the_remark_limit() {
    use crate::provider::common::individual::api::IndividualApi;
    let mut longest = record();
    longest.publication_id = "a".repeat(128).parse().unwrap();
    let marker =
        crate::provider::common::marker::marker(Keys::MARKER_PREFIX, &longest.publication_id);
    assert!(marker.len() <= Keys::MARKER_MAX);
    assert!(
        factory()
            .start(ProviderAction::Present(longest), None)
            .is_ok()
    );
}

#[test]
fn saved_ids_that_are_not_dnspod_integers_are_refused_as_saved_state() {
    // `zone-a` fits the shared shape; a 21-digit record ID passes the decimal check but
    // not DNSPod's integer range.
    for (zone, phase) in [
        ("zone-a", json!({"state":"resolved"})),
        (
            "42",
            json!({"state":"created","id":"999999999999999999999"}),
        ),
    ] {
        let mut state = saved_zone(zone, "child.validation.net.");
        state.data["phase"] = phase;
        let error = refused(factory().start(ProviderAction::Present(record()), Some(state)));
        assert!(matches!(error, OperationError::Invariant(_)), "{error:?}");
    }
}

#[test]
fn rebuilding_a_request_from_an_unchecked_id_is_an_invariant_not_a_vendor_answer() {
    let zone = Zone::new("zone-a".into(), "child.validation.net.").unwrap();
    for result in [
        keys().list(&zone, "target", 1),
        keys().inspect(&zone, "7"),
        keys().delete(&zone, "7"),
    ] {
        assert!(matches!(result, Err(OperationError::Invariant(_))));
    }
}
