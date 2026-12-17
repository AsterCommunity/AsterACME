use crate::provider::common::{
    individual::{
        api::{
            BeforeCreate, IndividualApi, Marking, Page, Record, Remark, Zone, ZoneList, ZoneSource,
            decimal_id,
        },
        lifecycle::IndividualFactory,
    },
    marker::ASTERACME,
    tests::fail,
};
use aster_acme_dns::{
    CleanupRequest, DnsRecord, ProviderError, PublicationReceipt, RecordOwnership, SideEffect,
    operation::{
        HttpRequest, HttpResponse, OperationError, OperationFactory, ProviderAction,
        ProviderEffect, ProviderEvent, ProviderOperation, ProviderOutcome, RecoveryState,
        RequestKind,
    },
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

mod writes;

pub(super) const ZONE: &str = "child.example.test.";
pub(super) struct FakeApi {
    pub(super) remote: Mutex<Option<Value>>,
    pub(super) pending_create: Mutex<Option<Value>>,
    zones: Mutex<Vec<Zone>>,
    pub(super) delete_ids: Mutex<Vec<String>>,
    /// Whether create needs a zone read first; its facts are the response's `facts`.
    read_zone: bool,
    /// Whether the marker is set by a separate request after create.
    remark_after_create: bool,
    /// Whether building a write request fails locally.
    pub(super) unbuildable_writes: Mutex<bool>,
}

impl FakeApi {
    pub(super) fn new() -> Self {
        Self {
            remote: Mutex::new(None),
            pending_create: Mutex::new(None),
            zones: Mutex::new(vec![Zone::new("zone-1".into(), ZONE).unwrap()]),
            delete_ids: Mutex::new(Vec::new()),
            read_zone: false,
            remark_after_create: false,
            unbuildable_writes: Mutex::new(false),
        }
    }

    pub(super) fn remarking_after_create() -> Self {
        Self {
            remark_after_create: true,
            ..Self::new()
        }
    }

    pub(super) fn reading_zone() -> Self {
        Self {
            read_zone: true,
            ..Self::new()
        }
    }

    fn build_write(&self, action: &str) -> Result<HttpRequest, OperationError> {
        if *self.unbuildable_writes.lock().unwrap() {
            return Err(OperationError::Invariant("fake write cannot be built"));
        }
        Ok(Self::request(action, RequestKind::Mutation))
    }

    fn zones_page(&self) -> Page<Zone> {
        let entries = self.zones.lock().unwrap().clone();
        let total = u32::try_from(entries.len()).unwrap();
        Page { entries, total }
    }

    fn request(action: &str, kind: RequestKind) -> HttpRequest {
        HttpRequest {
            operation: None,
            method: aster_acme_dns::operation::HttpMethod::Get,
            url: format!("https://provider.test/{action}"),
            headers: vec![("x-test-action".into(), action.into())],
            body: Vec::new(),
            kind,
        }
    }

    fn record(value: &Value) -> Record {
        Record {
            id: value["id"].as_str().unwrap_or_default().to_owned(),
            relative_name: value["relative"].as_str().unwrap_or_default().to_owned(),
            kind: value["kind"].as_str().unwrap_or_default().to_owned(),
            value: value["value"].as_str().unwrap_or_default().to_owned(),
            marker: value["marker"].as_str().map(str::to_owned),
            ttl: u32::try_from(value["ttl"].as_u64().unwrap_or_default()).unwrap_or_default(),
            enabled: value["enabled"].as_bool().unwrap_or_default(),
            default_line: value["default_line"].as_bool().unwrap_or_default(),
        }
    }

    pub(super) fn response(body: &Value) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        }
    }
}

impl IndividualApi for FakeApi {
    const MARKER_PREFIX: &'static str = ASTERACME;
    const MARKER_MAX: usize = 100;
    const PAGE_SIZE: u32 = 100;

    fn valid_record_id(id: &str) -> bool {
        decimal_id(id)
    }

    fn valid_zone_id(_: &str) -> bool {
        true
    }

    type ZoneFacts = u64;

    fn marking(&self) -> Marking<Self> {
        if !self.remark_after_create {
            return Marking::Inline;
        }
        Marking::AfterCreate(Remark {
            request: |api, _, _| {
                if *api.unbuildable_writes.lock().unwrap() {
                    return Err(OperationError::Invariant("fake remark cannot be built"));
                }
                Ok(Self::request("remark", RequestKind::Mutation))
            },
            parse: |_, _| Ok(()),
        })
    }

    fn zone_source(&self) -> Result<ZoneSource<Self>, OperationError> {
        Ok(ZoneSource::Discover(ZoneList {
            request: |_, _| Ok(Self::request("discover", RequestKind::Read)),
            parse: |api, _, _| Ok(api.zones_page()),
        }))
    }

    fn before_create(&self, _: &Zone) -> Result<BeforeCreate<Self>, OperationError> {
        if !self.read_zone {
            return Ok(BeforeCreate::Ready(0));
        }
        Ok(BeforeCreate::ReadZone {
            request: Self::request("zone", RequestKind::Read),
            parse: |_, response, _| {
                let body: Value = serde_json::from_slice(&response.body).unwrap();
                Ok(body["facts"].as_u64().unwrap())
            },
        })
    }

    fn list(&self, _: &Zone, _: &str, _: u32) -> Result<HttpRequest, OperationError> {
        Ok(Self::request("list", RequestKind::Read))
    }

    fn records(&self, _: HttpResponse, _: &Zone, _: u32) -> Result<Page<Record>, ProviderError> {
        let entries = self
            .remote
            .lock()
            .unwrap()
            .clone()
            .map(|record| Self::record(&record))
            .into_iter()
            .collect::<Vec<_>>();
        let total = u32::try_from(entries.len()).map_err(|_| {
            aster_acme_dns::backend::configuration_error("fake record count overflow")
        })?;
        Ok(Page { entries, total })
    }

    fn inspect(&self, _: &Zone, _: &str) -> Result<HttpRequest, OperationError> {
        Ok(Self::request("inspect", RequestKind::Read))
    }

    fn inspected(&self, _: HttpResponse, _: &Zone) -> Result<Option<Record>, ProviderError> {
        Ok(self.remote.lock().unwrap().as_ref().map(Self::record))
    }

    fn create(
        &self,
        _: &Zone,
        relative: &str,
        record: &DnsRecord,
        marker: &str,
        facts: &u64,
    ) -> Result<HttpRequest, OperationError> {
        let request = self.build_write("create")?;
        *self.pending_create.lock().unwrap() = Some(json!({
            "id":"123", "relative":relative, "kind":"TXT", "value":record.value,
            "marker":marker, "ttl":300, "enabled":true, "default_line":true, "facts":facts
        }));
        Ok(request)
    }

    fn created(&self, _: HttpResponse) -> Result<String, ProviderError> {
        *self.remote.lock().unwrap() = self.pending_create.lock().unwrap().take();
        Ok("123".into())
    }

    fn delete(&self, _: &Zone, id: &str) -> Result<HttpRequest, OperationError> {
        let request = self.build_write("delete")?;
        self.delete_ids.lock().unwrap().push(id.to_owned());
        Ok(request)
    }

    fn deleted(
        &self,
        _: HttpResponse,
        id: &str,
    ) -> Result<aster_acme_dns::CleanupStatus, ProviderError> {
        if self
            .remote
            .lock()
            .unwrap()
            .as_ref()
            .is_none_or(|record| record["id"].as_str() != Some(id))
        {
            return Err(aster_acme_dns::backend::configuration_error(
                "fake delete ID did not match remote record",
            ));
        }
        *self.remote.lock().unwrap() = None;
        Ok(aster_acme_dns::CleanupStatus::Removed)
    }
}

pub(super) fn record() -> DnsRecord {
    DnsRecord {
        publication_id: "publication-test".parse().unwrap(),
        challenge_name: "_acme-challenge.example.test.".into(),
        cname_chain: vec!["_acme-challenge.example.test.".into(), ZONE.into()],
        name: "_acme-challenge.child.example.test.".into(),
        value: "challenge-value".into(),
        ttl_seconds: 120.into(),
    }
}

pub(super) fn advance_http(
    operation: &mut dyn ProviderOperation,
    event: ProviderEvent,
    action: &str,
    mutation: bool,
) -> HttpRequest {
    let ProviderEffect::Http(request) = operation.advance(event).unwrap() else {
        panic!("expected {action} request")
    };
    assert_eq!(
        request.headers,
        vec![("x-test-action".into(), action.into())]
    );
    assert_eq!(request.kind == RequestKind::Mutation, mutation);
    request
}

pub(super) fn checkpoint(effect: ProviderEffect, state: &str) -> RecoveryState {
    let ProviderEffect::Checkpoint(saved) = effect else {
        panic!("expected {state} checkpoint")
    };
    assert_eq!(saved.data["phase"]["state"], state);
    saved
}

pub(super) fn respond(
    operation: &mut dyn ProviderOperation,
    body: impl Into<Value>,
) -> ProviderEffect {
    let body = body.into();
    operation
        .advance(ProviderEvent::Http(Ok(FakeApi::response(&body))))
        .unwrap()
}

fn assert_saved_create_readback_is_uncertain(
    factory: &IndividualFactory<FakeApi>,
    api: &Arc<FakeApi>,
    publication: &DnsRecord,
    created: &RecoveryState,
) {
    api.remote.lock().unwrap().as_mut().unwrap()["enabled"] = json!(false);
    let mut disabled = factory
        .start(
            ProviderAction::Present(publication.clone()),
            Some(created.clone()),
        )
        .unwrap();
    advance_http(disabled.as_mut(), ProviderEvent::Start, "inspect", false);
    let failure = fail(disabled.advance(ProviderEvent::Http(Ok(FakeApi::response(&json!({}))))));
    assert_eq!(
        failure.code,
        aster_acme_dns::ProviderErrorCode::RecordNotOwned
    );
    assert_eq!(failure.side_effect, SideEffect::Unknown);
    api.remote.lock().unwrap().as_mut().unwrap()["enabled"] = json!(true);
}

#[test]
fn shared_lifecycle_checkpoints_create_inspects_and_cleans_exact_record() {
    let api = Arc::new(FakeApi::new());
    let factory = IndividualFactory(api.clone());
    let publication = record();
    let mut present = factory
        .start(ProviderAction::Present(publication.clone()), None)
        .unwrap();
    advance_http(present.as_mut(), ProviderEvent::Start, "discover", false);
    let resolved = checkpoint(respond(present.as_mut(), json!({})), "resolved");
    assert_eq!(resolved.data["zone"]["id"], "zone-1");
    advance_http(
        present.as_mut(),
        ProviderEvent::CheckpointSaved,
        "list",
        false,
    );
    let create_intent = checkpoint(respond(present.as_mut(), json!({})), "create_intent");
    advance_http(
        present.as_mut(),
        ProviderEvent::CheckpointSaved,
        "create",
        true,
    );
    let created = checkpoint(respond(present.as_mut(), json!({})), "created");
    assert_eq!(created.data["phase"]["id"], "123");
    let mut present = factory
        .start(
            ProviderAction::Present(publication.clone()),
            Some(created.clone()),
        )
        .unwrap();
    advance_http(present.as_mut(), ProviderEvent::Start, "inspect", false);
    let ProviderEffect::Complete(ProviderOutcome::Presented(receipt)) =
        respond(present.as_mut(), json!({}))
    else {
        panic!("expected receipt after owned record readback")
    };
    assert_eq!(receipt.record_id, "123");
    assert_eq!(receipt.ownership, RecordOwnership::Created);

    assert_saved_create_readback_is_uncertain(&factory, &api, &publication, &created);

    let cleanup = CleanupRequest {
        record: publication.clone(),
        receipt: receipt.clone(),
    };
    let mut cleanup_op = factory
        .start(ProviderAction::Cleanup(cleanup), Some(created))
        .unwrap();
    advance_http(cleanup_op.as_mut(), ProviderEvent::Start, "inspect", false);
    let delete_intent = checkpoint(respond(cleanup_op.as_mut(), json!({})), "delete_intent");
    advance_http(
        cleanup_op.as_mut(),
        ProviderEvent::CheckpointSaved,
        "delete",
        true,
    );
    assert!(matches!(
        respond(cleanup_op.as_mut(), json!({})),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(
            aster_acme_dns::CleanupStatus::Removed
        ))
    ));
    assert_eq!(
        api.delete_ids.lock().unwrap().as_slice(),
        std::slice::from_ref(&receipt.record_id)
    );
    let mut restored_cleanup = factory
        .start(
            ProviderAction::Cleanup(CleanupRequest {
                record: publication,
                receipt,
            }),
            Some(delete_intent),
        )
        .unwrap();
    advance_http(
        restored_cleanup.as_mut(),
        ProviderEvent::Start,
        "inspect",
        false,
    );
    assert!(matches!(
        respond(restored_cleanup.as_mut(), json!({})),
        ProviderEffect::Complete(ProviderOutcome::Cleaned(
            aster_acme_dns::CleanupStatus::AlreadyAbsent
        ))
    ));
    assert_eq!(create_intent.data["phase"]["state"], "create_intent");
}

#[test]
fn rejected_checkpoint_resumes_by_listing_before_any_second_create() {
    let factory = IndividualFactory(Arc::new(FakeApi::new()));
    let mut operation = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    advance_http(operation.as_mut(), ProviderEvent::Start, "discover", false);
    checkpoint(respond(operation.as_mut(), json!({})), "resolved");
    advance_http(
        operation.as_mut(),
        ProviderEvent::CheckpointSaved,
        "list",
        false,
    );
    checkpoint(respond(operation.as_mut(), json!({})), "create_intent");
    advance_http(
        operation.as_mut(),
        ProviderEvent::CheckpointSaved,
        "create",
        true,
    );
    let rejected = checkpoint(
        operation
            .advance(ProviderEvent::Http(Err(
                aster_acme_dns::operation::HttpFailure {
                    code: aster_acme_dns::ProviderErrorCode::InvalidRequest,
                    side_effect: SideEffect::None,
                },
            )))
            .unwrap(),
        "rejected",
    );
    assert!(operation.advance(ProviderEvent::CheckpointSaved).is_err());
    let mut recovered = factory
        .start(ProviderAction::Present(record()), Some(rejected))
        .unwrap();
    advance_http(recovered.as_mut(), ProviderEvent::Start, "list", false);
    let intent = checkpoint(respond(recovered.as_mut(), json!({})), "create_intent");
    advance_http(
        recovered.as_mut(),
        ProviderEvent::CheckpointSaved,
        "create",
        true,
    );
    assert_eq!(intent.data["phase"]["state"], "create_intent");
}

pub(super) fn saved_phase(phase: impl Into<Value>) -> RecoveryState {
    let phase = phase.into();
    RecoveryState {
        version: 1,
        data: json!({"zone":{"id":"zone-1","name":ZONE},"phase":phase}),
    }
}

#[test]
fn invalid_recovery_and_receipts_are_rejected_before_effects() {
    let factory = IndividualFactory(Arc::new(FakeApi::new()));
    for phase in [
        json!({"state":"preexisting","ids":[]}),
        json!({"state":"preexisting","ids":["0"]}),
        json!({"state":"created","id":"0"}),
        json!({"state":"remark_intent","id":"123"}),
        json!({"state":"marked","id":"123"}),
        json!({"state":"delete_intent","id":"123"}),
    ] {
        assert!(
            factory
                .start(ProviderAction::Present(record()), Some(saved_phase(phase)))
                .is_err()
        );
    }
    for (field, value) in [
        ("id", "bad/id"),
        ("name", "other.example.test."),
        ("name", "CHILD.example.test."),
    ] {
        let mut saved = saved_phase(json!({"state":"resolved"}));
        saved.data["zone"][field] = json!(value);
        assert!(
            factory
                .start(ProviderAction::Present(record()), Some(saved))
                .is_err()
        );
    }
    let mut op = factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    assert!(op.advance(ProviderEvent::Timer).is_err());
    assert!(Zone::new("bad/id".into(), ZONE).is_err());
    assert_eq!(
        Zone::new("zone-1".into(), ZONE).unwrap().relative(ZONE),
        Some("@")
    );
}

#[test]
fn discovery_rejects_duplicate_zone_ids_and_prefers_the_most_specific_zone() {
    let duplicate_api = Arc::new(FakeApi::new());
    *duplicate_api.zones.lock().unwrap() = vec![
        Zone::new("zone-1".into(), ZONE).unwrap(),
        Zone::new("zone-1".into(), "example.test.").unwrap(),
    ];
    let duplicate_factory = IndividualFactory(duplicate_api);
    let mut duplicate = duplicate_factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    assert!(duplicate.advance(ProviderEvent::Start).is_ok());
    assert!(
        duplicate
            .advance(ProviderEvent::Http(Ok(FakeApi::response(&json!({})))))
            .is_err()
    );

    let nested_api = Arc::new(FakeApi::new());
    *nested_api.zones.lock().unwrap() = vec![
        Zone::new("child-zone".into(), ZONE).unwrap(),
        Zone::new("parent-zone".into(), "example.test.").unwrap(),
    ];
    let nested_factory = IndividualFactory(nested_api);
    let mut nested = nested_factory
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    assert!(nested.advance(ProviderEvent::Start).is_ok());
    let saved = checkpoint(respond(nested.as_mut(), json!({})), "resolved");
    assert_eq!(saved.data["zone"]["id"], "child-zone");
}

#[test]
fn cleanup_retry_rereads_marker_and_never_deletes_changed_ownership() {
    let api = Arc::new(FakeApi::new());
    let factory = IndividualFactory(api.clone());
    let request = CleanupRequest {
        record: record(),
        receipt: PublicationReceipt {
            record_id: "123".into(),
            ownership: RecordOwnership::Created,
            effective_ttl_seconds: Some(300),
        },
    };
    for marker in [
        None,
        Some("operator note"),
        Some("asteracme-another-publication"),
    ] {
        *api.remote.lock().unwrap() = Some(json!({
            "id":"123", "relative":"_acme-challenge", "kind":"TXT", "value":"challenge-value",
            "marker":marker,"ttl":300,"enabled":true,"default_line":true
        }));
        let mut operation = factory
            .start(
                ProviderAction::Cleanup(request.clone()),
                Some(saved_phase(json!({"state":"delete_intent","id":"123"}))),
            )
            .unwrap();
        advance_http(operation.as_mut(), ProviderEvent::Start, "inspect", false);
        let failure =
            fail(operation.advance(ProviderEvent::Http(Ok(FakeApi::response(&json!({}))))));
        assert_eq!(
            failure.code,
            aster_acme_dns::ProviderErrorCode::RecordNotOwned
        );
        assert_eq!(failure.side_effect, SideEffect::None);
        assert!(api.remote.lock().unwrap().is_some());
    }
    let mut mismatched = request;
    mismatched.receipt.record_id = "other".into();
    assert!(
        factory
            .start(
                ProviderAction::Cleanup(mismatched),
                Some(saved_phase(json!({"state":"created","id":"123"})))
            )
            .is_err()
    );
}

#[test]
fn an_owner_the_user_configured_badly_is_a_configuration_error() {
    let mut publication = record();
    publication.name = "bad name.example.test.".into();
    let error = crate::provider::common::tests::refused(
        IndividualFactory(Arc::new(FakeApi::new()))
            .start(ProviderAction::Present(publication), None),
    );
    assert!(
        matches!(
            error,
            OperationError::Local(aster_acme_dns::operation::LocalFailure::Configuration(_))
        ),
        "{error:?}"
    );
}

#[test]
fn a_malformed_cleanup_receipt_is_saved_state_not_configuration() {
    let error =
        crate::provider::common::tests::refused(IndividualFactory(Arc::new(FakeApi::new())).start(
            ProviderAction::Cleanup(CleanupRequest {
                record: record(),
                receipt: PublicationReceipt {
                    record_id: "not-a-record-id".into(),
                    ownership: RecordOwnership::Created,
                    effective_ttl_seconds: Some(300),
                },
            }),
            Some(saved_phase(json!({"state":"created","id":"123"}))),
        ));
    assert!(matches!(error, OperationError::Invariant(_)), "{error:?}");
}
