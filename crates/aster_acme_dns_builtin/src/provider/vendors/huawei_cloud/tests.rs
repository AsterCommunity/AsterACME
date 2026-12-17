//! Shared fixtures for the Huawei backend tests, grouped by concern in `tests/`.
use crate::provider::{
    common::tests::fail,
    vendors::huawei_cloud::{Config, operation::Factory, txt::txt_encode},
};
use aster_acme_dns::{
    DnsRecord, ProviderError, PublicationReceipt,
    backend::BackendSettings,
    operation::{
        HttpRequest, HttpResponse, OperationError, OperationFactory, ProviderAction,
        ProviderEffect, ProviderEvent, ProviderOperation, ProviderOutcome, RecoveryState,
        RequestKind,
    },
};
use serde_json::{Value, json};

mod cleanup;
mod discovery;
mod errors;
mod legacy;
mod present;
mod signing;
mod ttl;

pub(super) const PROJECT: &str = "0123456789abcdef0123456789abcdef";

pub(super) fn config() -> Config {
    Config {
        access_key_id: "AccessKey".into(),
        access_key_secret: "SecretKey".into(),
        region: "cn-north-4".into(),
        project_id: Some(PROJECT.into()),
    }
}

pub(super) fn record() -> DnsRecord {
    DnsRecord {
        publication_id: "publication-1".parse().unwrap(),
        challenge_name: "_acme-challenge.example.com.".into(),
        cname_chain: vec![
            "_acme-challenge.example.com.".into(),
            "delegated.validation.net.".into(),
        ],
        name: "delegated.validation.net.".into(),
        value: "our-value".into(),
        ttl_seconds: 120.into(),
    }
}

pub(super) fn settings(custom: Value) -> BackendSettings {
    let Value::Object(custom) = custom else {
        panic!("settings are a JSON object")
    };
    BackendSettings::Native { custom }
}

pub(super) fn factory() -> Factory {
    Factory { config: config() }
}

pub(super) fn auto_project_factory() -> Factory {
    let mut config = config();
    config.project_id = None;
    Factory { config }
}

pub(super) fn http(effect: ProviderEffect, method: &str) -> HttpRequest {
    let ProviderEffect::Http(request) = effect else {
        panic!("expected {method} request");
    };
    assert_eq!(request.method.as_str(), method);
    assert_eq!(request.kind == RequestKind::Mutation, method != "GET");
    request
}

pub(super) fn reply(
    op: &mut dyn ProviderOperation,
    status: u16,
    body: impl Into<Value>,
) -> Result<ProviderEffect, OperationError> {
    op.advance(ProviderEvent::Http(Ok(HttpResponse {
        status,
        headers: vec![],
        body: body.into().to_string().into_bytes(),
    })))
}

/// The provider error behind a failed step.
pub(super) fn fail_with(error: OperationError) -> ProviderError {
    fail(Err(error))
}

pub(super) fn checkpoint(effect: ProviderEffect, state: &str) -> RecoveryState {
    let ProviderEffect::Checkpoint(cp) = effect else {
        panic!("expected {state} checkpoint");
    };
    assert_eq!(cp.data["phase"]["state"], state);
    assert_eq!(cp.data["project_id"], PROJECT);
    assert!(!serde_json::to_string(&cp).unwrap().contains("SecretKey"));
    cp
}

pub(super) fn zone() -> Value {
    json!({"id":"zone-child","name":"validation.net."})
}

pub(super) fn row(values: &[&str], description: &str) -> Value {
    json!({"id":"recordset-1","name":"delegated.validation.net.","type":"TXT",
        "records":values.iter().map(|value| txt_encode(value)).collect::<Vec<_>>(),"description":description,"ttl":300, "zone_id":"zone-child","status":"ACTIVE"})
}

pub(super) fn listing(values: Vec<Value>) -> Value {
    json!({"recordsets": Value::Array(values)})
}

pub(super) fn initial(op: &mut dyn ProviderOperation) -> RecoveryState {
    let req = http(op.advance(ProviderEvent::Start).unwrap(), "GET");
    assert!(req.url.contains("/v2/zones?"));
    let cp = checkpoint(
        reply(op, 200, json!({"zones":[zone()]})).unwrap(),
        "resolved",
    );
    assert_eq!(
        cp.data["zone"],
        json!({"id":"zone-child","name":"validation.net."})
    );
    cp
}

pub(super) fn intent(op: &mut dyn ProviderOperation, values: Vec<Value>) -> RecoveryState {
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    checkpoint(reply(op, 200, listing(values)).unwrap(), "present_intent")
}

pub(super) fn receipt(op: &mut dyn ProviderOperation) -> PublicationReceipt {
    let ProviderEffect::Complete(ProviderOutcome::Presented(receipt)) =
        op.advance(ProviderEvent::CheckpointSaved).unwrap()
    else {
        panic!("expected receipt");
    };
    receipt
}

pub(super) fn marker(id: &str, value: &str) -> String {
    format!(
        "asteracme-{id}={}",
        crate::provider::common::rpc::sha256(value.as_bytes())
    )
}

pub(super) fn presented_checkpoint(
    values: &[&str],
    description: &str,
) -> (RecoveryState, aster_acme_dns::PublicationReceipt) {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    intent(op.as_mut(), vec![]);
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "POST");
    checkpoint(
        reply(op.as_mut(), 202, row(values, description)).unwrap(),
        "present_intent",
    );
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "GET");
    let state = checkpoint(
        reply(op.as_mut(), 200, listing(vec![row(values, description)])).unwrap(),
        "presented",
    );
    (state, receipt(op.as_mut()))
}
