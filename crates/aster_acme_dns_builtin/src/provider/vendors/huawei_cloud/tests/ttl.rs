//! Requested TTL on record set creation.
use crate::provider::vendors::huawei_cloud::tests::{factory, http, initial, intent, record};
use aster_acme_dns::operation::{OperationFactory, ProviderAction, ProviderEvent};
use serde_json::Value;

#[test]
fn provider_default_ttl_is_omitted_and_requested_seconds_are_clamped() {
    for (requested, expected) in [
        (0, None),
        (1, Some(300)),
        (3600, Some(3600)),
        (2_147_483_647, Some(2_147_483_647)),
    ] {
        let mut record = record();
        record.ttl_seconds = requested.into();
        let mut op = factory()
            .start(ProviderAction::Present(record), None)
            .unwrap();
        initial(op.as_mut());
        intent(op.as_mut(), vec![]);
        let request = http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "POST");
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body.get("ttl").cloned(), expected.map(Value::from));
    }
}
