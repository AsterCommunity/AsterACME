use aster_acme_dns::{
    CleanupRequest, DnsRecord, ProviderError, PublicationReceipt,
    operation::{
        HttpRequest, HttpResponse, OperationError, ProviderEffect, ProviderEvent,
        ProviderOperation, ProviderOutcome, RecoveryState, RequestKind,
    },
};
use serde_json::Value;

#[cfg_attr(
    not(any(feature = "aliyun", feature = "tencent_cloud")),
    expect(dead_code, reason = "used by the signed-RPC vendor tests")
)]
pub(in crate::provider) fn record() -> DnsRecord {
    DnsRecord {
        publication_id: "publication-1".parse().unwrap(),
        challenge_name: "_acme-challenge.example.com.".into(),
        cname_chain: vec![
            "_acme-challenge.example.com.".into(),
            "target.child.validation.net.".into(),
        ],
        name: "target.child.validation.net.".into(),
        value: "challenge-value".into(),
        ttl_seconds: 120.into(),
    }
}

#[cfg_attr(
    not(any(feature = "aliyun", feature = "tencent_cloud")),
    expect(dead_code, reason = "used by the signed-RPC vendor tests")
)]
pub(in crate::provider) fn cleanup(receipt: PublicationReceipt) -> CleanupRequest {
    CleanupRequest {
        record: record(),
        receipt,
    }
}

#[cfg_attr(
    not(any(feature = "aliyun", feature = "tencent_cloud")),
    expect(dead_code, reason = "used by the signed-RPC vendor tests")
)]
pub(in crate::provider) fn response(status: u16, body: &Value) -> HttpResponse {
    HttpResponse {
        status,
        body: serde_json::to_vec(body).unwrap(),
        headers: vec![],
    }
}

#[cfg_attr(
    not(any(feature = "aliyun", feature = "tencent_cloud")),
    expect(dead_code, reason = "used by the signed-RPC vendor tests")
)]
pub(in crate::provider) fn reply(
    machine: &mut dyn ProviderOperation,
    body: &Value,
) -> Result<ProviderEffect, OperationError> {
    machine.advance(ProviderEvent::Http(Ok(response(200, body))))
}

#[cfg_attr(
    not(any(feature = "aliyun", feature = "tencent_cloud")),
    expect(dead_code, reason = "used by the signed-RPC vendor tests")
)]
pub(in crate::provider) fn http(
    effect: ProviderEffect,
    action_header: &str,
    action: &str,
    mutation: bool,
) -> HttpRequest {
    let ProviderEffect::Http(request) = effect else {
        panic!("expected request for {action}");
    };
    assert_eq!(request.kind == RequestKind::Mutation, mutation, "{action}");
    assert!(
        request
            .headers
            .iter()
            .any(|(name, value)| name == action_header && value == action)
    );
    request
}

#[cfg_attr(
    not(any(feature = "aliyun", feature = "tencent_cloud")),
    expect(dead_code, reason = "used by the signed-RPC vendor tests")
)]
pub(in crate::provider) fn saved(effect: ProviderEffect, phase: &str) -> RecoveryState {
    let ProviderEffect::Checkpoint(state) = effect else {
        panic!("expected checkpoint for {phase}");
    };
    assert_eq!(state.version, 1);
    assert_eq!(state.data["phase"]["state"], phase);
    let wire = serde_json::to_vec(&state).unwrap();
    let loaded: RecoveryState = serde_json::from_slice(&wire).unwrap();
    assert_eq!(loaded, state);
    loaded
}

#[cfg_attr(
    not(any(feature = "aliyun", feature = "tencent_cloud")),
    expect(dead_code, reason = "used by the signed-RPC vendor tests")
)]
pub(in crate::provider) fn receipt(effect: ProviderEffect) -> PublicationReceipt {
    let ProviderEffect::Complete(ProviderOutcome::Presented(receipt)) = effect else {
        panic!("expected publication receipt");
    };
    receipt
}

pub(in crate::provider) fn fail(result: Result<ProviderEffect, OperationError>) -> ProviderError {
    match result {
        Err(OperationError::Provider(error)) => error,
        Err(OperationError::Local(failure)) => panic!("unexpected local failure: {failure:?}"),
        Err(OperationError::Invariant(message)) => panic!("unexpected invariant: {message}"),
        Ok(_) => panic!("expected typed provider failure"),
    }
}

/// The error an operation refused to start with.
#[cfg_attr(
    not(feature = "_individual-records"),
    expect(dead_code, reason = "used by the individual-record tests")
)]
pub(in crate::provider) fn refused(
    result: Result<Box<dyn aster_acme_dns::operation::ProviderOperation>, OperationError>,
) -> OperationError {
    match result {
        Err(error) => error,
        Ok(_) => panic!("expected the operation to refuse to start"),
    }
}

/// A saved checkpoint for the publication owner in `zone`.
#[cfg_attr(
    not(feature = "_individual-records"),
    expect(dead_code, reason = "used by the individual-record vendor tests")
)]
pub(in crate::provider) fn saved_zone(
    id: &str,
    name: &str,
) -> aster_acme_dns::operation::RecoveryState {
    aster_acme_dns::operation::RecoveryState {
        version: 1,
        data: serde_json::json!({"zone": {"id": id, "name": name}, "phase": {"state": "resolved"}}),
    }
}

/// An invariant break, which the runner reports with the side effect it knows.
#[cfg_attr(
    not(feature = "cloudflare"),
    expect(dead_code, reason = "used by the Cloudflare tests")
)]
pub(in crate::provider) fn invariant(
    result: Result<ProviderEffect, OperationError>,
) -> &'static str {
    match result {
        Err(OperationError::Invariant(message)) => message,
        Err(OperationError::Provider(error)) => panic!("unexpected provider error: {error}"),
        Err(OperationError::Local(failure)) => panic!("unexpected local failure: {failure:?}"),
        Ok(_) => panic!("expected an invariant break"),
    }
}
