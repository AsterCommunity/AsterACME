//! Vendor error classification, retries after conflicts and rate limits.
use crate::provider::common::native::safe_request_id;
use crate::provider::vendors::huawei_cloud::api::safe_huawei_error_code;
use crate::provider::vendors::huawei_cloud::tests::{
    checkpoint, factory, fail_with, http, initial, intent, record, reply,
};
use aster_acme_dns::{
    ProviderErrorCode, SideEffect, operation::HttpResponse, operation::OperationFactory,
    operation::ProviderAction, operation::ProviderEvent, operation::RequestKind,
};
use serde_json::json;

#[test]
fn hws_pagination_and_payload_errors_fail_closed() {
    assert_eq!(
        crate::provider::vendors::huawei_cloud::api::marker_from_next(
            "https://example.huaweicloud.com/v2/zones?marker=next",
            "https://example.huaweicloud.com",
        )
        .unwrap(),
        "next"
    );
    for next in [
        "not a url",
        "https://other.example/v2/zones?marker=next",
        "https://example.huaweicloud.com/v2/zones",
        "https://example.huaweicloud.com/v2/zones?marker=",
    ] {
        assert!(
            crate::provider::vendors::huawei_cloud::api::marker_from_next(
                next,
                "https://example.huaweicloud.com",
            )
            .is_err()
        );
    }
    for (status, code) in [
        (400, ProviderErrorCode::InvalidRequest),
        (401, ProviderErrorCode::AuthenticationFailed),
        (403, ProviderErrorCode::AuthorizationDenied),
        (409, ProviderErrorCode::RecordConflict),
        (429, ProviderErrorCode::RateLimited),
    ] {
        let response = HttpResponse {
            status,
            headers: vec![],
            body: json!({"code":"DNS.Invalid"}).to_string().into_bytes(),
        };
        let error =
            crate::provider::vendors::huawei_cloud::api::payload(&response, RequestKind::Mutation)
                .unwrap_err();
        assert_eq!(error.code, code);
        assert_eq!(error.side_effect, SideEffect::None);
    }
    for response in [
        HttpResponse {
            status: 200,
            headers: vec![],
            body: b"not-json".to_vec(),
        },
        HttpResponse {
            status: 200,
            headers: vec![],
            body: json!({"code":"DNS.Error"}).to_string().into_bytes(),
        },
        HttpResponse {
            status: 500,
            headers: vec![],
            body: json!({"code":"DNS.Error"}).to_string().into_bytes(),
        },
    ] {
        assert!(
            crate::provider::vendors::huawei_cloud::api::payload(&response, RequestKind::Mutation)
                .is_err()
        );
    }
    let response = HttpResponse {
        status: 200,
        headers: vec![],
        body: json!({"code":"DNS.Error"}).to_string().into_bytes(),
    };
    assert!(
        crate::provider::vendors::huawei_cloud::api::payload(&response, RequestKind::Read).is_err()
    );
    let response = HttpResponse {
        status: 500,
        headers: vec![],
        body: json!({"code":"DNS.0001","message":"private raw Huawei detail"})
            .to_string()
            .into_bytes(),
    };
    let failure =
        crate::provider::vendors::huawei_cloud::api::payload(&response, RequestKind::Mutation)
            .unwrap_err();
    assert_eq!(failure.provider_code.as_deref(), Some("DNS.0001"));
    assert!(failure.to_string().contains("DNS.0001"));
    assert!(!failure.to_string().contains("private raw Huawei detail"));
}

#[test]
fn huawei_error_codes_and_request_ids_are_filtered_at_the_vendor_boundary() {
    for code in ["DNS.0001", "APIG.0001", "APIGW.0308", "APIC.9999"] {
        assert_eq!(safe_huawei_error_code(code).as_deref(), Some(code));
    }
    let safe_generic = "Provider.Error_Code-123";
    assert_eq!(
        safe_huawei_error_code(safe_generic).as_deref(),
        Some(safe_generic)
    );
    for code in [
        "DNS.001",
        "DNS.00001",
        "DNS.A001",
        "DNS.0001/secret",
        "APIG.000x",
        "APIC.0001 ",
        "unsafe",
        "Provider.Error/secret",
    ] {
        assert!(safe_huawei_error_code(code).is_none(), "{code}");
    }

    let safe_id = "a".repeat(16);
    assert_eq!(
        safe_request_id(&safe_id, 16).as_deref(),
        Some(safe_id.as_str())
    );
    for id in ["short", &"a".repeat(129), "request id", "bad/id"] {
        assert!(safe_request_id(id, 16).is_none(), "{id}");
    }

    for (status, code, expected) in [
        (400, "DNS.0312", ProviderErrorCode::RecordConflict),
        (400, "DNS.0016", ProviderErrorCode::RecordConflict),
        (400, "DNS.0002", ProviderErrorCode::InvalidRequest),
        (429, "APIGW.0308", ProviderErrorCode::RateLimited),
    ] {
        let failure = crate::provider::vendors::huawei_cloud::api::payload(
            &HttpResponse {
                status,
                headers: vec![],
                body: json!({"code":code}).to_string().into_bytes(),
            },
            RequestKind::Mutation,
        )
        .unwrap_err();
        assert_eq!(failure.code, expected, "{status} {code}");
        assert_eq!(failure.side_effect, SideEffect::None, "{status} {code}");
    }
    for (status, expected) in [
        (408, ProviderErrorCode::ProviderTimeout),
        (500, ProviderErrorCode::ProviderUnavailable),
    ] {
        let failure = crate::provider::vendors::huawei_cloud::api::payload(
            &HttpResponse {
                status,
                headers: vec![],
                body: json!({"code":"APIGW.0308"}).to_string().into_bytes(),
            },
            RequestKind::Mutation,
        )
        .unwrap_err();
        assert_eq!(failure.code, expected);
        assert_eq!(failure.side_effect, SideEffect::Unknown);
    }
}

#[test]
fn structured_conflicts_are_checkpointed_and_reread_with_a_four_write_limit() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    for attempt in 0..4 {
        intent(op.as_mut(), vec![]);
        http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "POST");
        let code = if attempt % 2 == 0 {
            "DNS.0312"
        } else {
            "DNS.0016"
        };
        checkpoint(
            reply(
                op.as_mut(),
                400,
                json!({"code":code, "message":"SecretKey"}),
            )
            .unwrap(),
            "rejected",
        );
        if attempt == 3 {
            let error = op
                .advance(ProviderEvent::CheckpointSaved)
                .err()
                .map(fail_with)
                .unwrap();
            assert_eq!(error.code, ProviderErrorCode::RecordConflict);
            assert_eq!(error.side_effect, SideEffect::None);
            assert!(!format!("{error:?}").contains("SecretKey"));
        }
    }
}

#[test]
fn rate_limit_floor_is_retained_and_malformed_write_response_never_fabricates_an_id() {
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    intent(op.as_mut(), vec![]);
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "POST");
    let response = HttpResponse {
        status: 429,
        headers: vec![("retry-after".into(), b"83".to_vec())],
        body: serde_json::to_vec(&json!({"error_code":"APIGW.0308", "error_msg":"SecretKey"}))
            .unwrap(),
    };
    checkpoint(
        op.advance(ProviderEvent::Http(Ok(response))).unwrap(),
        "rejected",
    );
    let error = op
        .advance(ProviderEvent::CheckpointSaved)
        .err()
        .map(fail_with)
        .unwrap();
    assert_eq!(error.code, ProviderErrorCode::RateLimited);
    assert_eq!(error.retry_after_seconds, Some(83));
    assert!(!format!("{error:?}").contains("SecretKey"));
    let mut op = factory()
        .start(ProviderAction::Present(record()), None)
        .unwrap();
    initial(op.as_mut());
    intent(op.as_mut(), vec![]);
    http(op.advance(ProviderEvent::CheckpointSaved).unwrap(), "POST");
    let error = reply(op.as_mut(), 200, json!({}))
        .err()
        .map(fail_with)
        .unwrap();
    assert_eq!(error.side_effect, SideEffect::Unknown);
}
