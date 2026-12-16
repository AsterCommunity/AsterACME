use crate::provider::common::rpc::{
    ApiErrorDetails, api_error, key_field, settings, validate_keys,
};
use aster_acme_dns::{
    ProviderErrorCode, SideEffect, backend::BackendConfig, operation::HttpResponse,
};
use serde_json::json;
use std::path::PathBuf;

#[test]
fn provider_api_errors_format_only_prevalidated_details() {
    let response = HttpResponse {
        status: 400,
        headers: Vec::new(),
        body: b"provider-specific raw message".to_vec(),
    };
    let error = api_error(
        &response,
        false,
        ApiErrorDetails {
            classification: Some((ProviderErrorCode::InvalidRequest, "InvalidRequest")),
            provider_code: Some("ExampleProvider.ValidationError".into()),
            request_id: Some("req-1234567890123456".into()),
        },
    );
    assert_eq!(error.code, ProviderErrorCode::InvalidRequest);
    assert_eq!(
        error.provider_code.as_deref(),
        Some("ExampleProvider.ValidationError")
    );
    assert_eq!(error.side_effect, SideEffect::None);
    assert!(error.message.contains("HTTP 400"));
    assert!(error.message.contains("ExampleProvider.ValidationError"));
    assert!(error.message.contains("req-1234567890123456"));
    assert!(!error.message.contains("provider-specific raw message"));
}

#[test]
fn key_and_native_settings_boundaries_fail_closed() {
    assert!(validate_keys("", "secret").is_err());
    assert!(validate_keys(&"a".repeat(129), "secret").is_err());
    assert!(validate_keys("bad key", "secret").is_err());
    assert!(validate_keys("valid", "").is_err());
    assert!(validate_keys("valid", "bad\nsecret").is_err());
    assert!(validate_keys("valid", "secret").is_ok());

    let mut config = BackendConfig::default();
    assert!(settings::<serde_json::Value>(&config).is_ok());
    config.version = 2;
    assert!(settings::<serde_json::Value>(&config).is_err());
    config.version = 1;
    config.executable = PathBuf::from("/tmp/provider");
    assert!(settings::<serde_json::Value>(&config).is_err());
    config.executable.clear();
    config.args.push("--flag".into());
    assert!(settings::<serde_json::Value>(&config).is_err());
}

#[test]
fn api_error_status_and_retry_header_boundaries_are_typed() {
    for (status, code) in [
        (401, ProviderErrorCode::AuthenticationFailed),
        (403, ProviderErrorCode::AuthorizationDenied),
        (408, ProviderErrorCode::ProviderTimeout),
        (429, ProviderErrorCode::RateLimited),
        (503, ProviderErrorCode::ProviderUnavailable),
        (301, ProviderErrorCode::InternalError),
    ] {
        let mut response = HttpResponse {
            status,
            headers: vec![],
            body: b"{}".to_vec(),
        };
        if status == 429 {
            response.headers = vec![("Retry-After".into(), b"0".to_vec())];
        }
        let error = api_error(
            &response,
            true,
            ApiErrorDetails {
                classification: None,
                provider_code: None,
                request_id: None,
            },
        );
        assert_eq!(error.code, code);
        assert_eq!(error.side_effect, SideEffect::Unknown);
        if status == 429 {
            assert_eq!(error.retry_after_seconds, Some(1));
        }
    }
    let mut response = HttpResponse {
        status: 429,
        headers: vec![(
            "Retry-After".into(),
            b"Wed, 21 Oct 2037 07:28:00 GMT".to_vec(),
        )],
        body: json!({"RequestId":"req-1234567890123456"})
            .to_string()
            .into_bytes(),
    };
    let error = api_error(
        &response,
        true,
        ApiErrorDetails {
            classification: None,
            provider_code: None,
            request_id: Some("req-1234567890123456".into()),
        },
    );
    assert!(error.message.contains("request ID"));
    response.headers = vec![("Retry-After".into(), b"not-a-date".to_vec())];
    assert_eq!(
        api_error(
            &response,
            true,
            ApiErrorDetails {
                classification: None,
                provider_code: None,
                request_id: None,
            },
        )
        .retry_after_seconds,
        Some(60)
    );
    assert!(key_field("id", "label").sensitive);
    let response = HttpResponse {
        status: 500,
        headers: vec![],
        body: b"private raw message".to_vec(),
    };
    let error = api_error(
        &response,
        false,
        ApiErrorDetails {
            classification: None,
            provider_code: Some("ProviderFailure.Code".into()),
            request_id: None,
        },
    );
    assert_eq!(error.provider_code.as_deref(), Some("ProviderFailure.Code"));
    assert!(error.message.contains("ProviderFailure.Code"));
    assert!(!error.message.contains("private raw message"));
}
