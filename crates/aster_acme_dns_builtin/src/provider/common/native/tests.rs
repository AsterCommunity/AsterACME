use crate::provider::common::native::{ApiErrorDetails, api_error, settings};
use aster_acme_dns::{
    ProviderErrorCode, SideEffect,
    backend::BackendSettings,
    operation::{HttpResponse, RequestKind},
};
use serde_json::json;

fn response(status: u16, headers: &[(&str, &str)]) -> HttpResponse {
    HttpResponse {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).into(), value.as_bytes().to_vec()))
            .collect(),
        body: b"provider-specific raw message".to_vec(),
    }
}

fn details(classified: bool) -> ApiErrorDetails {
    ApiErrorDetails {
        classification: classified.then_some((ProviderErrorCode::RecordConflict, "Conflict")),
        provider_code: None,
        request_id: None,
    }
}

#[test]
fn status_and_vendor_classification_table_decides_code_and_side_effect() {
    // (status, vendor classified?, expected code, mutation side effect)
    let table = [
        (
            200,
            true,
            ProviderErrorCode::RecordConflict,
            SideEffect::None,
        ),
        (
            200,
            false,
            ProviderErrorCode::InternalError,
            SideEffect::Unknown,
        ),
        (
            400,
            true,
            ProviderErrorCode::RecordConflict,
            SideEffect::None,
        ),
        (
            400,
            false,
            ProviderErrorCode::InternalError,
            SideEffect::Unknown,
        ),
        (
            401,
            false,
            ProviderErrorCode::AuthenticationFailed,
            SideEffect::Unknown,
        ),
        (
            403,
            false,
            ProviderErrorCode::AuthorizationDenied,
            SideEffect::Unknown,
        ),
        (
            404,
            true,
            ProviderErrorCode::RecordConflict,
            SideEffect::None,
        ),
        // A timeout or server failure never proves a rejection, even with a vendor code.
        (
            408,
            true,
            ProviderErrorCode::ProviderTimeout,
            SideEffect::Unknown,
        ),
        (
            429,
            false,
            ProviderErrorCode::RateLimited,
            SideEffect::Unknown,
        ),
        (
            500,
            true,
            ProviderErrorCode::ProviderUnavailable,
            SideEffect::Unknown,
        ),
        (
            503,
            false,
            ProviderErrorCode::ProviderUnavailable,
            SideEffect::Unknown,
        ),
        (
            301,
            false,
            ProviderErrorCode::InternalError,
            SideEffect::Unknown,
        ),
    ];
    for (status, classified, code, side_effect) in table {
        let mutation = api_error(
            &response(status, &[]),
            RequestKind::Mutation,
            details(classified),
        );
        assert_eq!(
            (mutation.code, mutation.side_effect),
            (code, side_effect),
            "{status}"
        );
        assert_eq!(mutation.http_status, Some(status));
        let read = api_error(
            &response(status, &[]),
            RequestKind::Read,
            details(classified),
        );
        assert_eq!(
            (read.code, read.side_effect),
            (code, SideEffect::None),
            "{status}"
        );
        // The fallback name only stands in for a proven rejection.
        assert_eq!(
            mutation.provider_code.as_deref(),
            (side_effect == SideEffect::None).then_some("Conflict"),
            "{status}"
        );
    }
}

#[test]
fn retry_after_accepts_seconds_and_dates_and_defaults_to_sixty() {
    let retry = |headers: &[(&str, &str)]| {
        api_error(&response(429, headers), RequestKind::Read, details(false))
            .retry_after_seconds
            .unwrap()
    };
    assert_eq!(retry(&[("Retry-After", "17")]), 17);
    assert_eq!(retry(&[("retry-after", "0")]), 1);
    assert_eq!(retry(&[("Retry-After", "999999")]), 86400);
    assert_eq!(retry(&[]), 60);
    assert_eq!(retry(&[("Retry-After", "not-a-date")]), 60);
    assert_eq!(
        retry(&[("Retry-After", "Wed, 21 Oct 2037 07:28:00 GMT")]),
        86400
    );
    let soon = time::OffsetDateTime::now_utc() + time::Duration::seconds(120);
    let date = httpdate::fmt_http_date(std::time::SystemTime::from(soon));
    assert!((110..=121).contains(&retry(&[("Retry-After", &date)])));
    // Only rate limits carry a retry hint.
    assert_eq!(
        api_error(
            &response(403, &[("Retry-After", "5")]),
            RequestKind::Read,
            details(false)
        )
        .retry_after_seconds,
        None
    );
}

#[test]
fn diagnostics_are_typed_fields_and_never_echo_the_raw_body() {
    let error = api_error(
        &response(400, &[]),
        RequestKind::Read,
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
    assert_eq!(error.request_id.as_deref(), Some("req-1234567890123456"));
    assert!(!error.to_string().contains("provider-specific raw message"));
    assert!(error.to_string().contains("HTTP 400"));
}

#[cfg(feature = "_individual-records")]
#[test]
fn safe_filters_keep_identifiers_and_drop_free_text() {
    use crate::provider::common::native::{safe_provider_code, safe_request_id};
    assert_eq!(
        safe_provider_code("Throttling", &["Throttling"]).as_deref(),
        Some("Throttling")
    );
    assert_eq!(safe_provider_code("Short", &[]), None);
    assert_eq!(
        safe_provider_code("InvalidRecordId.NotFound", &[]).as_deref(),
        Some("InvalidRecordId.NotFound")
    );
    assert_eq!(safe_provider_code("has space in a long code", &[]), None);
    assert_eq!(safe_provider_code(&"a".repeat(129), &[]), None);
    assert_eq!(
        safe_request_id("8f1a2b3c4d5e-SJC", 1).as_deref(),
        Some("8f1a2b3c4d5e-SJC")
    );
    assert_eq!(safe_request_id("short", 16), None);
    assert_eq!(safe_request_id("req id with spaces!!", 1), None);
}

#[test]
fn native_settings_refuse_external_commands() {
    let native = BackendSettings::Native {
        custom: json!({"key": "value"}).as_object().unwrap().clone(),
    };
    assert!(settings::<serde_json::Value>(&native).is_ok());
    let external = BackendSettings::External {
        executable: "/tmp/provider".into(),
        args: vec!["--flag".into()],
    };
    assert!(settings::<serde_json::Value>(&external).is_err());
}
