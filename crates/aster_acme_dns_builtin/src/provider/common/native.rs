//! Shared pieces of native HTTP backends: settings decoding and API error classification.
//!
//! Every backend builds its failures here, so status mapping, `Retry-After` handling and
//! the safe-diagnostic filters exist once. No raw vendor message ever escapes.
use aster_acme_dns::{
    ProviderError, ProviderErrorCode, SideEffect,
    backend::{BackendSettings, ConfigField, ConfigFieldKind, configuration_error},
    operation::{HttpFailure, HttpResponse, RequestKind},
};
use serde::de::DeserializeOwned;

/// Decode a built-in backend's provider fields. The registry has already checked the
/// version and that the settings are native.
pub(in crate::provider) fn settings<T: DeserializeOwned>(
    settings: &BackendSettings,
) -> Result<T, ProviderError> {
    let BackendSettings::Native { custom } = settings else {
        return Err(configuration_error(
            "built-in DNS backend does not accept an executable or arguments",
        ));
    };
    serde_json::from_value(serde_json::Value::Object(custom.clone()))
        .map_err(|_| configuration_error("invalid native DNS backend settings"))
}

pub(in crate::provider) const fn key_field(name: &'static str, label: &'static str) -> ConfigField {
    ConfigField {
        name,
        label,
        required: true,
        sensitive: true,
        kind: ConfigFieldKind::Text,
    }
}

/// A response that does not match the documented shape. For a mutation this proves
/// nothing about whether the write happened.
pub(in crate::provider) fn invalid(kind: RequestKind) -> ProviderError {
    ProviderError::new(
        ProviderErrorCode::InternalError,
        "invalid or inconsistent DNS API response",
        kind.side_effect_if_failed(),
    )
}

pub(in crate::provider) fn transport(failure: HttpFailure) -> ProviderError {
    ProviderError::new(
        failure.code,
        "DNS API HTTP exchange failed",
        failure.side_effect,
    )
}

pub(in crate::provider) fn decode<T: DeserializeOwned>(
    value: serde_json::Value,
    kind: RequestKind,
) -> Result<T, ProviderError> {
    serde_json::from_value(value).map_err(|_| invalid(kind))
}

/// What a vendor's own error envelope says about a failed response.
pub(in crate::provider) struct ApiErrorDetails {
    /// The vendor's documented error identity, when the body proves a rejection: the
    /// stable code and a fallback provider code name.
    pub classification: Option<(ProviderErrorCode, &'static str)>,
    /// Safe vendor error code, already filtered by [`safe_provider_code`].
    pub provider_code: Option<String>,
    /// Safe vendor request ID, already filtered by [`safe_request_id`].
    pub request_id: Option<String>,
}

pub(in crate::provider) fn api_error(
    response: &HttpResponse,
    kind: RequestKind,
    details: ApiErrorDetails,
) -> ProviderError {
    // A vendor error from a server failure or timeout does not prove rejection.
    let trusted_rejection = matches!(response.status, 200 | 400..=499) && response.status != 408;
    let classification = details.classification.filter(|_| trusted_rejection);
    let code = classification.map_or_else(|| status_code(response.status), |(code, _)| code);
    let side_effect = if classification.is_some() {
        SideEffect::None
    } else {
        kind.side_effect_if_failed()
    };
    let mut failure = ProviderError::new(
        code,
        "DNS API rejected or did not confirm the request",
        side_effect,
    );
    failure.http_status = Some(response.status);
    failure.provider_code = details
        .provider_code
        .or_else(|| classification.map(|(_, name)| name.into()));
    failure.request_id = details.request_id;
    if code == ProviderErrorCode::RateLimited {
        failure.retry_after_seconds = Some(retry_after(response));
    }
    failure
}

/// Seconds to wait from `Retry-After` (delta-seconds or HTTP-date, RFC 9110 §10.2.3),
/// 60 when absent or unparsable, bounded to the ADPP range 1..=86400.
/// <https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3>
fn retry_after(response: &HttpResponse) -> u64 {
    response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .filter_map(|(_, value)| {
            let value = std::str::from_utf8(value).ok()?.trim();
            value.parse::<u64>().ok().or_else(|| {
                let date = httpdate::parse_http_date(value).ok()?;
                let now = std::time::SystemTime::from(time::OffsetDateTime::now_utc());
                let delta = date.duration_since(now).ok()?;
                Some(
                    delta
                        .as_secs()
                        .saturating_add(u64::from(delta.subsec_nanos() != 0)),
                )
            })
        })
        .max()
        .unwrap_or(60)
        .clamp(1, 86400)
}

/// Stable code for an HTTP status when the vendor body proves nothing more specific.
pub(in crate::provider) const fn status_code(status: u16) -> ProviderErrorCode {
    match status {
        401 => ProviderErrorCode::AuthenticationFailed,
        403 => ProviderErrorCode::AuthorizationDenied,
        408 => ProviderErrorCode::ProviderTimeout,
        429 => ProviderErrorCode::RateLimited,
        500..=599 => ProviderErrorCode::ProviderUnavailable,
        _ => ProviderErrorCode::InternalError,
    }
}

/// A vendor error code safe to display: 16..=128 identifier bytes, or one of the vendor's
/// documented `known_short` codes. Short arbitrary strings are dropped because they could
/// echo input.
pub(in crate::provider) fn safe_provider_code(code: &str, known_short: &[&str]) -> Option<String> {
    (((16..=128).contains(&code.len()) || known_short.contains(&code))
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
    .then(|| code.to_owned())
}

/// A vendor request ID safe to display: `min_len..=128` bytes of `[A-Za-z0-9_-]`.
pub(in crate::provider) fn safe_request_id(id: &str, min_len: usize) -> Option<String> {
    ((min_len..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then(|| id.to_owned())
}

#[cfg(test)]
mod tests;
