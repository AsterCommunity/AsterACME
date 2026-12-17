//! HWS request signing and bounded API response interpretation.
//!
//! Signing behavior is cross-checked against the official SDK's test vectors
//! at the same pinned revision as the module-level API evidence in
//! `vendors/huawei_cloud.rs`:
//! <https://github.com/huaweicloud/huaweicloud-sdk-go-v3/blob/3da3be180a23bcbf8f6e668606c6ef26e76e95af/core/auth/signer/signer_test.go>
use crate::provider::common::{
    native::{ApiErrorDetails, api_error, invalid, safe_provider_code, safe_request_id},
    rpc::{canonical_query, hex, hmac256, percent, sha256},
};
use aster_acme_dns::{
    ProviderError, ProviderErrorCode, RequestedTtl,
    operation::{HttpMethod, HttpRequest, HttpResponse, RequestKind},
};
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use url::Url;

/// Largest TTL Huawei Cloud DNS accepts.
pub(super) const MAX_TTL: u32 = 2_147_483_647;

/// Huawei Cloud DNS's TTL rule, and the only place it lives. `CreateRecordSet`'s `ttl` is
/// optional (default 300, range 1~2147483647), so the DNS service's default omits it and
/// requested values are capped at the documented maximum.
/// <https://support.huaweicloud.com/api-dns/CreateRecordSet.html>
pub(super) fn request_ttl(ttl: RequestedTtl) -> Option<u32> {
    ttl.seconds().map(|ttl| ttl.min(MAX_TTL))
}

/// IAM's global endpoint serves every IAM API, so project lookup needs no region table.
/// <https://support.huaweicloud.com/api-iam/iam_01_0001.html>
pub(super) const IAM_ENDPOINT: &str = "https://iam.myhuaweicloud.com";
pub(super) struct SignedRequest<'a> {
    pub(super) endpoint: &'a str,
    pub(super) method: HttpMethod,
    pub(super) path: &'a str,
    pub(super) query: &'a [(&'a str, &'a str)],
    pub(super) body: &'a [u8],
    pub(super) kind: RequestKind,
    pub(super) project_id: Option<&'a str>,
}

impl SignedRequest<'_> {
    pub(super) fn sign(&self, access_key: &str, secret: &str, date: &HwsDate) -> HttpRequest {
        let date = date.as_str();
        let canonical_query = canonical_query(self.query);
        let content_hash = sha256(self.body);
        let (signed_headers, canonical_headers) = self.project_id.map_or_else(
            || ("x-sdk-date", format!("x-sdk-date:{date}\n")),
            |id| {
                (
                    "x-project-id;x-sdk-date",
                    format!("x-project-id:{id}\nx-sdk-date:{date}\n"),
                )
            },
        );
        let canonical_uri = canonical_uri(self.path);
        let canonical = format!(
            "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{content_hash}",
            self.method.as_str()
        );
        let string_to_sign = format!("SDK-HMAC-SHA256\n{date}\n{}", sha256(canonical.as_bytes()));
        let signature = hex(hmac256(secret.as_bytes(), string_to_sign.as_bytes()).as_ref());
        let mut url = format!("{}{}", self.endpoint, self.path);
        if !canonical_query.is_empty() {
            url.push('?');
            url.push_str(&canonical_query);
        }
        let mut headers = vec![
            ("content-type".into(), "application/json".into()),
            ("x-sdk-date".into(), date.to_owned()),
            (
                "authorization".into(),
                format!(
                    "SDK-HMAC-SHA256 Access={access_key}, SignedHeaders={signed_headers}, Signature={signature}"
                ),
            ),
        ];
        if let Some(id) = self.project_id {
            headers.push(("x-project-id".into(), id.into()));
        }
        HttpRequest {
            operation: None,
            method: self.method,
            url,
            headers,
            body: self.body.to_vec(),
            kind: self.kind,
        }
    }
}

pub(super) fn canonical_uri(path: &str) -> String {
    let encoded = path.split('/').map(percent).collect::<Vec<_>>().join("/");
    if encoded.ends_with('/') {
        encoded
    } else {
        format!("{encoded}/")
    }
}

pub(super) fn marker_from_next(next: &str, endpoint: &str) -> Result<String, ProviderError> {
    let next = Url::parse(next).map_err(|_| invalid(RequestKind::Read))?;
    let base = Url::parse(endpoint).map_err(|_| invalid(RequestKind::Read))?;
    if next.scheme() != base.scheme() || next.host_str() != base.host_str() {
        return Err(invalid(RequestKind::Read));
    }
    next.query_pairs()
        .find(|(key, _)| key == "marker")
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(RequestKind::Read))
}

pub(super) fn payload(response: &HttpResponse, kind: RequestKind) -> Result<Value, ProviderError> {
    let body = serde_json::from_slice::<Value>(&response.body);
    let error_body = serde_json::from_slice::<ErrorBody>(&response.body).ok();
    let raw_code = error_body
        .as_ref()
        .and_then(|error| error.code.as_deref().or(error.error_code.as_deref()));
    let provider_code = raw_code.and_then(safe_huawei_error_code);
    let request_id = error_body
        .as_ref()
        .and_then(|error| error.request_id.as_deref())
        .and_then(|id| safe_request_id(id, 16));
    // Error bodies carry `DNS.xxxx` codes; codes from the API gateway in front of the
    // service start with `APIG`/`APIGW`/`APIC`.
    // <https://support.huaweicloud.com/api-dns/ErrorCode.html>
    let structured = raw_code.is_some_and(|code| {
        code.starts_with("DNS.")
            || code.starts_with("APIG.")
            || code.starts_with("APIGW.")
            || code.starts_with("APIC.")
    });
    let recognized = if structured {
        match response.status {
            // DNS.0312 "record set name already exists", DNS.0016 "record already exists
            // or conflicts with another record".
            // <https://support.huaweicloud.com/api-dns/ErrorCode.html>
            400 if matches!(raw_code, Some("DNS.0312" | "DNS.0016")) => {
                Some((ProviderErrorCode::RecordConflict, "HuaweiRecordConflict"))
            }
            400 => Some((ProviderErrorCode::InvalidRequest, "HuaweiInvalidRequest")),
            401 => Some((
                ProviderErrorCode::AuthenticationFailed,
                "HuaweiAuthenticationFailed",
            )),
            403 => Some((
                ProviderErrorCode::AuthorizationDenied,
                "HuaweiAuthorizationDenied",
            )),
            409 => Some((ProviderErrorCode::RecordConflict, "HuaweiRecordConflict")),
            429 => Some((ProviderErrorCode::RateLimited, "HuaweiRateLimited")),
            _ => None,
        }
    } else {
        None
    };
    if response.status / 100 != 2 || structured {
        return Err(api_error(
            response,
            kind,
            ApiErrorDetails {
                classification: recognized,
                provider_code,
                request_id,
            },
        ));
    }
    if body.as_ref().is_ok_and(Value::is_object) {
        let body = body.map_err(|_| invalid(kind))?;
        if body.get("code").is_some() || body.get("error_code").is_some() {
            return Err(invalid(kind));
        }
        Ok(body)
    } else {
        Err(invalid(kind))
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    code: Option<String>,
    error_code: Option<String>,
    #[serde(alias = "requestId")]
    request_id: Option<String>,
}

pub(super) fn safe_huawei_error_code(code: &str) -> Option<String> {
    let recognized_namespace = ["DNS.", "APIG.", "APIGW.", "APIC."].iter().any(|prefix| {
        code.strip_prefix(prefix).is_some_and(|suffix| {
            suffix.len() == 4 && suffix.bytes().all(|byte| byte.is_ascii_digit())
        })
    });
    if recognized_namespace {
        Some(code.to_owned())
    } else {
        safe_provider_code(code, &[])
    }
}

/// `X-Sdk-Date`, `YYYYMMDDTHHMMSSZ` in UTC. It is only ever built from a time, so signing
/// never has to check its shape.
pub(super) struct HwsDate(String);

impl HwsDate {
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn at(time: OffsetDateTime) -> Self {
        let time = time.to_offset(time::UtcOffset::UTC);
        Self(format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            time.year(),
            u8::from(time.month()),
            time.day(),
            time.hour(),
            time.minute(),
            time.second()
        ))
    }

    pub(super) fn now() -> Self {
        Self::at(OffsetDateTime::now_utc())
    }
}
