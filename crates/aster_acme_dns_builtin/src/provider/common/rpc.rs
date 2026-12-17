//! Signing primitives shared by the HMAC-signed vendor APIs (Alibaba, Tencent, Huawei).
use aster_acme_dns::{
    ProviderError,
    backend::{ConfigField, ConfigFieldKind, configuration_error},
};
use aws_lc_rs::{digest, hmac};
use std::fmt::Write;

pub(in crate::provider) fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

pub(in crate::provider) fn sha256(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

pub(in crate::provider) fn hmac256(key: &[u8], bytes: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), bytes)
}

pub(in crate::provider) fn validate_keys(id: &str, secret: &str) -> Result<(), ProviderError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || secret.is_empty()
        || secret.len() > 256
        || !secret.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(configuration_error("invalid DNS API key pair"));
    }
    Ok(())
}

/// A required, sensitive key-pair field.
pub(in crate::provider) const fn key_field(name: &'static str, label: &'static str) -> ConfigField {
    ConfigField {
        name,
        label,
        required: true,
        sensitive: true,
        kind: ConfigFieldKind::Text,
    }
}

#[cfg(any(feature = "aliyun", feature = "huawei_cloud"))]
/// Percent-encode everything outside the RFC 3986 unreserved set, upper-case hex.
/// <https://www.rfc-editor.org/rfc/rfc3986#section-2.3>
pub(in crate::provider) fn percent(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(char::from(byte));
        } else {
            let _ = write!(output, "%{byte:02X}");
        }
    }
    output
}

#[cfg(any(feature = "aliyun", feature = "huawei_cloud"))]
/// Canonical query used by both ACS3 and HWS signing: encode each name and value, sort
/// the encoded pairs, join with `&`.
pub(in crate::provider) fn canonical_query(parameters: &[(&str, &str)]) -> String {
    let mut encoded: Vec<_> = parameters
        .iter()
        .map(|(name, value)| (percent(name), percent(value)))
        .collect();
    encoded.sort_unstable();
    encoded
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests;
