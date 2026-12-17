//! Huawei TXT presentation and value-bound publication markers.
use crate::provider::common::marker::{ASTERACME, marked_id};
use aster_acme_dns::PublicationId;

/// `RRset` descriptions hold at most 255 characters; counting bytes is the stricter bound.
/// <https://support.huaweicloud.com/api-dns/CreateRecordSet.html>
pub(super) const MAX_DESCRIPTION: usize = 255;

// The longest marker, `asteracme-<128-byte ID>=<64 hex>`, always fits an empty
// description, so the marker's own length never needs a runtime check.
const _: () = assert!(ASTERACME.len() + PublicationId::MAX_LEN + 1 + 64 <= MAX_DESCRIPTION);
pub(super) fn has_marker(description: &str, marker: &str) -> bool {
    description
        .split(';')
        .any(|part| matches_publication_marker(part, marker))
}

pub(super) fn has_foreign_marker(description: &str, marker: &str) -> bool {
    let Some((expected_id, expected_hash)) = parse_huawei_marker(marker) else {
        return false;
    };
    description
        .split(';')
        .filter_map(parse_huawei_marker)
        .any(|(id, hash)| id != expected_id && hash.eq_ignore_ascii_case(expected_hash))
}

fn matches_publication_marker(actual: &str, expected: &str) -> bool {
    actual == expected && parse_huawei_marker(actual).is_some()
}

/// `asteracme-<publication ID>=<SHA-256 of the value, hex>`.
fn parse_huawei_marker(marker: &str) -> Option<(&str, &str)> {
    let (prefixed, hash) = marker.split_once('=')?;
    let id = marked_id(ASTERACME, prefixed)?;
    (hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some((id, hash))
}

/// `description` with this publication's marker; the decision table checks it fits.
pub(super) fn add_marker(description: &str, marker: &str) -> String {
    if description.is_empty() {
        marker.to_owned()
    } else if has_marker(description, marker) {
        description.to_owned()
    } else {
        format!("{description};{marker}")
    }
}

/// Whether the marker can be added to `description` without it exceeding the 255-byte
/// description.
pub(super) fn marker_fits(description: &str, marker: &str) -> bool {
    add_marker(description, marker).len() <= MAX_DESCRIPTION
}

pub(super) fn remove_marker(description: &str, marker: &str) -> String {
    description
        .split(';')
        .filter(|part| !matches_publication_marker(part, marker))
        .collect::<Vec<_>>()
        .join(";")
}

pub(super) fn txt_encode(value: &str) -> String {
    use std::fmt::Write;
    let mut output = String::from("\"");
    for byte in value.bytes() {
        match byte {
            b'"' | b'\\' => {
                output.push('\\');
                output.push(char::from(byte));
            }
            0x20..=0x7e => output.push(char::from(byte)),
            _ => {
                let _ = write!(output, "\\{byte:03}");
            }
        }
    }
    output.push('"');
    output
}

pub(super) fn txt_decode(value: &str) -> Option<Vec<u8>> {
    let mut input = value.bytes().peekable();
    let mut output = Vec::new();
    let mut chunks = 0;
    while input.peek().is_some() {
        while input.peek().is_some_and(u8::is_ascii_whitespace) {
            input.next();
        }
        if input.peek().is_none() {
            break;
        }
        if input.next()? != b'"' {
            return None;
        }
        chunks += 1;
        let start = output.len();
        loop {
            match input.next()? {
                b'"' => break,
                b'\\' => {
                    let byte = input.next()?;
                    if byte.is_ascii_digit() {
                        let next = input.next()?;
                        let last = input.next()?;
                        if !next.is_ascii_digit() || !last.is_ascii_digit() {
                            return None;
                        }
                        let number = u16::from(byte - b'0') * 100
                            + u16::from(next - b'0') * 10
                            + u16::from(last - b'0');
                        output.push(u8::try_from(number).ok()?);
                    } else {
                        output.push(byte);
                    }
                }
                byte => output.push(byte),
            }
        }
        if output.len() - start > 255 {
            return None;
        }
    }
    (chunks > 0).then_some(output)
}
