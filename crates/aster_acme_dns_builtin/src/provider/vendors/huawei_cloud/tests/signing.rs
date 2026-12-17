//! HWS request signing, TXT presentation and description markers.
use crate::provider::common::rpc::canonical_query;
use crate::provider::vendors::huawei_cloud::tests::marker;
use crate::provider::vendors::huawei_cloud::{
    api::HwsDate, api::SignedRequest, api::canonical_uri, txt::add_marker, txt::marker_fits,
    txt::remove_marker, txt::txt_decode, txt::txt_encode,
};
use aster_acme_dns::operation::RequestKind;

/// 2006-01-02T15:04:05Z, the official example's `X-Sdk-Date`.
fn date() -> HwsDate {
    HwsDate::at(time::OffsetDateTime::from_unix_timestamp(1_136_214_245).unwrap())
}

#[test]
fn hws_dates_are_utc_to_the_second() {
    let offset = time::UtcOffset::from_hms(8, 0, 0).unwrap();
    let local = time::OffsetDateTime::from_unix_timestamp(1_136_214_245)
        .unwrap()
        .to_offset(offset);
    assert_eq!(HwsDate::at(local).as_str(), "20060102T150405Z");
}

#[test]
fn official_hws_get_and_post_signatures_use_exact_wire_bytes() {
    let get = SignedRequest {
        endpoint: "https://example.huaweicloud.com",
        method: aster_acme_dns::operation::HttpMethod::Get,
        path: "/path",
        query: &[("limit", "1")],
        body: &[],
        kind: RequestKind::Read,
        project_id: None,
    }
    .sign("AccessKey", "SecretKey", &date());
    assert_eq!(
        get.headers.last().unwrap().1,
        "SDK-HMAC-SHA256 Access=AccessKey, SignedHeaders=x-sdk-date, Signature=5a2ce64c865e0e6046321c6f3d5a77ba8413eeaf355c3166c03d58d02ac79624"
    );
    let post = SignedRequest {
        endpoint: "https://example.huaweicloud.com",
        method: aster_acme_dns::operation::HttpMethod::Post,
        path: "/path",
        query: &[("key", "value")],
        body: b"{\"Name\":\"test\",\"Id\":1}\n",
        kind: RequestKind::Mutation,
        project_id: None,
    }
    .sign("AccessKey", "SecretKey", &date());
    assert_eq!(
        post.headers.last().unwrap().1,
        "SDK-HMAC-SHA256 Access=AccessKey, SignedHeaders=x-sdk-date, Signature=cecc2af119b18ab70b4d094c0750f3b42c02f254903179a0fc2cc72fc9db4f59"
    );
    assert_eq!(canonical_uri("/v2/path x"), "/v2/path%20x/");
    assert_eq!(canonical_uri("/v2/zones/"), "/v2/zones/");
    assert_eq!(
        canonical_query(&[
            ("test", "一 (&=?!#%.*)"),
            ("path", "/tmp/123"),
            ("enable", "true")
        ]),
        "enable=true&path=%2Ftmp%2F123&test=%E4%B8%80%20%28%26%3D%3F%21%23%25.%2A%29"
    );
    let with_project = SignedRequest {
        endpoint: "https://example.huaweicloud.com",
        method: aster_acme_dns::operation::HttpMethod::Get,
        path: "/path",
        query: &[],
        body: &[],
        kind: RequestKind::Read,
        project_id: Some("project-id"),
    }
    .sign("AccessKey", "SecretKey", &date());
    assert!(
        with_project
            .headers
            .iter()
            .any(|(name, value)| name == "x-project-id" && value == "project-id")
    );
}

#[test]
fn txt_wire_representation_roundtrips_quotes_backslashes_utf8_and_chunk_boundaries() {
    for value in ["normal", "a\"b\\c", "一\n\0", ""] {
        assert_eq!(txt_decode(&txt_encode(value)).unwrap(), value.as_bytes());
    }
    assert_eq!(txt_decode(r#""our-" "value""#).unwrap(), b"our-value");
    assert_eq!(txt_decode(r#""\111ur-value""#).unwrap(), b"our-value");
    for input in ["raw", "\"unterminated", r#""\999""#, r#""\1""#, ""] {
        assert!(txt_decode(input).is_none());
    }
    assert!(txt_decode("   ").is_none());
    assert!(txt_decode(r#""\12x""#).is_none());
    assert!(txt_decode(&format!("\"{}\"", "a".repeat(256))).is_none());
}

#[test]
fn descriptions_preserve_user_text_and_bound_markers() {
    let p = marker("p", "value-p");
    let q = marker("q", "value-q");
    assert_eq!(add_marker("user", &p), format!("user;{p}"));
    assert_eq!(
        remove_marker(&format!("user;{p};{q}"), &p),
        format!("user;{q}")
    );
    assert!(!marker_fits(&"x".repeat(255), &p));
    assert!(marker_fits("", &p));
    assert!(
        !crate::provider::vendors::huawei_cloud::txt::has_foreign_marker(
            "asteracme-other",
            "plain"
        )
    );
    assert_eq!(add_marker(&format!("user;{p}"), &p), format!("user;{p}"));
}

#[test]
fn two_real_length_publication_markers_fit_but_a_third_refuses_to_truncate_description() {
    let first = marker(&"a".repeat(43), "root-value");
    let second = marker(&"b".repeat(43), "wildcard-value");
    assert!(marker_fits(&first, &second));
    let two = add_marker(&first, &second);
    let third = marker(&"c".repeat(43), "other-value");
    assert!(!marker_fits(&two, &third));
}
