//! Validation is a pure function; the exchange runs the production client
//! against a local plaintext server through the private `send`.
use crate::{ForgeDnsHttp, validated_url};
use aster_acme_dns::{
    ProviderErrorCode, ProviderExecution, SideEffect,
    operation::{HttpExecutor, HttpRequest},
};
use std::time::{Duration, Instant};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};
fn scope() -> ProviderExecution {
    ProviderExecution {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: Instant::now() + Duration::from_secs(2),
    }
}
fn request(url: String) -> HttpRequest {
    HttpRequest {
        operation: None,
        method: aster_acme_dns::operation::HttpMethod::Post,
        url,
        headers: vec![("X-Signed".into(), "exact-value".into())],
        body: b"exact signed bytes".to_vec(),
        kind: aster_acme_dns::operation::RequestKind::Mutation,
    }
}
/// Skip `validated_url` entirely (its pure tests cover it) and exercise only
/// the exchange in `send`, on the production client.
async fn send(
    http: &ForgeDnsHttp,
    request: HttpRequest,
    execution: &ProviderExecution,
) -> Result<aster_acme_dns::operation::HttpResponse, aster_acme_dns::operation::HttpFailure> {
    let url = reqwest::Url::parse(&request.url).unwrap();
    http.send(url, request, execution).await
}
#[tokio::test]
async fn exact_request_bytes_are_sent_once_without_redirects_or_automatic_retries() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/write"))
        .respond_with(ResponseTemplate::new(503).set_body_string("upstream body"))
        .expect(1)
        .mount(&server)
        .await;
    let http = ForgeDnsHttp::default();
    let response = send(&http, request(format!("{}/write", server.uri())), &scope())
        .await
        .unwrap();
    assert_eq!(response.status, 503);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests[0].body, b"exact signed bytes");
    assert_eq!(requests[0].headers["x-signed"], "exact-value");
    Mock::given(path("/redirect"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/never"))
        .expect(1)
        .mount(&server)
        .await;
    let response = send(
        &http,
        request(format!("{}/redirect", server.uri())),
        &scope(),
    )
    .await
    .unwrap();
    assert_eq!(response.status, 302);
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path() == "/never")
    );
}
#[tokio::test]
async fn cancellation_deadlines_response_limits_and_invalid_headers_are_bounded() {
    let server = MockServer::start().await;
    let http = ForgeDnsHttp::default();
    Mock::given(path("/slow"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
        .mount(&server)
        .await;
    let cancelled = scope();
    cancelled.cancellation.cancel();
    let error = send(&http, request(format!("{}/slow", server.uri())), &cancelled)
        .await
        .unwrap_err();
    assert_eq!(error.side_effect, SideEffect::None);
    let execution = ProviderExecution {
        deadline: Instant::now() + Duration::from_millis(30),
        ..scope()
    };
    let before = Instant::now();
    let error = send(&http, request(format!("{}/slow", server.uri())), &execution)
        .await
        .unwrap_err();
    assert_eq!(error.code, ProviderErrorCode::ProviderTimeout);
    assert_eq!(error.side_effect, SideEffect::Unknown);
    assert!(before.elapsed() < Duration::from_secs(1));
    Mock::given(path("/large"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 1024 * 1024 + 1]))
        .mount(&server)
        .await;
    assert!(
        send(&http, request(format!("{}/large", server.uri())), &scope())
            .await
            .is_err()
    );
    let mut malformed = request(format!("{}/invalid", server.uri()));
    malformed
        .headers
        .push(("Authorization".into(), "sensitive\ninvalid".into()));
    let error = send(&http, malformed, &scope()).await.unwrap_err();
    assert_eq!(error.side_effect, SideEffect::None);
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path() == "/invalid")
    );
}
#[tokio::test]
async fn production_transport_rejects_insecure_and_credential_bearing_urls_before_io() {
    let http = ForgeDnsHttp::default();
    for url in [
        "http://example.com/write",
        "https://user:sensitive@example.com/write",
        "https://example.com/write#fragment",
        "not a URL",
        "https://example.com/a/../write",
        "https://example.com/write?q=a b",
    ] {
        let error = http
            .execute(request(url.into()), &scope())
            .await
            .unwrap_err();
        assert_eq!(error.side_effect, SideEffect::None);
    }
}

#[test]
fn request_body_headers_and_url_limits_are_rejected_by_validation() {
    let url = "https://example.com/write".to_owned();
    assert_eq!(
        validated_url(&request(url.clone())).map(String::from),
        Some(url.clone())
    );
    let mut body = request(url.clone());
    body.body = vec![b'x'; 1024 * 1024 + 1];
    let mut headers = request(url.clone());
    headers.headers.push(("X-Large".into(), "x".repeat(65537)));
    let long = request(format!("{url}/{}", "x".repeat(8193)));
    for request in [body, headers, long] {
        assert!(validated_url(&request).is_none());
    }
}
