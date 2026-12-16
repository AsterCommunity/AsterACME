//! Host-owned Forge HTTP execution. Provider code never receives the client pool.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]
use aster_acme_dns::{
    ProviderErrorCode, ProviderExecution, SideEffect,
    operation::{HttpExecutor, HttpFailure, HttpMethod, HttpRequest, HttpResponse},
};
use async_trait::async_trait;
use std::{sync::Arc, time::Duration};

/// Lazily initialized shared transport; no network or file side effects at construction.
#[derive(Clone, Default)]
pub struct ForgeDnsHttp {
    client: Arc<tokio::sync::OnceCell<aster_forge_http::HttpClient>>,
}

/// Nothing was sent, so no DNS change can have happened.
const BEFORE: HttpFailure = HttpFailure {
    code: ProviderErrorCode::ProviderUnavailable,
    side_effect: SideEffect::None,
};

/// The request may have reached the provider; a mutation's effect is unknown.
const fn after(mutation: bool) -> HttpFailure {
    HttpFailure {
        code: ProviderErrorCode::ProviderUnavailable,
        side_effect: if mutation {
            SideEffect::Unknown
        } else {
            SideEffect::None
        },
    }
}

#[async_trait]
impl HttpExecutor for ForgeDnsHttp {
    async fn execute(
        &self,
        request: HttpRequest,
        execution: &ProviderExecution,
    ) -> Result<HttpResponse, HttpFailure> {
        let url = validated_url(&request).ok_or(BEFORE)?;
        self.send(url, request, execution).await
    }
}

/// Accept only bounded requests to a canonical HTTPS URL without credentials or
/// fragment, before any I/O.
fn validated_url(request: &HttpRequest) -> Option<reqwest::Url> {
    let header_bytes = request.headers.iter().fold(0usize, |total, (name, value)| {
        total.saturating_add(name.len()).saturating_add(value.len())
    });
    if request.body.len() > 1024 * 1024 || request.url.len() > 8192 || header_bytes > 65536 {
        return None;
    }
    let url = reqwest::Url::parse(&request.url).ok()?;
    (url.as_str() == request.url
        && url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

impl ForgeDnsHttp {
    /// Send exactly one request to an already validated URL: no redirects, no
    /// retries, bounded response, cancellation and deadline.
    async fn send(
        &self,
        url: reqwest::Url,
        request: HttpRequest,
        execution: &ProviderExecution,
    ) -> Result<HttpResponse, HttpFailure> {
        let uncertain = after(request.mutation);
        let method = match request.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Delete => reqwest::Method::DELETE,
        };
        let exchange = async {
            let client = self
                .client
                .get_or_try_init(|| async {
                    aster_forge_http::HttpClient::builder()
                        .tls_backend(aster_forge_http::TlsBackend::Rustls)
                        .without_total_timeout()
                        .without_read_timeout()
                        .connect_timeout(Duration::from_secs(10))
                        .user_agent(concat!("AsterACME/", env!("CARGO_PKG_VERSION")))
                        .build()
                })
                .await
                .map_err(|_| BEFORE)?;
            let mut builder = client.request(method, url);
            for (name, value) in request.headers {
                let mut value = reqwest::header::HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| BEFORE)?;
                // Providers may authenticate through arbitrary header names. Keep all
                // values out of downstream Debug/trace formatting without changing bytes.
                value.set_sensitive(true);
                builder = builder.header(name, value);
            }
            let built = builder.body(request.body).build().map_err(|_| BEFORE)?;
            let mut response = client.execute(built).await.map_err(|_| uncertain)?;
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .map(|(name, value)| (name.as_str().into(), value.as_bytes().to_vec()))
                .collect();
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| uncertain)? {
                if body.len().saturating_add(chunk.len()) > 1024 * 1024 {
                    return Err(uncertain);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(HttpResponse {
                status,
                headers,
                body,
            })
        };
        if execution.cancellation.is_cancelled() || std::time::Instant::now() >= execution.deadline
        {
            return Err(HttpFailure {
                code: ProviderErrorCode::ProviderTimeout,
                ..BEFORE
            });
        }
        tokio::select! {
            biased;
            () = execution.cancellation.cancelled() => Err(HttpFailure { code: ProviderErrorCode::ProviderTimeout, ..uncertain }),
            result = tokio::time::timeout_at(execution.deadline.into(), exchange) => result.unwrap_or(Err(HttpFailure { code: ProviderErrorCode::ProviderTimeout, ..uncertain })),
        }
    }
}

#[cfg(test)]
mod tests;
