//! Optional HTTP content checker; operator proxy policy and TLS verification apply.
use crate::{
    challenge::ChallengeMaterial,
    precheck::{Check, Failure},
    solver::ExecutionContext,
    transport::HttpPool,
};
use async_trait::async_trait;
use std::time::Duration;

/// Ceiling for one HTTP observation when the invocation has no deadline.
const UNBOUNDED_CEILING: Duration = Duration::from_hours(24);

/// The caller supplies its reusable pool; construction performs no network IO.
pub struct Http<'a> {
    pool: &'a HttpPool,
}
impl<'a> Http<'a> {
    /// Reuse the caller's proxy, connection and TLS policy for explicit observations.
    #[must_use]
    pub const fn new(pool: &'a HttpPool) -> Self {
        Self { pool }
    }
}
#[async_trait]
impl Check for Http<'_> {
    type Input = ChallengeMaterial;
    type Output = bool;
    async fn observe(
        &self,
        input: &Self::Input,
        execution: &ExecutionContext,
    ) -> Result<bool, Failure> {
        let ChallengeMaterial::Http01(response) = input else {
            return Err(Failure::UnsupportedInput);
        };
        // The precheck runner already bounds each observation by its stage
        // budget; the client only needs a finite ceiling when the invocation
        // itself is unbounded.
        let now = std::time::Instant::now();
        let remaining = execution
            .deadline
            .at_most(now + UNBOUNDED_CEILING)
            .saturating_duration_since(now);
        self.pool
            .check_http_challenge(
                &response.url(),
                response.key_authorization.as_str().as_bytes(),
                remaining,
            )
            .await
            .map_err(|error| Failure::LookupFailed {
                cause: crate::precheck::LookupCause::Http,
                detail: error.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use crate::precheck::{Check, Failure, http::Http};
    use crate::{challenge::ChallengeMaterial, solver::ExecutionContext, transport::HttpPool};
    #[tokio::test]
    async fn wrong_method_is_reported_without_an_http_request() {
        let pool = HttpPool::default();
        let context = ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: crate::solver::Deadline::At(
                std::time::Instant::now() + std::time::Duration::from_secs(1),
            ),
        };
        assert_eq!(
            Http::new(&pool)
                .observe(
                    &ChallengeMaterial::Dns01(crate::challenge::dns01::Dns01Record {
                        record_name: crate::identifier::DnsName::new("_acme-challenge.example.com")
                            .unwrap(),
                        txt_value: "txt".into()
                    }),
                    &context
                )
                .await,
            Err(Failure::UnsupportedInput)
        );
    }
}
