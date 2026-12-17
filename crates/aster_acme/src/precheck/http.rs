//! Optional HTTP content checker; operator proxy policy and TLS verification apply.
use crate::{
    challenge::ChallengeMaterial,
    precheck::{Check, Failure},
    solver::ExecutionContext,
    transport::HttpPool,
};
use async_trait::async_trait;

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
        self.pool
            .check_http_challenge(
                &response.url(),
                response.key_authorization.as_str().as_bytes(),
                execution.deadline,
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

    #[tokio::test]
    async fn an_unreachable_challenge_url_is_an_http_lookup_failure() {
        // Saved HTTP-01 material always targets port 80 of its identifier, so
        // an ephemeral closed port cannot be used. Loopback port 80 is closed on
        // developer machines and CI runners, and loopback bypasses any
        // configured proxy that would otherwise answer for the name.
        let pool = HttpPool::default();
        let context = ExecutionContext {
            cancellation: tokio_util::sync::CancellationToken::new(),
            deadline: crate::solver::Deadline::At(
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            ),
        };
        let material = crate::challenge::http01::Http01Response::derive(
            &crate::identifier::Identifier::new("127.0.0.1").unwrap(),
            &crate::challenge::ChallengeToken::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        )
        .unwrap();
        let result = Http::new(&pool)
            .observe(&ChallengeMaterial::Http01(material), &context)
            .await;
        assert!(
            matches!(
                result,
                Err(Failure::LookupFailed {
                    cause: crate::precheck::LookupCause::Http,
                    ..
                })
            ),
            "{result:?}"
        );
    }
}
