//! System-recursive DNS observations for `AsterACME` routing and propagation.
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
use aster_acme_dns::routing::{DnsLookup, LookupError};
use async_trait::async_trait;
use hickory_resolver::{
    Resolver, TokioResolver,
    net::NetError,
    proto::rr::{Name, RData, RecordType},
};

/// Resolver adapter. No provider API calls or DNS mutation take place here.
pub struct SystemDns(tokio::sync::OnceCell<TokioResolver>);
impl SystemDns {
    /// Use the configured system resolver, preserving initialization failures.
    /// # Errors
    /// Does not filter/repair invalid nameservers or fall back to public DNS.
    #[must_use]
    pub const fn new() -> Self {
        Self(tokio::sync::OnceCell::const_new())
    }

    async fn resolver(&self) -> Result<&TokioResolver, LookupError> {
        self.0
            .get_or_try_init(|| async {
                let mut builder = Resolver::builder_tokio()
                    .map_err(|error| lookup_error("cannot load system DNS configuration", error))?;
                builder.options_mut().cache_size = 0;
                builder
                    .build()
                    .map_err(|error| lookup_error("cannot build local DNS resolver", error))
            })
            .await
    }

    /// Inject an already-configured resolver (for embedded hosts and loopback tests).
    #[must_use]
    pub fn with_resolver(resolver: TokioResolver) -> Self {
        Self(tokio::sync::OnceCell::new_with(Some(resolver)))
    }
}
#[async_trait]
impl DnsLookup for SystemDns {
    async fn cname(&self, name: &str) -> Result<Option<String>, LookupError> {
        let owner = Name::from_ascii(name).map_err(|error| LookupError {
            stage: "invalid DNS owner",
            cause: Box::new(error),
        })?;
        match self
            .resolver()
            .await?
            .lookup(owner.clone(), RecordType::CNAME)
            .await
        {
            Ok(answer) => {
                let mut targets = answer
                    .answers()
                    .iter()
                    .filter(|record| record.name == owner)
                    .filter_map(|record| match &record.data {
                        RData::CNAME(target) => Some(target.0.to_ascii()),
                        _ => None,
                    });
                let target = targets.next();
                if targets.any(|next| Some(&next) != target.as_ref()) {
                    return Err(lookup_error(
                        "conflicting CNAME answers",
                        NetError::from("multiple CNAME targets at owner"),
                    ));
                }
                Ok(target)
            }
            Err(error) if empty_answer(&error) => Ok(None),
            Err(error) => Err(lookup_error("CNAME query failed", error)),
        }
    }
    async fn txt(&self, name: &str) -> Result<Vec<Vec<u8>>, LookupError> {
        match self.resolver().await?.txt_lookup(name).await {
            Ok(answer) => Ok(answer
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .flat_map(|chunk| chunk.iter().copied())
                            .collect(),
                    ),
                    _ => None,
                })
                .collect()),
            Err(error) if empty_answer(&error) => Ok(Vec::new()),
            Err(error) => Err(lookup_error("TXT query failed", error)),
        }
    }
}
fn lookup_error(stage: &'static str, cause: NetError) -> LookupError {
    LookupError {
        stage,
        cause: Box::new(cause),
    }
}
fn empty_answer(error: &NetError) -> bool {
    matches!(error, NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(records))
        if matches!(records.response_code, hickory_resolver::proto::op::ResponseCode::NoError | hickory_resolver::proto::op::ResponseCode::NXDomain))
}

impl Default for SystemDns {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
