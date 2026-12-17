//! Optional TXT precheck adapter with one resolver shared across the stage.
use crate::resolver::{self, InitializationError};
use aster_acme::{
    issuance::ValidationRequirement,
    precheck::{Check, Failure},
    solver::ExecutionContext,
};
use async_trait::async_trait;
use hickory_resolver::TokioResolver;

/// No publication, mutation or CA validation is performed.
pub struct Txt {
    resolver: TokioResolver,
}
impl Txt {
    /// Inject an existing resolver, including application-specific DNS configuration.
    #[must_use]
    pub const fn new(resolver: TokioResolver) -> Self {
        Self { resolver }
    }

    /// Load the operator's recursive resolver configuration; no DNS query yet.
    /// # Errors
    /// Preserves the failed initialization stage and underlying resolver cause.
    pub fn system() -> Result<Self, InitializationError> {
        Ok(Self {
            resolver: resolver::system()?,
        })
    }
}
#[async_trait]
impl Check for Txt {
    type Input = ValidationRequirement;
    type Output = bool;
    async fn observe(&self, input: &Self::Input, _: &ExecutionContext) -> Result<bool, Failure> {
        let (name, value) = match input {
            ValidationRequirement::Dns01 { name, value } => (name.as_str(), value.as_str()),
            ValidationRequirement::DnsPersist01 { record } => {
                (record.name.as_str(), record.value.as_str())
            }
            ValidationRequirement::Http01 { .. } | ValidationRequirement::TlsAlpn01 { .. } => {
                return Err(Failure::UnsupportedInput);
            }
        };
        observe_lookup(self.resolver.txt_lookup(format!("{name}.")).await, value).map_err(|error| {
            Failure::LookupFailed {
                cause: aster_acme::precheck::LookupCause::Dns,
                detail: error.to_string(),
            }
        })
    }
}

fn observe_lookup(
    lookup: Result<hickory_resolver::lookup::Lookup, hickory_resolver::net::NetError>,
    expected: &str,
) -> Result<bool, hickory_resolver::net::NetError> {
    match lookup {
        Ok(lookup) => Ok(txt_value_present(lookup.answers(), expected)),
        Err(error) if crate::dns::empty_answer(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

// A TXT RR can contain several character strings; concatenate within that RR only.
// Distinct RRs at one owner must not be concatenated or treated as replacements.
fn txt_value_present(records: &[hickory_resolver::proto::rr::Record], expected: &str) -> bool {
    records.iter().any(|record| match &record.data {
        hickory_resolver::proto::rr::RData::TXT(txt) => txt
            .txt_data
            .iter()
            .flat_map(|part| part.iter().copied())
            .eq(expected.bytes()),
        _ => false,
    })
}

#[cfg(test)]
mod tests;
