//! CLI provider profile binding and solver construction.
use crate::commands::cert::{progress::Progress, validation::dns_provider};
use crate::common::error::InputError;
use aster_acme::issuance::PublicationError;
use aster_acme::{
    issuance::{IssueError, IssueRecord},
    solver::ChallengeSolver,
};
use aster_acme_cli_storage::issuance::ValidationMethod;
use aster_acme_core::local_name::ProviderName;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsProviderConfig {
    #[serde(default)]
    dns_targets: std::collections::BTreeMap<String, String>,
    backend_id: String,
    backend_binding: String,
    backend_config_version: u32,
    provider_instance_id: ProviderName,
    provider_profile_version: u32,
}

impl DnsProviderConfig {
    fn new(provider: Option<&str>) -> Result<Self, InputError> {
        let provider_instance_id = provider
            .ok_or(InputError("dns_provider requires --provider <PROFILE>"))?
            .parse()
            .map_err(|_| InputError("invalid DNS provider profile name"))?;
        Ok(Self {
            dns_targets: std::collections::BTreeMap::new(),
            backend_id: String::new(),
            backend_binding: String::new(),
            backend_config_version: 1,
            provider_instance_id,
            provider_profile_version:
                aster_acme_cli_storage::provider::ProviderProfile::CURRENT_VERSION,
        })
    }

    fn decode(saved: &serde_json::Value) -> Result<Self, IssueError> {
        Self::deserialize(saved).map_err(|_| {
            IssueError::from(PublicationError::Configuration {
                field: "solver_config",
                detail: "invalid saved DNS provider profile reference",
            })
        })
    }

    async fn profile(
        &self,
        root: &std::path::Path,
    ) -> Result<aster_acme_cli_storage::provider::ProviderProfile, IssueError> {
        aster_acme_cli_storage::provider::ProviderProfileStore::new(root.into())
            .get(self.provider_instance_id.to_string())
            .await
            .map_err(|error| {
                IssueError::from(PublicationError::Provider {
                    profile: self.provider_instance_id.to_string(),
                    detail: error.to_string(),
                })
            })
    }

    fn binding(&self) -> aster_acme_dns::backend::Binding {
        aster_acme_dns::backend::Binding {
            backend_id: self.backend_id.clone(),
            config_version: self.backend_config_version,
            binding: self.backend_binding.clone(),
        }
    }
}

pub(in crate::commands::cert) fn parse_dns_targets(
    values: &[String],
) -> crate::common::error::CliResult<std::collections::BTreeMap<String, String>> {
    let mut result = std::collections::BTreeMap::new();
    let mut owner_targets = std::collections::BTreeMap::new();
    for value in values {
        let (domain, target) = value
            .split_once('=')
            .ok_or(InputError("DNS target must be DOMAIN=TXT_NAME"))?;
        let identifier = aster_acme::identifier::DnsIdentifier::new(domain)?;
        let target = aster_acme_dns::routing::absolute_name(target)?;
        if owner_targets
            .insert(identifier.name().as_str().to_owned(), target.clone())
            .is_some_and(|previous| previous != target)
        {
            return Err(InputError(
                "domains sharing a DNS challenge name must use the same target",
            )
            .into());
        }
        if result.insert(identifier.value(), target).is_some() {
            return Err(InputError("duplicate DNS target domain").into());
        }
    }
    Ok(result)
}

pub(in crate::commands::cert) fn provider_configuration(
    provider: Option<&str>,
) -> Result<serde_json::Value, InputError> {
    serde_json::to_value(DnsProviderConfig::new(provider)?)
        .map_err(|_| InputError("cannot encode DNS provider configuration"))
}

pub(in crate::commands) async fn bound_provider_configuration(
    provider: Option<&str>,
    root: &std::path::Path,
) -> crate::common::error::CliResult<serde_json::Value> {
    let mut config = DnsProviderConfig::new(provider)?;
    let profile = config.profile(root).await?;
    let binding = crate::commands::provider::runtime::registry()
        .and_then(|registry| registry.bind(&profile.backend_id, &(&profile).into()))
        .map_err(aster_acme_dns::ProviderFailure::from)?;
    config.backend_id = binding.backend_id;
    config.backend_binding = binding.binding;
    config.backend_config_version = binding.config_version;
    Ok(serde_json::to_value(config)
        .map_err(|_| InputError("cannot encode the bound DNS provider reference"))?)
}

pub(in crate::commands::cert) async fn validate_provider_binding(
    saved: &serde_json::Value,
    root: &std::path::Path,
) -> Result<(), IssueError> {
    let config = DnsProviderConfig::decode(saved)?;
    if config.provider_profile_version
        != aster_acme_cli_storage::provider::ProviderProfile::CURRENT_VERSION
    {
        return Err(IssueError::from(PublicationError::Configuration {
            field: "solver_config.provider_profile_version",
            detail: "DNS provider backend or remote scope changed before request creation",
        }));
    }
    let profile = config.profile(root).await?;
    crate::commands::provider::runtime::registry()
        .map_err(aster_acme_dns::ProviderFailure::from)?
        .check(&profile.backend_id, &(&profile).into(), &config.binding())
        .map_err(|error| {
            binding_error(
                error,
                "DNS provider backend or remote scope changed before request creation",
            )
        })
}

/// The saved provider reference of `record`, with its DNS target mapping checked.
fn saved_provider_config(record: &IssueRecord) -> Result<DnsProviderConfig, IssueError> {
    let config = DnsProviderConfig::decode(&record.solver_config)?;
    let saved_mappings = config
        .dns_targets
        .iter()
        .map(|(domain, target)| format!("{domain}={target}"))
        .collect::<Vec<_>>();
    if parse_dns_targets(&saved_mappings).ok().as_ref() != Some(&config.dns_targets)
        || config.dns_targets.keys().any(|domain| {
            !record
                .identifiers
                .iter()
                .any(|identifier| identifier.value() == *domain)
        })
    {
        return Err(IssueError::from(PublicationError::Configuration {
            field: "solver_config.dns_targets",
            detail: "invalid saved DNS target mapping",
        }));
    }
    Ok(config)
}

pub(in crate::commands::cert) async fn provider_adapter(
    record: &IssueRecord,
    root: &std::path::Path,
    progress: Arc<Progress>,
    http: aster_acme_dns_http::ForgeDnsHttp,
) -> Result<Box<dyn ChallengeSolver>, IssueError> {
    let config = saved_provider_config(record)?;
    let profile = config.profile(root).await?;
    profile.validate().map_err(|_| {
        IssueError::from(PublicationError::Provider {
            profile: config.provider_instance_id.to_string(),
            detail: "the saved profile is invalid".into(),
        })
    })?;
    if profile.provider_profile_version != config.provider_profile_version {
        return Err(IssueError::from(PublicationError::Configuration {
            field: "solver_config.provider_profile_version",
            detail: "provider profile version differs from saved certificate definition",
        }));
    }
    let lookup = aster_acme_dns_resolver::SystemDns::new();
    let binding = config.binding();
    Ok(Box::new(dns_provider::ProviderDns {
        ttl_seconds: profile.ttl_seconds,
        context: aster_acme_dns::ProviderContext {
            provider_instance_id: config.provider_instance_id.into(),
            provider_profile_version: profile.provider_profile_version,
            provider_custom: profile.provider_custom.clone().into_iter().collect(),
        },
        provider: crate::commands::provider::runtime::registry()
            .map_err(aster_acme_dns::ProviderFailure::from)?
            .provider(
                &profile.backend_id,
                &(&profile).into(),
                &binding,
                aster_acme_dns::operation::ProviderHost {
                    timeout: std::time::Duration::from_secs(profile.timeout_seconds),
                    http: Arc::new(http),
                    credentials: Some(Arc::new(
                        crate::commands::provider::runtime::PrivateCredentials,
                    )),
                    publications: Arc::new(
                        aster_acme_cli_storage::provider_publication::ProviderPublicationStore::new(
                            root.to_path_buf(),
                        ),
                    ),
                },
            )
            .map_err(|error| {
                binding_error(
                    error,
                    "DNS provider backend or remote scope differs from saved certificate definition",
                )
            })?,
        lookup: Arc::new(lookup),
        allowed_zones: profile.allowed_zones,
        dns_targets: config.dns_targets,
        propagation: aster_acme_dns::propagation::PropagationPolicy {
            initial_delay: std::time::Duration::from_secs(profile.propagation_interval),
            timeout: std::time::Duration::from_secs(profile.propagation_timeout),
            ..aster_acme_dns::propagation::PropagationPolicy::default()
        },
        progress,
    }))
}

/// Retry a saved provider's terminal publication cleanup without any CA/account key.
pub(crate) async fn cleanup_provider(
    root: &std::path::Path,
    session: &dyn aster_acme::storage::issuance::ObservationSession,
    output: crate::common::session::OutputSession,
    execution: &aster_acme::solver::ExecutionContext,
    http: aster_acme_dns_http::ForgeDnsHttp,
) -> Result<IssueRecord, IssueError> {
    let saved = session.generation().await?.record;
    if crate::commands::cert::validation::record_method(&saved)? != ValidationMethod::DnsProvider {
        return Err(IssueError::from(PublicationError::Configuration {
            field: "solver_id",
            detail: "provider cleanup requires DNS provider validation",
        }));
    }
    let solver = provider_adapter(&saved, root, Arc::new(Progress::new(output)), http).await?;
    let result =
        aster_acme::issuance::publication::cleanup(session, solver.as_ref(), execution).await;
    solver.shutdown().await;
    result
}

#[cfg(test)]
mod tests;

/// A changed binding names the saved field and the step that found it; an unusable
/// configuration is a provider failure.
fn binding_error(
    error: aster_acme_dns::backend::BindingError,
    changed: &'static str,
) -> IssueError {
    match error {
        aster_acme_dns::backend::BindingError::Changed => PublicationError::Configuration {
            field: "solver_config.backend_binding",
            detail: changed,
        }
        .into(),
        aster_acme_dns::backend::BindingError::Configuration(error) => {
            aster_acme_dns::ProviderFailure::from(error).into()
        }
    }
}
