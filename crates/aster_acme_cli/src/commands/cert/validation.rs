//! CLI publication implementation choices, distinct from ACME protocol methods.
//! ACME owns derivation/acknowledgement/state; adapters own filesystem/user actions.
use crate::commands::cert::progress::Progress;
use aster_acme::issuance::PublicationError;
use aster_acme::{
    challenge::ChallengeKind,
    issuance::{IssueError, IssueRecord},
    solver::ChallengeSolver,
};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};

mod dns_provider;
mod listener;
mod manual;
pub(in crate::commands) mod provider;
mod standalone;
mod tls_alpn;
mod webroot;

/// Stable user-facing implementation IDs; protocol method choices remain in ACME.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
pub(crate) enum ValidationMethod {
    /// Publish DNS-01 records through a configured native or external backend profile.
    #[value(name = "dns_provider")]
    #[serde(rename = "dns_provider")]
    DnsProvider,
    /// Publish DNS TXT values yourself.
    #[value(name = "manual_dns")]
    #[serde(rename = "manual_dns")]
    ManualDns,
    /// Provision persistent DNS TXT records once, then reuse them for renewals (draft-02).
    #[value(name = "dns_persist")]
    #[serde(rename = "dns_persist")]
    DnsPersist,
    /// Publish HTTP challenge files yourself using your existing HTTP server.
    #[value(name = "manual_http")]
    #[serde(rename = "manual_http")]
    ManualHttp,
    /// Write HTTP challenge files below the document root of your existing server.
    #[value(name = "webroot")]
    #[serde(rename = "webroot")]
    Webroot,
    /// Temporarily serve HTTP-01 challenges without an existing web server.
    #[value(name = "standalone")]
    #[serde(rename = "standalone")]
    Standalone,
    /// Temporarily serve TLS-ALPN-01 challenge certificates on a TLS listener.
    #[value(name = "tls_alpn")]
    #[serde(rename = "tls_alpn")]
    TlsAlpn,
}
impl ValidationMethod {
    pub(super) const fn automatic(self) -> bool {
        matches!(
            self,
            Self::DnsPersist | Self::DnsProvider | Self::Webroot | Self::Standalone | Self::TlsAlpn
        )
    }

    pub(super) const fn kind(self) -> ChallengeKind {
        match self {
            Self::ManualDns | Self::DnsProvider => ChallengeKind::Dns01,
            Self::DnsPersist => ChallengeKind::DnsPersist01,
            Self::ManualHttp | Self::Webroot | Self::Standalone => ChallengeKind::Http01,
            Self::TlsAlpn => ChallengeKind::TlsAlpn01,
        }
    }
    pub(super) const fn id(self) -> &'static str {
        match self {
            Self::ManualDns => "manual_dns",
            Self::DnsPersist => "dns_persist",
            Self::DnsProvider => "dns_provider",
            Self::ManualHttp => "manual_http",
            Self::Webroot => "webroot",
            Self::Standalone => "standalone",
            Self::TlsAlpn => "tls_alpn",
        }
    }
    pub(crate) fn from_id(id: &str) -> Result<Self, IssueError> {
        serde_json::from_value(serde_json::Value::String(id.to_owned())).map_err(|_| {
            IssueError::from(PublicationError::Configuration {
                detail: "saved validation implementation is not supported",
            })
        })
    }

    pub(super) fn from_record(record: &IssueRecord) -> Result<Self, IssueError> {
        let method = Self::from_id(&record.solver_id)?;
        if method.kind() != record.challenge {
            return Err(IssueError::from(PublicationError::Configuration {
                detail: "saved implementation does not match its ACME method",
            }));
        }
        Ok(method)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WebrootConfig {
    pub(super) root: PathBuf,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManualConfig {}

/// The local endpoint is immutable across resume/renew. Public HTTP-01 still uses
/// port 80; nonstandard local ports require explicit forwarding by the operator.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StandaloneConfig {
    pub(super) listen_address: std::net::SocketAddr,
}

/// Resolve paths once before the request is saved. Resume/renew never re-resolve
/// a different cwd or replace the persisted implementation configuration.
pub(super) fn configuration(
    method: ValidationMethod,
    root: Option<&std::path::Path>,
    listen_address: Option<std::net::SocketAddr>,
) -> Result<serde_json::Value, crate::common::error::InputError> {
    if !matches!(
        method,
        ValidationMethod::Standalone | ValidationMethod::TlsAlpn
    ) && listen_address.is_some()
    {
        return Err(crate::common::error::InputError(
            "--listen-address is only valid with -c standalone or -c tls_alpn",
        ));
    }
    match (method, root) {
        (ValidationMethod::Standalone, None) => {
            let address =
                listen_address.unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 80)));
            if address.port() == 0 {
                return Err(crate::common::error::InputError(
                    "standalone listen port must be nonzero",
                ));
            }
            serde_json::to_value(StandaloneConfig {
                listen_address: address,
            })
            .map_err(|_| crate::common::error::InputError("cannot encode standalone configuration"))
        }
        (ValidationMethod::TlsAlpn, None) => {
            let address =
                listen_address.unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 443)));
            if address.port() == 0 {
                return Err(crate::common::error::InputError(
                    "TLS-ALPN listen port must be nonzero",
                ));
            }
            serde_json::to_value(StandaloneConfig {
                listen_address: address,
            })
            .map_err(|_| crate::common::error::InputError("cannot encode TLS-ALPN configuration"))
        }
        (ValidationMethod::Webroot, Some(path)) => {
            let root = path.canonicalize().map_err(|_| {
                crate::common::error::InputError("webroot must be an existing readable directory")
            })?;
            if !root.is_dir() {
                return Err(crate::common::error::InputError(
                    "webroot must be a directory",
                ));
            }
            serde_json::to_value(WebrootConfig { root }).map_err(|_| {
                crate::common::error::InputError("cannot encode webroot configuration")
            })
        }
        (ValidationMethod::Webroot, None) => Err(crate::common::error::InputError(
            "webroot validation requires --webroot <PATH>",
        )),
        (ValidationMethod::DnsProvider, _) => Err(crate::common::error::InputError(
            "dns_provider requires its provider profile configuration",
        )),
        (
            ValidationMethod::ManualDns
            | ValidationMethod::DnsPersist
            | ValidationMethod::ManualHttp,
            None,
        ) => serde_json::to_value(ManualConfig {}).map_err(|_| {
            crate::common::error::InputError("cannot encode manual validation configuration")
        }),
        (
            ValidationMethod::ManualDns
            | ValidationMethod::DnsPersist
            | ValidationMethod::ManualHttp
            | ValidationMethod::Standalone
            | ValidationMethod::TlsAlpn,
            Some(_),
        ) => Err(crate::common::error::InputError(
            "--webroot is only valid with -c webroot",
        )),
    }
}

pub(super) fn adapter(
    record: &IssueRecord,
    interactive: bool,
    yes: bool,
    progress: Arc<Progress>,
) -> Result<Box<dyn ChallengeSolver>, IssueError> {
    match ValidationMethod::from_record(record)? {
        ValidationMethod::Standalone => {
            let config: StandaloneConfig = serde_json::from_value(record.solver_config.clone())
                .map_err(|_| {
                    IssueError::from(PublicationError::Configuration {
                        detail: "invalid saved standalone configuration",
                    })
                })?;
            if config.listen_address.port() == 0 {
                return Err(IssueError::from(PublicationError::Configuration {
                    detail: "saved standalone listen port must be nonzero",
                }));
            }
            Ok(Box::new(standalone::Standalone::new(
                config.listen_address,
                progress,
            )))
        }
        ValidationMethod::DnsProvider => Err(IssueError::from(PublicationError::Configuration {
            detail: "dns_provider requires its saved provider profile to be loaded by the CLI",
        })),
        ValidationMethod::TlsAlpn => {
            let config: StandaloneConfig = serde_json::from_value(record.solver_config.clone())
                .map_err(|_| {
                    IssueError::from(PublicationError::Configuration {
                        detail: "invalid saved TLS-ALPN configuration",
                    })
                })?;
            if config.listen_address.port() == 0 {
                return Err(IssueError::from(PublicationError::Configuration {
                    detail: "saved TLS-ALPN listen port must be nonzero",
                }));
            }
            Ok(Box::new(tls_alpn::TlsAlpn::new(
                config.listen_address,
                progress,
            )))
        }
        ValidationMethod::ManualDns
        | ValidationMethod::DnsPersist
        | ValidationMethod::ManualHttp => {
            let _: ManualConfig =
                serde_json::from_value(record.solver_config.clone()).map_err(|_| {
                    IssueError::from(PublicationError::Configuration {
                        detail: "invalid saved manual validation configuration",
                    })
                })?;
            Ok(Box::new(manual::Manual {
                reusable: record
                    .renewal_of
                    .as_ref()
                    .map_or_else(Vec::new, |previous| previous.retained_validation.clone()),
                prompt: std::sync::Mutex::new(None),
                method: record.challenge,
                saved: record
                    .authorizations
                    .iter()
                    .any(|auth| auth.validation_requirement.is_some()),
                interactive,
                yes,
                progress,
            }))
        }
        ValidationMethod::Webroot => {
            let config: WebrootConfig = serde_json::from_value(record.solver_config.clone())
                .map_err(|_| {
                    IssueError::from(PublicationError::Configuration {
                        detail: "invalid saved webroot configuration",
                    })
                })?;
            if !config.root.is_absolute() {
                return Err(IssueError::from(PublicationError::Configuration {
                    detail: "saved webroot must be absolute",
                }));
            }
            Ok(Box::new(webroot::Webroot {
                workers: crate::commands::cert::validation::webroot::workers::Workers::default(),
                root: config.root,
                operation: record.operation_id.clone(),
                progress,
            }))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
