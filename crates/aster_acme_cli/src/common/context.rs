//! Resolve configuration and local storage once; HTTP is initialized only by remote commands.
use aster_acme_protocol::url::AcmeUrl;

use crate::common::args::HttpArgs;
use crate::{
    common::error::CliResult,
    config::{self, Config, DEFAULT_CA_DIRECTORY, LimitOverrides},
};
use aster_acme::transport::TransportOptions;
use aster_acme_cli_storage::account::CliAccountStore;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// Command lifetime dependencies: one output session and one reusable HTTP pool.
#[derive(Clone)]
pub(crate) struct CommandContext {
    pub(crate) output: crate::common::session::OutputSession,
    pub(crate) http: aster_acme::transport::HttpPool,
    pub(crate) dns_http: aster_acme_dns_http::ForgeDnsHttp,
}
impl CommandContext {
    pub(crate) fn new(json: bool) -> Self {
        Self {
            output: crate::common::session::OutputSession::new(json),
            http: aster_acme::transport::HttpPool::default(),
            dns_http: aster_acme_dns_http::ForgeDnsHttp::default(),
        }
    }
}

pub(crate) struct CliContext {
    pub(crate) account_user_agent: Option<String>,
    pub(crate) config: Config,
    pub(crate) config_path: PathBuf,
    pub(crate) name: String,
    pub(crate) directory: AcmeUrl,
    pub(crate) store: Arc<CliAccountStore>,
}

/// Which local account a command uses; the CA directory is checked against the
/// account's saved binding.
#[derive(Clone, Default)]
pub(crate) struct AccountSelection {
    /// Explicit account name; otherwise the configured default, then `default`.
    pub(crate) name: Option<String>,
    /// Explicit ACME directory URL.
    pub(crate) ca_directory: Option<String>,
}

#[derive(Clone)]
pub(crate) struct CliSettings {
    pub(crate) config: Config,
    pub(crate) config_path: PathBuf,
    pub(crate) data_dir: PathBuf,
}

impl CliSettings {
    pub(crate) async fn load(data_dir: Option<&Path>) -> CliResult<Self> {
        let data_dir = match data_dir {
            Some(root) => root.to_path_buf(),
            None => config::default_data_dir()?,
        };
        let config_path = data_dir.join("config.toml");
        let config = config::load(&data_dir).await?;
        Ok(Self {
            config,
            config_path,
            data_dir,
        })
    }

    pub(crate) async fn account(self, selection: &AccountSelection) -> CliResult<CliContext> {
        let Self {
            config,
            config_path,
            data_dir,
        } = self;
        let name = selection
            .name
            .clone()
            .or_else(|| config.default_account.clone())
            .unwrap_or_else(|| "default".into());
        let store = Arc::new(CliAccountStore::open(
            data_dir,
            &name,
            Duration::from_secs(5),
        )?);
        let saved = store.metadata().await?;
        let account_user_agent = saved.as_ref().and_then(|record| record.user_agent.clone());
        let bound = saved.map(|record| record.directory_url);
        let directory = match (selection.ca_directory.as_deref(), bound) {
            (Some(explicit), Some(bound)) if explicit != bound.as_str() => {
                return Err("Account name is bound to another CA; choose another --name.".into());
            }
            (Some(explicit), _) => AcmeUrl::new(explicit)?,
            (None, Some(bound)) => bound,
            (None, None) => AcmeUrl::new(
                crate::ca::resolve(config.ca, config.ca_directory.as_deref())?
                    .unwrap_or(DEFAULT_CA_DIRECTORY),
            )?,
        };
        Ok(CliContext {
            account_user_agent,
            config,
            config_path,
            name,
            directory,
            store,
        })
    }
}

impl CliContext {
    /// Check local existence before prompts, signer initialization or CA discovery.
    /// Registration is the only operation that may create a missing account identity.
    pub(crate) async fn require_account(&self) -> CliResult<aster_acme::account::AccountRecord> {
        self.store.metadata().await?.ok_or_else(|| {
            Box::new(crate::common::error::MissingLocalAccount {
                name: self.name.clone(),
            }) as Box<dyn std::error::Error>
        })
    }

    /// Network-only settings are validated only when a command actually requests HTTP.
    pub(crate) fn transport_options(&self, http: &HttpArgs) -> CliResult<TransportOptions> {
        http_options(&self.config, http, self.account_user_agent.as_deref())
    }
}

/// Resolve shared HTTP policy without requiring an account context.
pub(crate) fn http_options(
    config: &Config,
    http: &HttpArgs,
    account_user_agent: Option<&str>,
) -> CliResult<TransportOptions> {
    let limits = config.limits(&LimitOverrides {
        request_timeout: http.request_timeout,
        ..LimitOverrides::default()
    });
    let transport = TransportOptions {
        request_timeout: limits.request_timeout,
        user_agent: http
            .user_agent
            .clone()
            .or_else(|| account_user_agent.map(str::to_owned)),
        ..TransportOptions::default()
    };
    transport.validate()?;
    Ok(transport)
}

#[cfg(test)]
mod tests;
