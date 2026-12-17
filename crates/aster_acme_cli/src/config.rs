//! Versioned CLI configuration, comment-preserving edits, and first-use defaults.

use crate::common::error::CliResult;
use serde::Deserialize;
use std::{num::NonZeroUsize, path::PathBuf, time::Duration};
use toml_edit::{DocumentMut, Item, Table, value};

/// Build an editable TOML document without persisting secrets or blanket terms consent.
fn template() -> DocumentMut {
    let mut document = DocumentMut::new();
    document["version"] = value(1);
    if let Some(mut key) = document.key_mut("version") {
        key.leaf_decor_mut()
            .set_prefix("# Managed by aster-acme. DO NOT EDIT version.\n");
    }
    let mut table = Table::new();
    table.decor_mut().set_prefix("\n");
    document["config"] = Item::Table(table);
    for (name, item, comment) in [
        (
            "ca",
            value("letsencrypt"),
            "# Public CA preset: letsencrypt, zerossl or google.
# For a custom CA, replace ca with ca_directory = \"https://ca.example/directory\".\n",
        ),
        (
            "default_account",
            value("default"),
            "\n# Default local account; changed by account default.\n",
        ),
        (
            "request_timeout",
            value(30),
            "\n# Single HTTP request timeout in seconds (1-300).\n",
        ),
        (
            "operation_timeout",
            value(600),
            "\n# Total seconds for each certificate issue/resume/renew invocation (1-86400).\n",
        ),
        (
            "poll_interval",
            value(5),
            "\n# Local CA polling interval in seconds (1-300); valid Retry-After takes precedence.\n",
        ),
        (
            "max_polls",
            value(30),
            "\n# Maximum order-poll rounds per certificate invocation (1-1000).\n",
        ),
        (
            "daemon_interval",
            value(60),
            "\n# Delay between resident daemon maintenance cycles in seconds (1-86400).\n",
        ),
        (
            "keep_generations",
            value(5),
            "\n# Issued versions the daemon keeps per certificate, counting the one in use (0-1024); 0 disables cleanup.\n",
        ),
        (
            "contact",
            value(toml_edit::Array::new()),
            "\n# Optional default contacts, e.g. [\"you@example.com\"].\n# Terms acceptance is supplied explicitly with --accept-terms, never stored here.\n",
        ),
    ] {
        document["config"][name] = item;
        if let Some(value) = document["config"][name].as_value_mut() {
            value.decor_mut().set_prefix(" ");
        }
        if let Some(mut key) = document["config"]
            .as_table_mut()
            .and_then(|table| table.key_mut(name))
        {
            key.leaf_decor_mut().set_prefix(comment);
        }
    }
    document
}

/// Create the data directory's configuration atomically and parse its bounded bytes.
pub(crate) async fn load(root: &std::path::Path) -> CliResult<Config> {
    let path = root.join("config.toml");
    let bytes =
        aster_acme_cli_storage::toml_file::load_or_create(path.clone(), template().to_string())
            .await
            .map_err(|error| {
                format!(
                    "Could not load or initialize configuration {}: {error}",
                    path.display()
                )
            })?;
    let text = std::str::from_utf8(&bytes)?;
    // Keep an editable document so parsing and any future targeted edits preserve TOML trivia.
    let document: DocumentMut = text.parse()?;
    parse(&document.to_string())
}

fn parse(text: &str) -> CliResult<Config> {
    let document: ConfigDocument = toml::from_str(text)?;
    if document.version != 1 {
        return Err(format!(
            "Unsupported config version {}; expected 1.",
            document.version
        )
        .into());
    }
    crate::ca::resolve(document.config.ca, document.config.ca_directory.as_deref())?;
    if let Some(name) = &document.config.default_account
        && name
            .parse::<aster_acme_core::local_name::AccountName>()
            .is_err()
    {
        return Err(
            "Invalid config.default_account: use 1–64 letters, digits, hyphens or underscores."
                .into(),
        );
    }
    if let Some(request_timeout) = document.config.request_timeout
        && !(1..=300).contains(&request_timeout)
    {
        return Err("Configuration request_timeout must be between 1 and 300 seconds.".into());
    }
    if document
        .config
        .operation_timeout
        .is_some_and(|value| !(1..=86400).contains(&value))
    {
        return Err("Configuration operation_timeout must be between 1 and 86400 seconds.".into());
    }
    if document
        .config
        .max_polls
        .is_some_and(|value| !(1..=1000).contains(&value))
    {
        return Err("Configuration max_polls must be between 1 and 1000.".into());
    }
    if document
        .config
        .poll_interval
        .is_some_and(|value| !(1..=300).contains(&value))
    {
        return Err("Configuration poll_interval must be between 1 and 300 seconds.".into());
    }
    if document
        .config
        .daemon_interval
        .is_some_and(|value| !(1..=86400).contains(&value))
    {
        return Err("Configuration daemon_interval must be between 1 and 86400 seconds.".into());
    }
    if document
        .config
        .keep_generations
        .is_some_and(|value| value > 1024)
    {
        return Err("Configuration keep_generations must be between 0 and 1024.".into());
    }
    if let Some(directory) = &document.config.ca_directory {
        aster_acme_protocol::url::AcmeUrl::new(directory)?;
    }
    crate::commands::account::contact::normalize(document.config.contact.clone())?;
    Ok(document.config)
}

/// Persist only explicit user intent, editing the latest locked document rather than
/// serializing a stale config snapshot. Registration contact defaults are plain emails.
pub(crate) async fn persist(
    path: PathBuf,
    name: Option<String>,
    contacts: Option<Vec<String>>,
) -> CliResult<()> {
    edit(path, move |_, table| {
        if let Some(name) = name {
            set_value(table, "default_account", value(name));
        }
        if let Some(contacts) = contacts {
            let mut array = toml_edit::Array::new();
            for contact in contacts {
                array.push(contact.strip_prefix("mailto:").unwrap_or(&contact));
            }
            set_value(table, "contact", value(array));
        }
    })
    .await
}

// Parse and validate the latest locked document once for every targeted config edit.
// Optional fields use get/insert; indexing never reads user-controlled missing values.
async fn edit(
    path: PathBuf,
    change: impl FnOnce(&Config, &mut Table) + Send + 'static,
) -> CliResult<()> {
    aster_acme_cli_storage::toml_file::update(path, move |text| {
        let config = parse(text).map_err(|error| std::io::Error::other(error.to_string()))?;
        let mut document: DocumentMut = text.parse().map_err(std::io::Error::other)?;
        let table = document
            .get_mut("config")
            .and_then(Item::as_table_mut)
            .ok_or_else(|| std::io::Error::other("missing config table"))?;
        change(&config, table);
        Ok(document.to_string())
    })
    .await?;
    Ok(())
}

fn set_value(document: &mut Table, key: &str, mut item: Item) {
    if let (Some(old), Some(next)) = (document.get(key).and_then(Item::as_str), item.as_str())
        && old == next
    {
        return;
    }
    if let (Some(previous), Some(next)) = (
        document.get(key).and_then(Item::as_value),
        item.as_value_mut(),
    ) {
        *next.decor_mut() = previous.decor().clone();
    }
    document.insert(key, item);
}

/// Restore a default only after successful registration, without replacing another selection.
pub(crate) async fn default_after_registration(path: PathBuf, name: String) -> CliResult<()> {
    edit(path, move |config, table| {
        if config.default_account.is_none() {
            set_value(table, "default_account", value(name));
        }
    })
    .await
}

/// Clear a removed default only if it still points at that account in the latest file.
pub(crate) async fn clear_removed_default(path: PathBuf, removed: String) -> CliResult<()> {
    edit(path, move |config, table| {
        if config.default_account.as_deref() == Some(removed.as_str()) {
            table.remove("default_account");
        }
    })
    .await
}

pub(crate) const DEFAULT_CA_DIRECTORY: &str =
    aster_acme_protocol::directory::Provider::Letsencrypt.directory();

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigDocument {
    version: u32,
    config: Config,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub(crate) ca_directory: Option<String>,
    pub(crate) ca: Option<aster_acme_protocol::directory::Provider>,
    pub(crate) default_account: Option<String>,
    #[serde(default)]
    pub(crate) contact: Vec<String>,
    pub(crate) request_timeout: Option<u64>,
    pub(crate) operation_timeout: Option<u64>,
    pub(crate) max_polls: Option<u32>,
    pub(crate) poll_interval: Option<u64>,
    pub(crate) daemon_interval: Option<u64>,
    pub(crate) keep_generations: Option<usize>,
}

/// Command-line values that override configuration for one invocation; `None`
/// keeps the configured value or its default.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LimitOverrides {
    pub(crate) request_timeout: Option<u64>,
    pub(crate) operation_timeout: Option<u64>,
    pub(crate) max_polls: Option<u32>,
    pub(crate) poll_interval: Option<u64>,
}

/// Effective request and operation limits. Ranges are checked where values
/// enter: clap for arguments, [`parse`] for the configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    /// One HTTP request.
    pub(crate) request_timeout: Duration,
    /// One certificate issue, resume or renew invocation.
    pub(crate) operation_timeout: Duration,
    /// CA order polls per certificate invocation.
    pub(crate) max_polls: u32,
    /// Local delay between CA polls; a valid Retry-After takes precedence.
    pub(crate) poll_interval: Duration,
}

impl Config {
    /// Issued versions the daemon keeps per certificate, counting the one in
    /// use; `None` disables automatic cleanup.
    pub(crate) fn keep_generations(&self) -> Option<NonZeroUsize> {
        NonZeroUsize::new(self.keep_generations.unwrap_or(5))
    }

    /// The one place where arguments, configuration and defaults combine.
    pub(crate) fn limits(&self, overrides: &LimitOverrides) -> Limits {
        Limits {
            request_timeout: Duration::from_secs(
                overrides
                    .request_timeout
                    .or(self.request_timeout)
                    .unwrap_or(30),
            ),
            operation_timeout: Duration::from_secs(
                overrides
                    .operation_timeout
                    .or(self.operation_timeout)
                    .unwrap_or(600),
            ),
            max_polls: overrides.max_polls.or(self.max_polls).unwrap_or(30),
            poll_interval: Duration::from_secs(
                overrides.poll_interval.or(self.poll_interval).unwrap_or(5),
            ),
        }
    }
}

/// Resolve platform paths like gcop-rs, keeping config and private state under one root.
pub(crate) fn default_data_dir() -> CliResult<PathBuf> {
    // A uniform reverse-DNS project path on every platform: the directories
    // crate derives Linux/XDG paths from the application name alone and would
    // otherwise produce a bare `acme` directory there, diverging from the
    // macOS/Windows identifier `com.astercosm.acme`.
    directories::ProjectDirs::from_path(std::path::PathBuf::from("com.astercosm.acme"))
        .map(|dirs| dirs.config_dir().to_path_buf())
        .ok_or_else(|| {
            "Cannot determine the default state directory; pass --data-dir <PATH>.".into()
        })
}

#[cfg(test)]
mod tests;
