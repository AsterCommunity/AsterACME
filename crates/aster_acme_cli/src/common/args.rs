//! Shared storage/output and HTTP flags. Command owners compose only applicable groups.

use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use std::path::PathBuf;

#[derive(clap::Args, Default, Clone)]
pub(crate) struct LocalArgs {
    /// Unified state root (env: `ASTER_ACME_DATA_DIR`; default: platform directory).
    #[arg(
        long,
        env = "ASTER_ACME_DATA_DIR",
        value_name = "PATH",
        help_heading = "Storage and output"
    )]
    pub(crate) data_dir: Option<PathBuf>,
    /// Structured JSON; disables interactive prompts and terminal styling.
    #[arg(long, help_heading = "Storage and output")]
    pub(crate) json: bool,
}

#[derive(clap::Args, Default, Clone)]
pub(crate) struct HttpArgs {
    /// HTTP User-Agent override for this invocation; registration may save an explicit value.
    #[arg(long)]
    pub(crate) user_agent: Option<String>,
    /// Single HTTP request timeout in seconds (1–300); config `request_timeout`, default 30.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=300))]
    pub(crate) request_timeout: Option<u64>,
}

/// Account names are local storage identifiers, shared by account targets and cert -a.
pub(crate) fn parse_account_name(value: &str) -> Result<String, String> {
    value
        .parse::<aster_acme_core::local_name::AccountName>()
        .map(String::from)
        .map_err(|_| {
            "Use 1–64 ASCII letters, digits, hyphens or underscores for the account name.".into()
        })
}

pub(crate) fn key_algorithm_parser() -> impl clap::builder::TypedValueParser<Value = KeyAlgorithm> {
    clap::builder::TypedValueParser::try_map(
        clap::builder::PossibleValuesParser::new(KeyAlgorithm::ALL.map(KeyAlgorithm::name)),
        |value: String| {
            KeyAlgorithm::from_name(&value).ok_or_else(|| "unknown key algorithm".to_owned())
        },
    )
}

#[cfg(test)]
mod tests;
