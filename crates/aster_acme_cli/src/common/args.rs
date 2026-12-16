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

/// The one parser for a closed `str_enum!` value: clap lists the values and
/// the type's own `FromStr` builds it, so there is no second spelling table.
pub(crate) fn closed_value_parser<T>(
    values: &'static [T],
    name: fn(T) -> &'static str,
) -> impl clap::builder::TypedValueParser<Value = T>
where
    T: std::str::FromStr + Copy + Clone + Send + Sync + 'static,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    clap::builder::TypedValueParser::try_map(
        clap::builder::PossibleValuesParser::new(values.iter().map(|value| name(*value))),
        |value: String| value.parse::<T>(),
    )
}

pub(crate) fn key_algorithm_parser() -> impl clap::builder::TypedValueParser<Value = KeyAlgorithm> {
    closed_value_parser(KeyAlgorithm::ALL, KeyAlgorithm::as_str)
}

#[cfg(test)]
mod tests;
