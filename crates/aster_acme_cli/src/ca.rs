//! CLI parsing adapters for protocol-owned public CA providers.

use aster_acme_protocol::directory::Provider;

pub(crate) fn provider_parser() -> impl clap::builder::TypedValueParser<Value = Provider> {
    crate::common::args::closed_value_parser(Provider::ALL, Provider::as_str)
}

/// Shared preset/custom URL parsing for interactive input.
pub(crate) fn input(value: &str) -> Result<String, String> {
    match value.parse::<Provider>() {
        Ok(ca) => Ok(ca.directory().to_owned()),
        Err(_) => aster_acme_protocol::url::AcmeUrl::new(value)
            .map(|url| url.as_str().to_owned())
            .map_err(|error| error.to_string()),
    }
}

/// Explicit provider and explicit directory are alternatives, never ambiguous precedence.
pub(crate) fn resolve(
    ca: Option<Provider>,
    directory: Option<&str>,
) -> Result<Option<&str>, &'static str> {
    match (ca, directory) {
        (Some(_), Some(_)) => Err("Choose ca or ca_directory, not both."),
        (Some(ca), None) => Ok(Some(ca.directory())),
        (None, directory) => Ok(directory),
    }
}

#[cfg(test)]
mod tests {
    use crate::ca::*;

    #[test]
    fn provider_registry_uses_public_directories_and_has_no_test_presets() {
        for provider in Provider::ALL.iter().copied() {
            let name = provider.as_str();
            let expected = provider.directory();
            let ca = name.parse::<Provider>().unwrap();
            assert_eq!(ca.directory(), expected);
            assert_eq!(input(name).unwrap(), expected);
            assert_eq!(resolve(Some(ca), None).unwrap(), Some(expected));
            assert!(resolve(Some(ca), Some("https://custom.example/directory")).is_err());
        }
        assert_eq!(Provider::ALL.len(), 3);
        assert!(input("unknown").is_err());
        assert_eq!(
            input("https://custom.example/directory").unwrap(),
            "https://custom.example/directory"
        );
        assert_eq!(resolve(None, None).unwrap(), None);
    }
}
