//! Materials report presentation; no side effects.

use crate::common::output;
use aster_acme::challenge::ChallengeMaterial;

/// Shared method-specific material presentation for prompts and final outcomes.
/// All strings are escaped before reaching the terminal.
pub(in crate::commands::cert) fn requirement_lines(
    requirements: &[ChallengeMaterial],
) -> Vec<String> {
    let mut lines = Vec::new();
    for requirement in requirements {
        match requirement {
            ChallengeMaterial::DnsPersist01(record) => lines.push(format!(
                "{}  TXT  {}  (persistent; retain for renewal)",
                output::safe(record.name.as_str()),
                output::safe(&record.presentation_value())
            )),
            ChallengeMaterial::Dns01(record) => lines.push(format!(
                "{}  TXT  {}",
                output::safe(record.record_name.as_str()),
                output::safe(&record.txt_value)
            )),
            ChallengeMaterial::Http01(response) => {
                lines.push(format!("URL: {}", output::safe(&response.url())));
                lines.push(format!(
                    "File: {}",
                    output::safe(response.path().trim_start_matches('/'))
                ));
                lines.push(format!(
                    "Content (exact, no newline required): {}",
                    output::safe(response.key_authorization.as_str())
                ));
            }
            ChallengeMaterial::TlsAlpn01(response) => {
                lines.push(format!(
                    "TLS-ALPN: {}",
                    output::safe(&response.identifier.value())
                ));
            }
        }
    }
    lines
}
