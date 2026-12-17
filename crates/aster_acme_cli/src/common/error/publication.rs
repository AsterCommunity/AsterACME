//! Recovery hints for validation publication and operator prompt failures,
//! chosen by the error's type and filled with the values it carries.
use aster_acme::issuance::{InteractionPurpose, ListenerKind, PublicationError};

pub(super) fn publication_hint(error: &PublicationError) -> String {
    match error {
        PublicationError::Listener {
            kind,
            address,
            ..
        } => {
            // The CA always connects to the standard port of the method.
            let public_port = match kind {
                ListenerKind::Standalone => 80,
                ListenerKind::TlsAlpn => 443,
            };
            format!(
                "Check that {address} is the intended {kind} listen address, that no other process uses port {}, that this process may bind it, and that public port {public_port} reaches it. Saved challenge material is retained; resume with cert issue --resume <CERTIFICATE>.",
                address.port()
            )
        }
        PublicationError::Configuration { field, .. } => format!("The saved validation setting {field} of this certificate cannot be used. Inspect cert show <CERTIFICATE> and its -c method and options; start a new request with corrected options if needed."),
        PublicationError::Runtime { .. } => "A local failure stopped validation publication; the saved request is retained. Retry later or resume with cert issue --resume <CERTIFICATE>.".into(),
        PublicationError::Material { target, .. } => format!("The selected validation method cannot publish the challenge material for {target}. Choose another -c method for these identifiers and start a new request."),
        PublicationError::Webroot { path, .. } => format!("Inspect {} and the webroot file state. Retain any isolated cleanup entry until ownership can be verified, then correct the webroot state and retry/resume.", path.display()),
        PublicationError::Provider { profile, .. } => format!(
            "Inspect provider show '{profile}' and the permissions of its private TOML file, or create the profile with provider add '{profile}'. Then run the command again; a request that was already saved continues with cert issue --resume <CERTIFICATE>."
        ),
    }
}

pub(super) const fn interaction_hint(purpose: InteractionPurpose) -> &'static str {
    match purpose {
        InteractionPurpose::ValidationConfirmation => {
            "The saved request is unchanged. Inspect its validation requirements with cert show <CERTIFICATE>, publish them, then run cert issue --resume <CERTIFICATE> --yes, or resume in an interactive terminal."
        }
        InteractionPurpose::ChainSelection => {
            "The certificate is issued and awaiting publication. Resume with cert issue --resume <CERTIFICATE> --chain <CHAIN> or --default-chain to choose without a prompt."
        }
    }
}

#[cfg(test)]
mod tests;
