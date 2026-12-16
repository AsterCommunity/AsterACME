//! Recovery hints for validation publication and operator prompt failures,
//! chosen by the error's type and filled with the values it carries.
use aster_acme::issuance::{InteractionPurpose, ListenerFailure, ListenerKind, PublicationError};

pub(super) fn publication_hint(error: &PublicationError) -> String {
    match error {
        PublicationError::Listener {
            failure: ListenerFailure::ChallengeTable,
            ..
        } => "The TLS-ALPN-01 challenge state in this process was corrupted by an internal failure; the listen address needs no change. Run cert issue --resume <CERTIFICATE> again.".into(),
        PublicationError::Listener {
            kind,
            address,
            failure:
                ListenerFailure::Bind { .. } | ListenerFailure::Address { .. } | ListenerFailure::Stopped,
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
        PublicationError::Webroot { .. } => "Inspect the webroot file state and the exact path reported in the error. Retain any isolated cleanup entry until ownership can be verified, then correct the webroot state and retry/resume.".into(),
        PublicationError::Provider { profile, .. } => format!(
            "Inspect provider show '{profile}' and the permissions of its private TOML file, then resume the saved request with cert issue --resume <CERTIFICATE>. Publication receipts are retained."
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
