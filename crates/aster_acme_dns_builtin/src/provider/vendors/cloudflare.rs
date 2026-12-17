//! Cloudflare API v4 DNS records through the shared individual-record lifecycle.
//!
//! API reference: <https://developers.cloudflare.com/api/resources/dns/subresources/records/>
//! and <https://developers.cloudflare.com/api/resources/zones/>.
use crate::provider::{
    common::{
        individual::{
            decision::Phase,
            lifecycle::{
                IndividualFactory,
                factory::{LegacyResume, Resume},
            },
        },
        native::settings,
    },
    vendors::cloudflare::api::{Cloudflare, valid_hex_id},
};
use aster_acme_dns::{
    ProviderError, ProviderErrorCode, RecordOwnership, SideEffect,
    backend::{
        BackendDescriptor, BackendImplementation, BackendRegistration, BackendSettings,
        ConfigField, ConfigFieldKind, Configured, DnsBackend, MutationModel, configuration_error,
    },
    operation::{
        OperationError, OperationFactory, ProviderAction, ProviderEffect, ProviderEvent,
        ProviderOperation, RecoveryState,
    },
};
use serde::Deserialize;
use std::{path::PathBuf, sync::Arc};
use zeroize::Zeroizing;
mod api;

/// Backend identifier under which the Cloudflare provider registers.
pub const BACKEND_ID: &str = "com.astercosm.acme.dns.cloudflare";
const FIELDS: &[ConfigField] = &[
    ConfigField {
        name: "api_token",
        label: "Cloudflare API token (or use token_file)",
        required: false,
        kind: ConfigFieldKind::Text,
        sensitive: true,
    },
    ConfigField {
        name: "token_file",
        label: "Absolute private token file (or use api_token)",
        required: false,
        kind: ConfigFieldKind::Text,
        sensitive: false,
    },
    ConfigField {
        name: "zone_id",
        label: "Cloudflare zone ID (optional)",
        required: false,
        kind: ConfigFieldKind::Text,
        sensitive: false,
    },
];

#[linkme::distributed_slice(aster_acme_dns::backend::BACKENDS)]
static REGISTRATION: BackendRegistration = BackendRegistration {
    create: || Arc::new(CloudflareBackend),
};

/// Cloudflare DNS backend built from the Cloudflare API v4 record endpoints.
pub struct CloudflareBackend;

/// Cloudflare settings. An explicit zone identity survives token rotation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default)]
    zone_id: String,
    api_token: Option<String>,
    token_file: Option<PathBuf>,
}

impl DnsBackend for CloudflareBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: BACKEND_ID,
            label: "Cloudflare",
            config_version: 1,
            mutation_model: MutationModel::IndividualRecords,
            fields: FIELDS,
        }
    }

    fn configure(&self, config: &BackendSettings) -> Result<Configured, ProviderError> {
        let settings: Settings = settings(config)?;
        let zone = match settings.zone_id.as_str() {
            "" => None,
            id if valid_hex_id(id) => Some(id.to_ascii_lowercase()),
            _ => {
                return Err(configuration_error(
                    "Cloudflare zone_id must be 32 hexadecimal characters",
                ));
            }
        };
        let token = match (settings.api_token, settings.token_file) {
            (None, None) => {
                return Err(configuration_error(
                    "Cloudflare requires api_token or token_file",
                ));
            }
            (Some(_), Some(_)) => {
                return Err(configuration_error(
                    "Cloudflare accepts only one of api_token and token_file",
                ));
            }
            (Some(token), None) if !valid_token(&token) => {
                return Err(configuration_error(
                    "Cloudflare api_token must be 1–4096 printable ASCII characters without spaces",
                ));
            }
            (Some(token), None) => Token::Inline(Zeroizing::new(token)),
            (None, Some(path)) if !path.is_absolute() => {
                return Err(configuration_error(
                    "Cloudflare token_file must be an absolute path",
                ));
            }
            (None, Some(path)) => Token::File(path),
        };
        Ok(Configured {
            binding: zone.clone().unwrap_or_else(|| "auto".into()),
            implementation: BackendImplementation::Native(Arc::new(Factory { zone, token })),
        })
    }
}

enum Token {
    Inline(Zeroizing<String>),
    File(PathBuf),
}

struct Factory {
    zone: Option<String>,
    token: Token,
}

impl Factory {
    fn open(
        zone: Option<String>,
        token: Zeroizing<String>,
        action: ProviderAction,
        resume: Resume,
    ) -> Result<Box<dyn ProviderOperation>, OperationError> {
        IndividualFactory(Arc::new(Cloudflare { token, zone })).open(action, resume)
    }
}

impl OperationFactory for Factory {
    fn start(
        &self,
        action: ProviderAction,
        saved: Option<RecoveryState>,
    ) -> Result<Box<dyn ProviderOperation>, OperationError> {
        let resume = match saved {
            None => Resume::Fresh,
            // TODO(v0.1.0-beta.1): drop with the alpha.4 checkpoint shape.
            Some(state) if state.data.get("phase").is_none() => {
                Resume::Legacy(legacy_checkpoint(&state, &action)?)
            }
            Some(state) => Resume::Saved(state),
        };
        match &self.token {
            Token::Inline(token) => Self::open(self.zone.clone(), token.clone(), action, resume),
            Token::File(path) => Ok(Box::new(TokenFile {
                path: path.clone(),
                zone: self.zone.clone(),
                pending: Some((action, resume)),
                inner: None,
            })),
        }
    }
}

/// Reads the private token file through the host before the record lifecycle starts.
struct TokenFile {
    path: PathBuf,
    zone: Option<String>,
    pending: Option<(ProviderAction, Resume)>,
    inner: Option<Box<dyn ProviderOperation>>,
}

impl ProviderOperation for TokenFile {
    fn advance(&mut self, event: ProviderEvent) -> Result<ProviderEffect, OperationError> {
        if let Some(inner) = &mut self.inner {
            return inner.advance(event);
        }
        match event {
            ProviderEvent::Start => Ok(ProviderEffect::ReadSecret(self.path.clone())),
            ProviderEvent::Secret(token) => {
                let token = Zeroizing::new(token);
                if !valid_token(&token) {
                    return Err(ProviderError::new(
                        ProviderErrorCode::CredentialsUnavailable,
                        "invalid Cloudflare token file",
                        SideEffect::None,
                    )
                    .into());
                }
                let (action, resume) = self
                    .pending
                    .take()
                    .ok_or(OperationError::Invariant("Cloudflare token read twice"))?;
                let inner =
                    self.inner
                        .insert(Factory::open(self.zone.clone(), token, action, resume)?);
                inner.advance(ProviderEvent::Start)
            }
            _ => Err(OperationError::Invariant(
                "Cloudflare operation started before its token was read",
            )),
        }
    }
}

/// Convert a checkpoint written by v0.1.0-alpha.4 (`{"<phase>": true, "zone_id"?: "…"}`,
/// with `zone_id` present only for discovered zones) into the individual lifecycle phase.
/// The old shape has no zone name, so the zone is resolved again and must keep this ID.
// TODO(v0.1.0-beta.1): remove together with alpha.4 checkpoint support.
fn legacy_checkpoint(
    state: &RecoveryState,
    action: &ProviderAction,
) -> Result<LegacyResume, OperationError> {
    const INVALID: OperationError = OperationError::Invariant("invalid Cloudflare checkpoint");
    let object = state.data.as_object().ok_or(INVALID)?;
    if state.version != 1 {
        return Err(INVALID);
    }
    let zone_id = match object.get("zone_id") {
        None => None,
        Some(zone) => Some(
            zone.as_str()
                .filter(|zone| valid_hex_id(zone))
                .ok_or(INVALID)?
                .to_ascii_lowercase(),
        ),
    };
    let mut flags = object
        .iter()
        .filter(|(key, _)| key.as_str() != "zone_id")
        .map(|(key, value)| (value == &serde_json::Value::Bool(true)).then_some(key.as_str()));
    let (Some(Some(flag)), None) = (flags.next(), flags.next()) else {
        return Err(INVALID);
    };
    let receipt = match action {
        ProviderAction::Cleanup(request) => Some(&request.receipt),
        ProviderAction::Present(_) => None,
    };
    let phase = match (flag, receipt) {
        ("zone_resolved", _) => Phase::Resolved,
        ("create_rejected", _) => Phase::Rejected,
        // alpha.4 returned the receipt straight from the create response, so a created
        // receipt under `create_intent` names the record this publication made.
        ("create_intent", Some(receipt)) if receipt.ownership == RecordOwnership::Created => {
            Phase::Created {
                id: receipt.record_id.clone(),
            }
        }
        ("create_intent", _) => Phase::CreateIntent,
        ("delete_intent", Some(receipt)) => Phase::DeleteIntent {
            id: receipt.record_id.clone(),
        },
        _ => return Err(INVALID),
    };
    Ok(LegacyResume { zone_id, phase })
}

fn valid_token(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && value.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests;
