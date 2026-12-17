//! Pure authorization selection and material preparation; no transport or publication.
use crate::issuance::ViolationKind;
use crate::{
    challenge::{
        ChallengeKind, ChallengeMaterial, ChallengeToken, PublicationLifetime,
        dns_persist::DnsPersistRecord, dns01::Dns01Record, http01::Http01Response,
        tls_alpn01::TlsAlpn01Response,
    },
    identifier::authorization_identifier,
    issuance::{IssueError, IssueRecord, ValidationRequirement},
};
use aster_acme_core::{
    machine::{AuthorizationAction, authorization_action},
    protocol::ChallengeStatus,
    workflow::SubmissionState,
};
use aster_acme_protocol::{directory::DirectoryMeta, order::ChallengeObject, url::AcmeUrl};

pub(super) fn prepare(
    record: &mut IssueRecord,
    meta: &DirectoryMeta,
    now: time::OffsetDateTime,
) -> Result<Vec<ValidationRequirement>, IssueError> {
    let materials = AuthorizationMaterials {
        method: record.challenge,
        directory: meta,
        account_url: &record.account_url,
        account_thumbprint: &record.account_thumbprint,
        retained: record
            .renewal_of
            .as_ref()
            .map_or(&[][..], |previous| previous.retained_validation.as_slice()),
    };
    let mut outstanding = Vec::new();
    for auth in &mut record.authorizations {
        if auth.resource.expires.is_some_and(|expires| expires <= now) {
            return Err(IssueError::Expired);
        }
        match authorization_action(&auth.resource.status)? {
            AuthorizationAction::AlreadyValid => {}
            AuthorizationAction::ResolveChallenge => {
                let challenge = match &auth.challenge_url {
                    Some(url) => auth
                        .resource
                        .challenges
                        .iter()
                        .find(|challenge| challenge.url == *url),
                    None => auth.resource.challenges.iter().find(|challenge| {
                        crate::challenge::known_method(&challenge.kind) == Some(record.challenge)
                    }),
                }
                .ok_or(IssueError::ProtocolViolation(
                    ViolationKind::Authorization,
                    "CA did not offer the selected challenge method",
                ))?;
                if crate::challenge::known_method(&challenge.kind) != Some(record.challenge) {
                    return Err(IssueError::InvalidInput("saved challenge method changed"));
                }
                let identifier = authorization_identifier(
                    auth.resource.identifier.clone(),
                    auth.resource.wildcard,
                )?;
                if !record.challenge.validates_identifier(&identifier) {
                    // No acknowledgement for a method that cannot validate this
                    // identifier kind (RFC 8738 section 7).
                    return Err(IssueError::IdentifierKindMismatch {
                        method: record.challenge,
                    });
                }
                let requirement = materials.derive(
                    &identifier,
                    challenge,
                    auth.validation_requirement.as_ref(),
                )?;
                if auth
                    .validation_requirement
                    .as_ref()
                    .is_some_and(|previous| previous != &requirement)
                {
                    return Err(IssueError::InvalidInput("saved challenge material changed"));
                }
                auth.challenge_url = Some(challenge.url.clone());
                auth.validation_requirement = Some(requirement.clone());
                if auth.publication_id.is_none() {
                    auth.publication_id = Some(publication_id(&record.operation_id, &auth.url)?);
                }
                auth.cleanup_pending =
                    requirement.kind().publication_lifetime() == PublicationLifetime::Temporary;
                match &challenge.status {
                    ChallengeStatus::Pending => {
                        if matches!(auth.acknowledgement, SubmissionState::NotSubmitted) {
                            outstanding.push(requirement);
                        }
                    }
                    ChallengeStatus::Processing | ChallengeStatus::Valid => {}
                    ChallengeStatus::Invalid => {
                        return Err(IssueError::AuthorizationFailed {
                            status: auth.resource.status.clone(),
                            problem: challenge.error.clone().map(Box::new),
                        });
                    }
                    ChallengeStatus::Unknown(_) => {
                        return Err(IssueError::InvalidInput("unsupported challenge state"));
                    }
                }
            }
        }
    }

    Ok(outstanding)
}

// base64url(SHA-256) is always 43 ID characters; the check is the type's own.
fn publication_id(
    operation_id: &str,
    authorization_url: &AcmeUrl,
) -> Result<aster_acme_dns::PublicationId, IssueError> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest as _, Sha256};
    let input = format!("{operation_id}\0{}", authorization_url.as_str());
    aster_acme_dns::PublicationId::try_from(
        URL_SAFE_NO_PAD.encode(Sha256::digest(input.as_bytes())),
    )
    .map_err(|_| IssueError::InvalidInput("invalid DNS publication identity"))
}

/// Immutable protocol inputs shared by every authorization in this order.
struct AuthorizationMaterials<'a> {
    method: ChallengeKind,
    directory: &'a DirectoryMeta,
    account_url: &'a AcmeUrl,
    account_thumbprint: &'a str,
    retained: &'a [ValidationRequirement],
}

impl AuthorizationMaterials<'_> {
    fn derive(
        &self,
        identifier: &crate::identifier::Identifier,
        challenge: &ChallengeObject,
        saved: Option<&ValidationRequirement>,
    ) -> Result<ValidationRequirement, IssueError> {
        let dns = || match identifier {
            crate::identifier::Identifier::Dns(dns) => Ok(dns),
            crate::identifier::Identifier::Ip(_) => Err(IssueError::IdentifierKindMismatch {
                method: self.method,
            }),
        };
        let material = match self.method {
            ChallengeKind::DnsPersist01 => {
                let parameters = challenge.dns_persist_parameters().map_err(|_| {
                    IssueError::ProtocolViolation(
                        ViolationKind::Challenge,
                        "selected dns-persist-01 omitted draft-02 issuerDomainNames",
                    )
                })?;
                ChallengeMaterial::DnsPersist01(DnsPersistRecord::derive(
                    dns()?,
                    self.account_url,
                    self.account_thumbprint,
                    self.directory,
                    &parameters,
                    &saved
                        .into_iter()
                        .chain(self.retained.iter())
                        .filter_map(|requirement| match requirement {
                            ValidationRequirement::DnsPersist01 { record } => Some(record.clone()),
                            ValidationRequirement::Dns01 { .. }
                            | ValidationRequirement::Http01 { .. }
                            | ValidationRequirement::TlsAlpn01 { .. } => None,
                        })
                        .collect::<Vec<_>>(),
                )?)
            }
            ChallengeKind::Dns01 => ChallengeMaterial::Dns01(Dns01Record::derive(
                dns()?,
                &token(challenge)?,
                self.account_thumbprint,
            )?),
            ChallengeKind::Http01 => ChallengeMaterial::Http01(Http01Response::derive(
                identifier,
                &token(challenge)?,
                self.account_thumbprint,
            )?),
            ChallengeKind::TlsAlpn01 => ChallengeMaterial::TlsAlpn01(TlsAlpn01Response::derive(
                identifier,
                &token(challenge)?,
                self.account_thumbprint,
            )?),
        };
        Ok(ValidationRequirement::from_material(material))
    }
}

fn token(challenge: &ChallengeObject) -> Result<ChallengeToken, IssueError> {
    let value = challenge
        .parameters
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or(IssueError::ProtocolViolation(
            ViolationKind::Challenge,
            "selected challenge omitted its required string token",
        ))?;
    Ok(ChallengeToken::new(value)?)
}

#[cfg(test)]
mod tests;
