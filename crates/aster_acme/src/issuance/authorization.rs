//! Pure authorization selection and material preparation; no transport or publication.
use crate::issuance::ViolationKind;
use crate::{
    challenge::{
        ChallengeKind, ChallengeMaterial, ChallengeToken, dns_persist::DnsPersistRecord,
        dns01::Dns01Record, http01::Http01Response, tls_alpn01::TlsAlpn01Response,
    },
    identifier::authorization_identifier,
    issuance::{IssueError, IssueRecord},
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
) -> Result<Vec<ChallengeMaterial>, IssueError> {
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
                // No acknowledgement for a method that cannot validate this identifier.
                record
                    .challenge
                    .check_identifiers(std::slice::from_ref(&identifier))?;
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
                let status = challenge.status.clone();
                let problem = challenge.error.clone();
                auth.challenge_url = Some(challenge.url.clone());
                auth.validation_requirement = Some(requirement.clone());
                auth.apply(aster_acme_core::publication::PublicationEvent::Prepared {
                    id: publication_id(&record.operation_id, &auth.url)?,
                    lifetime: requirement.kind().publication_lifetime(),
                })?;
                match &status {
                    ChallengeStatus::Pending => {
                        if matches!(auth.acknowledgement, SubmissionState::NotSubmitted) {
                            outstanding.push(requirement);
                        }
                    }
                    ChallengeStatus::Processing | ChallengeStatus::Valid => {}
                    ChallengeStatus::Invalid => {
                        return Err(IssueError::AuthorizationFailed {
                            status: auth.resource.status.clone(),
                            problem: problem.map(Box::new),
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
    retained: &'a [ChallengeMaterial],
}

impl AuthorizationMaterials<'_> {
    fn derive(
        &self,
        identifier: &crate::identifier::Identifier,
        challenge: &ChallengeObject,
        saved: Option<&ChallengeMaterial>,
    ) -> Result<ChallengeMaterial, IssueError> {
        let dns = || match identifier {
            crate::identifier::Identifier::Dns(dns) => Ok(dns),
            crate::identifier::Identifier::Ip(_) => Err(IssueError::IdentifierKindMismatch {
                method: self.method,
            }),
        };
        Ok(match self.method {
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
                            ChallengeMaterial::DnsPersist01(record) => Some(record.clone()),
                            ChallengeMaterial::Dns01(_)
                            | ChallengeMaterial::Http01(_)
                            | ChallengeMaterial::TlsAlpn01(_) => None,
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
        })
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
