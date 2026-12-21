//! Read the v0.1.0-alpha.4 journal without changing the file. All writes use v2.
use crate::issuance::{
    IssueError, IssueLifecycle, IssueRecord, Journal, corrupt, journal_data_dir, shown,
};
use aster_acme::challenge::ChallengeMaterial;
use aster_acme::issuance::{AuthorizationRecord, BlockedReason, RequestFailure};
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use aster_acme_core::publication::{PublicationLifetime, PublicationState};
use aster_acme_core::workflow::SubmissionState;
use aster_acme_dns::{DnsRecord, PublicationId, PublicationReceipt};
use aster_acme_protocol::{order::AuthorizationObject, url::AcmeUrl};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    CreatingOrder,
    Authorizing,
    AwaitingOrderReady,
    Finalizing,
    AwaitingCertificate,
    Downloading,
    Completed,
}

#[derive(Deserialize)]
struct V1Operation {
    phase: Phase,
    new_order_intent_saved: bool,
    creation_failure: Option<RequestFailure>,
    order_url: Option<AcmeUrl>,
    finalize_submitted: SubmissionState,
    finalize_rejection: Option<RequestFailure>,
    #[serde(flatten)]
    rest: toml::Table,
}

impl V1Operation {
    fn lifecycle(self) -> Option<(IssueLifecycle, toml::Table)> {
        use IssueLifecycle as L;
        let Some(order_url) = self.order_url else {
            // A newOrder intent or failure cannot explain a later phase or CSR evidence.
            if !matches!(self.phase, Phase::CreatingOrder)
                || self.finalize_submitted != SubmissionState::NotSubmitted
                || self.finalize_rejection.is_some()
            {
                return None;
            }
            let state = match self.creation_failure {
                Some(failure) => L::CreationFailed { failure },
                None if self.new_order_intent_saved => L::OrderIntentSaved,
                None => L::Planned,
            };
            return Some((state, self.rest));
        };
        let state = if let Some(failure) = self.finalize_rejection {
            L::CsrRejected { order_url, failure }
        } else {
            match self.phase {
                Phase::Completed => L::Completed { order_url },
                Phase::Downloading
                    if self.rest.contains_key("selected_chain")
                        && self.rest.contains_key("renewal") =>
                {
                    L::Promoting { order_url }
                }
                Phase::Downloading => L::Downloading { order_url },
                Phase::AwaitingCertificate => L::AwaitingCertificate { order_url },
                // A phase regression must never authorize a second finalize.
                _ if self.finalize_submitted == SubmissionState::Submitted => {
                    L::FinalizeSubmitted { order_url }
                }
                Phase::AwaitingOrderReady | Phase::Finalizing => {
                    L::AwaitingOrderReady { order_url }
                }
                Phase::CreatingOrder | Phase::Authorizing => L::Authorizing { order_url },
            }
        };
        Some((state, self.rest))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V1Authorization {
    url: AcmeUrl,
    resource: AuthorizationObject,
    challenge_url: Option<AcmeUrl>,
    validation_requirement: Option<ChallengeMaterial>,
    publication_id: Option<PublicationId>,
    publication_plan: Option<DnsRecord>,
    publication_receipt: Option<PublicationReceipt>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    publication_retry_at: Option<time::OffsetDateTime>,
    cleanup_pending: bool,
    acknowledgement: SubmissionState,
}

impl V1Authorization {
    fn convert(self) -> Option<AuthorizationRecord> {
        use PublicationState as P;
        let publication = match (
            self.publication_id,
            self.publication_plan,
            self.publication_receipt,
        ) {
            (None, None, None) => P::NotPrepared,
            (None, ..) | (_, None, Some(_)) => return None,
            (Some(id), ..)
                if self
                    .validation_requirement
                    .as_ref()
                    .is_some_and(|material| {
                        material.kind().publication_lifetime() == PublicationLifetime::Persistent
                    }) =>
            {
                P::Persistent { id }
            }
            (Some(id), _, receipt) if !self.cleanup_pending => P::Cleaned { id, receipt },
            (Some(id), Some(plan), Some(receipt)) => P::Published { id, plan, receipt },
            (Some(id), Some(plan), None) => P::Routed { id, plan },
            (Some(id), None, None) => P::Planned { id },
        };
        Some(AuthorizationRecord {
            url: self.url,
            resource: self.resource,
            challenge_url: self.challenge_url,
            validation_requirement: self.validation_requirement,
            publication,
            publication_retry_at: self.publication_retry_at,
            acknowledgement: self.acknowledgement,
        })
    }
}

fn authorization(
    path: &Path,
    mut value: serde_json::Value,
) -> Result<AuthorizationRecord, IssueError> {
    let invalid = |detail| corrupt(journal_data_dir(path), path, StoreFile::Journal, detail);
    if value
        .pointer("/publication_plan/ttl_seconds")
        .is_some_and(serde_json::Value::is_null)
    {
        return Err(CertStoreError::NullPublicationTtl {
            path: shown(journal_data_dir(path), path),
        }
        .into());
    }
    // Alpha.4 receipts repeated the frozen plan's route. Verify both fields before
    // dropping the copy, even for a cleaned publication whose plan won't survive.
    if let Some(receipt) = value
        .get_mut("publication_receipt")
        .and_then(serde_json::Value::as_object_mut)
    {
        match (receipt.remove("record_name"), receipt.remove("cname_chain")) {
            (None, None) => {}
            (Some(name), Some(chain))
                if value.pointer("/publication_plan/name") == Some(&name)
                    && value.pointer("/publication_plan/cname_chain") == Some(&chain) => {}
            _ => {
                return Err(invalid(
                    "authorizations_json[].publication_receipt record_name and cname_chain do not match publication_plan",
                ));
            }
        }
    }
    serde_json::from_value::<V1Authorization>(value)
        .map_err(|_| invalid("the authorization snapshot cannot be parsed"))?
        .convert()
        .ok_or_else(|| invalid("inconsistent publication state"))
}

// TODO(v0.1.0-beta.1): remove this module and its predicate comparison tests.
pub(super) fn journal_v1(path: &Path, text: &str) -> Result<Journal, IssueError> {
    let invalid = |detail| corrupt(journal_data_dir(path), path, StoreFile::Journal, detail);
    let stored: Journal<V1Operation> =
        toml::from_str(text).map_err(|_| invalid("cannot be parsed"))?;
    let (lifecycle, mut rest) = stored
        .operation
        .lifecycle()
        .ok_or_else(|| invalid("inconsistent issuance state"))?;
    if rest.contains_key("lifecycle") {
        return Err(invalid("inconsistent issuance state"));
    }
    if let Some(reason) = rest
        .get_mut("renewal_retry")
        .and_then(|retry| retry.get_mut("blocked_reason"))
    {
        let mapped = match reason.as_str() {
            Some("newOrder may have been accepted but no Location was saved") => {
                BlockedReason::NewOrderLocationMissing
            }
            Some("retry deadline overflow") => BlockedReason::RetryDeadlineOverflow,
            // Includes "newOrder response does not establish whether the CA accepted the order".
            // Unknown text also has to block automatic renewal.
            Some(_) => BlockedReason::NewOrderOutcomeUnknown,
            None => return Err(invalid("invalid renewal retry reason")),
        };
        *reason =
            toml::Value::try_from(mapped).map_err(|_| invalid("invalid renewal retry reason"))?;
    }
    rest.insert(
        "lifecycle".into(),
        toml::Value::try_from(lifecycle).map_err(|_| invalid("invalid issuance state"))?,
    );
    let mut operation: IssueRecord = rest.try_into().map_err(|_| invalid("cannot be parsed"))?;
    if let Some(encoded) = stored.authorizations_json {
        operation.authorizations = serde_json::from_str::<Vec<serde_json::Value>>(&encoded)
            .map_err(|_| invalid("the authorization snapshot cannot be parsed"))?
            .into_iter()
            .map(|value| authorization(path, value))
            .collect::<Result<_, _>>()?;
    }
    Ok(Journal {
        version: stored.version,
        operation,
        order_json: stored.order_json,
        authorizations_json: None,
    })
}
