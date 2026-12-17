//! [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) renewal planning. No background task or certificate issuance is started here.

pub mod admission;
pub mod key_history;
pub mod refresh;

use crate::issuance::certificate::{leaf_der, parse_leaf};
use crate::issuance::{Generation, IssueError, IssueRecord, ViolationKind};
use aster_acme_core::renewal::{AriEndpoint, RenewalAction, RenewalTiming, renewal_action};
use aster_acme_protocol::renewal::{RenewalInfo, SuggestedWindow};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use x509_parser::extensions::ParsedExtension;

use crate::renewal_calculation::{Bounds, fallback_renew_at, sample_in};

/// Whether a saved generation is eligible for a scheduled renewal at this instant:
/// exactly when [`admission::evaluate`] with `RenewalTiming::Scheduled` would
/// start or resume one, given the same snapshot of the certificate's
/// `generations`. An unfinished renewal that can be resumed makes it due
/// before `renew_at`; one that blocks makes it not due. Includes
/// catalog-committed publication recovery candidates. The transaction repeats
/// admission under its lease with the live snapshot.
#[must_use]
pub fn renewal_due(
    generation: &Generation,
    generations: &[IssueRecord],
    now: OffsetDateTime,
) -> bool {
    matches!(
        admission::evaluate(generation, generations, RenewalTiming::Scheduled, None, now),
        Ok(admission::RenewalAdmission::Start | admission::RenewalAdmission::Resume(_))
    )
}

/// Whether a saved current certificate needs an ARI suggestion refresh now.
/// This is independent of `renew_at`: refreshing advice never issues a certificate.
#[must_use]
pub fn refresh_due(generation: &Generation, now: OffsetDateTime) -> bool {
    let record = &generation.record;
    generation.in_use()
        && !record.unfinished()
        && record.revocation.state() == aster_acme_core::revocation::RevocationState::NotRequested
        && record.renewal.as_ref().is_some_and(|plan| {
            now < plan.not_after
                && matches!(
                    renewal_action(
                        if plan.certificate_id.is_some() {
                            AriEndpoint::Advertised
                        } else {
                            AriEndpoint::Unavailable
                        },
                        plan.next_check_at,
                        now
                    ),
                    RenewalAction::Query
                )
        })
}

aster_forge_macros::str_enum! {
    /// Provenance of a saved renewal time, independent of last-query success.
    pub enum RenewalSource {
        /// Uniformly sampled inside the CA's suggested window.
        Ari => "ari",
        /// Local randomized fallback derived from the certificate's validity interval.
        Fallback => "fallback",
    }
}

/// Durable per-certificate schedule; timestamps preserve [RFC 3339](https://datatracker.ietf.org/doc/html/rfc3339) precision on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalPlan {
    /// [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) AKI/serial identifier, absent when the leaf has no AKI keyIdentifier.
    pub certificate_id: Option<String>,
    /// Leaf validity begins here, not at local download time.
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// Leaf validity ends here, independently of order expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// Chosen time; once reached the caller should attempt renewal.
    #[serde(with = "time::serde::rfc3339")]
    pub renew_at: OffsetDateTime,
    /// Explains the chosen time even when a later query fails.
    pub source: RenewalSource,
    /// Latest valid CA window; identical windows retain the selected time.
    pub suggested_window: Option<SuggestedWindow>,
    /// Optional operator information; never fetched or executed.
    pub explanation_url: Option<String>,
    /// Time of the last query attempt, successful or not.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_checked_at: Option<OffsetDateTime>,
    /// Earliest next query, independently of `renew_at`.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub next_check_at: Option<OffsetDateTime>,
    /// A query failure leaves the previous valid renewal schedule intact.
    pub last_query_failed: bool,
}

// Distinguish directory observations from an actual ARI GET. Only a GET
// updates last_checked_at; both paths share the conservative retry interval.
#[derive(Clone, Copy)]
pub(crate) enum RefreshAttempt {
    Query,
    Discovery { failed: bool },
}

impl RenewalPlan {
    pub(crate) fn defer(&mut self, now: OffsetDateTime, attempt: RefreshAttempt) {
        self.next_check_at = Some(now + time::Duration::hours(6));
        match attempt {
            RefreshAttempt::Query => {
                self.last_checked_at = Some(now);
                self.last_query_failed = true;
            }
            RefreshAttempt::Discovery { failed } => self.last_query_failed = failed,
        }
    }

    /// Derive fallback and ARI identity from an already validated leaf certificate.
    ///
    /// # Errors
    /// Rejects malformed certificates, duplicate extensions or empty validity intervals.
    pub fn from_certificate(chain: &[u8]) -> Result<Self, IssueError> {
        let der = leaf_der(chain).map_err(renewal_input)?;
        let cert = parse_leaf(&der).map_err(renewal_input)?;
        let invalid = || IssueError::InvalidInput("invalid certificate renewal metadata");
        let certificate_id = certificate_identifier(&cert);
        let not_before =
            OffsetDateTime::from_unix_timestamp(cert.validity().not_before.timestamp())
                .map_err(|_| invalid())?;
        let not_after = OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp())
            .map_err(|_| invalid())?;
        Self::fallback(
            not_before,
            not_after,
            OffsetDateTime::now_utc(),
            certificate_id,
        )
    }

    fn fallback(
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
        issued_at: OffsetDateTime,
        certificate_id: Option<String>,
    ) -> Result<Self, IssueError> {
        if not_after <= not_before {
            return Err(IssueError::InvalidInput(
                "invalid certificate renewal validity",
            ));
        }
        Ok(Self {
            certificate_id,
            not_before,
            not_after,
            renew_at: fallback_renew_at(not_before, not_after, issued_at)?,
            source: RenewalSource::Fallback,
            suggested_window: None,
            explanation_url: None,
            last_checked_at: None,
            next_check_at: None,
            last_query_failed: false,
        })
    }

    pub(crate) fn apply(&mut self, info: RenewalInfo) -> Result<(), IssueError> {
        let window = &info.suggested_window;
        if window.end <= window.start || window.start >= self.not_after {
            return Err(IssueError::ProtocolViolation(
                ViolationKind::RenewalInfo,
                "invalid ARI suggested renewal window",
            ));
        }
        if self.suggested_window.as_ref() != Some(window) {
            // RFC 9773 §4.2 permits windows spanning certificate expiry.
            // Sample the usable prefix while retaining the original CA window.
            self.renew_at = sample_in(
                window.start,
                window.end.min(self.not_after),
                Bounds::StartInclusive,
            )?
            .ok_or(IssueError::ProtocolViolation(
                ViolationKind::RenewalInfo,
                "empty ARI interval",
            ))?;
        }
        self.source = RenewalSource::Ari;
        self.suggested_window = Some(info.suggested_window);
        self.explanation_url = info.explanation_url;
        Ok(())
    }
}

// RFC 9773 requires raw DER INTEGER bytes, including a positive serial's leading zero.
/// Extract an [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) identifier without creating a new renewal schedule.
///
/// # Errors
/// Rejects malformed certificates and duplicate extensions; expired leaves remain valid inputs.
pub fn identifier_from_certificate(chain: &[u8]) -> Result<Option<String>, IssueError> {
    let der = leaf_der(chain).map_err(renewal_input)?;
    Ok(certificate_identifier(
        &parse_leaf(&der).map_err(renewal_input)?,
    ))
}

fn certificate_identifier(cert: &x509_parser::certificate::X509Certificate<'_>) -> Option<String> {
    cert.extensions()
        .iter()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                aki.key_identifier.as_ref().map(|key| {
                    format!(
                        "{}.{}",
                        URL_SAFE_NO_PAD.encode(key.0),
                        URL_SAFE_NO_PAD.encode(cert.raw_serial())
                    )
                })
            }
            _ => None,
        })
}

/// Renewal plans are derived from a chain the caller already validated; a
/// failed check here is a caller input error.
fn renewal_input(error: crate::issuance::certificate::CertificateError) -> IssueError {
    IssueError::InvalidInput(error.0)
}

#[cfg(test)]
mod tests;
