//! [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) renewal planning. No background task or certificate issuance is started here.

pub mod admission;
pub mod refresh;

use crate::issuance::IssueError;
use crate::issuance::{Generation, ViolationKind};
use aster_acme_core::renewal::RenewalTiming;
use aster_acme_core::renewal::{RenewalAction, renewal_action};
use aster_acme_protocol::renewal::{RenewalInfo, SuggestedWindow};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use x509_parser::{extensions::ParsedExtension, pem::parse_x509_pem, prelude::FromDer as _};

use crate::renewal_calculation::fallback_renew_at;

/// Whether a saved generation is eligible for a scheduled renewal at this instant:
/// exactly when [`admission::evaluate`] admits it with `RenewalTiming::Scheduled`.
/// Includes catalog-committed publication recovery candidates. The transaction
/// must validate/recover those artifacts and repeat admission under its lease.
#[must_use]
pub fn renewal_due(generation: &Generation, now: OffsetDateTime) -> bool {
    matches!(
        admission::evaluate(generation, &[], RenewalTiming::Scheduled, None, now),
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
                    renewal_action(plan.certificate_id.is_some(), plan.next_check_at, now),
                    RenewalAction::Query
                )
        })
}

/// Provenance of a saved renewal time, independent of last-query success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenewalSource {
    /// Uniformly sampled inside the CA's suggested window.
    Ari,
    /// Local randomized fallback derived from the certificate's validity interval.
    Fallback,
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
        let (_, pem) = parse_x509_pem(chain)
            .map_err(|_| IssueError::InvalidInput("invalid renewal certificate PEM"))?;
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&pem.contents)
            .map_err(|_| IssueError::InvalidInput("invalid renewal certificate DER"))?;
        let invalid = || IssueError::InvalidInput("invalid certificate renewal metadata");
        cert.extensions_map().map_err(|_| invalid())?;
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
            self.renew_at = sample(&SuggestedWindow {
                start: window.start,
                end: window.end.min(self.not_after),
            })?;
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
    let (_, pem) = parse_x509_pem(chain)
        .map_err(|_| IssueError::InvalidInput("invalid renewal certificate PEM"))?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&pem.contents)
        .map_err(|_| IssueError::InvalidInput("invalid renewal certificate DER"))?;
    cert.extensions_map()
        .map_err(|_| IssueError::InvalidInput("invalid certificate renewal metadata"))?;
    Ok(certificate_identifier(&cert))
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

// Rejection sampling avoids modulo bias, including for subsecond windows. RNG failure
// keeps the durable fallback rather than choosing the same window start for every client.
fn sample(window: &SuggestedWindow) -> Result<OffsetDateTime, IssueError> {
    let width = u128::try_from((window.end - window.start).whole_nanoseconds()).map_err(|_| {
        IssueError::ProtocolViolation(ViolationKind::RenewalInfo, "invalid ARI interval")
    })?;
    if width == 0 {
        return Err(IssueError::ProtocolViolation(
            ViolationKind::RenewalInfo,
            "empty ARI interval",
        ));
    }
    let threshold = width.wrapping_neg() % width;
    loop {
        let mut bytes = [0; 16];
        aws_lc_rs::rand::fill(&mut bytes)
            .map_err(|_| IssueError::InvalidInput("renewal randomness unavailable"))?;
        let value = u128::from_be_bytes(bytes);
        if value >= threshold {
            let offset = i128::try_from(value % width).map_err(|_| {
                IssueError::ProtocolViolation(
                    ViolationKind::RenewalInfo,
                    "invalid ARI interval width",
                )
            })?;
            return OffsetDateTime::from_unix_timestamp_nanos(
                window.start.unix_timestamp_nanos() + offset,
            )
            .map_err(|_| {
                IssueError::ProtocolViolation(ViolationKind::RenewalInfo, "ARI time out of range")
            });
        }
    }
}

#[cfg(test)]
mod tests;
