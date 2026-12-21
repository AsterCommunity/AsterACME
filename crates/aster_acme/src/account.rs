//! ACME account registration and recovery ([RFC 8555 §7.3](https://datatracker.ietf.org/doc/html/rfc8555#section-7.3)).

use crate::crypto::key_algorithm::KeyAlgorithm;
use crate::storage::account::{AccountLease, AccountStore, AccountStoreError};
use crate::{
    crypto::{CryptoError, ExternalAccountCredentials, JwsSigner},
    transport::{AcmeClient, AcmeResponse, NotSent, SubmissionOutcome, TransportError},
};
use aster_acme_core::{
    account::{
        AccountAction, AccountEffect, AccountEvent, AccountLifecycle, AccountMachine,
        AccountOperation, AccountStateError, account_action, next,
    },
    protocol::AccountStatus,
};
use aster_acme_protocol::account::AccountObject;
use aster_acme_protocol::url::AcmeUrl;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

/// Local UTC observations, never a claim about the CA's original account creation time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTimes {
    /// First successful local confirmation that the account is registered.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub registered_at: Option<time::OffsetDateTime>,
    /// Last successful authoritative CA status observation.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_status_at: Option<time::OffsetDateTime>,
    /// Last successful authenticated account operation; local reads do not update it.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<time::OffsetDateTime>,
}

/// Injectable wall clock for observation timestamps, shared by embedded use and tests.
pub trait AccountClock: Send + Sync {
    /// Current wall time; the service normalizes observations to UTC.
    fn now(&self) -> time::OffsetDateTime;
}

struct SystemAccountClock;
impl AccountClock for SystemAccountClock {
    fn now(&self) -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }
}

/// Provider-neutral account metadata. The private key is kept in a separate key store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Actual account signing key choice, checked against the stored key.
    pub key_algorithm: crate::crypto::key_algorithm::KeyAlgorithm,
    /// Explicit account HTTP identity; absence uses the client's built-in default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Locally observed lifecycle timestamps, encoded as root account fields.
    #[serde(flatten)]
    pub times: AccountTimes,
    /// Stable local identifier derived at initialization; unchanged by key rollover.
    pub account_id: String,
    /// Exact CA directory URL bound to this account identity.
    pub directory_url: AcmeUrl,
    /// [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638) thumbprint of the persisted signing key.
    pub key_thumbprint: String,
    /// Locally configured contact URIs; CA responses never erase the requested values.
    pub contacts: Vec<String>,
    /// Latest contacts returned by the CA, distinct from local registration input.
    pub server_contacts: Option<Vec<String>>,
    /// Latest status actually received from the CA; not a current offline assertion.
    pub last_status: Option<AccountStatus>,
    /// CA terms value shown to the user and explicitly accepted, kept verbatim.
    pub accepted_terms_url: Option<String>,
    /// Operator-selected default certificate profile ([draft-ietf-acme-profiles](https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles),    /// <https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles>).
    /// Local preference only; explicit issuance flags win, and existing saved
    /// certificate definitions never adopt a changed default implicitly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_profile: Option<String>,
    /// Persisted opt-in to accept future directory terms URL changes.
    #[serde(default)]
    pub auto_accept_terms_updates: bool,
    /// Durable intent, including the exact `kid` after registration.
    pub lifecycle: AccountLifecycle<AcmeUrl>,
}

impl AccountRecord {
    /// The record saved before `newAccount` is sent: the key identity is fixed,
    /// nothing is confirmed by the CA yet. Registration options are set by the caller.
    #[must_use]
    pub fn pending(directory: AcmeUrl, algorithm: KeyAlgorithm, thumbprint: String) -> Self {
        Self {
            key_algorithm: algorithm,
            user_agent: None,
            times: AccountTimes::default(),
            account_id: Self::stable_id(&directory, &thumbprint),
            directory_url: directory,
            key_thumbprint: thumbprint,
            contacts: Vec::new(),
            server_contacts: None,
            last_status: None,
            accepted_terms_url: None,
            preferred_profile: None,
            auto_accept_terms_updates: false,
            lifecycle: AccountLifecycle::RegistrationPending,
        }
    }

    /// Derive the stable local account ID for an exact directory and key identity.
    /// Storage adapters call this instead of maintaining a parallel hash scheme.
    #[must_use]
    pub fn stable_id(directory: &AcmeUrl, thumbprint: &str) -> String {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest as _, Sha256};
        URL_SAFE_NO_PAD.encode(Sha256::digest(
            format!("{}\0{thumbprint}", directory.as_str()).as_bytes(),
        ))
    }

    /// Whether local metadata permits selecting this account for active use. This is
    /// a local eligibility check, not a fresh assertion that the CA still accepts it.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.action(AccountOperation::Select) == Ok(AccountAction::Select)
    }

    /// Delegate all lifecycle eligibility to the pure core state machine.
    ///
    /// # Errors
    /// Rejects unregistered, inactive or uncertain-deactivation states as directed by core.
    pub fn action(&self, operation: AccountOperation) -> Result<AccountAction, AccountStateError> {
        account_action(operation, &self.lifecycle, self.last_status.as_ref())
    }

    /// Check a locked snapshot against the exact directory and signing identity.
    ///
    /// # Errors
    /// Reports which part of the binding changed without disclosing its value.
    pub fn check_identity(
        &self,
        directory: &AcmeUrl,
        thumbprint: &str,
        algorithm: KeyAlgorithm,
    ) -> Result<(), AccountError> {
        if self.directory_url != *directory {
            return Err(AccountError::IdentityMismatch(MismatchKind::Directory));
        }
        if self.key_thumbprint != thumbprint {
            return Err(AccountError::IdentityMismatch(MismatchKind::KeyThumbprint));
        }
        if self.key_algorithm != algorithm {
            return Err(AccountError::IdentityMismatch(MismatchKind::KeyAlgorithm));
        }
        Ok(())
    }

    fn url(&self) -> Result<&AcmeUrl, AccountError> {
        self.lifecycle
            .url()
            .ok_or_else(|| AccountStateError::Unexpected.into())
    }

    fn advance(
        &mut self,
        event: AccountEvent<AcmeUrl>,
        expected: AccountEffect,
    ) -> Result<(), AccountStateError> {
        let (state, effect) = next(AccountMachine::Settled(self.lifecycle.clone()), event)?;
        let AccountMachine::Settled(lifecycle) = state else {
            return Err(AccountStateError::Unexpected);
        };
        if effect != expected {
            return Err(AccountStateError::Unexpected);
        }
        self.lifecycle = lifecycle;
        Ok(())
    }

    /// Build the record to install atomically with a confirmed key change.
    ///
    /// # Errors
    /// Refuses to clear a proposal before confirmation.
    pub fn committed_rotation(
        mut self,
        algorithm: KeyAlgorithm,
    ) -> Result<Self, AccountStateError> {
        let thumbprint = self
            .lifecycle
            .rotation()
            .ok_or(AccountStateError::Unexpected)?
            .new_thumbprint
            .clone();
        self.advance(AccountEvent::Committed, AccountEffect::Nothing)?;
        self.key_algorithm = algorithm;
        self.key_thumbprint = thumbprint;
        Ok(self)
    }

    /// Apply one authoritative CA observation without changing local contact intent.
    fn observe(
        &mut self,
        account: &AccountObject,
        at: time::OffsetDateTime,
    ) -> Result<(), AccountError> {
        self.advance(
            AccountEvent::Observed {
                status: account.status.clone(),
            },
            AccountEffect::Persist,
        )?;
        let at = at.to_offset(time::UtcOffset::UTC);
        self.times.registered_at.get_or_insert(at);
        self.times.last_status_at = Some(at);
        self.times.last_used_at = Some(at);
        self.last_status = Some(account.status.clone());
        self.server_contacts.clone_from(&account.contact);
        Ok(())
    }
}

/// Explicit registration consent and optional CA-specific inputs.
#[derive(Default)]
pub struct RegistrationOptions {
    /// Account contact URIs; `mailto:` values are validated before network I/O.
    pub contacts: Vec<String>,
    /// Explicit user acceptance of the current terms advertised by the CA directory.
    pub terms_accepted: bool,
    /// Explicitly persist consent to accept future terms URL changes.
    pub auto_accept_terms_updates: bool,
    /// Optional out-of-band CA EAB credentials; key bytes are never persisted.
    pub external_account: Option<ExternalAccountCredentials>,
}

/// Registered account identity returned to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeAccount {
    /// Actual account signing key choice.
    pub key_algorithm: crate::crypto::key_algorithm::KeyAlgorithm,
    /// Persisted local observation times, independent of CLI rendering.
    pub times: AccountTimes,
    /// Stable local identity.
    pub account_id: String,
    /// Exact CA directory used to create or recover this account.
    pub directory_url: AcmeUrl,
    /// Server account URL (`kid`).
    pub account_url: AcmeUrl,
    /// Server account state.
    pub status: aster_acme_core::protocol::AccountStatus,
    /// Server-accepted contact URIs.
    pub contacts: Vec<String>,
    /// Whether this invocation recovered an existing account URL.
    pub recovery: Recovery,
}

/// How a successful invocation obtained its account identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// The CA found the identifier by public key.
    Recovered,
    /// The identifier was already known or was just created.
    NotRecovered,
}

impl AcmeAccount {
    fn observed(
        record: &AccountRecord,
        account: AccountObject,
        recovery: Recovery,
    ) -> Result<Self, AccountError> {
        Ok(Self {
            key_algorithm: record.key_algorithm,
            times: record.times,
            account_id: record.account_id.clone(),
            directory_url: record.directory_url.clone(),
            account_url: record.url()?.clone(),
            status: account.status,
            contacts: account.contact.unwrap_or_default(),
            recovery,
        })
    }

    /// Return an already confirmed local result without inventing another CA observation.
    ///
    /// # Errors
    /// Refuses an account without a durable deactivation confirmation.
    pub fn deactivated(record: &AccountRecord) -> Result<Self, AccountError> {
        if !matches!(record.lifecycle, AccountLifecycle::Deactivated { .. }) {
            return Err(AccountStateError::Unexpected.into());
        }
        Self::observed(
            record,
            AccountObject {
                status: AccountStatus::Deactivated,
                contact: record.server_contacts.clone(),
                external_account_binding: None,
                extensions: std::collections::BTreeMap::new(),
            },
            Recovery::NotRecovered,
        )
    }
}

/// Which identity comparison refused the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchKind {
    /// The saved CA binding differs.
    Directory,
    /// The signing key changed.
    KeyThumbprint,
    /// The signing algorithm changed.
    KeyAlgorithm,
    /// The locked account differs from the snapshot presented for confirmation.
    Snapshot,
    /// The staged key conflicts with the journal or the original identity.
    StagedKey,
}

/// Contact-update failure with evidence about this invocation's CA mutation.
/// Local contact intent is independent of the CA's last confirmed observation.
#[derive(Debug, Error)]
pub enum ContactUpdateError {
    /// No contact POST was attempted; the CA was not changed by this invocation.
    #[error("contact update was not submitted to the CA")]
    NotSubmitted(#[source] Box<AccountError>),
    /// The CA explicitly refused this attempt with a definitive ACME problem.
    #[error("the CA rejected the contact update")]
    Rejected(#[source] Box<AccountError>),
    /// A request may have reached the CA, but its result was not confirmed.
    #[error("the contact update result at the CA is unknown")]
    Unconfirmed(#[source] Box<AccountError>),
    /// HTTP 200 with a valid account object confirmed the CA change, but saving
    /// that observation failed. The save may have replaced the file before erroring.
    #[error("the CA accepted the contact update but local persistence is unconfirmed")]
    Persistence(#[source] AccountStoreError),
}

/// Account-level failure. Pending intent remains persisted after uncertain transport errors.
#[derive(Debug, Error)]
pub enum AccountError {
    /// Previous deactivation may have succeeded. Explicit inspection is required before replay.
    #[error("account deactivation is pending reconciliation; do not automatically repeat it")]
    DeactivationUncertain,
    /// Account is not in a known active state suitable for deactivation.
    #[error("account is not active or its status is unsupported")]
    AccountNotActive,
    /// The operation was cancelled before its request was sent; nothing reached the CA.
    #[error("account operation was interrupted before submission")]
    Interrupted,
    /// Account key rollover has an uncertain result and requires reconciliation.
    #[error("account key rotation is pending reconciliation")]
    KeyRotationUncertain,
    /// The CA directory does not advertise keyChange in its directory.
    #[error("the CA directory does not advertise the keyChange endpoint")]
    KeyChangeUnavailable,
    /// Adapter storage failure.
    #[error(transparent)]
    Store(#[from] AccountStoreError),
    /// Cryptographic operation failure.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// ACME protocol/transport failure.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Required terms were not explicitly accepted.
    #[error("explicit acceptance of the CA terms is required: {0}")]
    TermsRequired(String),
    /// EAB is required but no credentials were supplied.
    #[error("CA requires External Account Binding credentials")]
    ExternalAccountRequired,
    /// CA created the account without confirming the supplied EAB.
    #[error("CA did not confirm the supplied External Account Binding")]
    ExternalAccountNotConfirmed,
    /// Contact URI is invalid or unsupported by this client.
    #[error("invalid account contact URI")]
    InvalidContact,
    /// Persisted account metadata does not match the requested CA/key identity.
    #[error("persisted account metadata does not match its directory or key")]
    IdentityMismatch(MismatchKind),
    /// The executor supplied an impossible event or received an impossible effect.
    #[error("internal account lifecycle error: {0}")]
    Transition(#[source] AccountStateError),
    /// Account exists remotely, but the local key-to-account recovery path could not find it.
    #[error("no registered account exists for the supplied key")]
    AccountDoesNotExist,
    /// Server response omitted mandatory account fields.
    #[error("ACME account response is missing required fields")]
    InvalidResponse,
}

impl From<AccountStateError> for AccountError {
    fn from(error: AccountStateError) -> Self {
        match error {
            AccountStateError::Unexpected => Self::Transition(error),
            AccountStateError::NotRegistered => Self::AccountDoesNotExist,
            AccountStateError::NotActive => Self::AccountNotActive,
            AccountStateError::ReconciliationRequired => Self::DeactivationUncertain,
            AccountStateError::KeyRotationUncertain => Self::KeyRotationUncertain,
        }
    }
}

/// Account protocol service. No concrete filesystem or CLI dependency.
pub struct AccountService {
    client: Arc<AcmeClient>,
    store: Arc<dyn AccountStore>,
    clock: Arc<dyn AccountClock>,
}

struct LockedAccount {
    record: Option<AccountRecord>,
    lease: Arc<dyn AccountLease>,
    thumbprint: String,
}

impl AccountService {
    async fn locked(&self, signer: &dyn JwsSigner) -> Result<LockedAccount, AccountError> {
        let directory = self.client.directory_url();
        let thumbprint = signer.jwk()?.thumbprint()?;
        let lease = self.store.lock_account(directory, &thumbprint).await?;
        let record = self.store.load(directory, &thumbprint).await?;
        if let Some(record) = &record {
            record.check_identity(directory, &thumbprint, signer.algorithm())?;
        }
        Ok(LockedAccount {
            record,
            lease,
            thumbprint,
        })
    }

    async fn save_observation(
        &self,
        mut record: AccountRecord,
        lease: &Arc<dyn AccountLease>,
        account: AccountObject,
        recovery: Recovery,
    ) -> Result<AcmeAccount, AccountError> {
        record.observe(&account, self.clock.now())?;
        self.store.save(&record, lease).await?;
        AcmeAccount::observed(&record, account, recovery)
    }

    /// Construct from an already discovered directory and an injected object-safe store.
    #[must_use]
    pub fn new(client: Arc<AcmeClient>, store: Arc<dyn AccountStore>) -> Self {
        Self {
            client,
            store,
            clock: Arc::new(SystemAccountClock),
        }
    }

    /// Use an injected clock for deterministic observation timestamps.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn AccountClock>) -> Self {
        self.clock = clock;
        self
    }
}

// Apply preparation, intent and HTTP outcomes identically for both mutations. A
// malformed success cannot prove acceptance and must leave the intent intact.
fn submission<T>(
    record: &mut AccountRecord,
    flight: AccountMachine<AcmeUrl>,
    outcome: SubmissionOutcome<AccountError>,
    accepted: fn(AcmeResponse) -> Result<T, AccountError>,
) -> Result<(AccountEffect, Result<T, AccountError>), AccountError> {
    let (event, result) = match outcome {
        SubmissionOutcome::Accepted(response) => match accepted(response) {
            Ok(value) => (AccountEvent::Confirmed, Ok(value)),
            Err(error) => (AccountEvent::Unknown, Err(error)),
        },
        SubmissionOutcome::NotSent(NotSent::Preparation(error)) => {
            (AccountEvent::Unsent, Err(error.into()))
        }
        SubmissionOutcome::NotSent(NotSent::Intent(error)) => {
            (AccountEvent::IntentFailed, Err(error))
        }
        SubmissionOutcome::Rejected(error) => (AccountEvent::Rejected, Err(error.into())),
        SubmissionOutcome::Deferred(error) | SubmissionOutcome::Unknown(error) => {
            (AccountEvent::Unknown, Err(error.into()))
        }
    };
    let (state, effect) = next(flight, event)?;
    record.lifecycle = state.persisted()?;
    Ok((effect, result))
}

mod lifecycle;
mod registration;
mod rotation;

fn validate_contacts(contacts: &[String]) -> Result<(), AccountError> {
    if contacts.len() > 32 {
        return Err(AccountError::InvalidContact);
    }
    for contact in contacts {
        if contact.len() > 2048 || contact.chars().any(char::is_control) {
            return Err(AccountError::InvalidContact);
        }
        let parsed = url::Url::parse(contact).map_err(|_| AccountError::InvalidContact)?;
        let decoded = percent_encoding::percent_decode_str(parsed.path())
            .decode_utf8()
            .map_err(|_| AccountError::InvalidContact)?;
        if decoded.contains(',')
            || decoded.contains(';')
            || decoded.chars().any(char::is_control)
            || decoded.matches('@').count() != 1
        {
            return Err(AccountError::InvalidContact);
        }
        if parsed.scheme() != "mailto"
            || parsed.path().is_empty()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.path().contains(',')
            || parsed.path().contains(';')
        {
            return Err(AccountError::InvalidContact);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
