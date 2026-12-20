//! Account lifecycle operations.

use crate::account::{
    AccountError, AccountService, AcmeAccount, ContactUpdateError, Recovery, submission,
    validate_contacts,
};
use crate::{
    account::AccountRecord,
    crypto::JwsSigner,
    storage::account::AccountLease,
    transport::{AcmeResponse, NotSent, SubmissionOutcome, TransportError},
};
use aster_acme_core::{
    account::{
        AccountAction, AccountEffect, AccountEvent, AccountMachine, AccountOperation,
        AccountStateError, next,
    },
    protocol::AccountStatus,
};
use aster_acme_protocol::account::{AccountObject, AccountStatusRequest, AccountUpdateRequest};
use std::sync::Arc;

impl AccountService {
    /// Replace the complete account contact list under [RFC 8555 §7.3.2](https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.2).
    /// An empty list clears remote contacts. Local intent is saved before HTTP and
    /// remains distinct from the last CA response if the update fails.
    ///
    /// # Errors
    /// Distinguishes no submission, explicit rejection, an unconfirmed remote
    /// result, and CA acceptance followed by failed local observation persistence.
    pub async fn update_contacts(
        &self,
        signer: &dyn JwsSigner,
        contacts: Vec<String>,
    ) -> Result<AcmeAccount, ContactUpdateError> {
        let (mut record, account_url, payload, lease) = async {
            validate_contacts(&contacts)?;
            let locked = self.locked(signer).await?;
            let lease = locked.lease;
            let mut record = locked.record.ok_or(AccountError::AccountDoesNotExist)?;
            record.action(AccountOperation::Update)?;
            let account_url = record.url()?.clone();
            record.contacts.clone_from(&contacts);
            self.store.save(&record, &lease).await?;
            let payload = serde_json::to_vec(&AccountUpdateRequest { contact: &contacts })
                .map_err(TransportError::Json)?;
            Ok::<_, AccountError>((record, account_url, payload, lease))
        }
        .await
        .map_err(|error| ContactUpdateError::NotSubmitted(Box::new(error)))?;
        let response = match self
            .client
            .submit(&account_url, signer, Some(&account_url), &payload, || {
                std::future::ready(Ok::<(), std::convert::Infallible>(()))
            })
            .await
        {
            SubmissionOutcome::Accepted(response) => response,
            SubmissionOutcome::NotSent(NotSent::Preparation(error)) => {
                return Err(ContactUpdateError::NotSubmitted(Box::new(error.into())));
            }
            SubmissionOutcome::NotSent(NotSent::Intent(never)) => match never {},
            SubmissionOutcome::Rejected(error) => {
                return Err(ContactUpdateError::Rejected(Box::new(error.into())));
            }
            SubmissionOutcome::Deferred(error) | SubmissionOutcome::Unknown(error) => {
                return Err(ContactUpdateError::Unconfirmed(Box::new(error.into())));
            }
        };
        if response.status != reqwest::StatusCode::OK {
            return Err(ContactUpdateError::Unconfirmed(Box::new(
                AccountError::InvalidResponse,
            )));
        }
        let account: AccountObject = serde_json::from_slice(&response.body).map_err(|_| {
            ContactUpdateError::Unconfirmed(Box::new(AccountError::InvalidResponse))
        })?;
        record
            .observe(&account, self.clock.now())
            .map_err(|error| ContactUpdateError::Unconfirmed(Box::new(error)))?;
        self.store
            .save(&record, &lease)
            .await
            .map_err(ContactUpdateError::Persistence)?;
        AcmeAccount::observed(&record, account, Recovery::NotRecovered)
            .map_err(|error| ContactUpdateError::Unconfirmed(Box::new(error)))
    }

    /// Refresh a known account via authenticated POST-as-GET, recovering its URL if absent.
    ///
    /// # Errors
    /// Reports storage, missing account, or network/protocol errors; never creates accounts.
    pub async fn inspect(&self, signer: &dyn JwsSigner) -> Result<AcmeAccount, AccountError> {
        let mut locked = self.locked(signer).await?;
        if let Some(record) = &locked.record {
            match record.action(AccountOperation::Inspect)? {
                AccountAction::Inspect => {
                    let record = locked.record.take().ok_or(AccountStateError::Unexpected)?;
                    return self.inspect_known(signer, record, &locked.lease).await;
                }
                AccountAction::LookupExisting => {}
                _ => return Err(AccountStateError::Unexpected.into()),
            }
        }
        self.recover_locked(signer, locked).await
    }

    pub(super) async fn inspect_known(
        &self,
        signer: &dyn JwsSigner,
        record: AccountRecord,
        lease: &Arc<dyn AccountLease>,
    ) -> Result<AcmeAccount, AccountError> {
        let url = record.url()?;
        let response = self.client.signed(url, signer, Some(url), b"").await?;
        let account = account_response(&response)?;
        self.save_observation(record, lease, account, Recovery::NotRecovered)
            .await
    }

    /// Irreversibly deactivate an existing account ([RFC 8555 §7.3.6](https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.6)).
    ///
    /// Persist intent before a signed POST containing only status=deactivated. Network
    /// errors and malformed responses retain pending state; repeated calls never replay
    /// an uncertain mutation. A confirmed local deactivation returns without HTTP.
    ///
    /// # Errors
    /// Reports missing/mismatched identity, uncertain intent, non-active status, storage,
    /// cryptography or CA failures. Only HTTP 200 with deactivated status confirms success.
    pub async fn deactivate(&self, signer: &dyn JwsSigner) -> Result<AcmeAccount, AccountError> {
        let locked = self.locked(signer).await?;
        let mut record = locked.record.ok_or(AccountError::AccountDoesNotExist)?;
        let (flight, effect) = next(
            AccountMachine::Settled(record.lifecycle.clone()),
            AccountEvent::DeactivationRequested {
                standing: record.last_status.as_ref().into(),
            },
        )?;
        match effect {
            AccountEffect::Nothing => return AcmeAccount::deactivated(&record),
            AccountEffect::Submit => {}
            _ => return Err(AccountStateError::Unexpected.into()),
        }
        let url = record.url()?.clone();
        let payload = serde_json::to_vec(&AccountStatusRequest {
            status: AccountStatus::Deactivated,
        })
        .map_err(TransportError::Json)?;
        let outcome = self
            .client
            .submit(&url, signer, Some(&url), &payload, || async {
                record.lifecycle = flight.persisted()?;
                self.store
                    .save(&record, &locked.lease)
                    .await
                    .map_err(AccountError::from)
            })
            .await;
        let (effect, result) = submission(&mut record, flight, outcome, |response| {
            let account = account_response(&response)?;
            if account.status != AccountStatus::Deactivated {
                return Err(AccountError::InvalidResponse);
            }
            Ok(account)
        })?;
        match (effect, result) {
            (AccountEffect::Persist, Ok(account)) => {
                self.save_observation(record, &locked.lease, account, Recovery::NotRecovered)
                    .await
            }
            (AccountEffect::Persist, Err(error)) => {
                self.store.save(&record, &locked.lease).await?;
                Err(error)
            }
            (AccountEffect::Nothing, Err(error)) => Err(error),
            _ => Err(AccountStateError::Unexpected.into()),
        }
    }
}

fn account_response(response: &AcmeResponse) -> Result<AccountObject, AccountError> {
    if response.status != reqwest::StatusCode::OK {
        return Err(AccountError::InvalidResponse);
    }
    serde_json::from_slice(&response.body).map_err(|_| AccountError::InvalidResponse)
}
