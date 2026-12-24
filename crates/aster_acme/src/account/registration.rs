//! Account registration operations.

use crate::account::{
    AccountError, AccountRecord, AccountService, AcmeAccount, LockedAccount, Recovery,
    RegistrationOptions, validate_contacts,
};
use crate::storage::account::AccountLease;
use crate::{crypto::JwsSigner, transport::TransportError};
use aster_acme_core::account::{
    AccountAction, AccountEffect, AccountEvent, AccountOperation, AccountStateError,
};
use aster_acme_protocol::{
    account::{AccountObject, FindAccountRequest, NewAccountRequest},
    problem::ProblemKind,
};
use std::sync::Arc;

impl AccountService {
    /// Register an account, reuse a registered identity, or recover a pending registration.
    ///
    /// A pending intent always first uses `onlyReturnExisting=true` and the same supplied
    /// signer. If the account does not exist, registration resumes with the pending intent.
    /// The account record is persisted before the first `newAccount` request. A timeout may
    /// leave the server mutation uncertain; this method deliberately keeps that intent.
    ///
    /// The returned [`AcmeAccount`] is the protocol view. Issuance binds through
    /// [`IssueIdentity`](crate::issuance::IssueIdentity), which needs the persisted
    /// [`AccountRecord`]: load it back with
    /// [`AccountStore::load`](crate::storage::account::AccountStore::load) using the
    /// exact directory and the signer's `jwk().thumbprint()`, then pass record and
    /// signer together. [`crate::issuance::service::IssueService::new`] verifies all
    /// four bindings — record usability, directory URL, thumbprint and key
    /// algorithm — and rejects any mismatch, so a signer injected here must be the
    /// same key the record was persisted with.
    ///
    /// # Errors
    /// Reports invalid contacts, consent/EAB requirements, storage, crypto, or ACME failures.
    pub async fn register_or_recover(
        &self,
        signer: &dyn JwsSigner,
        options: RegistrationOptions,
    ) -> Result<AcmeAccount, AccountError> {
        let (record, lease) = self.load_or_prepare(signer, &options).await?;
        match record.action(AccountOperation::Register)? {
            AccountAction::Inspect => return self.inspect_known(signer, record, &lease).await,
            AccountAction::LookupExisting => {}
            _ => return Err(AccountStateError::Unexpected.into()),
        }
        let (response, recovery) = match self.new_account(signer, &record, &options, true).await {
            Ok(response) => (response, Recovery::Recovered),
            Err(AccountError::Transport(error))
                if error.is_problem(&ProblemKind::AccountDoesNotExist) =>
            {
                (
                    self.new_account(signer, &record, &options, false).await?,
                    Recovery::NotRecovered,
                )
            }
            Err(error) => return Err(error),
        };
        self.registered(record, &lease, response, recovery).await
    }

    async fn registered(
        &self,
        mut record: AccountRecord,
        lease: &Arc<dyn AccountLease>,
        response: crate::transport::AcmeResponse,
        recovery: Recovery,
    ) -> Result<AcmeAccount, AccountError> {
        let url = self.client.location(&response)?;
        if !matches!(
            response.status,
            reqwest::StatusCode::OK | reqwest::StatusCode::CREATED
        ) {
            return Err(AccountError::InvalidResponse);
        }
        let account =
            serde_json::from_slice(&response.body).map_err(|_| AccountError::InvalidResponse)?;
        record.advance(AccountEvent::Registered { url }, AccountEffect::Persist)?;
        self.save_observation(record, lease, account, recovery)
            .await
    }

    /// Look up an existing account by key without ever creating one, then persist its identity.
    ///
    /// # Errors
    /// Missing remote account, unavailable storage or invalid server responses are errors.
    pub async fn recover(&self, signer: &dyn JwsSigner) -> Result<AcmeAccount, AccountError> {
        let locked = self.locked(signer).await?;
        self.recover_locked(signer, locked).await
    }

    pub(super) async fn recover_locked(
        &self,
        signer: &dyn JwsSigner,
        locked: LockedAccount,
    ) -> Result<AcmeAccount, AccountError> {
        let record = locked.record.unwrap_or_else(|| {
            AccountRecord::pending(
                self.client.directory_url().clone(),
                signer.algorithm(),
                locked.thumbprint,
            )
        });
        record.action(AccountOperation::Inspect)?;
        let response = self
            .new_account(signer, &record, &RegistrationOptions::default(), true)
            .await?;
        self.registered(record, &locked.lease, response, Recovery::Recovered)
            .await
    }

    pub(super) async fn load_or_prepare(
        &self,
        signer: &dyn JwsSigner,
        options: &RegistrationOptions,
    ) -> Result<(AccountRecord, Arc<dyn AccountLease>), AccountError> {
        let LockedAccount {
            record,
            lease,
            thumbprint,
        } = self.locked(signer).await?;
        if let Some(mut record) = record {
            record
                .action(AccountOperation::Register)
                .map_err(AccountError::from)?;
            validate_contacts(&options.contacts)?;
            let auto_accept_terms_updates =
                record.auto_accept_terms_updates || options.auto_accept_terms_updates;
            let accepted_terms = match &self.client.directory().meta.terms_of_service {
                Some(current) if record.accepted_terms_url.as_ref() == Some(current) => {
                    Some(current.clone())
                }
                Some(current) if options.terms_accepted || auto_accept_terms_updates => {
                    Some(current.clone())
                }
                Some(current) => return Err(AccountError::TermsRequired(current.clone())),
                None => None,
            };
            let mut changed = false;
            if record.auto_accept_terms_updates != auto_accept_terms_updates {
                record.auto_accept_terms_updates = auto_accept_terms_updates;
                changed = true;
            }
            if !options.contacts.is_empty() && record.contacts != options.contacts {
                record.contacts.clone_from(&options.contacts);
                changed = true;
            }
            if let Some(accepted_terms) = accepted_terms
                && record.accepted_terms_url.as_ref() != Some(&accepted_terms)
            {
                record.accepted_terms_url = Some(accepted_terms);
                changed = true;
            }
            if changed {
                self.store.save(&record, &lease).await?;
            }
            return Ok((record, lease));
        }
        validate_contacts(&options.contacts)?;
        match &self.client.directory().meta.terms_of_service {
            Some(required) if !options.terms_accepted && !options.auto_accept_terms_updates => {
                return Err(AccountError::TermsRequired(required.clone()));
            }
            Some(_) | None => {}
        }
        if self.client.directory().meta.external_account_required
            && options.external_account.is_none()
        {
            return Err(AccountError::ExternalAccountRequired);
        }
        let record = AccountRecord {
            contacts: options.contacts.clone(),
            accepted_terms_url: self.client.directory().meta.terms_of_service.clone(),
            auto_accept_terms_updates: options.auto_accept_terms_updates,
            ..AccountRecord::pending(
                self.client.directory_url().clone(),
                signer.algorithm(),
                thumbprint,
            )
        };
        self.store.save(&record, &lease).await?;
        Ok((record, lease))
    }

    pub(super) async fn new_account(
        &self,
        signer: &dyn JwsSigner,
        record: &AccountRecord,
        options: &RegistrationOptions,
        only_return_existing: bool,
    ) -> Result<crate::transport::AcmeResponse, AccountError> {
        if !only_return_existing {
            match (
                &self.client.directory().meta.terms_of_service,
                &record.accepted_terms_url,
            ) {
                (Some(required), Some(accepted)) if required == accepted => {}
                (Some(required), _) => return Err(AccountError::TermsRequired(required.clone())),
                (None, _) => {}
            }
            if self.client.directory().meta.external_account_required
                && options.external_account.is_none()
            {
                return Err(AccountError::ExternalAccountRequired);
            }
        }
        let binding = match (&options.external_account, only_return_existing) {
            (Some(eab), false) => {
                Some(eab.bind(&signer.jwk()?, self.client.directory().new_account.as_str())?)
            }
            (Some(_), true) | (None, _) => None,
        };
        let body = if only_return_existing {
            serde_json::to_vec(&FindAccountRequest {
                only_return_existing: true,
            })
            .map_err(TransportError::Json)?
        } else {
            serde_json::to_vec(&NewAccountRequest {
                contact: (!record.contacts.is_empty()).then_some(record.contacts.as_slice()),
                terms_of_service_agreed: record.accepted_terms_url.as_ref().map(|_| true),
                external_account_binding: binding.as_ref(),
            })
            .map_err(TransportError::Json)?
        };
        let response = self
            .client
            .signed(&self.client.directory().new_account, signer, None, &body)
            .await?;
        if only_return_existing && response.status != reqwest::StatusCode::OK {
            return Err(AccountError::InvalidResponse);
        }
        if response.status == reqwest::StatusCode::CREATED
            && let Some(expected) = &binding
        {
            let account: AccountObject = serde_json::from_slice(&response.body)
                .map_err(|_| AccountError::InvalidResponse)?;
            if account.external_account_binding.as_ref() != Some(expected) {
                return Err(AccountError::ExternalAccountNotConfirmed);
            }
        }
        Ok(response)
    }
}
