//! Account rotation operations.

use crate::account::{AccountError, AccountRecord, AccountService, MismatchKind, submission};
use crate::crypto::{JwsSigner, key_algorithm::KeyAlgorithm};
use crate::storage::account::{AccountRotation, AccountRotationStore};
use crate::transport::TransportError;
use aster_acme_core::account::{
    AccountAction, AccountEffect, AccountEvent, AccountMachine, AccountOperation,
    AccountStateError, KeyRotationPhase, next,
};
use aster_acme_protocol::{account::AccountObject, url::AcmeUrl};
use std::sync::Arc;

async fn staged_key(
    session: &dyn AccountRotation,
    record: &AccountRecord,
    algorithm: Option<KeyAlgorithm>,
) -> Result<Arc<dyn JwsSigner>, AccountError> {
    let staged = session.stage(algorithm).await?;
    let thumbprint = staged.jwk()?.thumbprint()?;
    if thumbprint == record.key_thumbprint
        || record
            .lifecycle
            .rotation()
            .is_some_and(|proposal| proposal.new_thumbprint != thumbprint)
        || algorithm.is_some_and(|choice| choice != staged.algorithm())
    {
        return Err(AccountError::IdentityMismatch(MismatchKind::StagedKey));
    }
    Ok(staged)
}

// Confirmation must already be durable. Neither recovery path reacquires the lease.
async fn finalize_confirmed_rotation(
    session: &dyn AccountRotation,
    record: AccountRecord,
    algorithm: KeyAlgorithm,
) -> Result<AccountRecord, AccountError> {
    session.commit(&record).await?;
    Ok(record.committed_rotation(algorithm)?)
}

impl AccountService {
    /// Finish an interrupted local swap without directory discovery or HTTP.
    ///
    /// # Errors
    /// Rejects a stale snapshot, missing confirmation or a mismatched staged key.
    pub async fn finalize_confirmed_rotation(
        keys: &dyn AccountRotationStore,
        directory: &AcmeUrl,
        expected: &AccountRecord,
        algorithm: Option<KeyAlgorithm>,
    ) -> Result<AccountRecord, AccountError> {
        let session = keys.rotation(directory).await?;
        let record = session.record();
        if record != *expected
            || record.directory_url != *directory
            || !record
                .lifecycle
                .rotation()
                .is_some_and(|rotation| rotation.phase == KeyRotationPhase::Confirmed)
        {
            return Err(AccountError::IdentityMismatch(MismatchKind::Snapshot));
        }
        let staged = staged_key(session.as_ref(), &record, algorithm).await?;
        finalize_confirmed_rotation(session.as_ref(), record, staged.algorithm()).await
    }

    /// Rotate a durable account key under [RFC 8555 §7.3.5](https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.5).
    /// The inner JWS uses the staged key; the outer JWS uses the original signer.
    /// A pending change is reconciled with the staged key and never replayed.
    ///
    /// # Errors
    /// Reports unsupported CA endpoints, inactive accounts, persistence failures,
    /// identity conflicts or uncertain outcomes.
    pub async fn rotate_key(
        &self,
        keys: &dyn AccountRotationStore,
        algorithm: Option<KeyAlgorithm>,
        expected: Option<&AccountRecord>,
    ) -> Result<AccountRecord, AccountError> {
        let directory = self.client.directory_url();
        let session: Arc<dyn AccountRotation> = Arc::from(keys.rotation(directory).await?);
        let mut record = session.record();
        if expected.is_some_and(|expected| {
            record.account_id != expected.account_id
                || record.directory_url != expected.directory_url
                || record.lifecycle != expected.lifecycle
                || record.key_thumbprint != expected.key_thumbprint
                || record.key_algorithm != expected.key_algorithm
        }) {
            return Err(AccountError::IdentityMismatch(MismatchKind::Snapshot));
        }
        let action = record.action(AccountOperation::RotateKey)?;
        let old = session.old_signer();
        record.check_identity(directory, &old.jwk()?.thumbprint()?, old.algorithm())?;
        if action == AccountAction::SendKeyChange && self.client.directory().key_change.is_none() {
            return Err(AccountError::KeyChangeUnavailable);
        }
        let new = staged_key(session.as_ref(), &record, algorithm).await?;
        if action == AccountAction::SendKeyChange {
            let event = AccountEvent::KeyChangeStaged {
                new_thumbprint: new.jwk()?.thumbprint()?,
                standing: record.last_status.as_ref().into(),
            };
            let (state, effect) = next(AccountMachine::Settled(record.lifecycle), event)?;
            record.lifecycle = state.persisted()?;
            match effect {
                AccountEffect::Persist => session.save(&record).await?,
                AccountEffect::Nothing => {}
                _ => return Err(AccountStateError::Unexpected.into()),
            }
        }
        let (state, effect) = next(
            AccountMachine::Settled(record.lifecycle.clone()),
            AccountEvent::KeyChangeRequested,
        )?;
        match effect {
            AccountEffect::Submit => {
                record = self
                    .submit_key_change(session.clone(), record, state, old, new.clone())
                    .await?;
            }
            AccountEffect::Reconcile => {
                let url = record.url()?;
                let response = self
                    .client
                    .signed(url, new.as_ref(), Some(url), b"")
                    .await
                    .map_err(|_| AccountError::KeyRotationUncertain)?;
                if response.status != reqwest::StatusCode::OK {
                    return Err(AccountError::KeyRotationUncertain);
                }
                let account: AccountObject = serde_json::from_slice(&response.body)
                    .map_err(|_| AccountError::KeyRotationUncertain)?;
                record.observe(&account, self.clock.now())?;
                record.advance(AccountEvent::Confirmed, AccountEffect::Commit)?;
                session.save(&record).await?;
            }
            AccountEffect::Commit => {}
            _ => return Err(AccountStateError::Unexpected.into()),
        }
        finalize_confirmed_rotation(session.as_ref(), record, new.algorithm()).await
    }

    async fn submit_key_change(
        &self,
        session: Arc<dyn AccountRotation>,
        mut record: AccountRecord,
        flight: AccountMachine<AcmeUrl>,
        old: Arc<dyn JwsSigner>,
        new: Arc<dyn JwsSigner>,
    ) -> Result<AccountRecord, AccountError> {
        let cancelled = tokio_util::sync::CancellationToken::new();
        let _cancel_on_drop = cancelled.clone().drop_guard();
        let client = self.client.clone();
        let clock = self.clock.clone();
        // The owned task retains the lease through intent, dispatch and confirmation.
        // Only a live caller proceeds to install the key after this task returns.
        tokio::spawn(async move {
            let url = record.url()?.clone();
            let endpoint = client
                .directory()
                .key_change
                .as_ref()
                .ok_or(AccountError::KeyChangeUnavailable)?;
            let inner =
                crate::crypto::sign_key_change(new.as_ref(), &old.jwk()?, &url, endpoint.as_str())?;
            let payload = serde_json::to_vec(&inner).map_err(TransportError::Json)?;
            let outcome = client
                .submit(endpoint, old.as_ref(), Some(&url), &payload, || async {
                    if cancelled.is_cancelled() {
                        return Err(AccountError::Interrupted);
                    }
                    record.lifecycle = flight.persisted()?;
                    session.save(&record).await.map_err(AccountError::from)
                })
                .await;
            let (effect, result) = submission(&mut record, flight, outcome, |response| {
                if response.status != reqwest::StatusCode::OK {
                    return Err(AccountError::InvalidResponse);
                }
                Ok(())
            })?;
            match effect {
                AccountEffect::Commit => {
                    record.times.last_used_at = Some(clock.now().to_offset(time::UtcOffset::UTC));
                    session.save(&record).await?;
                }
                AccountEffect::Persist => session.save(&record).await?,
                AccountEffect::Nothing => {}
                _ => return Err(AccountStateError::Unexpected.into()),
            }
            result?;
            Ok::<_, AccountError>(record)
        })
        .await
        .map_err(|_| AccountError::KeyRotationUncertain)?
    }
}
