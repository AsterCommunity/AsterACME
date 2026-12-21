//! One read of a certificate behind every renewal decision: the scheduler's
//! due query, renewal under the lease, the backoff checkpoint, previews and
//! inspection all evaluate admission over this snapshot, never over a read of
//! their own.
use crate::issuance::{
    CertificateConfig, CliIssueStore, IssueError, IssueRecord, corrupt, data_dir, generation,
    generation_of, promotion, read_generations, removal, selection, shown,
};
use aster_acme::account::AccountRecord;
use aster_acme::issuance::IssueLifecycle;
use aster_acme::issuance::{CertificateName, Generation, Selection};
use aster_acme::renewal::admission::{RenewalAdmission, RenewalRequest, evaluate};
use aster_acme::storage::issuance::{CertStoreError, RemovalMarker, StaleState, StoreFile};
use aster_acme_core::renewal::RenewalTiming;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

/// What a renewal of this certificate would do now, from
/// [`RenewalSnapshot::preview`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalPreview {
    /// `renew` would start or resume a generation.
    Due,
    /// `renew` would keep the current certificate.
    NotDue,
}

/// One certificate's definition and every saved generation, read together
/// without a lease. The scheduler, `renew`, the backoff checkpoint, previews
/// and inspection all decide renewal from this one snapshot, so they cannot
/// disagree about a certificate; `renew` reads it again under its lease.
pub struct RenewalSnapshot {
    slot: PathBuf,
    config: CertificateConfig,
    generations: Vec<Generation>,
    records: Vec<IssueRecord>,
    /// The `in_use` generation as admission sees it. A download committed to
    /// the catalog before a crash counts as completed once its journal and
    /// artifacts pass the checks recovery makes before it finishes them.
    current: Option<Generation>,
    /// Whether the visible `in_use` view shows `current` once the recovery
    /// every lease runs has finished.
    view_matches: bool,
    /// An unfinished removal holds the certificate, with what its marker records.
    removing: Option<RemovalMarker>,
}

impl std::fmt::Debug for RenewalSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RenewalSnapshot")
            .field("slot", &self.slot)
            .field("generations", &self.generations)
            .finish_non_exhaustive()
    }
}

impl RenewalSnapshot {
    /// Read the definition and every generation of the certificate in `slot`.
    ///
    /// A committed download that a crash left before its final journal write
    /// is verified read-only, as recovery verifies it before finishing it. A
    /// view that a crash left ahead of the catalog counts as recovered too, so
    /// the snapshot decides what `renew` decides under its lease.
    pub(super) fn read(slot: &Path, name: &CertificateName) -> Result<Self, IssueError> {
        let removing = match removal::ensure_idle(slot) {
            Ok(()) => None,
            Err(IssueError::Store(CertStoreError::RemovalIncomplete { marker, .. })) => {
                Some(marker)
            }
            Err(error) => return Err(error),
        };
        let config = selection(slot)?;
        if config.cert.name != *name {
            return Err(corrupt(
                data_dir(slot),
                slot.join("cert.toml"),
                StoreFile::Configuration,
                "the saved name does not match its directory",
            ));
        }
        let records = read_generations(slot, name)?;
        let current = records
            .iter()
            .find(|record| config.cert.in_use.as_deref() == Some(record.operation_id.as_str()))
            .map(|record| committed(slot, &config, record.clone()))
            .transpose()?;
        let view_matches = match &current {
            Some(current) => promotion::view_matches_after_reconcile(
                slot,
                &current.record,
                &crate::issuance::publication::NATIVE,
            )?,
            None => false,
        };
        let generations = records
            .iter()
            .cloned()
            .map(|record| generation_of(record, &config))
            .collect();
        Ok(Self {
            slot: slot.to_path_buf(),
            config,
            generations,
            records,
            current,
            view_matches,
            removing,
        })
    }

    /// Every saved generation of the certificate, as stored, with the
    /// definition's selection and deployments.
    #[must_use]
    pub fn generations(&self) -> &[Generation] {
        &self.generations
    }

    /// Whether the scheduler renews this certificate at `now`: a scheduled
    /// admission starts or resumes a renewal. A certificate without an
    /// `in_use` generation is never due.
    ///
    /// # Errors
    /// Returns `InUseMissing` when the selected generation is not on disk.
    pub fn due(&self, now: OffsetDateTime) -> Result<bool, IssueError> {
        let Some(current) = self.current()? else {
            return Ok(false);
        };
        if current.record.unfinished() || !self.view_matches {
            return Err(corrupt(
                data_dir(&self.slot),
                self.slot.join("cert.toml"),
                StoreFile::Configuration,
                "the in_use selection is inconsistent",
            ));
        }
        Ok(matches!(
            self.admission(current, RenewalTiming::Scheduled, None, now),
            Ok(RenewalAdmission::Start | RenewalAdmission::Resume(_))
        ))
    }

    /// What `renew` decides for this request and account at `now`, with
    /// every check it makes before writing anything.
    ///
    /// # Errors
    /// Returns the refusal `renew` would return for this snapshot.
    pub fn preview(
        &self,
        request: &RenewalRequest,
        account: &AccountRecord,
        now: OffsetDateTime,
    ) -> Result<RenewalPreview, IssueError> {
        Ok(match self.admit(request, account, now)?.1 {
            RenewalAdmission::NotDue => RenewalPreview::NotDue,
            RenewalAdmission::Start | RenewalAdmission::Resume(_) => RenewalPreview::Due,
        })
    }

    /// The one admission evaluation every renewal decision reads, over the
    /// [`Self::current`] generation.
    pub(super) fn admission(
        &self,
        current: &Generation,
        timing: RenewalTiming,
        key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
        now: OffsetDateTime,
    ) -> Result<RenewalAdmission<'_>, IssueError> {
        evaluate(current, &self.records, timing, key_algorithm, now)
    }

    /// `renew`'s decision: the definition, selection and account checks, then
    /// [`Self::admission`] for the request. Returns the `in_use` generation it
    /// decided for with the decision.
    pub(super) fn admit(
        &self,
        request: &RenewalRequest,
        account: &AccountRecord,
        now: OffsetDateTime,
    ) -> Result<(&Generation, RenewalAdmission<'_>), IssueError> {
        let current = self.preconditions(request, account)?;
        let admission = self.admission(current, request.timing, request.key_algorithm, now)?;
        Ok((current, admission))
    }

    /// The `in_use` generation admission evaluates, or `None` when the
    /// definition selects none.
    ///
    /// # Errors
    /// Returns `InUseMissing` when the selected generation is not on disk.
    pub(super) fn current(&self) -> Result<Option<&Generation>, IssueError> {
        match (&self.config.cert.in_use, &self.current) {
            (Some(operation), None) => Err(generation::missing_in_use(&self.slot, operation)),
            (_, current) => Ok(current.as_ref()),
        }
    }

    pub(super) const fn config(&self) -> &CertificateConfig {
        &self.config
    }

    pub(super) fn records(&self) -> &[IssueRecord] {
        &self.records
    }

    /// The definition, selection and account a renewal must match before
    /// admission is evaluated. A mismatch fails the renewal even when the
    /// certificate is not due: running would fail the same way once it is.
    /// Only a changed `in_use` selection is a concurrent change (`Stale`); a
    /// definition, account or account URL that does not match is `Corrupt`.
    fn preconditions(
        &self,
        request: &RenewalRequest,
        account: &AccountRecord,
    ) -> Result<&Generation, IssueError> {
        if let Some(marker) = self.removing {
            return Err(IssueError::from(CertStoreError::RemovalIncomplete {
                path: shown(data_dir(&self.slot), self.slot.join(".removing")),
                marker,
            }));
        }
        let cert = &self.config.cert;
        if !account.is_usable() {
            return Err(CertStoreError::InactiveAccount {
                account: cert.account_name.clone(),
            }
            .into());
        }
        let data = data_dir(&self.slot);
        let definition = self.slot.join("cert.toml");
        if cert.account_id != account.account_id || cert.directory != account.directory_url {
            return Err(corrupt(
                data,
                &definition,
                StoreFile::Configuration,
                "the certificate definition does not match the selected account",
            ));
        }
        let Some(current) = self
            .current()?
            .filter(|current| current.record.operation_id == request.expected_in_use)
        else {
            return Err(IssueError::from(CertStoreError::Stale {
                state: StaleState::InUse,
                path: shown(data, definition),
            }));
        };
        if self
            .records
            .iter()
            .any(|record| cert.identity() != record.definition_identity())
        {
            return Err(corrupt(
                data,
                &definition,
                StoreFile::Configuration,
                "saved generations do not match the certificate definition",
            ));
        }
        if current.record.unfinished() || !self.view_matches {
            return Err(corrupt(
                data,
                &definition,
                StoreFile::Configuration,
                "the in_use selection is inconsistent",
            ));
        }
        if Some(&current.record.account_url) != account.lifecycle.url() {
            return Err(corrupt(
                data,
                self.slot
                    .join(current.record.generation_name())
                    .join("operation.toml"),
                StoreFile::Journal,
                "the in_use generation belongs to another account URL",
            ));
        }
        Ok(current)
    }
}

// The in_use generation as admission sees it: a committed download whose
// journal and artifacts pass recovery's checks is what recovery completes.
pub(super) fn committed(
    slot: &Path,
    config: &CertificateConfig,
    mut record: IssueRecord,
) -> Result<Generation, IssueError> {
    // A catalog-selected download without promotion evidence is corrupt, not
    // a usable in-use generation. Verify before projecting the catalog commit.
    if matches!(
        record.lifecycle,
        IssueLifecycle::Downloading { .. } | IssueLifecycle::Promoting { .. }
    ) {
        promotion::verify_committed_download(
            config,
            &slot.join(record.generation_name()),
            &record,
        )?;
        record.committed()?;
    }
    Ok(Generation {
        record,
        selection: Selection::InUse,
        deployments: config.cert.deployments.len(),
    })
}

impl CliIssueStore {
    /// Read one certificate's renewal snapshot: its definition and every
    /// generation, without a lease or any write.
    ///
    /// # Errors
    /// Returns the storage error that makes the certificate unreadable.
    pub async fn renewal_snapshot(
        &self,
        name: &CertificateName,
    ) -> Result<RenewalSnapshot, IssueError> {
        let slot = self.slot(name);
        let name = name.clone();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || RenewalSnapshot::read(&slot, &name))
            .await
            .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
}
