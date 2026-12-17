//! One read of a certificate behind every renewal decision: the scheduler's
//! due query, renewal under the lease, the backoff checkpoint, previews and
//! inspection all evaluate admission over this snapshot, never over a read of
//! their own.
use crate::issuance::{
    CertificateConfig, CliIssueStore, IssueError, IssueRecord, corrupt, data_dir, generation,
    generation_of, publication, read_generations, removal, selection, session, shown,
};
use aster_acme::account::AccountRecord;
use aster_acme::issuance::{CertificateName, Generation, Selection};
use aster_acme::renewal::admission::{RenewalAdmission, RenewalRequest, evaluate};
use aster_acme::storage::issuance::{CertStoreError, StaleState, StoreEntry, StoreFile};
use aster_acme_core::renewal::RenewalTiming;
use aster_acme_core::workflow::IssuancePhase;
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
    /// Whether the visible `in_use` view shows `current`.
    view_matches: bool,
    /// An unfinished removal holds the certificate.
    removing: bool,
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
    /// is verified read-only, as recovery verifies it before finishing it. The
    /// one repair this cannot model is a visible view that no longer shows the
    /// committed generation: publication writes the view before the catalog,
    /// so only an external change produces it, and the snapshot reports it as
    /// `Corrupt` where recovery under the lease would republish the view.
    pub(super) fn read(slot: &Path, name: &CertificateName) -> Result<Self, IssueError> {
        let removing = match removal::ensure_idle(slot) {
            Ok(()) => false,
            Err(IssueError::Store(CertStoreError::RemovalIncomplete { .. })) => true,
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
            Some(current) => publication::NATIVE.matches(slot, &current.record)?,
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
    /// admission starts or resumes a renewal.
    #[must_use]
    pub fn due(&self, now: OffsetDateTime) -> bool {
        matches!(
            self.admission(RenewalTiming::Scheduled, None, now),
            Ok(RenewalAdmission::Start | RenewalAdmission::Resume(_))
        )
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
        Ok(match self.admit(request, account, now)? {
            RenewalAdmission::NotDue => RenewalPreview::NotDue,
            RenewalAdmission::Start | RenewalAdmission::Resume(_) => RenewalPreview::Due,
        })
    }

    /// The one admission evaluation every renewal decision reads.
    pub(super) fn admission(
        &self,
        timing: RenewalTiming,
        key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
        now: OffsetDateTime,
    ) -> Result<RenewalAdmission<'_>, IssueError> {
        evaluate(
            self.current.as_ref().ok_or_else(|| self.missing_in_use())?,
            &self.records,
            timing,
            key_algorithm,
            now,
        )
    }

    /// `renew`'s decision: the definition, selection and account checks, then
    /// [`Self::admission`] for the request.
    pub(super) fn admit(
        &self,
        request: &RenewalRequest,
        account: &AccountRecord,
        now: OffsetDateTime,
    ) -> Result<RenewalAdmission<'_>, IssueError> {
        self.preconditions(request, account)?;
        self.admission(request.timing, request.key_algorithm, now)
    }

    /// The `in_use` generation admission evaluated, if the definition selects one.
    pub(super) const fn current(&self) -> Option<&Generation> {
        self.current.as_ref()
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
    ) -> Result<(), IssueError> {
        if self.removing {
            return Err(IssueError::from(CertStoreError::RemovalIncomplete {
                path: shown(data_dir(&self.slot), self.slot.join(".removing")),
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
        if cert.in_use.as_deref() != Some(request.expected_in_use.as_str()) {
            return Err(IssueError::from(CertStoreError::Stale {
                state: StaleState::InUse,
                path: shown(data, definition),
            }));
        }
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
        let current = self.current.as_ref().ok_or_else(|| self.missing_in_use())?;
        if current.record.unfinished() || !self.view_matches {
            return Err(corrupt(
                data,
                &definition,
                StoreFile::Configuration,
                "the in_use selection is inconsistent",
            ));
        }
        if Some(&current.record.account_url) != account.account_url.as_ref() {
            return Err(corrupt(
                data,
                self.slot
                    .join(current.record.generation_name())
                    .join("operation.toml"),
                StoreFile::Journal,
                "the in_use generation belongs to another account URL",
            ));
        }
        Ok(())
    }

    /// Why there is no `in_use` generation to decide from.
    pub(super) fn missing_in_use(&self) -> IssueError {
        match &self.config.cert.in_use {
            Some(operation) => generation::missing_in_use(&self.slot, operation),
            None => CertStoreError::NotFound {
                entry: StoreEntry::InUse,
                path: shown(data_dir(&self.slot), self.slot.join("cert.toml")),
            }
            .into(),
        }
    }
}

// The in_use generation as admission sees it: a committed download whose
// journal and artifacts pass recovery's checks is what recovery completes.
fn committed(
    slot: &Path,
    config: &CertificateConfig,
    mut record: IssueRecord,
) -> Result<Generation, IssueError> {
    if record.phase == IssuancePhase::Downloading {
        session::verify_committed_download(config, &slot.join(record.generation_name()), &record)?;
        record.phase = IssuancePhase::Completed;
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
