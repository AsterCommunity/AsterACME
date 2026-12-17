//! Managed-definition creation, renewal admission and restart-safe generation preparation.
use crate::issuance::{
    AccountRecord, CertificateConfig, CertificateSelection, CliIssueStore, IssueError, IssueRecord,
    IssueRequest, Session, atomic_write, certificate, check_material, fs, material_digest,
    new_operation_id, read_generations, selection, write_journal, write_selection,
};
use crate::issuance::{corrupt, file_error, io_error, read_private};
use crate::issuance::{publication, removal};
use crate::state_file::FileError;
use aster_acme::issuance::{CertificateName, Generation, Selection};
use aster_acme::renewal::admission::{RenewalAdmission, RenewalRequest, evaluate};
use aster_acme::storage::issuance::{
    CertStoreError, RenewalPreparation, StaleState, StoreFile, StoreLimit,
};
use std::path::Path;

impl CliIssueStore {
    /// Claim a new managed name and write its first fixed key/CSR generation.
    pub(super) async fn create_generation(
        &self,
        request: &IssueRequest,
        account: &AccountRecord,
    ) -> Result<Session, IssueError> {
        validate_request(request, account)?;
        let provider_registry = crate::provider::ProviderProfileStore::new(self.root.clone())
            .lease()
            .await?;
        let lease = self.lease(&request.name).await?;
        let slot = self.slot(&request.name);
        let request = request.clone();
        let account = account.clone();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _provider_registry = provider_registry;
            crate::toml_file::durable_private_dir(&slot)
                .map_err(file_error(&slot, StoreFile::Catalog))?;
            crate::state_file::prepare_directory(&slot)
                .map_err(file_error(&slot, StoreFile::Catalog))?;
            removal::ensure_idle(&slot)?;
            claim_definition(&slot, &request, &account)?;
            start_generation(slot, lease, request, &account, None, 0)
        })
        .await
        .map_err(|_| crate::issuance::worker(&task_slot))?
    }

    /// Apply renewal admission to one live snapshot of the definition and its
    /// generations, then resume, start or decline under the certificate lease.
    pub(super) async fn renew_generation(
        &self,
        name: &CertificateName,
        request: &RenewalRequest,
        account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        let provider_registry = crate::provider::ProviderProfileStore::new(self.root.clone())
            .lease()
            .await?;
        let lease = self.lease(name).await?;
        let slot = self.slot(name);
        let name = name.clone();
        let request = request.clone();
        let account = account.clone();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _provider_registry = provider_registry;
            // Recovery is an execution-side write, never part of the inventory query.
            crate::issuance::session::recover_catalog_download(&slot)?;
            crate::state_file::prepare_directory(&slot)
                .map_err(file_error(&slot, StoreFile::Catalog))?;
            removal::ensure_idle(&slot)?;
            let config = selection(&slot)?;
            let generations = read_generations(&slot, &name)?;
            let live =
                renewal_preconditions(&slot, &name, &config, &generations, &account, &request)?;
            match evaluate(
                &live,
                &generations,
                request.timing,
                request.key_algorithm,
                time::OffsetDateTime::now_utc(),
            )? {
                RenewalAdmission::NotDue => Ok(RenewalPreparation::NotDue(Box::new(live.record))),
                RenewalAdmission::Resume(child) => {
                    let generation = slot.join(child.generation_name());
                    check_material(&generation, child)?;
                    Ok(RenewalPreparation::Ready(Box::new(Session::new(
                        slot,
                        generation,
                        lease,
                        child.clone(),
                    ))))
                }
                RenewalAdmission::Start => {
                    let renewal_of = predecessor(&slot, &live.record)?;
                    let issue = renewal_request(&config.cert, request.key_algorithm, &account)?;
                    Ok(RenewalPreparation::Ready(Box::new(start_generation(
                        slot,
                        lease,
                        issue,
                        &account,
                        Some(renewal_of),
                        generations.len(),
                    )?)))
                }
            }
        })
        .await
        .map_err(|_| crate::issuance::worker(&task_slot))?
    }
}

/// Outcome of the read-only renewal preview: the same checks as `renew`,
/// without leases, writes or key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalPreview {
    /// `renew` would start or resume a generation.
    Due,
    /// `renew` would keep the current certificate.
    NotDue,
}

impl CliIssueStore {
    /// Preview what [`IssueStore::renew`](aster_acme::storage::issuance::IssueStore::renew)
    /// decides for this request, so a batch announcement matches the run. It
    /// takes no lease and writes nothing; `renew` repeats every check under
    /// its lease.
    ///
    /// # Errors
    /// Returns the same refusal `renew` would return for this snapshot.
    pub async fn renewal_preview(
        &self,
        name: &CertificateName,
        request: &RenewalRequest,
        account: &AccountRecord,
    ) -> Result<RenewalPreview, IssueError> {
        let slot = self.slot(name);
        let name = name.clone();
        let request = request.clone();
        let account = account.clone();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            removal::ensure_idle(&slot)?;
            let config = selection(&slot)?;
            let generations = read_generations(&slot, &name)?;
            let live =
                renewal_preconditions(&slot, &name, &config, &generations, &account, &request)?;
            match evaluate(
                &live,
                &generations,
                request.timing,
                request.key_algorithm,
                time::OffsetDateTime::now_utc(),
            )? {
                RenewalAdmission::NotDue => Ok(RenewalPreview::NotDue),
                RenewalAdmission::Start | RenewalAdmission::Resume(_) => Ok(RenewalPreview::Due),
            }
        })
        .await
        .map_err(|_| crate::issuance::worker(&task_slot))?
    }
}

/// The definition, selection and account a renewal must match before
/// admission is evaluated. A mismatch fails the renewal even when the
/// certificate is not due: running would fail the same way once it is.
/// Only a changed `in_use` selection is a concurrent change (`Stale`); a
/// definition, account or account URL that does not match is `Corrupt`.
fn renewal_preconditions(
    slot: &Path,
    name: &CertificateName,
    config: &CertificateConfig,
    generations: &[IssueRecord],
    account: &AccountRecord,
    request: &RenewalRequest,
) -> Result<Generation, IssueError> {
    if !account.is_usable() {
        return Err(inactive(config.cert.account_name.clone()));
    }
    let definition = slot.join("cert.toml");
    if config.cert.name != *name
        || config.cert.account_id != account.account_id
        || config.cert.directory != account.directory_url
    {
        return Err(corrupt(
            &definition,
            StoreFile::Configuration,
            "the certificate definition does not match the selected account",
        ));
    }
    if config.cert.in_use.as_deref() != Some(request.expected_in_use.as_str()) {
        return Err(IssueError::from(CertStoreError::Stale {
            state: StaleState::InUse,
            path: definition,
        }));
    }
    if generations
        .iter()
        .any(|record| config.cert.identity() != record.definition_identity())
    {
        return Err(corrupt(
            &definition,
            StoreFile::Configuration,
            "saved generations do not match the certificate definition",
        ));
    }
    let current = generations
        .iter()
        .find(|record| record.operation_id == request.expected_in_use)
        .cloned()
        .ok_or_else(|| {
            IssueError::from(CertStoreError::Missing {
                file: StoreFile::Generation,
                path: slot.to_path_buf(),
            })
        })?;
    if current.unfinished() || !publication::NATIVE.matches(slot, &current)? {
        return Err(corrupt(
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "the in_use selection is inconsistent",
        ));
    }
    if Some(&current.account_url) != account.account_url.as_ref() {
        return Err(corrupt(
            slot.join(current.generation_name()).join("operation.toml"),
            StoreFile::Journal,
            "the in_use generation belongs to another account URL",
        ));
    }
    Ok(Generation {
        record: current,
        selection: Selection::InUse,
        deployments: config.cert.deployments.len(),
    })
}

// Write a fresh fixed key/CSR generation while the caller holds the certificate lease.
fn start_generation(
    slot: std::path::PathBuf,
    lease: std::sync::Arc<crate::toml_file::FileLease>,
    request: IssueRequest,
    account: &AccountRecord,
    renewal_of: Option<aster_acme::issuance::RenewalPredecessor>,
    existing: usize,
) -> Result<Session, IssueError> {
    if existing >= 1024 {
        return Err(CertStoreError::Limit {
            limit: StoreLimit::Generations,
            path: slot,
        }
        .into());
    }
    let operation_id = new_operation_id()?;
    let material = certificate::generate(&request.identifiers, request.key_algorithm)?;
    let record = IssueRecord::initial(
        request,
        account,
        operation_id,
        renewal_of,
        time::OffsetDateTime::now_utc(),
    )?;
    let generation = slot.join(record.generation_name());
    fs::create_dir(&generation)
        .map_err(|_| io_error(&generation, StoreFile::Generation, "cannot create it"))?;
    crate::state_file::prepare_directory(&generation)
        .map_err(file_error(&generation, StoreFile::Generation))?;
    // Make the generation visible before writing private material. An interrupted
    // initialization is listed and fails closed on resume, never generates a new key.
    write_journal(&generation.join("operation.toml"), &record)?;
    write_material(&generation, &material)?;
    crate::state_file::sync_directory(&slot)
        .map_err(|_| io_error(&slot, StoreFile::Catalog, "cannot sync a new generation"))?;
    write_journal(&generation.join("operation.toml"), &record)?;
    Ok(Session::new(slot, generation, lease, record))
}

// Persist the immutable key/CSR pair and digest together while the caller holds
// the certificate lease; a partially written set remains non-resumable.
fn write_material(
    generation: &Path,
    material: &certificate::CertificateMaterial,
) -> Result<(), IssueError> {
    atomic_write(&generation.join("private-key.pk8"), &material.key).map_err(file_error(
        generation.join("private-key.pk8"),
        StoreFile::CertificateKey,
    ))?;
    atomic_write(&generation.join("request.der"), &material.csr)
        .map_err(file_error(generation.join("request.der"), StoreFile::Csr))?;
    atomic_write(
        &generation.join("material.sha256"),
        material_digest(&material.key, &material.csr).as_bytes(),
    )
    .map_err(file_error(
        generation.join("material.sha256"),
        StoreFile::Manifest,
    ))?;
    Ok(())
}

// The link from a new renewal generation to the certificate it replaces,
// captured under the lease from the confirmed `in_use` artifacts.
fn predecessor(
    slot: &Path,
    in_use: &IssueRecord,
) -> Result<aster_acme::issuance::RenewalPredecessor, IssueError> {
    let artifact = slot.join(in_use.generation_name()).join("fullchain.pem");
    let chain = read_private(&artifact, 1024 * 1024)
        .map_err(file_error(&artifact, StoreFile::Artifacts))?;
    Ok(aster_acme::issuance::RenewalPredecessor {
        retained_validation: in_use.retained_validation_requirements(),
        operation_id: in_use.operation_id.clone(),
        certificate_id: aster_acme::renewal::identifier_from_certificate(&chain)?,
    })
}

fn inactive(account: String) -> IssueError {
    CertStoreError::InactiveAccount { account }.into()
}

fn validate_request(request: &IssueRequest, account: &AccountRecord) -> Result<(), IssueError> {
    request.validate()?;
    if !account.is_usable() {
        return Err(inactive(request.account_name.clone()));
    }
    Ok(())
}

// The certificate lease covers the name claim and the first generation's writes.
fn claim_definition(
    slot: &Path,
    request: &IssueRequest,
    account: &AccountRecord,
) -> Result<(), IssueError> {
    match read_private(&slot.join("cert.toml"), 64 * 1024) {
        Ok(_) => {
            selection(slot)?;
            return Err(IssueError::NameAlreadyExists(request.name.clone()));
        }
        Err(FileError::NotFound) => {}
        Err(error) => {
            return Err(file_error(slot.join("cert.toml"), StoreFile::Configuration)(error));
        }
    }
    if !read_generations(slot, &request.name)?.is_empty() {
        return Err(IssueError::NameAlreadyExists(request.name.clone()));
    }
    write_selection(
        slot,
        &CertificateConfig {
            version: 1,
            cert: CertificateSelection {
                name: request.name.clone(),
                identifiers: request.identifiers.clone(),
                key_algorithm: request.key_algorithm,
                profile: request.profile.clone(),
                preferred_chain: request
                    .chain_selection
                    .as_ref()
                    .and_then(aster_acme::issuance::ChainSelection::persisted),
                account_name: request.account_name.clone(),
                account_id: account.account_id.clone(),
                directory: account.directory_url.clone(),
                solver_id: request.solver_id.clone(),
                challenge: request.challenge,
                solver_config: request.solver_config.clone(),
                in_use: None,
                deployments: Vec::new(),
            },
        },
    )
}

// A renewal reissues the saved definition. An explicit key choice is the
// algorithm for the new generation; the definition adopts it on promotion.
fn renewal_request(
    definition: &CertificateSelection,
    key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
    account: &AccountRecord,
) -> Result<IssueRequest, IssueError> {
    let request = IssueRequest {
        challenge: definition.challenge,
        solver_id: definition.solver_id.clone(),
        solver_config: definition.solver_config.clone(),
        name: definition.name.clone(),
        identifiers: definition.identifiers.clone(),
        key_algorithm: key_algorithm.unwrap_or(definition.key_algorithm),
        profile: definition.profile.clone(),
        chain_selection: definition.preferred_chain.clone().map(|chain| {
            aster_acme::issuance::ChainSelection::Named {
                chain,
                remember: true,
                fingerprint_sha256: None,
            }
        }),
        account_name: definition.account_name.clone(),
    };
    validate_request(&request, account)?;
    Ok(request)
}
