//! Managed-definition creation and restart-safe generation preparation under the lease.
use crate::issuance::removal;
use crate::issuance::snapshot::RenewalSnapshot;
use crate::issuance::{
    AccountRecord, CertificateConfig, CertificateSelection, CliIssueStore, IssueError, IssueRecord,
    IssueRequest, Session, atomic_write, certificate, check_material, fs, material_digest,
    new_operation_id, read_generations, selection, write_journal, write_selection,
};
use crate::issuance::{data_dir, entry_data_dir, file_error, io_error, read_private, shown};
use crate::state_file::FileError;
use aster_acme::issuance::CertificateName;
use aster_acme::renewal::admission::{RenewalAdmission, RenewalRequest};
use aster_acme::renewal::key_history::KeyHistory;
use aster_acme::storage::issuance::{CertStoreError, RenewalPreparation, StoreFile, StoreLimit};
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
            crate::toml_file::durable_private_dir(&slot).map_err(file_error(
                data_dir(&slot),
                &slot,
                StoreFile::Catalog,
            ))?;
            crate::state_file::prepare_directory(&slot).map_err(file_error(
                data_dir(&slot),
                &slot,
                StoreFile::Catalog,
            ))?;
            removal::ensure_idle(&slot)?;
            claim_definition(&slot, &request, &account)?;
            start_generation(slot, lease, request, &account, None, 0)
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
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
            crate::state_file::prepare_directory(&slot).map_err(file_error(
                data_dir(&slot),
                &slot,
                StoreFile::Catalog,
            ))?;
            removal::ensure_idle(&slot)?;
            let snapshot = RenewalSnapshot::read(&slot, &name)?;
            let now = time::OffsetDateTime::now_utc();
            let (in_use, admission) = snapshot.admit(&request, &account, now)?;
            let keys =
                |renewing| KeyHistory::new(&in_use.record, snapshot.records(), renewing, now);
            match admission {
                RenewalAdmission::NotDue => {
                    Ok(RenewalPreparation::NotDue(Box::new(in_use.record.clone())))
                }
                RenewalAdmission::Resume(child) => {
                    let generation = slot.join(child.generation_name());
                    check_material(&generation, child)?;
                    Ok(RenewalPreparation::Ready {
                        keys: keys(child.key_algorithm),
                        session: Box::new(Session::new(slot, generation, lease, child.clone())),
                    })
                }
                RenewalAdmission::Start => {
                    let renewal_of = predecessor(&slot, &in_use.record)?;
                    let issue =
                        renewal_request(&snapshot.config().cert, request.key_algorithm, &account)?;
                    let existing = snapshot.records().len();
                    Ok(RenewalPreparation::Ready {
                        keys: keys(issue.key_algorithm),
                        session: Box::new(start_generation(
                            slot,
                            lease,
                            issue,
                            &account,
                            Some(renewal_of),
                            existing,
                        )?),
                    })
                }
            }
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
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
            path: shown(data_dir(&slot), &slot),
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
    fs::create_dir(&generation).map_err(|_| {
        io_error(
            data_dir(&slot),
            &generation,
            StoreFile::Generation,
            "cannot create it",
        )
    })?;
    crate::state_file::prepare_directory(&generation).map_err(file_error(
        data_dir(&slot),
        &generation,
        StoreFile::Generation,
    ))?;
    // Make the generation visible before writing private material. An interrupted
    // initialization is listed and fails closed on resume, never generates a new key.
    write_journal(&generation.join("operation.toml"), &record)?;
    write_material(&generation, &material)?;
    crate::state_file::sync_directory(&slot).map_err(|_| {
        io_error(
            data_dir(&slot),
            &slot,
            StoreFile::Catalog,
            "cannot sync a new generation",
        )
    })?;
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
        entry_data_dir(generation),
        generation.join("private-key.pk8"),
        StoreFile::CertificateKey,
    ))?;
    atomic_write(&generation.join("request.der"), &material.csr).map_err(file_error(
        entry_data_dir(generation),
        generation.join("request.der"),
        StoreFile::Csr,
    ))?;
    atomic_write(
        &generation.join("material.sha256"),
        material_digest(&material.key, &material.csr).as_bytes(),
    )
    .map_err(file_error(
        entry_data_dir(generation),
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
    let chain = read_private(&artifact, 1024 * 1024).map_err(file_error(
        data_dir(slot),
        &artifact,
        StoreFile::Artifacts,
    ))?;
    Ok(aster_acme::issuance::RenewalPredecessor {
        retained_validation: in_use.retained_validation_requirements(),
        operation_id: in_use.operation_id.clone(),
        certificate_id: aster_acme::renewal::identifier_from_certificate(&chain)?,
    })
}

fn inactive(account: String) -> IssueError {
    CertStoreError::InactiveAccount { account }.into()
}

/// `cert.toml` selects an `in_use` generation that is not on disk.
pub(super) fn missing_in_use(slot: &Path, operation: &str) -> IssueError {
    CertStoreError::InUseMissing {
        path: shown(data_dir(slot), slot.join("cert.toml")),
        operation: operation.to_owned(),
    }
    .into()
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
            return Err(file_error(
                data_dir(slot),
                slot.join("cert.toml"),
                StoreFile::Configuration,
            )(error));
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
