//! Managed-definition creation, scheduled renewal and restart-safe generation preparation.
use crate::issuance::{
    AccountRecord, CertificateConfig, CertificateName, CertificateSelection, CliIssueStore,
    IssueError, IssueRecord, IssueRequest, RenewalPreparation, Session, atomic_write, certificate,
    check_material, fs, material_digest, new_operation_id, read_generations, selection,
    write_journal, write_selection,
};
use crate::issuance::{corrupt, file_error, io_error, read_private};
use crate::issuance::{data_dir, entry_data_dir, shown};
use crate::issuance::{publication, removal};
use crate::state_file::FileError;
use aster_acme::storage::issuance::{CertStoreError, StaleState, StoreFile, StoreLimit};

use std::path::Path;

impl CliIssueStore {
    pub(super) async fn initialize(
        &self,
        input: Initialization,
        account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        validate_initialization(&input, account)?;
        let provider_registry = crate::provider::ProviderProfileStore::new(self.root.clone())
            .lease()
            .await?;
        let name = match &input {
            Initialization::New(request) => &request.name,
            Initialization::Renewal(name) | Initialization::Scheduled { name, .. } => name,
        };
        let lease = self.lease(name).await?;
        let slot = self.slot(name);
        let account = account.clone();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _provider_registry = provider_registry;
            if !matches!(input, Initialization::New(_)) && !account.is_usable() {
                return Err(inactive(selection(&slot)?.cert.account_name));
            }
            if let Some(in_use) = recover_and_check_schedule(&slot, &input)? {
                return Ok(RenewalPreparation::NotDue(Box::new(in_use)));
            }
            let renewal_of = prepare_initialization(&slot, &input, &account)?;
            let request = initialize_definition(&slot, &input, &account)?;
            let generations = read_generations(&slot, &request.name)?;
            if let Some(record) = aster_acme::renewal::admission::existing(
                &generations,
                renewal_of.as_ref(),
                input.key_algorithm(),
                time::OffsetDateTime::now_utc(),
            )? {
                let generation = slot.join(record.generation_name());
                check_material(&generation, record)?;
                return Ok(RenewalPreparation::Ready(Box::new(Session::new(
                    slot,
                    generation,
                    lease,
                    record.clone(),
                ))));
            }
            if generations.len() >= 1024 {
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
                &account,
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
            Ok(RenewalPreparation::Ready(Box::new(Session::new(
                slot, generation, lease, record,
            ))))
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
}

// Recovery is an execution-side write, never part of the inventory query.
fn recover_and_check_schedule(
    slot: &Path,
    input: &Initialization,
) -> Result<Option<IssueRecord>, IssueError> {
    if matches!(input, Initialization::New(_)) {
        return Ok(None);
    }
    crate::issuance::session::recover_catalog_download(slot)?;
    match input {
        Initialization::Scheduled {
            expected_in_use,
            immediate,
            key_algorithm,
            ..
        } => check_renewal_schedule(slot, expected_in_use, *immediate, *key_algorithm),
        Initialization::New(_) | Initialization::Renewal(_) => Ok(None),
    }
}

/// A renewal checks the account once it has read the definition naming it.
fn validate_initialization(
    input: &Initialization,
    account: &AccountRecord,
) -> Result<(), IssueError> {
    match input {
        Initialization::New(request) => validate_request(request, account),
        Initialization::Renewal(_) | Initialization::Scheduled { .. } => Ok(()),
    }
}

fn inactive(account: String) -> IssueError {
    CertStoreError::InactiveAccount { account }.into()
}

/// Apply the renewal admission to the live `in_use` generation.
pub(super) fn check_renewal_schedule(
    slot: &Path,
    expected_in_use: &str,
    immediate: bool,
    key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
) -> Result<Option<IssueRecord>, IssueError> {
    use aster_acme::renewal::admission::RenewalAdmission;
    let (in_use, records) = live_in_use(slot, expected_in_use)?;
    let now = time::OffsetDateTime::now_utc();
    match aster_acme::renewal::admission::request(&in_use, &records, immediate, key_algorithm, now)?
    {
        RenewalAdmission::NotDue => Ok(Some(in_use)),
        RenewalAdmission::Start | RenewalAdmission::Resume => Ok(None),
    }
}

fn live_in_use(
    slot: &Path,
    expected_in_use: &str,
) -> Result<(IssueRecord, Vec<IssueRecord>), IssueError> {
    removal::ensure_idle(slot)?;
    let config = selection(slot)?;
    if config.cert.in_use.as_deref() != Some(expected_in_use) {
        return Err(IssueError::from(CertStoreError::Stale {
            state: StaleState::InUse,
            path: shown(data_dir(slot), slot.join("cert.toml")),
        }));
    }
    let records = read_generations(slot, &config.cert.name)?;
    let mut in_use = records
        .iter()
        .find(|record| record.operation_id == expected_in_use)
        .cloned()
        .ok_or_else(|| missing_in_use(slot, expected_in_use))?;
    if in_use.unfinished() || !publication::NATIVE.matches(slot, &in_use)? {
        return Err(corrupt(
            data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "the in_use selection is inconsistent",
        ));
    }
    in_use.is_in_use = true;
    Ok((in_use, records))
}

/// `cert.toml` selects an `in_use` generation that is not on disk.
pub(super) fn missing_in_use(slot: &Path, operation: &str) -> IssueError {
    CertStoreError::InUseMissing {
        path: shown(data_dir(slot), slot.join("cert.toml")),
        operation: operation.to_owned(),
    }
    .into()
}

// Validate the live selection under the object lease before key generation.
fn prepare_initialization(
    slot: &Path,
    input: &Initialization,
    account: &AccountRecord,
) -> Result<Option<aster_acme::issuance::RenewalPredecessor>, IssueError> {
    match input {
        Initialization::New(_) => {
            crate::toml_file::durable_private_dir(slot).map_err(file_error(
                data_dir(slot),
                &slot,
                StoreFile::Catalog,
            ))?;
        }
        Initialization::Renewal(_) | Initialization::Scheduled { .. } => {}
    }
    crate::state_file::prepare_directory(slot).map_err(file_error(
        data_dir(slot),
        &slot,
        StoreFile::Catalog,
    ))?;
    removal::ensure_idle(slot)?;
    let renewal_of = match input {
        Initialization::New(_) => None,
        Initialization::Renewal(_) | Initialization::Scheduled { .. } => {
            predecessor(slot, account)?
        }
    };
    Ok(renewal_of)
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

fn predecessor(
    slot: &Path,
    account: &AccountRecord,
) -> Result<Option<aster_acme::issuance::RenewalPredecessor>, IssueError> {
    let config = selection(slot)?;
    let Some(in_use) = config.cert.in_use else {
        return Ok(None);
    };
    let record = read_generations(slot, &config.cert.name)?
        .into_iter()
        .find(|record| record.operation_id == in_use)
        .ok_or_else(|| missing_in_use(slot, &in_use))?;
    if Some(&record.account_url) != account.account_url.as_ref() {
        return Err(corrupt(
            data_dir(slot),
            slot.join(record.generation_name()).join("operation.toml"),
            StoreFile::Journal,
            "the in_use generation belongs to another account URL",
        ));
    }
    let chain = read_private(
        &slot.join(record.generation_name()).join("fullchain.pem"),
        1024 * 1024,
    )
    .map_err(file_error(
        data_dir(slot),
        &slot.join(record.generation_name()).join("fullchain.pem"),
        StoreFile::Artifacts,
    ))?;
    let certificate_id = aster_acme::renewal::identifier_from_certificate(&chain)?;
    Ok(Some(aster_acme::issuance::RenewalPredecessor {
        retained_validation: record.retained_validation_requirements(),
        operation_id: in_use,
        certificate_id,
    }))
}

pub(super) enum Initialization {
    New(IssueRequest),
    Renewal(CertificateName),
    Scheduled {
        name: CertificateName,
        expected_in_use: String,
        immediate: bool,
        /// Explicit algorithm for the new generation; `None` keeps the definition's.
        key_algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
    },
}

impl Initialization {
    /// The explicit key choice for the new generation, if the caller made one.
    fn key_algorithm(&self) -> Option<aster_acme::crypto::key_algorithm::KeyAlgorithm> {
        match self {
            Initialization::Scheduled { key_algorithm, .. } => *key_algorithm,
            Initialization::New(_) | Initialization::Renewal(_) => None,
        }
    }
}

fn validate_request(request: &IssueRequest, account: &AccountRecord) -> Result<(), IssueError> {
    request.validate()?;
    if !account.is_usable() {
        return Err(inactive(request.account_name.clone()));
    }
    Ok(())
}

// The certificate lease covers definition lookup, name claiming and generation writes.
fn initialize_definition(
    slot: &Path,
    input: &Initialization,
    account: &AccountRecord,
) -> Result<IssueRequest, IssueError> {
    match input {
        Initialization::New(request) => {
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
            )?;
            Ok(request.clone())
        }
        Initialization::Renewal(name) | Initialization::Scheduled { name, .. } => {
            let config = selection(slot)?;
            if config.cert.name != *name
                || config.cert.account_id != account.account_id
                || config.cert.directory != account.directory_url
            {
                return Err(corrupt(
                    data_dir(slot),
                    slot.join("cert.toml"),
                    StoreFile::Configuration,
                    "the certificate definition does not match the selected account",
                ));
            }
            if read_generations(slot, name)?
                .iter()
                .any(|record| config.cert.identity() != record.definition_identity())
            {
                return Err(corrupt(
                    data_dir(slot),
                    slot.join("cert.toml"),
                    StoreFile::Configuration,
                    "saved generations do not match the certificate definition",
                ));
            }
            // An explicit key choice is the algorithm for the new generation.
            let key_algorithm = input.key_algorithm().unwrap_or(config.cert.key_algorithm);
            let request = IssueRequest {
                challenge: config.cert.challenge,
                solver_id: config.cert.solver_id,
                solver_config: config.cert.solver_config,
                name: name.clone(),
                identifiers: config.cert.identifiers,
                key_algorithm,
                profile: config.cert.profile,
                chain_selection: config.cert.preferred_chain.map(|chain| {
                    aster_acme::issuance::ChainSelection::Named {
                        chain,
                        remember: true,
                        fingerprint_sha256: None,
                    }
                }),
                account_name: config.cert.account_name,
            };
            validate_request(&request, account)?;
            Ok(request)
        }
    }
}
