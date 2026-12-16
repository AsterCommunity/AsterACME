//! Managed-definition creation, scheduled renewal and restart-safe generation preparation.
use crate::account::StorageError;
use crate::issuance::{
    AccountRecord, CertificateConfig, CertificateName, CertificateSelection, CliIssueStore,
    IssuancePhase, IssueError, IssueRecord, IssueRequest, RenewalPreparation, Session,
    SubmissionState, atomic_write, certificate, check_material, failure, fs, material_digest,
    new_operation_id, private_dir, read_generations, selection, write_journal, write_selection,
};
use crate::issuance::{publication, removal};
use crate::toml_file::{ensure_real_dir, read_private};
use std::{path::Path, sync::Arc};

impl CliIssueStore {
    pub(super) async fn initialize(
        &self,
        input: Initialization,
        account: &AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        validate_initialization(&input, account)?;
        let provider_registry =
            crate::provider::ProviderProfileStore::new(self.root.clone(), self.timeout)
                .lease()
                .await
                .map_err(|_| failure("provider registry is busy or unsafe"))?;
        let name = match &input {
            Initialization::New(request) => &request.name,
            Initialization::Renewal(name)
            | Initialization::Scheduled { name, .. }
            | Initialization::Rekey { name, .. } => name,
        };
        let lease = self.lease(name).await?;
        let slot = self.slot(name);
        let account = account.clone();
        tokio::task::spawn_blocking(move || {
            let _provider_registry = provider_registry;
            if let Some(in_use) = recover_and_check_schedule(&slot, &input)? {
                return Ok(RenewalPreparation::NotDue(Box::new(in_use)));
            }
            let renewal_of = prepare_initialization(&slot, &input, &account)?;
            let request = initialize_definition(&slot, &input, &account)?;
            let generations = read_generations(&slot, &request.name)?;
            if let Some(record) = aster_acme::renewal::admission::existing(
                &generations,
                renewal_of.as_ref(),
                time::OffsetDateTime::now_utc(),
            )? {
                return resume_existing(&slot, &input, record, lease);
            }
            if generations.len() >= 1024 {
                return Err(failure("certificate generation limit reached"));
            }
            let operation_id = new_operation_id()?;
            advance_definition(&slot, &input)?;
            let material = certificate::generate(&request.identifiers, request.key_algorithm)?;
            let record = IssueRecord {
                is_in_use: false,
                deployment_count: None,
                renewal_of,
                solver_id: request.solver_id.clone(),
                challenge: request.challenge,
                solver_config: request.solver_config.clone(),
                operation_id,
                name: request.name,
                created_at: time::OffsetDateTime::now_utc(),
                account_name: request.account_name,
                account_id: account.account_id,
                directory: account.directory_url,
                account_url: account
                    .account_url
                    .ok_or_else(|| failure("missing account URL"))?,
                account_thumbprint: account.key_thumbprint,
                key_algorithm: request.key_algorithm,
                profile: request.profile,
                chain_selection: request.chain_selection,
                selected_chain: None,
                chain_fallback: None,
                identifiers: request.identifiers,
                phase: IssuancePhase::CreatingOrder,
                new_order_intent_saved: false,
                creation_failure: None,
                submitted_replaces: None,
                order_url: None,
                order: None,
                authorizations: Vec::new(),
                finalize_submitted: SubmissionState::NotSubmitted,
                finalize_rejection: None,
                next_poll_at: None,
                poll_wait_source: None,
                renewal: None,
                renewal_retry: None,
                revocation: aster_acme::revocation::RevocationRecord::default(),
            };
            let generation = slot.join(record.generation_name());
            fs::create_dir(&generation)
                .map_err(|_| failure("cannot create unique issuance generation"))?;
            private_dir(&generation)?;
            // Make the generation visible before writing private material. An interrupted
            // initialization is listed and fails closed on resume, never generates a new key.
            write_journal(&generation.join("operation.toml"), &record)?;
            write_material(&generation, &material)?;
            crate::state_file::sync_directory(&slot)
                .map_err(|_| failure("cannot sync issuance generation parent"))?;
            write_journal(&generation.join("operation.toml"), &record)?;
            Ok(RenewalPreparation::Ready(Box::new(Session::new(
                slot, generation, lease, record,
            ))))
        })
        .await
        .map_err(|_| failure("issuance initialization worker failed"))?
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
            ..
        } => check_renewal_schedule(slot, expected_in_use, *immediate),
        Initialization::Rekey {
            expected_in_use,
            key_algorithm,
            ..
        } => check_rekey(slot, expected_in_use, *key_algorithm),
        Initialization::New(_) | Initialization::Renewal(_) => Ok(None),
    }
}

fn validate_initialization(
    input: &Initialization,
    account: &AccountRecord,
) -> Result<(), IssueError> {
    match input {
        Initialization::New(request) => validate_request(request, account),
        Initialization::Renewal(_)
        | Initialization::Scheduled { .. }
        | Initialization::Rekey { .. }
            if !account.is_usable() =>
        {
            Err(failure("renewal requires an active account"))
        }
        Initialization::Renewal(_)
        | Initialization::Scheduled { .. }
        | Initialization::Rekey { .. } => Ok(()),
    }
}

pub(super) fn check_renewal_schedule(
    slot: &Path,
    expected_in_use: &str,
    immediate: bool,
) -> Result<Option<IssueRecord>, IssueError> {
    use aster_acme::renewal::admission::RenewalAdmission;
    let (in_use, records) = live_in_use(slot, expected_in_use)?;
    let now = time::OffsetDateTime::now_utc();
    match aster_acme::renewal::admission::request(&in_use, &records, immediate, now)? {
        RenewalAdmission::NotDue => Ok(Some(in_use)),
        RenewalAdmission::Start | RenewalAdmission::Resume => Ok(None),
    }
}

/// Validate the selected `in_use` generation for an explicit key change.
/// A different algorithm bypasses the saved renewal time but never replaces
/// an unfinished renewal generated for another algorithm.
pub(super) fn check_rekey(
    slot: &Path,
    expected_in_use: &str,
    key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm,
) -> Result<Option<IssueRecord>, IssueError> {
    let (in_use, records) = live_in_use(slot, expected_in_use)?;
    if in_use.key_algorithm == key_algorithm {
        // Same algorithm is not a change: keep normal due-time semantics.
        drop(records);
        return check_renewal_schedule(slot, expected_in_use, false);
    }
    let pending = records.iter().find(|record| {
        record.resume_candidate()
            && record
                .renewal_of
                .as_ref()
                .is_some_and(|previous| previous.operation_id == in_use.operation_id)
    });
    match pending {
        Some(child) if child.key_algorithm != key_algorithm => Err(failure(
            "an unfinished renewal with another key type exists; resume or remove it before changing the key type",
        )),
        _ => Ok(None),
    }
}

fn live_in_use(
    slot: &Path,
    expected_in_use: &str,
) -> Result<(IssueRecord, Vec<IssueRecord>), IssueError> {
    removal::ensure_idle(slot)?;
    let config = selection(slot)?;
    if config.cert.in_use.as_deref() != Some(expected_in_use) {
        return Err(failure(
            "in_use changed while selecting renewal; inspect cert show before retrying",
        ));
    }
    let records = read_generations(slot, &config.cert.name)?;
    let mut in_use = records
        .iter()
        .find(|record| record.operation_id == expected_in_use)
        .cloned()
        .ok_or_else(|| failure("in_use certificate is missing"))?;
    if in_use.unfinished() || !publication::NATIVE.matches(slot, &in_use)? {
        return Err(failure(
            "in_use certificate selection is inconsistent; refusing renewal",
        ));
    }
    in_use.is_in_use = true;
    Ok((in_use, records))
}

// Unfinished renewals are only resumed by a request whose key choice matches
// the material already generated; an explicit rekey never silently reuses
// material generated for another algorithm.
fn resume_existing(
    slot: &Path,
    input: &Initialization,
    record: &IssueRecord,
    lease: Arc<crate::toml_file::FileLease>,
) -> Result<RenewalPreparation, IssueError> {
    if let Initialization::Rekey { key_algorithm, .. } = input
        && record.key_algorithm != *key_algorithm
    {
        return Err(failure(
            "an unfinished renewal with another key type exists; resume or remove it before changing the key type",
        ));
    }
    let generation = slot.join(record.generation_name());
    check_material(&generation, record)?;
    Ok(RenewalPreparation::Ready(Box::new(Session::new(
        slot.to_path_buf(),
        generation,
        lease,
        record.clone(),
    ))))
}

// An explicit key change advances the definition and is persisted before
// material generation so a resumed renewal keeps the new default. Existing
// generations keep their own recorded choice.
fn advance_definition(slot: &Path, input: &Initialization) -> Result<(), IssueError> {
    let Initialization::Rekey { key_algorithm, .. } = input else {
        return Ok(());
    };
    let config = selection(slot)?;
    if config.cert.key_algorithm == *key_algorithm {
        return Ok(());
    }
    let mut updated = config;
    updated.cert.key_algorithm = *key_algorithm;
    write_selection(slot, &updated)
}

// Validate the live selection under the object lease before key generation.
fn prepare_initialization(
    slot: &Path,
    input: &Initialization,
    account: &AccountRecord,
) -> Result<Option<aster_acme::issuance::RenewalPredecessor>, IssueError> {
    match input {
        Initialization::New(_) => {
            crate::toml_file::durable_private_dir(slot)?;
        }
        Initialization::Renewal(_)
        | Initialization::Scheduled { .. }
        | Initialization::Rekey { .. } => {}
    }
    ensure_real_dir(slot)?;
    private_dir(slot)?;
    removal::ensure_idle(slot)?;
    let renewal_of = match input {
        Initialization::New(_) => None,
        Initialization::Renewal(_)
        | Initialization::Scheduled { .. }
        | Initialization::Rekey { .. } => predecessor(slot, account)?,
    };
    Ok(renewal_of)
}

// Persist the immutable key/CSR pair and digest together while the caller holds
// the certificate lease; a partially written set remains non-resumable.
fn write_material(
    generation: &Path,
    material: &certificate::CertificateMaterial,
) -> Result<(), IssueError> {
    atomic_write(&generation.join("private-key.pk8"), &material.key)
        .map_err(|_| failure("cannot persist certificate key"))?;
    atomic_write(&generation.join("request.der"), &material.csr)
        .map_err(|_| failure("cannot persist fixed CSR"))?;
    atomic_write(
        &generation.join("material.sha256"),
        material_digest(&material.key, &material.csr).as_bytes(),
    )
    .map_err(|_| failure("cannot persist key/CSR manifest"))?;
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
        .ok_or_else(|| failure("in_use generation is missing"))?;
    if Some(&record.account_url) != account.account_url.as_ref() {
        return Err(failure("renewal account URL changed"));
    }
    let chain = read_private(
        &slot.join(record.generation_name()).join("fullchain.pem"),
        1024 * 1024,
    )
    .map_err(|_| failure("in_use certificate is missing or unsafe"))?;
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
    },
    Rekey {
        name: CertificateName,
        expected_in_use: String,
        key_algorithm: aster_acme::crypto::key_algorithm::KeyAlgorithm,
    },
}

fn validate_request(request: &IssueRequest, account: &AccountRecord) -> Result<(), IssueError> {
    request.validate()?;
    if !account.is_usable() {
        return Err(failure("issuance requires an active account"));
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
                Err(StorageError::NotFound) => {}
                Err(_) => return Err(failure("unsafe certificate configuration")),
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
        Initialization::Renewal(name)
        | Initialization::Scheduled { name, .. }
        | Initialization::Rekey { name, .. } => {
            let config = selection(slot)?;
            if config.cert.name != *name
                || config.cert.account_id != account.account_id
                || config.cert.directory != account.directory_url
            {
                return Err(failure(
                    "renewal definition does not match the selected account",
                ));
            }
            if read_generations(slot, name)?
                .iter()
                .any(|record| !config.cert.matches_record(record))
            {
                return Err(failure(
                    "saved generations do not match the managed certificate definition",
                ));
            }
            // An explicit key choice is the algorithm for the new generation.
            let key_algorithm = match input {
                Initialization::Rekey { key_algorithm, .. } => *key_algorithm,
                _ => config.cert.key_algorithm,
            };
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
