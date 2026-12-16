//! Account execution injects storage and signers; offline reads never construct HTTP clients.

use crate::commands::account::{
    args::{AccountArgs, AccountCommand},
    report::{AccountReport, LocalAccountReport},
};
use crate::common::{
    context::{AccountSelection, CliContext, CliSettings},
    error::CliResult,
};
use aster_acme::storage::account::{AccountKeyStore, AccountStore};
use aster_acme::storage::query::AccountQuery;
use aster_acme::{
    account::{AccountError, AccountService, RegistrationOptions},
    crypto::{ExternalAccountCredentials, JwsSigner},
};
use std::sync::Arc;

enum Operation {
    Register,
    Recover,
    Show { verify: bool, profiles: bool },
    Default,
    Remove { deactivate: bool },
}

impl Operation {
    fn key_access(
        &self,
        algorithm: Option<aster_acme::crypto::key_algorithm::KeyAlgorithm>,
    ) -> aster_acme::storage::account::KeyAccess {
        match self {
            Self::Register => aster_acme::storage::account::KeyAccess::Create(algorithm),
            Self::Recover | Self::Show { .. } | Self::Default | Self::Remove { .. } => {
                aster_acme::storage::account::KeyAccess::Existing
            }
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "Account command dispatch keeps operation admission and shared context setup together"
)]
pub(crate) async fn execute(
    command: AccountCommand,
    cli: &crate::common::context::CommandContext,
) -> CliResult<AccountReport> {
    let (mut options, operation) = match command {
        AccountCommand::Update(args) => {
            let mut options = AccountArgs::from(args.network.clone());
            let context = crate::commands::account::mutation::context(
                &mut options,
                aster_acme_core::account::AccountOperation::Update,
                cli,
            )
            .await?;
            let transport = context.transport_options(&options.http)?;
            return crate::commands::account::mutation::update(args, &context, transport, cli)
                .await;
        }
        AccountCommand::RotateKey(args) => {
            return crate::commands::account::mutation::rotate_key(args, cli).await;
        }
        AccountCommand::List(args) => return list(args, cli).await,
        AccountCommand::Remove(args) => {
            let deactivate = args.deactivate;
            (AccountArgs::from(args), Operation::Remove { deactivate })
        }
        AccountCommand::Register(options) => (AccountArgs::from(options), Operation::Register),
        AccountCommand::Recover(options) => (AccountArgs::from(options), Operation::Recover),
        AccountCommand::Show {
            options,
            verify,
            profiles,
        } => (
            AccountArgs::from(options),
            Operation::Show { verify, profiles },
        ),
        AccountCommand::Default(options) => (AccountArgs::from(options), Operation::Default),
    };
    let settings = CliSettings::load(options.local.data_dir.as_deref()).await?;
    let mode = match operation {
        Operation::Register => crate::commands::account::selection::Mode::Register,
        Operation::Recover | Operation::Show { .. } | Operation::Remove { .. } => {
            crate::commands::account::selection::Mode::Existing
        }
        Operation::Default => crate::commands::account::selection::Mode::Registered,
    };
    crate::commands::account::selection::complete(&mut options, &settings, mode, cli).await?;
    if matches!(operation, Operation::Default) && options.selection.name.is_none() {
        return Err(
            "Specify account default <NAME> or --name <NAME>, or use an interactive terminal to select an account."
                .into(),
        );
    }
    let context = settings.account(&options.selection).await?;
    match operation {
        Operation::Register => {}
        Operation::Recover
        | Operation::Show { .. }
        | Operation::Default
        | Operation::Remove { .. } => {
            context.require_account().await?;
        }
    }
    if matches!(operation, Operation::Remove { deactivate: false }) {
        return remove(context, &options, cli).await;
    }
    // Check before loading/creating keys, changing contacts, or constructing HTTP.
    // Both registered accounts and interrupted pending identities require explicit reuse.
    let reused =
        matches!(operation, Operation::Register) && context.store.metadata().await?.is_some();
    if reused {
        crate::common::terminal::confirm_write(
            &format!(
                "Local account '{}' already exists for {}. Reuse its saved key and resume/query that account? This will not create a separate identity.",
                crate::common::output::safe(&context.name),
                crate::common::output::safe(context.directory.as_str()),
            ),
            options.yes,
            &cli.output,
        )?;
    }
    if let Operation::Default = operation {
        return switch(context).await;
    }
    if let Operation::Show {
        verify: false,
        profiles: false,
    } = operation
    {
        return offline(&context).await;
    }
    let name = context.name.clone();
    let signer = context
        .store
        .signer(
            &context.directory,
            &name,
            operation.key_access(options.register.key_algorithm),
        )
        .await?;
    if let Operation::Remove { deactivate: true } = operation {
        // Deactivate first (irreversible CA state), then local removal; the
        // deactivation report is the outcome — removal failure still errors.
        let report = deactivate(&context, signer, &options, cli).await?;
        remove(context, &options, cli).await?;
        return Ok(report);
    }
    match operation {
        Operation::Show { verify, profiles } => {
            let transport = context.transport_options(&options.http)?;
            let client = Arc::new(
                cli.http
                    .discover(context.directory.clone(), transport.clone())
                    .await?,
            );
            if verify {
                AccountService::new(client.clone(), context.store.clone())
                    .inspect(signer.as_ref())
                    .await?;
            }
            if profiles {
                return Ok(
                    crate::commands::account::mutation::profiles_listing_from_client(
                        &context, &client,
                    ),
                );
            }
            local(&context, signer.as_ref(), name, verify).await
        }
        operation => {
            let transport = context.transport_options(&options.http)?;
            remote(context, signer, options, operation, reused, transport, cli).await
        }
    }
}

/// Verification is sequential and bounded per request. Each failure is a row result,
/// so one unavailable CA does not discard the rest of the local account inventory.
async fn list(
    args: crate::commands::account::args::ListArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<AccountReport> {
    let settings = CliSettings::load(args.local.data_dir.as_deref()).await?;
    let mut accounts = aster_acme_cli_storage::inventory::query_accounts(
        settings.data_dir.clone(),
        AccountQuery::default(),
    )
    .await?;
    let verification = if args.verify {
        let mut results = Vec::with_capacity(accounts.len());
        for account in &mut accounts {
            let selected = AccountSelection {
                name: Some(account.name.clone()),
                ca_directory: None,
            };
            let result = async {
                let context = settings.clone().account(&selected).await?;
                let signer = context
                    .store
                    .signer(
                        &context.directory,
                        &context.name,
                        aster_acme::storage::account::KeyAccess::Existing,
                    )
                    .await?;
                let transport = context.transport_options(&args.http)?;
                let client = Arc::new(cli.http.discover(context.directory, transport).await?);
                let observed = AccountService::new(client, context.store.clone())
                    .inspect(signer.as_ref())
                    .await?;
                let saved = context
                    .store
                    .metadata()
                    .await?
                    .ok_or("account metadata disappeared after verification")?;
                Ok::<_, Box<dyn std::error::Error>>((observed, saved))
            }
            .await;
            let (status, error) = match result {
                Ok((observed, saved)) => {
                    *account = aster_acme_cli_storage::inventory::LocalAccount::from_record(
                        account.name.clone(),
                        saved,
                    );
                    (Some(observed.status), None)
                }
                Err(error) => (
                    None,
                    Some(crate::common::error::diagnostic(error.as_ref()).0),
                ),
            };
            results.push(crate::commands::account::report::AccountVerification {
                name: account.name.clone(),
                status,
                error,
            });
        }
        Some(results)
    } else {
        None
    };
    Ok(AccountReport::List {
        accounts,
        default: settings
            .config
            .default_account
            .unwrap_or_else(|| "default".into()),
        verification,
    })
}

/// Local removal deliberately never initializes HTTP or decodes the private key.
async fn remove(
    context: CliContext,
    options: &AccountArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<AccountReport> {
    let confirmed = context
        .store
        .metadata()
        .await?
        .ok_or("No local account record exists for this name.")?;
    let root = context
        .config_path
        .parent()
        .ok_or("Data directory is missing.")?;
    crate::common::terminal::confirm_action(
        &format!(
            "Remove local account\n  Name: {}\n  CA: {}\n  Directory: {}\n\nLocal metadata and the account private key will be deleted.\nThis does not deactivate the account at the CA or revoke certificates.\nWithout a backup of this key, access to the CA account will be lost.",
            crate::common::output::safe(&context.name),
            crate::common::output::safe(context.directory.as_str()),
            crate::common::output::safe(
                &root
                    .join("accounts")
                    .join(&context.name)
                    .display()
                    .to_string()
            ),
        ),
        "Remove this local account?",
        options.yes,
        &cli.output,
    )?;
    context.store.remove(&confirmed).await?;
    crate::config::clear_removed_default(context.config_path, context.name.clone()).await
        .map_err(|error| format!("Local account was removed, but default-account configuration cleanup failed: {error}"))?;
    Ok(AccountReport::Removed {
        name: context.name,
        directory: context.directory,
    })
}

/// Confirm from local metadata before discovery, then let the protocol service persist
/// its intent under the operation lock. No unknown account URL is recovered implicitly.
async fn deactivate(
    context: &CliContext,
    signer: Arc<dyn JwsSigner>,
    options: &AccountArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<AccountReport> {
    let thumbprint = signer.jwk()?.thumbprint()?;
    let record = context
        .store
        .load(&context.directory, &thumbprint)
        .await?
        .ok_or(AccountError::AccountDoesNotExist)?;
    let account_url = record
        .account_url
        .clone()
        .ok_or(AccountError::AccountDoesNotExist)?;
    match record
        .action(aster_acme_core::account::AccountOperation::Deactivate)
        .map_err(AccountError::from)?
    {
        aster_acme_core::account::AccountAction::AlreadyDeactivated => {
            return Ok(AccountReport::Deactivated {
                name: context.name.clone(),
                verified: false,
                account: aster_acme::account::AcmeAccount {
                    key_algorithm: record.key_algorithm,
                    times: record.times,
                    account_id: record.account_id,
                    directory_url: context.directory.clone(),
                    account_url,
                    status: aster_acme_core::protocol::AccountStatus::Deactivated,
                    contacts: record.server_contacts.unwrap_or_default(),
                    recovered: false,
                },
            });
        }
        aster_acme_core::account::AccountAction::SendDeactivation => {}
        aster_acme_core::account::AccountAction::Inspect
        | aster_acme_core::account::AccountAction::LookupExisting
        | aster_acme_core::account::AccountAction::Select
        | aster_acme_core::account::AccountAction::Update
        | aster_acme_core::account::AccountAction::SendKeyChange
        | aster_acme_core::account::AccountAction::ReconcileKeyChange
        | aster_acme_core::account::AccountAction::FinalizeKeyChange => {
            return Err(AccountError::InvalidResponse.into());
        }
    }
    crate::common::terminal::confirm_action(
        &format!(
            "Permanently deactivate account\n  Name: {}\n  CA: {}\n  Account URL: {}\n\nThis cannot be undone.\nThe account key will no longer authorize ACME requests.\nAfter the CA confirms deactivation, the local key and metadata are deleted as part of this command.",
            crate::common::output::safe(&context.name),
            crate::common::output::safe(context.directory.as_str()),
            crate::common::output::safe(account_url.as_str()),
        ),
        "Deactivate this account?",
        options.yes,
        &cli.output,
    )?;
    let transport = context.transport_options(&options.http)?;
    let client = Arc::new(
        cli.http
            .discover(context.directory.clone(), transport)
            .await?,
    );
    let account = AccountService::new(client, context.store.clone())
        .deactivate(signer.as_ref())
        .await?;
    Ok(AccountReport::Deactivated {
        name: context.name.clone(),
        account,
        verified: true,
    })
}

/// Switching validates a registered local identity and edits only the shared configuration.
async fn switch(context: CliContext) -> CliResult<AccountReport> {
    let target = context.name.clone();
    let signer = context
        .store
        .signer(
            &context.directory,
            &target,
            aster_acme::storage::account::KeyAccess::Existing,
        )
        .await?;
    let thumbprint = signer.jwk()?.thumbprint()?;
    let _lease = context
        .store
        .lock_account(&context.directory, &thumbprint)
        .await?;
    let record = context
        .store
        .load(&context.directory, &thumbprint)
        .await?
        .ok_or("No local registration record exists.")?;
    if !record.is_usable() {
        return Err("Switch requires a registered local account with no pending deactivation or inactive status.".into());
    }
    crate::config::persist(context.config_path, Some(target.clone()), None).await?;
    Ok(AccountReport::Switched {
        name: target,
        directory: context.directory,
    })
}

async fn offline(context: &CliContext) -> CliResult<AccountReport> {
    let expected = context.require_account().await?;
    let _lease = context
        .store
        .lock_account(&context.directory, &expected.key_thumbprint)
        .await?;
    let record = context
        .store
        .load(&context.directory, &expected.key_thumbprint)
        .await?;
    Ok(AccountReport::Local(LocalAccountReport {
        verified: false,
        name: context.name.clone(),
        directory: context.directory.clone(),
        key_thumbprint: expected.key_thumbprint,
        record,
    }))
}

/// Read a consistent local snapshot; no discovery, recovery, or metadata refresh occurs.
async fn local(
    context: &CliContext,
    signer: &dyn JwsSigner,
    name: String,
    verified: bool,
) -> CliResult<AccountReport> {
    let thumbprint = signer.jwk()?.thumbprint()?;
    let _lease = context
        .store
        .lock_account(&context.directory, &thumbprint)
        .await?;
    let record = context.store.load(&context.directory, &thumbprint).await?;
    if let Some(record) = &record
        && (record.directory_url != context.directory || record.key_thumbprint != thumbprint)
    {
        return Err(AccountError::IdentityMismatch.into());
    }
    Ok(AccountReport::Local(LocalAccountReport {
        verified,
        name,
        directory: context.directory.clone(),
        key_thumbprint: thumbprint,
        record,
    }))
}

#[expect(
    clippy::too_many_lines,
    reason = "Remote account execution keeps discovery, consent and service reporting together"
)]
async fn remote(
    context: CliContext,
    signer: Arc<dyn JwsSigner>,
    options: AccountArgs,
    operation: Operation,
    reused: bool,
    transport: aster_acme::transport::TransportOptions,
    cli: &crate::common::context::CommandContext,
) -> CliResult<AccountReport> {
    let name = context.name.clone();
    let yes = options.yes;
    let interactive = crate::common::terminal::interactive(options.local.json);
    let account_user_agent = options.http.user_agent.clone();
    let mut persist_contacts = !options.register.contact.is_empty();
    let requested_profile_flag = options.register.profile.clone();
    let thumbprint = signer.jwk()?.thumbprint()?;
    let saved = context.store.load(&context.directory, &thumbprint).await?;
    if matches!(operation, Operation::Register)
        && let Some(saved) = &saved
    {
        saved
            .action(aster_acme_core::account::AccountOperation::Register)
            .map_err(AccountError::from)?;
    }
    let mut registration = match operation {
        Operation::Register => Some(registration_options(
            options,
            context.config.contact.clone(),
        )?),
        Operation::Recover
        | Operation::Show { .. }
        | Operation::Default
        | Operation::Remove { .. } => None,
    };
    if let Some(registration) = &mut registration {
        // Existing local input is preferable to asking again when no global default exists.
        if registration.contacts.is_empty()
            && let Some(saved) = &saved
        {
            registration.contacts.clone_from(&saved.contacts);
        }
        persist_contacts |= crate::commands::account::interaction::contact(
            registration,
            interactive,
            &mut crate::commands::account::interaction::TerminalPrompts(&cli.output),
        )?;
    }
    save_registration_intent(
        &context,
        signer.as_ref(),
        registration.as_ref(),
        persist_contacts,
        account_user_agent,
    )
    .await?;
    let directory = context.directory.clone();
    let client = Arc::new(cli.http.discover(directory.clone(), transport).await?);
    if let Some(registration) = &mut registration {
        if saved
            .as_ref()
            .is_some_and(|record| record.auto_accept_terms_updates)
        {
            // Persisted delegation is explicit consent for a changed directory URL.
            registration.terms_accepted = true;
        }
        crate::commands::account::interaction::terms(
            registration,
            client.directory().meta.terms_of_service.as_ref(),
            saved
                .as_ref()
                .and_then(|record| record.accepted_terms_url.as_ref()),
            interactive,
            &mut crate::commands::account::interaction::TerminalPrompts(&cli.output),
        )?;
        crate::commands::account::interaction::auto_accept_terms_updates(
            registration,
            client.directory().meta.terms_of_service.as_ref(),
            saved
                .as_ref()
                .is_some_and(|record| record.auto_accept_terms_updates),
            interactive,
            yes,
            &mut crate::commands::account::interaction::TerminalPrompts(&cli.output),
        )?;
    }
    // Draft-ietf-acme-profiles
    // (https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles): validate
    // an explicit default profile before creating the account, and offer the
    // advertised list interactively. The choice is local metadata; the CA is
    // never told about it.
    let mut requested_profile = requested_profile_flag.clone();
    if matches!(operation, Operation::Register) {
        let advertised = client.directory().meta.profiles.clone();
        if let Some(profile) = &requested_profile {
            match &advertised {
                None => {
                    return Err(format!(
                        "CA directory does not advertise certificate profiles; profile {profile:?} cannot be saved. Register without --profile, then set it with account update --profile once the CA advertises profiles."
                    )
                    .into());
                }
                Some(advertised) if !advertised.contains_key(profile) => {
                    return Err(format!(
                        "CA directory does not advertise profile {profile:?}; available: {}",
                        advertised.keys().cloned().collect::<Vec<_>>().join(", ")
                    )
                    .into());
                }
                Some(_) => {}
            }
        } else if interactive {
            requested_profile = crate::commands::account::interaction::profile_choice(
                advertised.as_ref(),
                &mut crate::commands::account::interaction::TerminalPrompts(&cli.output),
            )?;
        }
    }
    let auto_accept_requested = registration
        .as_ref()
        .is_some_and(|options| options.auto_accept_terms_updates);
    let auto_accept_already_authorized = saved
        .as_ref()
        .is_some_and(|record| record.auto_accept_terms_updates);
    let terms_changed_before_registration = client
        .directory()
        .meta
        .terms_of_service
        .as_ref()
        .is_some_and(|current| {
            saved
                .as_ref()
                .and_then(|record| record.accepted_terms_url.as_ref())
                .is_none_or(|accepted| accepted != current)
        });
    let auto_accept_applied_to_existing = saved
        .as_ref()
        .is_some_and(|record| record.account_url.is_some())
        && terms_changed_before_registration
        && (auto_accept_requested || auto_accept_already_authorized);
    let store = context.store.clone();
    let service = AccountService::new(client, context.store);
    let account = match operation {
        Operation::Register => {
            service
                .register_or_recover(
                    signer.as_ref(),
                    registration.ok_or("Missing registration options.")?,
                )
                .await?
        }
        Operation::Recover => service.recover(signer.as_ref()).await?,
        Operation::Show { .. } | Operation::Default | Operation::Remove { .. } => {
            return Err("Local command was dispatched to the network executor.".into());
        }
    };
    let action = match operation {
        Operation::Register => {
            crate::config::default_after_registration(context.config_path, name.clone())
                .await
                .map_err(|error| {
                    format!("Account registered, but saving its default selection failed: {error}")
                })?;
            crate::commands::account::report::RemoteAction::Register
        }
        Operation::Recover => crate::commands::account::report::RemoteAction::Recover,
        Operation::Show { .. } | Operation::Default | Operation::Remove { .. } => {
            return Err("Unexpected remote action.".into());
        }
    };
    // Draft-ietf-acme-profiles: persist the operator's default-profile choice
    // selected above; local metadata only, never transmitted to the CA.
    if matches!(operation, Operation::Register)
        && let Some(profile) = &requested_profile
    {
        let thumbprint = signer.jwk()?.thumbprint()?;
        let lease = store.lock_account(&directory, &thumbprint).await?;
        let mut record = store
            .load(&directory, &thumbprint)
            .await?
            .ok_or("Local account identity record is missing.")?;
        record.preferred_profile = Some(profile.clone());
        AccountStore::save(store.as_ref(), &record, &lease).await?;
    }
    Ok(AccountReport::Remote {
        action,
        name,
        account,
        auto_accepted_terms: matches!(
            action,
            crate::commands::account::report::RemoteAction::Register
        ) && auto_accept_applied_to_existing,
        reused,
    })
}

/// Persist local input before discovery so transient HTTP failures cannot lose it.
/// This does not claim the CA has accepted a contact or changed an existing account.
async fn save_registration_intent(
    context: &CliContext,
    signer: &dyn JwsSigner,
    registration: Option<&RegistrationOptions>,
    persist_contacts: bool,
    user_agent: Option<String>,
) -> CliResult<()> {
    if persist_contacts && let Some(registration) = registration {
        crate::config::persist(
            context.config_path.clone(),
            None,
            Some(registration.contacts.clone()),
        )
        .await?;
    }
    if let Some(registration) = registration
        && (!registration.contacts.is_empty() || user_agent.is_some())
    {
        // Discovery failure must not lose local input; this is not CA acceptance.
        let thumbprint = signer.jwk()?.thumbprint()?;
        let lease = context
            .store
            .lock_account(&context.directory, &thumbprint)
            .await?;
        let mut record = context
            .store
            .load(&context.directory, &thumbprint)
            .await?
            .ok_or("Local account identity record is missing.")?;
        if !registration.contacts.is_empty() {
            record.contacts.clone_from(&registration.contacts);
        }
        if user_agent.is_some() {
            record.user_agent = user_agent;
        }
        AccountStore::save(context.store.as_ref(), &record, &lease).await?;
    }
    Ok(())
}

pub(super) fn registration_options(
    options: AccountArgs,
    default_contacts: Vec<String>,
) -> CliResult<RegistrationOptions> {
    let external_account = match (options.register.eab_kid, options.register.eab_key_file) {
        (Some(kid), Some(path)) => {
            use std::io::Read as _;
            let file = std::fs::File::open(path)?;
            if !file.metadata()?.is_file() {
                return Err("EAB key must be a regular file.".into());
            }
            let mut secret = zeroize::Zeroizing::new(String::new());
            file.take(8193).read_to_string(&mut secret)?;
            if secret.len() > 8192 {
                return Err("EAB key file exceeds 8 KiB.".into());
            }
            Some(ExternalAccountCredentials::new(&kid, secret.trim())?)
        }
        (None, None) => None,
        _ => return Err("EAB requires both --eab-kid and --eab-key-file.".into()),
    };
    Ok(RegistrationOptions {
        contacts: crate::commands::account::contact::normalize(
            if options.register.contact.is_empty() {
                default_contacts
            } else {
                options.register.contact
            },
        )?,
        terms_accepted: options.register.accept_terms || options.register.auto_accept_new_terms,
        auto_accept_terms_updates: options.register.auto_accept_new_terms,
        external_account,
    })
}

#[cfg(test)]
mod tests;
