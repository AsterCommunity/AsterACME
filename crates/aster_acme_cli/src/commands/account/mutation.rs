//! Confirmed account mutations share selection, normalization, and service boundaries.
use crate::commands::account::{
    args::{AccountArgs, RotateKeyArgs},
    interaction::update_scope_choice,
    report::AccountReport,
};
use crate::common::output;
use crate::common::{
    context::{CliContext, CliSettings},
    error::CliResult,
    terminal,
};
use aster_acme::account::{AccountError, AccountService};
use aster_acme::crypto::JwsSigner;
use aster_acme::storage::account::{AccountKeyStore, AccountRotationStore, AccountStore};
use std::sync::Arc;

async fn context(
    options: &mut AccountArgs,
    operation: aster_acme_core::account::AccountOperation,
    cli: &crate::common::context::CommandContext,
) -> CliResult<CliContext> {
    let settings = CliSettings::load(options).await?;
    crate::commands::account::selection::complete(
        options,
        &settings,
        crate::commands::account::selection::Mode::Operation(operation),
        cli,
    )
    .await?;
    let context = settings.account(options).await?;
    context.require_account().await?;
    Ok(context)
}

/// Translate the menu outcome into the update intent flags; leaving the menu
/// without a scope (the Cancel entry or Esc) cancels the whole update.
fn scope_intent(
    scope: Option<crate::commands::account::interaction::UpdateScope>,
) -> CliResult<(bool, bool, bool)> {
    use crate::commands::account::interaction::UpdateScope;
    match scope {
        Some(UpdateScope::Contacts) => Ok((true, false, false)),
        Some(UpdateScope::Profile) => Ok((false, true, false)),
        Some(UpdateScope::TermsDelegation) => Ok((false, false, true)),
        None => Err(crate::common::terminal::Canceled.into()),
    }
}

pub(super) async fn update(
    args: crate::commands::account::args::UpdateArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<AccountReport> {
    let mut options = AccountArgs::from(args.network.clone());
    let context = context(
        &mut options,
        aster_acme_core::account::AccountOperation::Update,
        cli,
    )
    .await?;
    let transport = context.transport_options(&options)?;
    update_with_transport(args, &context, transport, cli).await
}

/// Command body after account selection; `transport` is injected so the
/// loopback test harness can exercise the production path unchanged.
/// Resolve the replacement contact list from flags or the interactive prompt.
fn replacement_contacts(
    args: &crate::commands::account::args::UpdateArgs,
    output: &crate::common::session::OutputSession,
) -> CliResult<Vec<String>> {
    crate::commands::account::interaction::replacement_contacts(
        args.contact.clone(),
        args.clear_contacts,
        terminal::interactive(args.network.local.json),
        &mut crate::commands::account::interaction::TerminalPrompts(output),
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "Update dispatch keeps scope admission, contact persistence and profile selection in one auditable flow"
)]
pub(super) async fn update_with_transport(
    args: crate::commands::account::args::UpdateArgs,
    context: &CliContext,
    transport: aster_acme::transport::TransportOptions,
    cli: &crate::common::context::CommandContext,
) -> CliResult<AccountReport> {
    // Explicit flags may combine all scopes; without flags the terminal menu
    // picks exactly one scope.
    let terms_flag = if args.auto_accept_new_terms {
        Some(true)
    } else if args.clear_auto_accept_new_terms {
        Some(false)
    } else {
        None
    };
    let explicit_profile_set = args.profile.is_some();
    let profile_target = if args.clear_profile {
        None
    } else {
        args.profile.clone()
    };
    let interactive = terminal::interactive(args.network.local.json);
    let mut wants_contacts = args.contact_set() || args.clear_contacts;
    let mut wants_profile = args.profile_set() || args.clear_profile;
    let mut terms_scope = terms_flag.is_some();
    let mut profile_target = profile_target;
    if !wants_contacts && !wants_profile && terms_flag.is_none() {
        if !interactive {
            return Err(
                "Specify contacts with --contact/--clear-contacts, a profile with --profile/--clear-profile, or future terms delegation with --auto-accept-new-terms/--clear-auto-accept-new-terms.".into(),
            );
        }
        let (scope_contacts, scope_profile, scope_terms) = scope_intent(update_scope_choice(
            &mut crate::commands::account::interaction::TerminalPrompts(&cli.output),
        )?)?;
        wants_contacts = scope_contacts;
        wants_profile = scope_profile;
        terms_scope = scope_terms;
    }
    let signer = context
        .store
        .signer(
            &context.directory,
            &context.name,
            aster_acme::storage::account::KeyAccess::Existing,
        )
        .await?;
    let record = context
        .store
        .load(&context.directory, &signer.jwk()?.thumbprint()?)
        .await?
        .ok_or(AccountError::AccountDoesNotExist)?;
    record
        .action(aster_acme_core::account::AccountOperation::Update)
        .map_err(AccountError::from)?;
    let terms_target = terms_flag.unwrap_or(!record.auto_accept_terms_updates);
    // Every directory-backed validation happens BEFORE the first side effect
    // (the contact mutation), so an unreachable or disagreeing CA leaves the
    // account untouched instead of half-applying the update.
    let preflight = update_preflight(
        context,
        transport.clone(),
        wants_profile && !args.clear_profile,
        terms_scope && terms_target,
        profile_target.as_deref(),
        cli,
    )
    .await?;
    let mut outcome = crate::commands::account::report::UpdateOutcome {
        name: context.name.clone(),
        contacts: None,
        profile: None,
        terms: None,
    };
    if wants_contacts {
        let contacts = replacement_contacts(&args, &cli.output)?;
        terminal::confirm_action(
            &format!(
                "Update account contacts\n  Name: {}\n  CA: {}\n  Contacts: {}",
                output::safe(&context.name),
                output::safe(context.directory.as_str()),
                if contacts.is_empty() {
                    "(clear all)".into()
                } else {
                    output::safe(&contacts.join(", "))
                }
            ),
            "Replace these contacts?",
            args.yes,
            &cli.output,
        )?;
        outcome.contacts =
            Some(submit_contacts(context, signer.clone(), contacts, transport.clone(), cli).await?);
    }
    if wants_profile {
        if interactive && profile_target.is_none() && !explicit_profile_set && !args.clear_profile {
            profile_target = interactive_profile_selection(
                record.preferred_profile.as_deref(),
                preflight.advertised_profiles.as_ref(),
                cli,
            )?;
        }
        match save_profile_preference(
            context,
            signer.as_ref(),
            profile_target,
            preflight.advertised_profiles.as_ref(),
            args.yes,
            cli,
        )
        .await
        {
            Ok(change) => outcome.profile = Some(change),
            Err(error) => {
                return Err(partial_update_error(
                    &outcome,
                    "the profile preference update did not complete",
                    error,
                ));
            }
        }
    }
    if terms_scope {
        match apply_terms_change(
            context,
            &signer,
            &record,
            terms_target,
            args.yes && terms_flag.is_some(),
            &preflight,
            cli,
        )
        .await
        {
            Ok(change) => outcome.terms = Some(change),
            Err(error) => {
                return Err(partial_update_error(
                    &outcome,
                    "the terms delegation update did not complete",
                    error,
                ));
            }
        }
    }
    Ok(AccountReport::Updated(outcome))
}

/// Directory-backed inputs for one update: the advertised profile map and the
/// CA's current terms value, read once before any mutation.
struct UpdatePreflight {
    advertised_profiles: Option<std::collections::BTreeMap<String, String>>,
    advertised_terms: Option<String>,
    terms_directory_checked: bool,
}

/// Validate what the CA must confirm before anything changes. Profile names are
/// checked against the advertisement; enabling the terms delegation requires the
/// live directory's current terms value and fails closed without one.
async fn update_preflight(
    context: &CliContext,
    transport: aster_acme::transport::TransportOptions,
    profiles: bool,
    terms_enable: bool,
    profile_target: Option<&str>,
    cli: &crate::common::context::CommandContext,
) -> CliResult<UpdatePreflight> {
    if !profiles && !terms_enable {
        return Ok(UpdatePreflight {
            advertised_profiles: None,
            advertised_terms: None,
            terms_directory_checked: false,
        });
    }
    let client = cli
        .http
        .discover(context.directory.clone(), transport)
        .await
        .map_err(|error| -> Box<dyn std::error::Error> {
            if terms_enable {
                Box::new(crate::common::error::ContextError {
                    context: "Cannot enable automatic terms updates: the CA directory could not be read to confirm its current terms".into(),
                    source: Box::new(error),
                })
            } else {
                error.into()
            }
        })?;
    let advertised_profiles = if profiles {
        let advertised = client.directory().meta.profiles.clone();
        // Draft-ietf-acme-profiles: an invalid name is rejected before any
        // mutation, so the update never half-applies.
        if let Some(target) = profile_target {
            validate_profile_advertisement(advertised.as_ref(), target)?;
        }
        advertised
    } else {
        None
    };
    Ok(UpdatePreflight {
        advertised_profiles,
        // Reading the directory for a profile never grants terms consent.
        advertised_terms: if terms_enable {
            client.directory().meta.terms_of_service.clone()
        } else {
            None
        },
        terms_directory_checked: terms_enable,
    })
}

/// Late-failure context: name the scopes that already took effect before the
/// failed one, so a committed CA mutation keeps its evidence in the error.
fn partial_update_error(
    applied: &crate::commands::account::report::UpdateOutcome,
    failed: &str,
    error: Box<dyn std::error::Error>,
) -> Box<dyn std::error::Error> {
    let mut context = String::new();
    if applied.contacts.is_some() {
        context.push_str("Contacts were updated at the CA; ");
    }
    if applied.profile.is_some() {
        context.push_str("the default profile was saved; ");
    }
    context.push_str(failed);
    Box::new(crate::common::error::ContextError {
        context,
        source: error,
    })
}

/// Toggle the durable future-terms delegation under a lease. Enabling accepts
/// the preflight-read directory terms value; disabling is pure local metadata.
/// Neither path sends a CA account update, so this never claims the CA accepted
/// anything.
async fn apply_terms_change(
    context: &CliContext,
    signer: &Arc<dyn JwsSigner>,
    snapshot: &aster_acme::account::AccountRecord,
    target: bool,
    confirmed: bool,
    preflight: &UpdatePreflight,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::account::report::TermsChange> {
    let directory_checked = preflight.terms_directory_checked;
    let advertised_terms = preflight.advertised_terms.clone();
    let accepted = snapshot
        .accepted_terms_url
        .as_ref()
        .map_or_else(|| "(none saved)".to_owned(), |url| output::safe(url));
    let advertised = advertised_terms.as_ref().map_or_else(
        || {
            if directory_checked {
                "not advertised".to_owned()
            } else {
                "not checked".to_owned()
            }
        },
        |url| output::safe(url),
    );
    let details = if target {
        format!(
            "Enable automatic CA terms updates\n  Name: {}\n  CA: {}\n  Current CA terms: {}\n  Previously accepted: {}\n\nThis accepts the CA's current terms and lets unattended account checks accept future terms URL changes without review.\nThe CA account is not modified; the consent is stored locally.",
            output::safe(&context.name),
            output::safe(context.directory.as_str()),
            advertised,
            accepted,
        )
    } else {
        format!(
            "Disable automatic CA terms updates\n  Name: {}\n  CA: {}\n  Accepted terms URL (retained): {}\n\nFuture terms URL changes will block unattended account checks until you review them.",
            output::safe(&context.name),
            output::safe(context.directory.as_str()),
            accepted,
        )
    };
    terminal::confirm_action(
        &details,
        if target {
            "Enable automatic terms updates?"
        } else {
            "Disable automatic terms updates?"
        },
        confirmed,
        &cli.output,
    )?;
    let thumbprint = signer.jwk()?.thumbprint()?;
    let lease = context
        .store
        .lock_account(&context.directory, &thumbprint)
        .await?;
    let mut record = context
        .store
        .load(&context.directory, &thumbprint)
        .await?
        .ok_or(AccountError::AccountDoesNotExist)?;
    if record.directory_url != context.directory
        || record.key_thumbprint != thumbprint
        || record.key_algorithm != signer.algorithm()
    {
        return Err(AccountError::IdentityMismatch.into());
    }
    record
        .action(aster_acme_core::account::AccountOperation::Update)
        .map_err(AccountError::from)?;
    let previous = record.auto_accept_terms_updates;
    if previous != snapshot.auto_accept_terms_updates {
        return Err("Automatic CA terms delegation changed while this update was awaiting confirmation; the concurrently saved delegation was preserved. Rerun account update to review the current authorization.".into());
    }
    record.auto_accept_terms_updates = target;
    if target {
        if record.accepted_terms_url != snapshot.accepted_terms_url
            && advertised_terms
                .as_ref()
                .is_none_or(|url| record.accepted_terms_url.as_ref() != Some(url))
        {
            return Err("Accepted CA terms changed while this update was awaiting confirmation; the concurrently saved value was preserved. Rerun account update to review the current terms.".into());
        }
        if let Some(url) = &advertised_terms {
            record.accepted_terms_url = Some(url.clone());
        }
    }
    AccountStore::save(context.store.as_ref(), &record, &lease)
        .await
        .map_err(|error| crate::common::error::ContextError {
            context: "Could not confirm that the terms delegation was saved; inspect account show before retrying".into(),
            source: Box::new(error),
        })?;
    Ok(crate::commands::account::report::TermsChange {
        previous,
        current: record.auto_accept_terms_updates,
        accepted_terms_url: record.accepted_terms_url,
        advertised_terms_url: advertised_terms,
        directory_checked,
    })
}

/// Draft-ietf-acme-profiles interactive default-profile selection: the
/// advertised names plus an explicit clear, or cancellation without a change.
fn interactive_profile_selection(
    current_default: Option<&str>,
    advertised: Option<&std::collections::BTreeMap<String, String>>,
    cli: &crate::common::context::CommandContext,
) -> CliResult<Option<String>> {
    let Some(advertised) = advertised.filter(|map| !map.is_empty()) else {
        return Err(
            "CA directory does not advertise certificate profiles; nothing to select. Remove the profile preference with --clear-profile.".into(),
        );
    };
    // CA-provided names are untrusted terminal text: escape the display
    // labels, while selection indexes the original names unchanged.
    let names = advertised.keys().cloned().collect::<Vec<_>>();
    let mut choices = names
        .iter()
        .map(|name| output::safe(name))
        .collect::<Vec<_>>();
    choices.push("(no default; the CA default applies)".to_owned());
    // Preselect the account's current default so plain confirmation keeps it.
    let default = names
        .iter()
        .position(|name| Some(name.as_str()) == current_default)
        .unwrap_or(0);
    let selection = terminal::select_index_or_back(
        "Default certificate profile:",
        &choices,
        default,
        &cli.output,
    )?
    .ok_or(crate::common::terminal::Canceled)?;
    Ok(if selection < names.len() {
        Some(names[selection].clone())
    } else {
        None
    })
}

/// Validate a named preference against preflight, or clear it without HTTP.
/// Reload under the lease after confirmation so concurrent metadata is retained.
async fn save_profile_preference(
    context: &CliContext,
    signer: &dyn JwsSigner,
    target: Option<String>,
    advertised: Option<&std::collections::BTreeMap<String, String>>,
    confirmed: bool,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::account::report::ProfileChange> {
    if let Some(profile) = &target {
        // The advertisement was validated before the contact mutation ran;
        // reaching here means the CA was reachable and the name checked out.
        validate_profile_advertisement(advertised, profile)?;
    }
    terminal::confirm_action(
        &format!(
            "Set account default profile\n  Name: {}\n  CA: {}\n  Profile: {}",
            output::safe(&context.name),
            output::safe(context.directory.as_str()),
            target
                .as_deref()
                .map_or_else(|| "(none; the CA default applies)".to_owned(), output::safe,),
        ),
        "Save this profile preference?",
        confirmed,
        &cli.output,
    )?;
    let thumbprint = signer.jwk()?.thumbprint()?;
    let lease = context
        .store
        .lock_account(&context.directory, &thumbprint)
        .await?;
    let mut record = context
        .store
        .load(&context.directory, &thumbprint)
        .await?
        .ok_or(AccountError::AccountDoesNotExist)?;
    if record.key_algorithm != signer.algorithm() {
        return Err(AccountError::IdentityMismatch.into());
    }
    record
        .action(aster_acme_core::account::AccountOperation::Update)
        .map_err(AccountError::from)?;
    let previous = record.preferred_profile.clone();
    record.preferred_profile.clone_from(&target);
    AccountStore::save(context.store.as_ref(), &record, &lease)
        .await
        .map_err(|error| crate::common::error::ContextError {
            context: "Could not confirm that the profile preference was saved; inspect account show before retrying".into(),
            source: Box::new(error),
        })?;
    Ok(crate::commands::account::report::ProfileChange {
        previous,
        current: target,
    })
}

/// Validate an explicit registration profile against a directory response:
/// `Err` names the requested profile and every advertised alternative.
/// `Ok` on `None` means the CA default applies.
/// Build the Profiles report from an already-discovered client. Split out of
/// the Show arm so the loopback harness can exercise it with an explicit
/// loopback-permitting transport.
pub(super) fn profiles_listing_from_client(
    context: &CliContext,
    client: &aster_acme::transport::AcmeClient,
) -> AccountReport {
    AccountReport::Profiles {
        directory: context.directory.clone(),
        profiles: client.directory().meta.profiles.clone(),
    }
}

pub(crate) fn validate_profile_advertisement(
    advertised: Option<&std::collections::BTreeMap<String, String>>,
    profile: &str,
) -> CliResult<()> {
    match advertised {
        None => Err(format!(
            "CA directory does not advertise certificate profiles; profile {profile:?} cannot be saved. Register without --profile, then set it with account update --profile once the CA advertises profiles (account show --profiles lists the advertisement)."
        )
        .into()),
        Some(advertised) if !advertised.contains_key(profile) => Err(format!(
            "CA directory does not advertise profile {profile:?}; available: {}",
            advertised.keys().cloned().collect::<Vec<_>>().join(", ")
        )
        .into()),
        Some(_) => Ok(()),
    }
}

pub(super) async fn submit_contacts(
    context: &CliContext,
    signer: Arc<dyn aster_acme::crypto::JwsSigner>,
    contacts: Vec<String>,
    transport: aster_acme::transport::TransportOptions,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::account::report::ContactsUpdate> {
    let client = Arc::new(
        cli.http
            .discover(context.directory.clone(), transport)
            .await.map_err(|error| crate::common::error::ContextError {
                context: "Contacts were not submitted to the CA; directory discovery failed before any contact mutation".into(),
                source: Box::new(error),
            })?,
    );
    let account = AccountService::new(client, context.store.clone())
        .update_contacts(signer.as_ref(), contacts)
        .await?;
    Ok(crate::commands::account::report::ContactsUpdate { account })
}

pub(super) async fn rotate_key(
    args: RotateKeyArgs,
    cli: &crate::common::context::CommandContext,
) -> CliResult<AccountReport> {
    let mut options = AccountArgs::from(args.network);
    let context = context(
        &mut options,
        aster_acme_core::account::AccountOperation::RotateKey,
        cli,
    )
    .await?;
    // Opening a rotation session validates the existing old/staged key identity without
    // generating material. Release it before user input; service revalidates under lease.
    let checked = context.store.rotation(&context.directory).await?;
    let expected = checked.record();
    let old_algorithm = checked.old_signer().algorithm();
    let new_label = match args.key_algorithm {
        Some(algorithm) => algorithm.as_str(),
        None if checked.record().key_rotation.is_some() => "saved staged key",
        None => old_algorithm.as_str(),
    };
    drop(checked);
    terminal::confirm_action(
        &format!(
            "Rotate account signing key\n  Name: {}\n  CA: {}\n  Key type: {} → {}\n\nThe new key will replace this account's signing key.\nAn unfinished rotation will be reconciled using its saved new key.",
            output::safe(&context.name),
            output::safe(context.directory.as_str()),
            old_algorithm.as_str(),
            new_label
        ),
        "Rotate or reconcile this key?",
        args.yes,
        &cli.output,
    )?;
    if expected.key_rotation.as_ref().is_some_and(|rotation| {
        rotation.phase == aster_acme_core::account::KeyRotationPhase::Confirmed
    }) {
        let record = AccountService::finalize_confirmed_rotation(
            context.store.as_ref(),
            &context.directory,
            &expected,
            args.key_algorithm,
        )
        .await?;
        return Ok(AccountReport::KeyRotated {
            name: context.name,
            record,
        });
    }
    let transport = context.transport_options(&options)?;
    let client = Arc::new(cli.http.discover(context.directory, transport).await?);
    let record = AccountService::new(client, context.store.clone())
        .rotate_key(context.store.as_ref(), args.key_algorithm, Some(&expected))
        .await?;
    Ok(AccountReport::KeyRotated {
        name: context.name,
        record,
    })
}

#[cfg(test)]
mod tests;
