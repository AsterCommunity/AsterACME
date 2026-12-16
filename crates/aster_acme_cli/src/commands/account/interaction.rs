//! Interactive registration decisions. Terms consent is scoped to the discovered CA URL.

use crate::common::{
    error::CliResult,
    output::safe,
    terminal::{self, Canceled, prompt_result},
};
use aster_acme::account::{AccountError, RegistrationOptions};

/// Prompt boundary keeps consent and optional-contact policy deterministic in tests.
pub(super) trait RegistrationPrompts {
    fn confirm(&mut self, message: &str) -> CliResult<bool>;
    fn email(&mut self) -> CliResult<String>;
    /// Arrow-key single choice; the default index is preselected.
    fn select(&mut self, message: &str, choices: &[String], default: usize) -> CliResult<usize>;
}

pub(super) struct TerminalPrompts<'a>(pub(super) &'a crate::common::session::OutputSession);

/// Missing update input is never interpreted as permission to clear contacts.
pub(super) fn replacement_contacts(
    contacts: Vec<String>,
    clear: bool,
    interactive: bool,
    prompts: &mut impl RegistrationPrompts,
) -> CliResult<Vec<String>> {
    match (clear, contacts.is_empty(), interactive) {
        (true, true, _) => Ok(Vec::new()),
        (true, false, _) => Err("Use --contact or --clear-contacts, not both.".into()),
        (false, false, _) => Ok(crate::commands::account::contact::normalize(contacts)?),
        (false, true, false) => Err("Specify --contact <EMAIL> or --clear-contacts.".into()),
        (false, true, true) => Ok(crate::commands::account::contact::normalize(vec![
            prompts.email()?,
        ])?),
    }
}

impl RegistrationPrompts for TerminalPrompts<'_> {
    fn confirm(&mut self, message: &str) -> CliResult<bool> {
        self.0.interaction_started();
        prompt_result(
            inquire::Confirm::new(message)
                .with_default(false)
                .with_render_config(crate::common::terminal::prompt_style(
                    self.0.diagnostic_format().color,
                    false,
                ))
                .prompt(),
        )
    }

    fn email(&mut self) -> CliResult<String> {
        self.0.interaction_started();
        prompt_result(
            inquire::Text::new("Contact email:")
                .with_render_config(crate::common::terminal::prompt_style(
                    self.0.diagnostic_format().color,
                    false,
                ))
                .with_placeholder("you@example.com")
                .with_help_message("Optional CA contact; saved locally for future registrations.")
                .with_validator(|input: &str| {
                    Ok(
                        match crate::commands::account::contact::normalize(vec![input.to_owned()]) {
                            Ok(_) => inquire::validator::Validation::Valid,
                            Err(_) => inquire::validator::Validation::Invalid(
                                "Enter one email address, e.g. you@example.com.".into(),
                            ),
                        },
                    )
                })
                .prompt(),
        )
    }

    fn select(&mut self, message: &str, choices: &[String], default: usize) -> CliResult<usize> {
        terminal::select_index(message, choices, default, self.0)
    }
}

/// Explicit CLI/config/local contacts bypass the question. Declining optional contact
/// continues registration without an address; canceling the prompt stops the operation.
/// Returns whether an interactive address should be persisted as a config default.
pub(super) fn contact(
    options: &mut RegistrationOptions,
    interactive: bool,
    prompts: &mut impl RegistrationPrompts,
) -> CliResult<bool> {
    if !interactive || !options.contacts.is_empty() {
        return Ok(false);
    }
    if !prompts.confirm("Add a contact email for this account? (optional)")? {
        return Ok(false);
    }
    options.contacts = crate::commands::account::contact::normalize(vec![prompts.email()?])?;
    Ok(true)
}

/// A previous acceptance is reusable only for the exact current terms URL. `--yes`
/// is deliberately absent: account reuse confirmation must never imply terms consent.
/// Draft-ietf-acme-profiles (<https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles>):
/// interactive default-profile selection from the CA's advertised list.
/// Blank input keeps the CA default; the answer must be an advertised name.
/// Draft-ietf-acme-profiles interactive default-profile selection: one
/// arrow-key menu over the advertised names plus an explicit skip entry.
pub(super) fn profile_choice(
    advertised: Option<&std::collections::BTreeMap<String, String>>,
    prompts: &mut impl RegistrationPrompts,
) -> CliResult<Option<String>> {
    let Some(advertised) = advertised.filter(|map| !map.is_empty()) else {
        return Ok(None);
    };
    let names = advertised.keys().cloned().collect::<Vec<_>>();
    // CA-provided names/descriptions are untrusted terminal text: escape the
    // display labels, while selection still indexes the original names.
    let mut choices = names
        .iter()
        .map(
            |name| match advertised.get(name).filter(|text| !text.is_empty()) {
                Some(description) => format!(
                    "{} — {}",
                    crate::common::output::safe(name),
                    crate::common::output::safe(description)
                ),
                None => crate::common::output::safe(name),
            },
        )
        .collect::<Vec<_>>();
    choices.push("(no default; the CA default applies)".to_owned());
    let selection = prompts.select("Default certificate profile:", &choices, 0)?;
    Ok(if selection < names.len() {
        Some(names[selection].clone())
    } else {
        None
    })
}

pub(super) fn terms(
    options: &mut RegistrationOptions,
    current: Option<&String>,
    accepted: Option<&String>,
    interactive: bool,
    prompts: &mut impl RegistrationPrompts,
) -> CliResult<()> {
    let Some(current) = current else {
        return Ok(());
    };
    if options.terms_accepted || accepted == Some(current) {
        return Ok(());
    }
    if !interactive {
        return Err(AccountError::TermsRequired(current.clone()).into());
    }
    let message = format!("CA terms: {}\nDo you agree to these terms?", safe(current));
    if !prompts.confirm(&message)? {
        return Err(Box::new(Canceled));
    }
    options.terms_accepted = true;
    Ok(())
}

/// Preference scope chosen by the interactive `account update` menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UpdateScope {
    Contacts,
    Profile,
    TermsDelegation,
}

/// One arrow-key menu over the three preference scopes plus an explicit cancel
/// entry; Esc shares the cancellation path with the Cancel entry.
pub(super) fn update_scope_choice(
    prompts: &mut impl RegistrationPrompts,
) -> CliResult<Option<UpdateScope>> {
    let choices = [
        "Contact addresses",
        "Default certificate profile",
        "Automatic terms updates",
        "Cancel",
    ]
    .map(str::to_owned);
    let selection = prompts.select("Update which account preference?", &choices, 0)?;
    Ok(update_scope_for_index(selection))
}

/// Pure index mapping keeps the menu labels and their scopes aligned without a terminal.
fn update_scope_for_index(index: usize) -> Option<UpdateScope> {
    match index {
        0 => Some(UpdateScope::Contacts),
        1 => Some(UpdateScope::Profile),
        2 => Some(UpdateScope::TermsDelegation),
        _ => None,
    }
}

/// Ask for the separate durable trust delegation after current terms consent.
/// `--yes` and non-interactive output never reach this prompt.
pub(super) fn auto_accept_terms_updates(
    options: &mut RegistrationOptions,
    current: Option<&String>,
    already_authorized: bool,
    interactive: bool,
    yes: bool,
    prompts: &mut impl RegistrationPrompts,
) -> CliResult<()> {
    if current.is_none()
        || options.auto_accept_terms_updates
        || already_authorized
        || !interactive
        || yes
    {
        return Ok(());
    }
    if prompts.confirm("Automatically accept future CA terms updates?")? {
        options.auto_accept_terms_updates = true;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
