//! Shared account selection for all commands; prompts only supply ordinary command arguments.

use crate::commands::account::args::AccountArgs;
use crate::{
    common::{error::CliResult, output::safe, terminal::prompt_result},
    config::DEFAULT_CA_DIRECTORY,
};
use aster_acme::storage::query::AccountQuery;
use aster_acme_cli_storage::inventory::LocalAccount;

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Register,
    Existing,
    Registered,
    Operation(aster_acme_core::account::AccountOperation),
}

/// Enumerate local choices only when a real terminal needs an unresolved target.
pub(super) async fn complete(
    options: &mut AccountArgs,
    settings: &crate::common::context::CliSettings,
    mode: Mode,
    cli: &crate::common::context::CommandContext,
) -> CliResult<()> {
    if crate::common::terminal::interactive(options.local.json) && options.selection.name.is_none()
    {
        let accounts = aster_acme_cli_storage::inventory::query_accounts(
            settings.data_dir.clone(),
            match mode {
                Mode::Register => AccountQuery::default(),
                Mode::Existing | Mode::Registered | Mode::Operation(_) => AccountQuery {
                    operation: if let Mode::Operation(operation) = mode {
                        Some(operation)
                    } else {
                        None
                    },
                    directory: options
                        .selection
                        .ca_directory
                        .as_deref()
                        .map(aster_acme_protocol::url::AcmeUrl::new)
                        .transpose()?,
                    usable: if matches!(mode, Mode::Registered) {
                        Some(true)
                    } else {
                        None
                    },
                },
            },
        )
        .await?;
        resolve(
            options,
            mode,
            &accounts,
            settings.config.default_account.as_deref(),
            crate::ca::resolve(settings.config.ca, settings.config.ca_directory.as_deref())?,
            true,
            &mut TerminalSelection {
                output: &cli.output,
            },
        )?;
    }
    Ok(())
}

pub(super) trait SelectionPrompts {
    fn choose(&mut self, message: &str, choices: Vec<String>, default: usize) -> CliResult<usize>;
    fn text(&mut self, message: &str, default: &str) -> CliResult<String>;
    fn invalid(&mut self, message: &str);
}

pub(super) struct TerminalSelection<'a> {
    output: &'a crate::common::session::OutputSession,
}

impl SelectionPrompts for TerminalSelection<'_> {
    fn choose(&mut self, message: &str, choices: Vec<String>, default: usize) -> CliResult<usize> {
        crate::common::terminal::select_index(message, &choices, default, self.output)
    }

    fn text(&mut self, message: &str, default: &str) -> CliResult<String> {
        self.output.interaction_started();
        prompt_result(
            inquire::Text::new(message)
                .with_default(default)
                .with_render_config(crate::common::terminal::prompt_style(
                    self.output.diagnostic_format().color,
                    false,
                ))
                .prompt(),
        )
    }

    fn invalid(&mut self, message: &str) {
        self.output.context(&safe(message));
    }
}

/// Explicit names bypass selection. Interactive selection ignores the default CA when
/// listing existing accounts: each one carries its own CA. An explicit CA filters choices.
pub(super) fn resolve(
    options: &mut AccountArgs,
    mode: Mode,
    accounts: &[LocalAccount],
    default_name: Option<&str>,
    default_ca: Option<&str>,
    interactive: bool,
    prompts: &mut impl SelectionPrompts,
) -> CliResult<()> {
    if options.selection.name.is_some() || !interactive {
        return Ok(());
    }
    let query = AccountQuery {
        operation: if let Mode::Operation(operation) = mode {
            Some(operation)
        } else {
            None
        },
        directory: options
            .selection
            .ca_directory
            .as_deref()
            .map(aster_acme_protocol::url::AcmeUrl::new)
            .transpose()?,
        usable: if matches!(mode, Mode::Registered) {
            Some(true)
        } else {
            None
        },
    };
    let candidates: Vec<_> = accounts
        .iter()
        .filter(|account| query.matches_fields(&account.directory, account.usable))
        .collect();
    if matches!(mode, Mode::Register) {
        let new_account = if candidates.is_empty() {
            true
        } else {
            match prompts.choose(
                "Register an account:",
                vec![
                    "Create a new account (new key and identity)".into(),
                    "Continue an existing account (reuse its saved key)".into(),
                ],
                0,
            )? {
                0 => true,
                1 => false,
                _ => return Err("Invalid registration action.".into()),
            }
        };
        if new_account {
            return create(options, accounts, default_name, default_ca, prompts);
        }
    }
    if candidates.is_empty() {
        return Err("No eligible local accounts. Register an account first or check --data-dir / --ca-directory.".into());
    }
    let choices = candidates
        .iter()
        .map(|account| {
            let state = match account.deactivation {
                aster_acme_core::account::DeactivationState::Pending => "deactivation pending",
                aster_acme_core::account::DeactivationState::Confirmed => "deactivated",
                aster_acme_core::account::DeactivationState::NotRequested => {
                    crate::commands::account::report::state_label(account.state)
                }
            };
            crate::common::selection::ChoiceLabel {
                name: &account.name,
                summary: None,
                at: account.times.registered_at,
                status: Some(state),
                marker: if Some(account.name.as_str()) == default_name {
                    Some("default")
                } else {
                    None
                },
            }
            .to_string()
        })
        .collect();
    let default = candidates
        .iter()
        .position(|account| Some(account.name.as_str()) == default_name)
        .unwrap_or(0);
    let selected = prompts.choose("Choose an existing account:", choices, default)?;
    let account = candidates
        .get(selected)
        .ok_or("Invalid account selection.")?;
    options.selection.name = Some(account.name.clone());
    Ok(())
}

/// New registration collects a fresh name; it never defaults to an occupied identity.
fn create(
    options: &mut AccountArgs,
    accounts: &[LocalAccount],
    default_name: Option<&str>,
    default_ca: Option<&str>,
    prompts: &mut impl SelectionPrompts,
) -> CliResult<()> {
    let suggested = default_name
        .filter(|name| !accounts.iter().any(|account| account.name == *name))
        .unwrap_or({
            if accounts.is_empty() {
                "default"
            } else {
                "new-account"
            }
        });
    // Retry validation in place, rather than turning a typo into a failed command.
    loop {
        let name = prompts.text("New account name (letters, digits, - or _):", suggested)?;
        if name
            .parse::<aster_acme_core::local_name::AccountName>()
            .is_err()
        {
            prompts.invalid("Use 1–64 letters, digits, hyphens or underscores.");
            continue;
        }
        if accounts.iter().any(|account| account.name == name) {
            prompts.invalid("That name is already used. Choose another name, or cancel and select the existing account.");
            continue;
        }
        options.selection.name = Some(name);
        break;
    }
    if options.selection.ca_directory.is_none() {
        loop {
            let ca = prompts.text(
                "CA (letsencrypt / zerossl / google, or full ACME directory URL):",
                default_ca.unwrap_or(DEFAULT_CA_DIRECTORY),
            )?;
            if let Ok(directory) = crate::ca::input(&ca) {
                options.selection.ca_directory = Some(directory);
                break;
            }
            prompts
                .invalid("Enter letsencrypt, zerossl, google, or a full HTTPS ACME directory URL.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
