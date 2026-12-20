//! Account presentation: distinguish local lifecycle from a fresh CA response.

use crate::commands::account::report::{
    AccountReport, LocalAccountReport, deactivation_label, state_label,
};
use crate::commands::account::report::{Deactivation, LocalState};
use crate::common::output::Style;
use crate::common::time::timestamp;
use crate::common::{
    error::CliResult,
    output::{field, safe, styled},
};

use crate::common::session::Format;

pub(crate) fn render(report: &AccountReport, format: Format) -> CliResult<String> {
    if format.json {
        return Ok(serde_json::to_string_pretty(
            &crate::commands::account::output::Output::from(report),
        )?);
    }
    let color = format.color;
    Ok(match report {
        AccountReport::KeyRotated { name, .. } => {
            success(&format!("Rotated key for account {}.", safe(name)), color)
        }
        AccountReport::Removed { name, .. } => {
            success(&format!("Removed local account {}.", safe(name)), color)
        }
        AccountReport::Local(local) => local_text(local, color),
        AccountReport::Remote {
            name,
            account,
            reused,
            action,
            auto_accepted_terms,
        } => {
            use crate::commands::account::report::RemoteAction;
            match action {
                RemoteAction::Register | RemoteAction::Recover => {
                    let verb = match action {
                        RemoteAction::Register if *reused => "Reused",
                        RemoteAction::Register
                            if account.recovery == aster_acme::account::Recovery::Recovered =>
                        {
                            "Recovered existing"
                        }
                        RemoteAction::Register => "Registered",
                        RemoteAction::Recover => "Recovered",
                    };
                    let status = match &account.status {
                        aster_acme_core::protocol::AccountStatus::Valid => String::new(),
                        other => format!(" Status: {}.", safe(other.as_str())),
                    };
                    let message = if *auto_accepted_terms {
                        format!(
                            "{verb} account {}.{status} Automatically accepted the updated CA terms and saved future-update consent.",
                            safe(name)
                        )
                    } else {
                        format!("{verb} account {}.{status}", safe(name))
                    };
                    success(&message, color)
                }
            }
        }
        AccountReport::List {
            accounts,
            default,
            verification,
        } => list_text(accounts, default, verification.as_deref(), color),
        AccountReport::Deactivated { name, verified, .. } => success(
            &format!(
                "{} account {}.",
                if *verified {
                    "Deactivated"
                } else {
                    "Already deactivated"
                },
                safe(name)
            ),
            color,
        ),
        AccountReport::Switched { name, .. } => {
            success(&format!("Default account: {}.", safe(name)), color)
        }
        AccountReport::Profiles {
            directory,
            profiles,
        } => profiles_text(directory, profiles.as_ref()),
        AccountReport::Updated(outcome) => {
            let mut sections: Vec<String> = Vec::new();
            if let Some(contacts) = &outcome.contacts {
                sections.push(contacts_text(&outcome.name, &contacts.account, color));
            }
            if let Some(profile) = &outcome.profile {
                sections.push(profile_preference_text(
                    &outcome.name,
                    profile.previous.as_ref(),
                    profile.current.as_ref(),
                    color,
                ));
            }
            if let Some(terms) = &outcome.terms {
                sections.push(terms_delegation_text(
                    &outcome.name,
                    DelegationTransition::from_states(terms.previous, terms.current),
                    terms.accepted_terms_url.as_ref(),
                    terms.advertised_terms_url.as_ref(),
                    terms.directory_checked,
                    color,
                ));
            }
            sections.join("\n")
        }
    })
}

/// CA-confirmed contacts text: the echoed account state is the evidence.
fn contacts_text(name: &str, account: &aster_acme::account::AcmeAccount, color: bool) -> String {
    let status = match &account.status {
        aster_acme_core::protocol::AccountStatus::Valid => String::new(),
        other => format!(" Status: {}.", safe(other.as_str())),
    };
    success(
        &format!("Updated contacts for account {}.{status}", safe(name)),
        color,
    )
}

/// Draft-ietf-acme-profiles listing; an empty advertisement states the CA default.
fn profiles_text(
    directory: &aster_acme_protocol::url::AcmeUrl,
    profiles: Option<&std::collections::BTreeMap<String, String>>,
) -> String {
    let Some(map) = profiles.filter(|map| !map.is_empty()) else {
        return format!(
            "Certificate profiles: the CA at {} advertises none; new orders use the CA default.",
            safe(directory.as_str())
        );
    };
    let mut text = String::from("Certificate profiles advertised by ");
    text.push_str(&safe(directory.as_str()));
    text.push(':');
    for (name, description) in map {
        let (name, description) = (name.as_str(), description.as_str());
        text.push_str("\n  ");
        text.push_str(&safe(name));
        if !description.is_empty() {
            text.push_str(" — ");
            text.push_str(&safe(description));
        }
    }
    text.push_str("\nSet an account default with account update --profile, or select per issue with cert issue --profile.");
    text
}

/// Preference change text; cleared and set states share one honest sentence.
fn profile_preference_text(
    name: &str,
    previous: Option<&String>,
    current: Option<&String>,
    color: bool,
) -> String {
    let describe = |value: Option<&String>| match value {
        Some(profile) => safe(profile),
        None => "(none; the CA default applies)".to_owned(),
    };
    if current.is_none() {
        success(
            &format!(
                "Cleared account {} default profile (was {}).",
                safe(name),
                describe(previous)
            ),
            color,
        )
    } else {
        success(
            &format!(
                "Account {} default profile: {} (was {}). Explicit cert issue --profile still wins; saved certificates keep their own selection.",
                safe(name),
                describe(current),
                describe(previous)
            ),
            color,
        )
    }
}

/// Delegation state transition being reported; each state has its own wording.
#[derive(Clone, Copy)]
enum DelegationTransition {
    Enabled,
    AlreadyEnabled,
    Disabled,
    AlreadyDisabled,
}

impl DelegationTransition {
    fn from_states(previous: bool, current: bool) -> Self {
        match (previous, current) {
            (false, true) => Self::Enabled,
            (true, true) => Self::AlreadyEnabled,
            (true, false) => Self::Disabled,
            (false, false) => Self::AlreadyDisabled,
        }
    }
}

/// Terms delegation text: consent is stored locally, so it never claims a CA sync.
fn terms_delegation_text(
    name: &str,
    transition: DelegationTransition,
    accepted: Option<&String>,
    advertised: Option<&String>,
    directory_checked: bool,
    color: bool,
) -> String {
    let accepted = accepted.map_or_else(|| "(none saved)".to_owned(), |url| safe(url));
    let notice = if directory_checked && advertised.is_none() {
        " The CA publishes no terms today; no new URL was accepted and any saved URL is retained."
    } else {
        ""
    };
    let message = match transition {
        DelegationTransition::Enabled => format!(
            "Account {} now accepts future CA terms updates automatically; accepted terms URL: {}. This is local consent only; the terms delegation itself sent no CA account request.{notice}",
            safe(name),
            accepted
        ),
        DelegationTransition::AlreadyEnabled => format!(
            "Account {} already accepts future CA terms updates automatically; accepted terms URL: {}.{notice}",
            safe(name),
            accepted
        ),
        DelegationTransition::Disabled => format!(
            "Account {} no longer accepts future CA terms updates automatically. The saved accepted terms URL ({}) is retained; future changes require explicit consent.",
            safe(name),
            accepted
        ),
        DelegationTransition::AlreadyDisabled => format!(
            "Account {} was already set to not accept future CA terms updates automatically.",
            safe(name)
        ),
    };
    success(&message, color)
}

fn success(message: &str, color: bool) -> String {
    format!(
        "{} {message}",
        crate::common::output::MessageKind::Success.badge(color)
    )
}

fn rotation_label(phase: aster_acme_core::account::KeyRotationPhase) -> &'static str {
    match phase {
        aster_acme_core::account::KeyRotationPhase::Prepared => "key rotation prepared",
        aster_acme_core::account::KeyRotationPhase::Pending => "key rotation pending",
        aster_acme_core::account::KeyRotationPhase::Confirmed => "key commit pending",
    }
}

/// Pad plain cells before applying ANSI so highlighting never changes alignment.
fn list_text(
    accounts: &[aster_acme_cli_storage::inventory::LocalAccount],
    default: &str,
    verification: Option<&[crate::commands::account::report::AccountVerification]>,
    color: bool,
) -> String {
    if accounts.is_empty() {
        return "No local accounts. Use account register to create one.".into();
    }
    let mut rows = vec![[
        // Two columns are reserved for the default marker in every data row.
        "  NAME".into(),
        "CA".into(),
        "KEY TYPE".into(),
        "LOCAL STATE".into(),
        if verification.is_some() {
            "CA STATUS".into()
        } else {
            "LAST CA STATUS".into()
        },
        "DEACTIVATION".into(),
        "REGISTERED AT (UTC)".into(),
        "STATUS AT (UTC)".into(),
        "LAST USED (UTC)".into(),
    ]];
    for account in accounts {
        let status = match verification
            .and_then(|results| results.iter().find(|result| result.name == account.name))
        {
            Some(result) => result
                .status
                .as_ref()
                .map_or_else(|| "verification failed".into(), ToString::to_string),
            None => account
                .last_status
                .as_ref()
                .map_or_else(|| "not observed".into(), ToString::to_string),
        };
        rows.push([
            format!(
                "{} {}",
                if account.name == default { "*" } else { " " },
                safe(&account.name)
            ),
            safe(account.directory.as_str()),
            account.key_algorithm.as_str().into(),
            match account.lifecycle.rotation() {
                Some(rotation) => rotation_label(rotation.phase).into(),
                None => state_label(LocalState::from(&account.lifecycle)).into(),
            },
            safe(&status),
            deactivation_label(Deactivation::from(&account.lifecycle)).into(),
            timestamp(account.times.registered_at),
            timestamp(account.times.last_status_at),
            timestamp(account.times.last_used_at),
        ]);
    }
    let mut lines = vec![if verification.is_some() {
        "Accounts (* = configured default; per-account verification below):".into()
    } else {
        "Local accounts (* = configured default; remote status not verified):".into()
    }];
    for (index, line) in crate::common::table::align(&rows, None)
        .into_iter()
        .enumerate()
    {
        lines.push(styled(
            &line,
            if index == 0 {
                Style::BoldCyan
            } else {
                Style::BoldGreen
            },
            color && (index == 0 || accounts[index - 1].name == default),
        ));
    }
    if !accounts.iter().any(|account| account.name == default) {
        lines.push(format!(
            "Configured default '{}' has no local account record.",
            safe(default)
        ));
    }
    if let Some(results) = verification {
        for result in results {
            if let Some(error) = &result.error {
                lines.push(format!("  {}: {}", safe(&result.name), safe(error)));
            }
        }
    }
    lines.join("\n")
}

fn time_lines(times: aster_acme::account::AccountTimes, color: bool) -> [String; 3] {
    [
        field(
            "First registered locally:",
            &timestamp(times.registered_at),
            color,
        ),
        field(
            "Last CA status at:",
            &timestamp(times.last_status_at),
            color,
        ),
        field("Last used at:", &timestamp(times.last_used_at), color),
    ]
}

fn local_state(local: &LocalAccountReport, color: bool) -> String {
    let (label, style) = match local
        .record
        .as_ref()
        .map(|record| LocalState::from(&record.lifecycle))
    {
        Some(LocalState::Registered) => ("registered", Style::Green),
        Some(LocalState::RegistrationPending) => ("registration_pending", Style::Yellow),
        None => ("key_only", Style::Yellow),
    };
    styled(label, style, color)
}

#[expect(
    clippy::too_many_lines,
    reason = "Account details are rendered together in display order"
)]
fn local_text(local: &LocalAccountReport, color: bool) -> String {
    let mut lines = vec![
        format!(
            "{} Account {}",
            crate::common::output::MessageKind::Info.badge(color),
            safe(&local.name)
        ),
        field("CA:", &safe(local.directory.as_str()), color),
        field(
            "Key type:",
            local
                .record
                .as_ref()
                .map_or("unknown", |record| record.key_algorithm.as_str()),
            color,
        ),
        field("Key thumbprint:", &safe(&local.key_thumbprint), color),
        field("Local state:", &local_state(local, color), color),
        field(
            "Default profile:",
            &local
                .record
                .as_ref()
                .and_then(|record| record.preferred_profile.as_deref())
                .map_or_else(|| "(none; the CA default applies)".into(), safe),
            color,
        ),
    ];
    if let Some(record) = &local.record {
        if let Some(user_agent) = &record.user_agent {
            lines.push(field("User-Agent:", &safe(user_agent), color));
        }
        if let Some(rotation) = record.lifecycle.rotation() {
            lines.push(field(
                "Key rotation:",
                &styled(
                    &format!(
                        "{}. Use account rotate-key to resume.",
                        rotation_label(rotation.phase)
                    ),
                    Style::Yellow,
                    color,
                ),
                color,
            ));
        }
        lines.push(field("Account ID:", &safe(&record.account_id), color));
        lines.extend(time_lines(record.times, color));
        if let Some(status) = &record.last_status {
            lines.push(field(
                "Last CA status:",
                &account_status(status, color),
                color,
            ));
        }
        let deactivation = Deactivation::from(&record.lifecycle);
        let deactivation_style = match deactivation {
            Deactivation::NotRequested => Style::Green,
            Deactivation::Pending => Style::Yellow,
            Deactivation::Confirmed => Style::Red,
        };
        lines.push(field(
            "Deactivation:",
            &styled(deactivation_label(deactivation), deactivation_style, color),
            color,
        ));
        if let Some(url) = record.lifecycle.url() {
            lines.push(field("Account:", &safe(url.as_str()), color));
        }
        for contact in &record.contacts {
            lines.push(field("Configured contact:", &safe(contact), color));
        }
        match &record.server_contacts {
            Some(contacts) if contacts.is_empty() => {
                lines.push(field("CA contacts:", "empty in the last response", color));
            }
            Some(contacts) => {
                for contact in contacts {
                    lines.push(field("Last CA contact:", &safe(contact), color));
                }
            }
            None => lines.push(field("CA contacts:", "not provided", color)),
        }
        if let Some(url) = &record.accepted_terms_url {
            lines.push(field("Accepted terms:", &safe(url), color));
        }
        lines.push(field(
            "Automatic terms updates:",
            if record.auto_accept_terms_updates {
                "enabled"
            } else {
                "disabled"
            },
            color,
        ));
    }
    let (query, query_style) = if local.verified {
        ("account refreshed", Style::Green)
    } else {
        ("not performed (local data only)", Style::Yellow)
    };
    lines.push(field(
        "CA query:",
        &styled(query, query_style, color),
        color,
    ));
    lines.join("\n")
}

fn account_status(status: &aster_acme_core::protocol::AccountStatus, color: bool) -> String {
    use aster_acme_core::protocol::AccountStatus;
    let style = match status {
        AccountStatus::Valid => Style::Green,
        AccountStatus::Deactivated | AccountStatus::Revoked | AccountStatus::Unknown(_) => {
            Style::Red
        }
    };
    styled(&safe(status.as_str()), style, color)
}

#[cfg(test)]
pub(super) mod tests;
