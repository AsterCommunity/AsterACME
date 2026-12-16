//! Provider report presentation.
use crate::commands::provider::report::{CleanupStatus, CleanupView, ProfileView, ProviderReport};
use crate::common::{
    error::CliResult,
    output::{MessageKind, Style, field, safe, styled},
    session::Format,
};

pub(crate) fn render(report: &ProviderReport, format: Format) -> CliResult<String> {
    if format.json {
        return Ok(serde_json::to_string_pretty(report)?);
    }
    let (heading, profile) = match report {
        ProviderReport::Removed(name) => {
            return Ok(format!(
                "{} Removed provider profile {}.",
                MessageKind::Success.badge(format.color),
                safe(name)
            ));
        }
        ProviderReport::Cleanup { entries, status } => {
            return Ok(render_cleanup(entries, *status, format.color));
        }
        ProviderReport::Backends(backends) => {
            let mut rows = vec![["BACKEND ID".into(), "NAME".into(), "CONFIGURATION".into()]];
            for backend in backends {
                rows.push([
                    backend.id.into(),
                    backend.label.into(),
                    backend
                        .fields
                        .iter()
                        .map(|field| field.name)
                        .collect::<Vec<_>>()
                        .join(", "),
                ]);
            }
            return Ok(
                crate::common::table::listing(&rows, format.color, |_, _| Style::Plain).join("\n"),
            );
        }
        ProviderReport::Listed(profiles) => return Ok(render_listing(profiles, format.color)),
        ProviderReport::Added(profile) => ("Added DNS provider profile.", profile),
        ProviderReport::Updated(profile) => ("Updated DNS provider profile.", profile),
        ProviderReport::Shown(profile) => ("DNS provider profile:", profile),
    };
    let mut lines = vec![styled(heading, Style::BoldCyan, format.color)];
    lines.extend(detail_lines(profile, format.color)?);
    Ok(lines.join("\n").trim_end().to_owned())
}

fn render_listing(profiles: &[ProfileView], color: bool) -> String {
    if profiles.is_empty() {
        return "No DNS provider profiles configured.".into();
    }
    let mut rows = vec![["NAME".into(), "BACKEND".into(), "ALLOWED ZONES".into()]];
    for profile in profiles {
        rows.push([
            profile.name.clone(),
            profile.backend_id.clone(),
            if profile.allowed_zones.is_empty() {
                "all (unrestricted)".into()
            } else {
                profile.allowed_zones.join(", ")
            },
        ]);
    }
    crate::common::table::listing(&rows, color, |_, column| {
        if column == 0 {
            Style::Green
        } else {
            Style::Plain
        }
    })
    .join("\n")
}

pub(super) fn detail_lines(profile: &ProfileView, color: bool) -> CliResult<Vec<String>> {
    let mut lines = vec![
        field(
            "Name:",
            &styled(&safe(&profile.name), Style::BoldGreen, color),
            color,
        ),
        field(
            "Requested TTL (seconds):",
            &match profile.ttl_seconds {
                aster_acme_dns::RequestedTtl::ServiceDefault => {
                    "0 (DNS service default)".to_owned()
                }
                aster_acme_dns::RequestedTtl::Seconds(seconds) => seconds.to_string(),
            },
            color,
        ),
        field("Backend:", &safe(&profile.backend_id), color),
        field(
            "Backend config version:",
            &profile.backend_config_version.to_string(),
            color,
        ),
    ];
    if !profile.executable.as_os_str().is_empty() {
        lines.push(field(
            "Executable:",
            &safe(&profile.executable.to_string_lossy()),
            color,
        ));
    }
    lines.push(field(
        "Profile file:",
        &safe(&profile.profile_path.to_string_lossy()),
        color,
    ));
    lines.push(field(
        "Allowed zones:",
        &if profile.allowed_zones.is_empty() {
            "all (unrestricted)".to_owned()
        } else {
            safe(&profile.allowed_zones.join(", "))
        },
        color,
    ));
    lines.push(field(
        "Profile version:",
        &profile.profile_version.to_string(),
        color,
    ));
    lines.push(field("Custom values:", &profile.custom_values, color));
    if !profile.args.is_empty() {
        lines.push(field(
            "Arguments:",
            &safe(&serde_json::to_string(&profile.args)?),
            color,
        ));
    }
    Ok(lines)
}

fn render_cleanup(entries: &[CleanupView], status: CleanupStatus, color: bool) -> String {
    if entries.is_empty() {
        return if status == CleanupStatus::Incomplete {
            "Provider cleanup deadline expired before all matching requests were examined.".into()
        } else {
            "No terminal DNS publication cleanup is pending for this provider.".into()
        };
    }
    let mut lines = entries
        .iter()
        .map(|item| {
            format!(
                "{} {}: {}{}",
                if item.completed {
                    MessageKind::Success
                } else {
                    MessageKind::Warning
                }
                .badge(color),
                safe(&item.certificate),
                if item.completed {
                    "cleanup complete"
                } else {
                    "cleanup pending"
                },
                item.error
                    .as_ref()
                    .map_or(String::new(), |error| format!(": {}", safe(error)))
            )
        })
        .collect::<Vec<_>>();
    if status == CleanupStatus::Incomplete {
        lines.push(format!(
            "{} Provider cleanup did not examine all matching requests before its deadline.",
            MessageKind::Error.badge(color)
        ));
    }
    lines.join("\n")
}
