//! Inspection report presentation; no side effects.

use crate::commands::cert::render::details::{
    authorization_lines, renewal_lines, request_lines, revocation_lines,
};
use crate::commands::cert::render::{domain_summary, request_status};
use crate::commands::cert::report::{Inspected, Listing, Unreadable};
use crate::common::error::CliResult;
use crate::common::output;
use crate::common::output::Style;
use crate::common::output::field;
use crate::common::session::Format;
use crate::common::time::timestamp;
use aster_acme::issuance::{Generation, IssueRecord};
use aster_acme_core::revocation::RevocationState;
use serde::Serialize;

#[derive(Serialize)]
pub(in crate::commands::cert::render) struct OrderView<'a> {
    #[serde(flatten)]
    operation: &'a IssueRecord,
    expired_locally: bool,
    renewal_due: bool,
    in_use: bool,
    ca_query: CaQuery,
    revocation_source: RevocationSource,
}

/// These observations describe this invocation, not the entire saved certificate.
#[derive(Serialize)]
pub(in crate::commands::cert::render) struct CaQuery {
    order_refreshed: bool,
    authorizations_refreshed: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::commands::cert::render) enum RevocationSource {
    LocalState,
    SavedCaResponse,
}

impl From<RevocationState> for RevocationSource {
    fn from(state: RevocationState) -> Self {
        match state {
            RevocationState::NotRequested | RevocationState::Pending => Self::LocalState,
            RevocationState::Confirmed => Self::SavedCaResponse,
        }
    }
}

impl RevocationSource {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::LocalState => "local state",
            Self::SavedCaResponse => "saved CA response",
        }
    }
}

/// A `cert list --json` row: a generation, or a certificate that cannot be
/// read with its error object.
#[derive(Serialize)]
#[serde(untagged)]
enum ListRow<'a> {
    Generation(OrderView<'a>),
    Unreadable {
        name: &'a str,
        error: &'a Unreadable,
    },
}

/// One row per listed generation, and one per certificate whose saved state
/// cannot be read. JSON shows the latter as an error object.
pub(in crate::commands::cert) fn list(listing: &Listing, format: Format) -> CliResult<String> {
    let Listing {
        generations,
        unreadable,
    } = listing;
    if format.json {
        let rows = generations
            .iter()
            .map(|inspected| ListRow::Generation(order_view(inspected, false)))
            .chain(unreadable.iter().map(|unreadable| ListRow::Unreadable {
                name: &unreadable.name,
                error: unreadable,
            }))
            .collect::<Vec<_>>();
        return Ok(serde_json::to_string_pretty(&rows)?);
    }
    if generations.is_empty() && unreadable.is_empty() {
        return Ok("No saved certificate requests.".into());
    }
    let mut lines = if generations.is_empty() {
        Vec::new()
    } else {
        table(generations, format.color)
    };
    for unreadable in unreadable {
        lines.push(format!(
            "{}: cannot be read: {}",
            output::safe(&unreadable.name),
            unreadable.message
        ));
    }
    Ok(lines.join("\n"))
}

fn table(generations: &[Inspected], color: bool) -> Vec<String> {
    let now = time::OffsetDateTime::now_utc();
    let mut rows = vec![[
        "NAME".into(),
        "IDENTIFIERS".into(),
        "KEY TYPE".into(),
        "REQUESTED (UTC)".into(),
        "STATUS".into(),
        "ORDER STATUS".into(),
        "CERT EXPIRES (UTC)".into(),
        "NEXT RENEWAL (UTC)".into(),
        "ACCOUNT".into(),
    ]];
    for Inspected { generation, .. } in generations {
        let record = &generation.record;
        rows.push([
            output::safe(record.name.as_str()),
            domain_summary(record),
            record.key_algorithm.as_str().into(),
            timestamp(Some(record.created_at)),
            request_status(record, generation.selection, now).into(),
            record
                .order
                .as_ref()
                .map_or_else(|| "not observed".into(), |order| order.status.to_string()),
            timestamp(record.certificate_not_after()),
            timestamp(
                record
                    .renewal
                    .as_ref()
                    .filter(|_| {
                        generation.in_use()
                            && matches!(record.revocation.state(), RevocationState::NotRequested)
                    })
                    .map(|plan| plan.renew_at),
            ),
            output::safe(&record.account_name),
        ]);
    }
    let mut lines =
        vec!["Local certificates (CA order status from saved observations; times in UTC):".into()];
    lines.extend(crate::common::table::listing(
        &rows,
        color,
        |row, column| match column {
            4 => local_status_style(&generations[row].generation.record, now),
            5 => order_status_style(
                generations[row]
                    .generation
                    .record
                    .order
                    .as_ref()
                    .map(|order| &order.status),
            ),
            _ => Style::Plain,
        },
    ));
    lines.push(output::tips(
        "Use cert show <NAME> for request IDs, CA details and saved validation requirements.",
        color,
    ));
    lines
}

pub(in crate::commands::cert::render) fn local_status_style(
    record: &IssueRecord,
    now: time::OffsetDateTime,
) -> Style {
    match record.revocation.state() {
        RevocationState::Confirmed => Style::Red,
        RevocationState::Pending => Style::Yellow,
        RevocationState::NotRequested => {
            use aster_acme::issuance::{IssueStatus, TerminalReason, Uncertainty};
            match record.status(now) {
                IssueStatus::Completed => Style::Green,
                IssueStatus::Active
                | IssueStatus::Uncertain(Uncertainty::LocationMissing)
                | IssueStatus::Terminal(TerminalReason::Expired) => Style::Yellow,
                IssueStatus::Terminal(_)
                | IssueStatus::Uncertain(Uncertainty::OutcomeUnknown(_)) => Style::Red,
            }
        }
    }
}

pub(in crate::commands::cert::render) fn order_status_style(
    status: Option<&aster_acme_core::protocol::OrderStatus>,
) -> Style {
    use aster_acme_core::protocol::OrderStatus;
    match status {
        Some(OrderStatus::Valid) => Style::Green,
        Some(OrderStatus::Invalid | OrderStatus::Unknown(_)) => Style::Red,
        Some(OrderStatus::Ready) => Style::Blue,
        Some(OrderStatus::Pending | OrderStatus::Processing) | None => Style::Yellow,
    }
}

/// Human detail scope; `in_use` is shown only when choosing an explicit version.
#[derive(Clone, Copy)]
pub(crate) enum DetailView {
    InUse,
    Version,
}

fn order_view(inspected: &Inspected, verified: bool) -> OrderView<'_> {
    let operation = &inspected.generation.record;
    OrderView {
        operation,
        expired_locally: operation.expired(time::OffsetDateTime::now_utc()),
        renewal_due: inspected.renewal_due,
        in_use: inspected.generation.in_use(),
        ca_query: CaQuery {
            order_refreshed: verified,
            authorizations_refreshed: verified,
        },
        revocation_source: operation.revocation.state().into(),
    }
}

pub(in crate::commands::cert) fn show(
    generations: &[Inspected],
    format: Format,
    verified: bool,
    view: DetailView,
) -> CliResult<String> {
    let now = time::OffsetDateTime::now_utc();
    if format.json {
        let views = generations
            .iter()
            .map(|inspected| order_view(inspected, verified))
            .collect::<Vec<_>>();
        return Ok(serde_json::to_string_pretty(&views)?);
    }
    if generations.is_empty() {
        return Ok("No saved certificate requests.".into());
    }
    let color = format.color;
    Ok(generations
        .iter()
        .map(|Inspected { generation, .. }| {
            let mut text = show_text(generation, now, color, verified);
            if let DetailView::Version = view {
                text.push('\n');
                text.push_str(&field(
                    "In use:",
                    if generation.in_use() { "yes" } else { "no" },
                    color,
                ));
            }
            text
        })
        .collect::<Vec<_>>()
        .join("\n\n"))
}

pub(in crate::commands::cert::render) fn show_text(
    generation: &Generation,
    now: time::OffsetDateTime,
    color: bool,
    verified: bool,
) -> String {
    let record = &generation.record;
    let expired = record.expired(now);
    let mut lines = request_lines(record, generation.selection, now, color);
    let (status, status_style) = record.order.as_ref().map_or_else(
        || ("not observed".into(), Style::Yellow),
        |order| {
            let style = order_status_style(Some(&order.status));
            (order.status.to_string(), style)
        },
    );
    lines.push(field(
        "Order status:",
        &output::styled(&output::safe(&status), status_style, color),
        color,
    ));
    let deadline_text = timestamp(record.order.as_ref().and_then(|order| order.expires));
    lines.push(field(
        "Order expires:",
        &output::styled(&deadline_text, Style::Yellow, color && expired),
        color,
    ));
    lines.extend(authorization_lines(record, color));
    if let aster_acme::issuance::IssueLifecycle::CreationFailed { failure } = &record.lifecycle {
        lines.push(field("newOrder HTTP:", &failure.status.to_string(), color));
        lines.push(field("Retry after:", &timestamp(failure.retry_at), color));
    }
    if let aster_acme::issuance::IssueLifecycle::CsrRejected {
        failure: problem, ..
    } = &record.lifecycle
    {
        lines.push(field(
            "CSR rejection:",
            &output::safe(&problem.problem.as_ref().map_or_else(
                || format!("HTTP {}", problem.status),
                |problem| {
                    problem
                        .detail
                        .clone()
                        .unwrap_or_else(|| problem.kind.to_string())
                },
            )),
            color,
        ));
    }
    if let Some(order) = &record.order
        && let Some(problem) = &order.error
    {
        lines.push(field(
            "CA error:",
            &output::styled(
                &output::safe(
                    &problem
                        .detail
                        .clone()
                        .unwrap_or_else(|| problem.kind.to_string()),
                ),
                Style::Red,
                color,
            ),
            color,
        ));
    }
    if let Some(at) = record.certificate_not_after() {
        let style = if at <= now { Style::Red } else { Style::Green };
        lines.push(field(
            "Certificate expires:",
            &output::styled(&timestamp(Some(at)), style, color),
            color,
        ));
    }
    lines.extend(revocation_lines(record, color));
    lines.extend(renewal_lines(record, generation.selection, now, color));
    lines.push(field(
        "CA query:",
        &output::styled(
            if verified {
                "order and authorizations refreshed"
            } else {
                "not performed (local data only)"
            },
            if verified {
                Style::Green
            } else {
                Style::Yellow
            },
            color,
        ),
        color,
    ));
    lines.join("\n")
}

// Immutable request identity and local progress, shared by offline and refreshed details.
