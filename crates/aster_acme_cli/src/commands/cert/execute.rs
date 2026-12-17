//! CLI execution wires account leases, generation sessions, and manual DNS UI into the library.

use crate::commands::cert::args::CertCommand;
use crate::commands::cert::execute::inspection::show;
use crate::commands::cert::execute::issuance::issue;
use crate::common::args::HttpArgs;
use crate::common::{context::CliSettings, error::CliResult};
use crate::config::LimitOverrides;
use aster_acme::issuance::{CertificateName, Generation, IssueRecord, IssueRequest};
use aster_acme::storage::issuance::IssueStore;
use aster_acme::storage::query::{IssueQuery, IssueView};
use aster_acme_cli_storage::issuance::CliIssueStore;
use tokio_util::sync::CancellationToken;

/// Resolved command-line input of one certificate transaction: `cert issue`
/// and `cert renew` take it from their arguments, the daemon from its own.
pub(crate) struct RunInput {
    pub(crate) http: HttpArgs,
    pub(crate) limits: LimitOverrides,
    /// Machine output; never prompt.
    pub(crate) json: bool,
    /// Accept operation confirmations without prompting.
    pub(crate) yes: bool,
}

pub(crate) mod chain_selector;
pub(crate) mod failure;
pub(crate) mod foreground;
pub(crate) mod inspection;
pub(crate) mod issuance;
pub(crate) mod transaction;
pub(super) enum IssueInput {
    // A saved journal is large; keep it off the transaction frame. New input holds
    // only the desired definition, not the entire parsed CLI/output/HTTP args.
    Resume {
        record: Box<IssueRecord>,
        chain_override: Option<aster_acme::issuance::ChainSelection>,
    },
    New {
        request: IssueRequest,
        naming: Naming,
    },
}

pub(super) struct RenewStart {
    pub name: CertificateName,
    pub request: aster_acme::renewal::admission::RenewalRequest,
}

pub(super) enum Start {
    Issue(IssueInput),
    Renew(RenewStart),
}

pub(super) enum RunMode {
    Single(CancellationToken),
    Batch(CancellationToken),
}

/// The generations `cert list` shows and, for JSON, every saved generation of
/// those certificates. `renewal_due` needs a certificate's unfinished
/// renewals, so JSON rereads each listed certificate once and shows its
/// generation from that same snapshot; a history listing already holds them.
/// The text table does not report due-ness and keeps the single narrow read.
async fn list_snapshot(
    store: &CliIssueStore,
    listed: Vec<Generation>,
    history: bool,
    json: bool,
) -> CliResult<(Vec<Generation>, Vec<IssueRecord>)> {
    if !json {
        return Ok((listed, Vec::new()));
    }
    if history {
        let saved = listed
            .iter()
            .map(|generation| generation.record.clone())
            .collect();
        return Ok((listed, saved));
    }
    let mut generations = Vec::with_capacity(listed.len());
    let mut saved = Vec::new();
    for generation in listed {
        let snapshot = store
            .query(IssueQuery {
                name: Some(generation.record.name),
                ..IssueQuery::default()
            })
            .await?;
        generations.extend(IssueView::Managed.project(snapshot.clone())?);
        saved.extend(snapshot.into_iter().map(|generation| generation.record));
    }
    Ok((generations, saved))
}

pub(crate) async fn execute(
    command: CertCommand,
    cli: &crate::common::context::CommandContext,
) -> CliResult<crate::commands::cert::report::CertificateReport> {
    match command {
        CertCommand::Issue(args) => issue(args, cli).await,
        CertCommand::Renew(args) => crate::commands::cert::renewal::execute(args, cli).await,
        CertCommand::Deploy(args) => {
            crate::commands::cert::deployment::command::execute(args, cli, CancellationToken::new())
                .await
        }
        CertCommand::Remove {
            target,
            all,
            history,
            revoked,
            failed,
            yes,
            local,
        } => {
            use aster_acme_cli_storage::issuance::removal::RemovalScope;
            let scope = match (all, history, revoked, failed) {
                (false, false, false, false) => None,
                (true, false, false, false) => Some(RemovalScope::All),
                (false, true, false, false) => Some(RemovalScope::History),
                (false, false, true, false) => Some(RemovalScope::Revoked),
                (false, false, false, true) => Some(RemovalScope::Failed),
                _ => {
                    return Err(
                        "--all, --history, --revoked and --failed are mutually exclusive.".into(),
                    );
                }
            };
            crate::commands::cert::removal::execute(target, scope, yes, local, cli).await
        }
        CertCommand::List {
            name,
            history,
            local,
        } => {
            let settings = CliSettings::load(local.data_dir.as_deref()).await?;
            let store = CliIssueStore::new(settings.data_dir);
            let filter = name.as_deref().map(CertificateName::new).transpose()?;
            let listed = store
                .query(IssueQuery {
                    name: filter,
                    view: if history {
                        IssueView::All
                    } else {
                        IssueView::Managed
                    },
                    ..IssueQuery::default()
                })
                .await?;
            let (generations, saved) = list_snapshot(&store, listed, history, local.json).await?;
            Ok(crate::commands::cert::report::CertificateReport::List { generations, saved })
        }
        CertCommand::Show {
            target,
            history,
            verify,
            operation_timeout,
            http,
            local,
        } => show(target, history, verify, operation_timeout, http, local, cli).await,
        CertCommand::Revoke(args) => crate::commands::cert::revocation::execute(args, cli).await,
    }
}

pub(super) enum Naming {
    Explicit,
    Automatic,
}

#[cfg(test)]
pub(crate) mod tests;
