//! CLI execution wires account leases, generation sessions, and manual DNS UI into the library.

use crate::commands::cert::args::CertCommand;
use crate::commands::cert::execute::inspection::show;
use crate::commands::cert::execute::issuance::issue;
use crate::common::args::HttpArgs;
use crate::common::{context::CliSettings, error::CliResult};
use crate::config::LimitOverrides;
use aster_acme::issuance::{CertificateName, IssueRecord, IssueRequest};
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
            let generations = store
                .query(IssueQuery {
                    name: filter.clone(),
                    view: if history {
                        IssueView::All
                    } else {
                        IssueView::Managed
                    },
                    ..IssueQuery::default()
                })
                .await?;
            let saved = store
                .query(IssueQuery {
                    name: filter,
                    ..IssueQuery::default()
                })
                .await?
                .into_iter()
                .map(|generation| generation.record)
                .collect();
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
