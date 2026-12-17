//! Certificate foreground execution.
use crate::commands::cert::execute::RunMode;
use crate::commands::cert::progress::Progress;
use crate::common::{context::CliContext, error::CliResult, terminal};
use aster_acme::storage::issuance::IssueSession;
use aster_acme::{
    issuance::{IssueError, IssueExecution, IssueIdentity, IssueOutcome},
    solver::ExecutionContext,
};
use std::sync::Arc;

pub(super) struct Foreground<'a> {
    pub(super) context: &'a CliContext,
    pub(super) run: &'a crate::commands::cert::execute::RunInput,
    pub(super) limits: crate::config::Limits,
    pub(super) mode: RunMode,
    pub(super) allow_chain_prompt: bool,
    pub(super) cli: &'a crate::common::context::CommandContext,
    pub(super) progress: Arc<Progress>,
    pub(super) execution: ExecutionContext,
}

impl Foreground<'_> {
    pub(super) async fn run(
        &self,
        identity: IssueIdentity,
        session: &mut dyn IssueSession,
    ) -> CliResult<IssueOutcome> {
        let saved = session.generation().await?.record;
        let solver = if crate::commands::cert::validation::ValidationMethod::from_record(&saved)?
            == crate::commands::cert::validation::ValidationMethod::DnsProvider
        {
            crate::commands::cert::validation::provider::provider_adapter(
                &saved,
                self.context
                    .config_path
                    .parent()
                    .ok_or("Missing provider profile root.")?,
                self.progress.clone(),
                self.cli.dns_http.clone(),
            )
            .await?
        } else {
            crate::commands::cert::validation::adapter(
                &saved,
                matches!(self.mode, RunMode::Single(_)) && terminal::interactive(self.run.json),
                self.run.yes,
                self.progress.clone(),
            )?
        };
        #[cfg(feature = "precheck")]
        let solver = crate::commands::cert::precheck::with_validation(
            solver,
            self.cli.http.clone(),
            self.progress.clone(),
        );
        let workflow = aster_acme::issuance::workflow::Workflow::new(
            self.cli.http.clone(),
            self.context.directory.clone(),
            self.context.transport_options(&self.run.http)?,
        )?
        .with_observer(self.progress.clone());
        // Interactive sessions choose among validated alternate chains at
        // download time; scripts keep the CA default without prompting.
        let workflow = if self.allow_chain_prompt && terminal::interactive(self.run.json) {
            workflow.with_chain_selector(Arc::new(
                crate::commands::cert::execute::chain_selector::InteractiveChainSelector::new(
                    self.cli,
                ),
            ))
        } else {
            workflow
        };
        let execution = IssueExecution {
            max_polls: self.limits.max_polls,
            context: self.execution.clone(),
            poll_interval: self.limits.poll_interval,
        };
        #[cfg(feature = "precheck")]
        let check = aster_acme_validation::caa::order::OrderCaa::default();
        #[cfg(feature = "precheck")]
        let observer = crate::commands::cert::precheck::caa::Display::new(&saved, &self.progress);
        #[cfg(feature = "precheck")]
        let stage = aster_acme::precheck::order::Stage::new(&check).with_observer(&observer);
        #[cfg(feature = "precheck")]
        let advice: Option<&dyn aster_acme::issuance::workflow::OrderAdvice> = Some(&stage);
        #[cfg(not(feature = "precheck"))]
        let advice = None;
        let result = workflow
            .run(identity, session, solver.as_ref(), &execution, advice)
            .await;
        if matches!(result, Err(IssueError::TimedOut)) && self.execution.cancellation.is_cancelled()
        {
            return Err(Box::new(terminal::Canceled));
        }
        Ok(result?)
    }
}
