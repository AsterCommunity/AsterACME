//! One invocation owns recovery checks, discovery, optional advice and issuance.
use crate::{
    issuance::{
        ChainSelector, IssueError, IssueExecution, IssueIdentity, IssueOutcome, IssueRecord,
        progress::IssueObserver, service::IssueService,
    },
    solver::ChallengeSolver,
    storage::issuance::IssueSession,
    transport::{HttpPool, TransportOptions},
};
use aster_acme_protocol::{directory::Directory, url::AcmeUrl};
use std::sync::Arc;

/// Product-owned discovery and protocol presentation. No global logger is installed.
pub trait WorkflowObserver: IssueObserver {
    /// Discovery is about to perform a read-only directory request.
    fn discovering(&self) {}
    /// Validated directory and saved request, before optional advice/newOrder.
    fn discovered(&self, _directory: &Directory, _record: &IssueRecord) {}
}

/// Advisory stage run once before a new order, for example local CAA checks.
/// It observes the discovered CA and the saved request and never decides
/// whether issuance continues; only interruption or invalid configuration fail.
#[async_trait::async_trait]
pub trait OrderAdvice: Send + Sync {
    /// Inspect the directory and saved request without mutating either.
    ///
    /// # Errors
    /// Interruption or invalid local configuration.
    async fn advise(
        &self,
        directory: &Directory,
        record: &IssueRecord,
        execution: &crate::solver::ExecutionContext,
    ) -> Result<(), IssueError>;
}

/// Composed issuance entry point. Construction and configuration perform no IO.
pub struct Workflow {
    pool: HttpPool,
    directory: AcmeUrl,
    transport: TransportOptions,
    observer: Option<Arc<dyn WorkflowObserver>>,
    chain_selector: Option<Arc<dyn ChainSelector>>,
}
impl Workflow {
    /// Configure the CA and connection pool; existing registration is supplied at run time.
    /// # Errors
    /// Reports invalid request options without contacting the CA.
    pub fn new(
        pool: HttpPool,
        directory: AcmeUrl,
        transport: TransportOptions,
    ) -> Result<Self, IssueError> {
        transport.validate()?;
        Ok(Self {
            pool,
            directory,
            transport,
            observer: None,
            chain_selector: None,
        })
    }
    /// Use one observer for discovery and protocol events.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn WorkflowObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Offer interactive alternate-chain selection during the download stage.
    #[must_use]
    pub fn with_chain_selector(mut self, selector: Arc<dyn ChainSelector>) -> Self {
        self.chain_selector = Some(selector);
        self
    }

    /// Discover then run issuance. `advice` runs once before a new order and
    /// is skipped for a saved or submitted order, so recovery never repeats it.
    /// Shutdown is awaited even when recovery/discovery fails or is interrupted.
    /// # Errors
    /// Preserves recovery, transport and issuance errors; cancellation never permits replay.
    /// Advice reports only interruption or invalid configuration as errors.
    pub async fn run(
        &self,
        identity: IssueIdentity,
        session: &mut dyn IssueSession,
        solver: &dyn ChallengeSolver,
        execution: &IssueExecution,
        advice: Option<&dyn OrderAdvice>,
    ) -> Result<IssueOutcome, IssueError> {
        // Keep the invocation's large discovery/protocol state off every
        // embedding caller's async frame; one allocation owns the whole lifecycle.
        let result = Box::pin(self.drive(identity, session, solver, execution, advice)).await;
        solver.shutdown().await;
        result
    }

    async fn drive(
        &self,
        identity: IssueIdentity,
        session: &mut dyn IssueSession,
        solver: &dyn ChallengeSolver,
        execution: &IssueExecution,
        advice: Option<&dyn OrderAdvice>,
    ) -> Result<IssueOutcome, IssueError> {
        let saved = session.record().await?;
        tracing::debug!(operation_id = %saved.operation_id, phase = ?saved.phase, new_order_intent_saved = saved.new_order_intent_saved, has_order_url = saved.order_url.is_some(), "Checking saved request before CA discovery");
        // Offline checks first: a request that cannot run never contacts the CA.
        saved.check_recovery(time::OffsetDateTime::now_utc())?;
        if saved.challenge != solver.kind() {
            return Err(IssueError::SolverContract(
                "publication adapter does not implement the saved challenge method",
            ));
        }
        saved.challenge.check_identifiers(&saved.identifiers)?;
        execution.context.check().map_err(IssueError::from)?;
        if let Some(observer) = &self.observer {
            observer.discovering();
        }
        let client = tokio::select! {
            biased;
            () = execution.context.cancellation.cancelled() => return Err(IssueError::Cancelled),
            result = tokio::time::timeout_at(execution.context.deadline.into(), self.pool.discover(self.directory.clone(), self.transport.clone())) => Arc::new(result.map_err(|_| IssueError::TimedOut)??),
        };
        let mut service = IssueService::new(client.clone(), identity)?;
        service.check_execution(&saved, execution)?;
        if let Some(observer) = &self.observer {
            observer.discovered(client.directory(), &saved);
            service = service.with_observer(observer.clone());
        }
        if let Some(selector) = &self.chain_selector {
            service = service.with_chain_selector(selector.clone());
        }
        // A previously submitted newOrder is not a new request. Do not add DNS
        // dependencies or rerun advice when reconciling its remote outcome.
        if let Some(advice) = advice
            && !saved.new_order_intent_saved
            && saved.order_url.is_none()
        {
            tokio::select! {
                biased;
                () = execution.context.cancellation.cancelled() => return Err(IssueError::Cancelled),
                result = tokio::time::timeout_at(execution.context.deadline.into(), advice.advise(client.directory(), &saved, &execution.context)) => result.map_err(|_| IssueError::TimedOut)??,
            };
        }
        execution.context.check().map_err(IssueError::from)?;
        service.run_active(session, solver, execution).await
    }
}

#[cfg(test)]
mod tests;
