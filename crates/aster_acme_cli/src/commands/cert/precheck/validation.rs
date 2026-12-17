//! Bounded advisory DNS/HTTP observations after the publication solver is ready.
use crate::commands::cert::progress::Progress;
use crate::common::output::MessageKind;
use aster_acme::issuance::PublicationError;
use aster_acme::precheck::{Runner, http::Http};
use aster_acme::{
    challenge::ChallengeKind,
    issuance::IssueError,
    solver::{ChallengePublication, ChallengeSolver, CleanupResult, ReadyResult, RestoreResult},
};
use aster_acme::{solver::ExecutionContext, transport::HttpPool};
use async_trait::async_trait;
use std::sync::Arc;

pub(super) struct Checked {
    pub(super) inner: Box<dyn ChallengeSolver>,
    pub(super) pool: HttpPool,
    pub(super) progress: Arc<Progress>,
}
#[async_trait]
impl ChallengeSolver for Checked {
    fn kind(&self) -> ChallengeKind {
        self.inner.kind()
    }
    async fn restore(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<RestoreResult, IssueError> {
        self.inner.restore(publications, execution).await
    }
    async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
    fn requires_receipt(&self) -> bool {
        self.inner.requires_receipt()
    }
    async fn prepare(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<Vec<aster_acme::solver::PublicationPlanUpdate>, IssueError> {
        self.inner.prepare(publications, execution).await
    }
    async fn ready(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<ReadyResult, IssueError> {
        self.inner.ready(publications, execution).await
    }
    async fn wait_ready(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<(), IssueError> {
        self.inner.wait_ready(publications, execution).await?;
        execution.check().map_err(IssueError::from)?;
        let requirements = publications
            .iter()
            .map(|publication| publication.requirement.clone())
            .collect::<Vec<_>>();
        match self.kind() {
            ChallengeKind::Dns01 | ChallengeKind::DnsPersist01 => {
                if !self.requires_receipt() {
                    crate::commands::cert::precheck::dns::run(
                        &requirements,
                        execution,
                        &self.progress,
                    )
                    .await?;
                }
                return Ok(());
            }
            ChallengeKind::TlsAlpn01 => return Ok(()),
            ChallengeKind::Http01 => {}
        }
        self.progress.output.progress(
            MessageKind::Info,
            "Checking public HTTP challenge files (advisory, up to 5 seconds)",
        );
        let report = Runner::default()
            .run(&Http::new(&self.pool), &requirements, execution)
            .await
            .map_err(|error| match error {
                aster_acme::precheck::Error::Interrupted => execution
                    .check()
                    .map_or_else(IssueError::from, |()| IssueError::Cancelled),
                aster_acme::precheck::Error::InvalidBudget => {
                    IssueError::from(PublicationError::Configuration {
                        field: "precheck timeout",
                        detail: "invalid HTTP precheck budget",
                    })
                }
            })?;
        if report
            .observations
            .iter()
            .all(|observation| matches!(observation.result, Ok(true)))
        {
            self.progress.output.progress(
                MessageKind::Success,
                "HTTP files match locally; the CA will independently verify public access",
            );
        } else {
            self.progress.output.progress(MessageKind::Warning, "HTTP files could not be confirmed locally (content, network or redirect); continuing to CA validation");
        }
        Ok(())
    }
    async fn cleanup(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<CleanupResult, IssueError> {
        self.inner.cleanup(publications, execution).await
    }
}

#[cfg(test)]
mod tests;
