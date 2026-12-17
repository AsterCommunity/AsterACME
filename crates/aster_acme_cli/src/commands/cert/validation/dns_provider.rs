//! ADPP solver: frozen routes, checkpointed receipts, separate propagation policy.
//!
//! Wire protocol contract:
//! `developer-docs/rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md`.
use crate::commands::cert::progress::Progress;
use crate::common::output::MessageKind;
use aster_acme::issuance::PublicationError;
use aster_acme::{
    challenge::ChallengeKind,
    challenge::ChallengeMaterial,
    issuance::IssueError,
    solver::{
        ChallengePublication, ChallengeSolver, CleanupOutcome, Deadline, DnsPublication,
        ExecutionContext, PublicationPlanUpdate, PublicationReceiptUpdate, PublicationReport,
        ReadyOutcome,
    },
};
use aster_acme_dns::{
    CleanupRequest, DnsProvider, ProviderContext, ProviderError, ProviderErrorCode,
    ProviderExecution, ProviderFailure, RecordOwnership,
    propagation::{PropagationError, PropagationEvent, PropagationPolicy},
    routing::{DnsLookup, absolute_name, resolve, validate_chain},
};
use async_trait::async_trait;
use std::sync::Arc;

pub(super) struct ProviderDns {
    pub(super) ttl_seconds: aster_acme_dns::RequestedTtl,
    pub(super) context: ProviderContext,
    pub(super) provider: Arc<dyn DnsProvider>,
    pub(super) lookup: Arc<dyn DnsLookup>,
    pub(super) allowed_zones: Vec<String>,
    pub(super) dns_targets: std::collections::BTreeMap<String, String>,
    pub(super) propagation: PropagationPolicy,
    pub(super) progress: Arc<Progress>,
}
/// Provider processes and propagation waits need a finite instant. Every CLI
/// path that reaches a DNS provider (issuance, renewal, resume and provider
/// cleanup) builds a bounded context; only manual deployment is unbounded and
/// never publishes DNS records. An unbounded context here is a host bug, so it
/// is rejected instead of being given an invented limit.
fn scope(execution: &ExecutionContext) -> Result<ProviderExecution, IssueError> {
    let Deadline::At(deadline) = execution.deadline else {
        return Err(IssueError::SolverContract(
            "DNS provider operations require a bounded execution deadline",
        ));
    };
    Ok(ProviderExecution {
        cancellation: execution.cancellation.clone(),
        deadline,
    })
}

fn interrupted(execution: &ExecutionContext) -> IssueError {
    execution
        .check()
        .map_or_else(IssueError::from, |()| IssueError::Cancelled)
}

fn provider_failure(execution: &ExecutionContext, failure: ProviderFailure) -> IssueError {
    if execution.cancellation.is_cancelled()
        || matches!(
            &failure,
            ProviderFailure::Host {
                code: aster_acme_dns::HostErrorCode::ProcessCancelled,
                ..
            }
        )
    {
        return IssueError::Cancelled;
    }
    let provider_timed_out = matches!(
        &failure,
        ProviderFailure::Provider(ProviderError {
            code: ProviderErrorCode::ProviderTimeout,
            ..
        }) | ProviderFailure::Host {
            code: aster_acme_dns::HostErrorCode::ProcessTimeout,
            ..
        }
    );
    if provider_timed_out
        && matches!(
            execution.check(),
            Err(aster_acme::solver::SolverError::DeadlineExceeded)
        )
    {
        return IssueError::TimedOut;
    }
    IssueError::DnsProvider(failure)
}

impl ProviderDns {
    fn validate_plan(
        &self,
        publication: &ChallengePublication,
        plan: &aster_acme_dns::DnsRecord,
    ) -> Result<(), IssueError> {
        validate_chain(
            &plan.challenge_name,
            &plan.name,
            &plan.cname_chain,
            &self.allowed_zones,
        )
        .map_err(IssueError::from)?;
        if plan.cname_chain.is_empty()
            && self.dns_targets.get(&publication.identifier.value()) != Some(&plan.name)
        {
            return Err(IssueError::from(PublicationError::Configuration {
                field: "solver_config.dns_targets",
                detail: "explicit DNS target differs from saved configuration",
            }));
        }
        if !plan.cname_chain.is_empty()
            && self
                .dns_targets
                .contains_key(&publication.identifier.value())
        {
            return Err(IssueError::from(PublicationError::Configuration {
                field: "solver_config.dns_targets",
                detail: "configured DNS target does not match saved route",
            }));
        }
        Ok(())
    }
    fn report_cleanup(&self, count: usize, outcome: &CleanupOutcome) {
        self.progress.output.details(
            if outcome.failure.is_some() {
                MessageKind::Warning
            } else {
                MessageKind::Success
            },
            &format!(
                "DNS TXT cleanup: {}/{} publication(s) confirmed complete{}",
                outcome.completed.len(),
                count,
                if outcome.failure.is_some() {
                    "; cleanup remains pending for retry; the saved CA outcome is retained"
                } else {
                    " (pre-existing records retained)"
                },
            ),
            &outcome
                .failure
                .as_ref()
                .map(ToString::to_string)
                .into_iter()
                .collect::<Vec<_>>(),
        );
    }

    async fn present(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        execution.check().map_err(IssueError::from)?;
        let mut records = Vec::new();
        for publication in publications {
            let plan = publication.plan.as_ref().ok_or(IssueError::from(
                PublicationError::Configuration {
                    field: "authorizations_json[].publication_plan",
                    detail: "missing saved DNS publication route",
                },
            ))?;
            self.validate_plan(publication, plan)?;
            if publication.receipt.is_none() {
                records.push(plan.clone());
            }
        }
        let mut report = PublicationReport::new(ReadyOutcome::Ready);
        if records.is_empty() {
            return Ok(report);
        }
        self.progress.output.progress(
            MessageKind::Info,
            &format!("Adding {} DNS TXT record(s)", records.len()),
        );
        let results = match self
            .provider
            .present(&self.context, &records, &scope(execution)?)
            .await
        {
            Ok(results) => results,
            Err(error) => {
                if let aster_acme_dns::ProviderFailure::Provider(provider) = &error {
                    report.retry_at = retry_at(provider);
                }
                report.outcome = ReadyOutcome::Failed(provider_failure(execution, error));
                return Ok(report);
            }
        };
        for item in results {
            match item.result {
                Ok(receipt) => report.receipts.push(PublicationReceiptUpdate {
                    publication_id: item.publication_id,
                    receipt,
                }),
                Err(error) => {
                    report.retry_at = report.retry_at.max(retry_at(&error));
                    // Report the first failure; later ones share its retry deadline.
                    if !matches!(report.outcome, ReadyOutcome::Failed(_)) {
                        report.outcome =
                            ReadyOutcome::Failed(provider_failure(execution, error.into()));
                    }
                }
            }
        }
        Ok(report)
    }
}
#[async_trait]
impl ChallengeSolver for ProviderDns {
    fn kind(&self) -> ChallengeKind {
        ChallengeKind::Dns01
    }
    fn dns_publication(&self) -> Option<&dyn DnsPublication> {
        Some(self)
    }
    async fn ready(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<PublicationReport<ReadyOutcome>, IssueError> {
        self.present(publications, execution).await
    }
    async fn wait_ready(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<(), IssueError> {
        let records = publications
            .iter()
            .map(|publication| {
                publication
                    .plan
                    .clone()
                    .ok_or(IssueError::from(PublicationError::Configuration {
                        field: "authorizations_json[].publication_plan",
                        detail: "missing propagation route",
                    }))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let visible = self.propagation
            .wait(self.lookup.as_ref(), &records, &scope(execution)?, |event| {
                let (kind, message) = match event {
                    PropagationEvent::WaitingToCheck(delay) => (MessageKind::Wait,
                        format!("DNS provider records published; waiting {:.1}s before the advisory TXT check", delay.as_secs_f64())),
                    PropagationEvent::WaitingForCa(delay) => (MessageKind::Warning,
                        format!("Local DNS could not confirm all TXT values; waiting {:.1}s before requesting CA validation", delay.as_secs_f64())),
                };
                self.progress.output.progress(kind, &message);
            })
            .await
            .map_err(|error| match error {
                aster_acme_dns::propagation::PropagationError::Interrupted => interrupted(execution),
                error @ PropagationError::InvalidPolicy => IssueError::DnsPropagation(error),
            })?;
        self.progress.output.progress(
            if visible { MessageKind::Success } else { MessageKind::Info },
            if visible {
                "Expected DNS TXT values are visible locally; continuing to CA validation"
            } else {
                "DNS propagation grace period finished; continuing to CA validation with local visibility unconfirmed"
            },
        );
        Ok(())
    }
    async fn restore(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<PublicationReport<Result<(), IssueError>>, IssueError> {
        let report = self.present(publications, execution).await?;
        Ok(PublicationReport {
            outcome: match report.outcome {
                ReadyOutcome::Failed(error) => Err(error),
                ReadyOutcome::Ready | ReadyOutcome::ActionRequired => Ok(()),
            },
            receipts: report.receipts,
            retry_at: report.retry_at,
        })
    }
    async fn cleanup(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<CleanupOutcome, IssueError> {
        self.progress.output.progress(
            MessageKind::Info,
            &format!("Cleaning up {} DNS TXT publication(s)", publications.len()),
        );
        execution.check().map_err(IssueError::from)?;
        let mut report = CleanupOutcome::default();
        let mut records = Vec::new();
        for publication in publications {
            let Some(receipt) = &publication.receipt else {
                if publication.plan.is_none() {
                    report.completed.push(publication.publication_id.clone());
                    continue;
                }
                report.failure = Some(IssueError::from(PublicationError::Configuration {
                    field: "authorizations_json[].publication_receipt",
                    detail: "DNS publication has no recovered cleanup receipt",
                }));
                continue;
            };
            if receipt.ownership == RecordOwnership::Preexisting {
                self.progress.output.progress(
                    MessageKind::Info,
                    &format!(
                        "Preserving pre-existing DNS TXT record at {}",
                        receipt.record_name
                    ),
                );
                report.completed.push(publication.publication_id.clone());
                continue;
            }
            let Some(plan) = publication.plan.clone() else {
                if report.failure.is_none() {
                    report.failure = Some(IssueError::from(PublicationError::Configuration {
                        field: "authorizations_json[].publication_plan",
                        detail: "missing saved cleanup route",
                    }));
                }
                continue;
            };
            if let Err(error) = self.validate_plan(publication, &plan) {
                if report.failure.is_none() {
                    report.failure = Some(error);
                }
                continue;
            }
            records.push(CleanupRequest {
                publication_id: publication.publication_id.clone(),
                receipt: receipt.clone(),
                record: plan,
            });
        }
        if !records.is_empty() {
            match self
                .provider
                .cleanup(&self.context, &records, &scope(execution)?)
                .await
            {
                Err(error) => {
                    if let aster_acme_dns::ProviderFailure::Provider(provider) = &error {
                        report.retry_at = retry_at(provider);
                    }
                    report.failure = Some(provider_failure(execution, error));
                }
                Ok(results) => {
                    for item in results {
                        match item.result {
                            Ok(
                                aster_acme_dns::CleanupStatus::Removed
                                | aster_acme_dns::CleanupStatus::AlreadyAbsent,
                            ) => report.completed.push(item.publication_id),
                            Ok(aster_acme_dns::CleanupStatus::Retained) => {
                                report.failure = Some(IssueError::DnsProvider(aster_acme_dns::ProviderError {
                                    code: aster_acme_dns::ProviderErrorCode::RecordNotOwned,
                                    message: "provider retained an owned record; cleanup remains pending".into(),
                                    side_effect: aster_acme_dns::SideEffect::None, retry_after_seconds:None, provider_code:None,
                                }.into()));
                            }
                            Err(error) => {
                                report.retry_at = report.retry_at.max(retry_at(&error));
                                if report.failure.is_none() {
                                    report.failure =
                                        Some(provider_failure(execution, error.into()));
                                }
                            }
                        }
                    }
                }
            }
        }
        self.report_cleanup(publications.len(), &report);
        Ok(report)
    }
}

#[async_trait]
impl DnsPublication for ProviderDns {
    async fn prepare(
        &self,
        publications: &[ChallengePublication],
        execution: &ExecutionContext,
    ) -> Result<Vec<PublicationPlanUpdate>, IssueError> {
        let mut updates = Vec::new();
        for publication in publications {
            if publication.plan.is_some() {
                continue;
            }
            let ChallengeMaterial::Dns01(record) = &publication.requirement else {
                return Err(IssueError::from(PublicationError::Material {
                    target: publication.requirement.target(),
                    detail: "external DNS solver received non-DNS material",
                }));
            };
            let owner = absolute_name(record.record_name.as_str()).map_err(IssueError::from)?;
            let (target, chain) =
                if let Some(target) = self.dns_targets.get(&publication.identifier.value()) {
                    self.progress.output.progress(
                        MessageKind::Info,
                        &format!(
                            "Using configured DNS TXT target for {}: {target}",
                            publication.identifier.value()
                        ),
                    );
                    if !aster_acme_dns::routing::allowed_zone(target, &self.allowed_zones) {
                        return Err(IssueError::DnsRouting(
                            aster_acme_dns::routing::RouteError::ZoneNotAllowed,
                        ));
                    }
                    (target.clone(), Vec::new())
                } else {
                    self.progress.output.progress(
                        MessageKind::Info,
                        &format!(
                            "Resolving CNAME route for {} ({owner})",
                            publication.identifier.value()
                        ),
                    );
                    let chain = resolve(
                        self.lookup.as_ref(),
                        record.record_name.as_str(),
                        &self.allowed_zones,
                        &scope(execution)?,
                    )
                    .await
                    .map_err(|error| match error {
                        aster_acme_dns::routing::RouteError::Interrupted => interrupted(execution),
                        error => IssueError::DnsRouting(error),
                    })?;
                    let target = chain.last().cloned().ok_or(IssueError::from(
                        PublicationError::Configuration {
                            field: "authorizations_json[].publication_plan.cname_chain",
                            detail: "empty DNS route",
                        },
                    ))?;
                    (target, chain)
                };
            updates.push(PublicationPlanUpdate {
                publication_id: publication.publication_id.clone(),
                plan: aster_acme_dns::DnsRecord {
                    publication_id: publication.publication_id.clone(),
                    challenge_name: absolute_name(record.record_name.as_str())
                        .map_err(IssueError::from)?,
                    cname_chain: chain,
                    name: target,
                    value: record.txt_value.clone(),
                    ttl_seconds: self.ttl_seconds,
                },
            });
        }
        Ok(updates)
    }
}

fn retry_at(error: &aster_acme_dns::ProviderError) -> Option<time::OffsetDateTime> {
    error
        .retry_after_seconds
        .and_then(|seconds| i64::try_from(seconds).ok())
        .and_then(|seconds| {
            time::OffsetDateTime::now_utc().checked_add(time::Duration::seconds(seconds))
        })
}

#[cfg(test)]
mod tests {
    use crate::commands::cert::validation::dns_provider::{interrupted, provider_failure, scope};
    use aster_acme::issuance::IssueError;
    use aster_acme::solver::ExecutionContext;
    use aster_acme_dns::{ProviderError, ProviderErrorCode, ProviderFailure, SideEffect};
    use std::time::{Duration, Instant};
    use tokio_util::sync::CancellationToken;

    #[test]
    fn route_and_propagation_interruptions_recover_caller_reason() {
        let cancelled = ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(1)),
        };
        cancelled.cancellation.cancel();
        assert!(matches!(interrupted(&cancelled), IssueError::Cancelled));

        let timed_out = ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(Instant::now()),
        };
        assert!(matches!(interrupted(&timed_out), IssueError::TimedOut));
    }

    // Provider processes need a finite instant; an unbounded context is
    // refused rather than given an invented limit.
    #[test]
    fn provider_scope_keeps_a_bounded_deadline_and_refuses_an_unbounded_one() {
        let at = Instant::now() + Duration::from_secs(1);
        let bounded = ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(at),
        };
        assert_eq!(scope(&bounded).unwrap().deadline, at);
        let unbounded = ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::Unbounded,
        };
        assert!(matches!(
            scope(&unbounded),
            Err(IssueError::SolverContract(_))
        ));
    }

    fn provider_error(code: ProviderErrorCode) -> ProviderFailure {
        ProviderError {
            code,
            message: "injected".into(),
            side_effect: SideEffect::None,
            retry_after_seconds: None,
            provider_code: None,
        }
        .into()
    }

    #[test]
    fn provider_timeout_requires_an_expired_deadline_and_cancellation_wins() {
        let expired = ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(Instant::now()),
        };
        assert!(matches!(
            provider_failure(&expired, provider_error(ProviderErrorCode::ProviderTimeout)),
            IssueError::TimedOut
        ));
        assert!(matches!(
            provider_failure(
                &expired,
                provider_error(ProviderErrorCode::ProviderUnavailable)
            ),
            IssueError::DnsProvider(_)
        ));

        let active = ExecutionContext {
            cancellation: CancellationToken::new(),
            deadline: aster_acme::solver::Deadline::At(Instant::now() + Duration::from_secs(1)),
        };
        assert!(matches!(
            provider_failure(&active, provider_error(ProviderErrorCode::ProviderTimeout)),
            IssueError::DnsProvider(_)
        ));

        let host_timeout = || ProviderFailure::Host {
            code: aster_acme_dns::HostErrorCode::ProcessTimeout,
            side_effect: SideEffect::Unknown,
        };
        assert!(matches!(
            provider_failure(&expired, host_timeout()),
            IssueError::TimedOut
        ));
        assert!(matches!(
            provider_failure(&active, host_timeout()),
            IssueError::DnsProvider(_)
        ));

        expired.cancellation.cancel();
        assert!(matches!(
            provider_failure(&expired, provider_error(ProviderErrorCode::ProviderTimeout)),
            IssueError::Cancelled
        ));
    }
}
