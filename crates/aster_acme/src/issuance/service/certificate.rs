//! Issuance certificate stage: download, alternate-chain selection
//! ([RFC 8555 §7.4.2](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2)),
//! validation and promotion as one workflow stage, then ARI enrichment.
//! No renewal query occurs before certificate commitment.

use crate::issuance::ViolationKind;
use crate::issuance::chain::{
    self, ChainDecision, ChainFallback, ChainFallbackReason, ChainIdentity, ChainSelection,
};
use crate::issuance::progress::IssueEvent;
use crate::issuance::service::IssueService;
use crate::issuance::{IssueError, IssueExecution, IssueRecord};
use crate::storage::issuance::IssueSession;
use aster_acme_core::issuance::{IssuanceEffect, IssuanceEvent, IssuanceMachine};
use aster_acme_protocol::url::AcmeUrl;

struct DownloadedChain {
    identity: ChainIdentity,
    pem: Vec<u8>,
}

impl IssueService {
    pub(super) async fn download(
        &self,
        session: &mut dyn IssueSession,
        record: &mut IssueRecord,
        url: &AcmeUrl,
        execution: &IssueExecution,
    ) -> Result<IssueRecord, IssueError> {
        self.observe(&IssueEvent::Downloading);
        crate::issuance::service::order::advance(
            session,
            record,
            IssuanceMachine::Settled(record.lifecycle.clone()),
            IssuanceEvent::DownloadStarted,
        )
        .await?;
        let response = execution.context.run(self.post(url, b"")).await??;
        if !Self::is_chain_response(&response) {
            return Err(IssueError::ProtocolViolation(
                ViolationKind::Certificate,
                "CA returned an invalid certificate media type or status",
            ));
        }
        let key = zeroize::Zeroizing::new(session.certificate_key().await?);
        // The CA's default chain is the issuance baseline; a broken default
        // response fails the stage instead of quietly falling back to a
        // candidate the CA did not offer as the primary artifact.
        crate::issuance::certificate::validate(&response.body, &key, &record.identifiers)
            .map_err(downloaded)?;
        let default_identity = chain::chain_identity(&response.body).map_err(downloaded)?;
        let default = DownloadedChain {
            identity: default_identity,
            pem: response.body,
        };
        let selection = record.chain_selection.as_ref();
        let discover = match selection {
            Some(ChainSelection::Named { .. }) => true,
            Some(ChainSelection::Default) => false,
            None => self.chain_selector.is_some(),
        };
        let (selected, selection, fallback) = if discover {
            let alternates = chain::parse_alternate_links(&response.headers, url)?;
            let candidates = self
                .fetch_candidates(&key, record, &alternates, default, execution)
                .await?;
            self.select_candidate(selection, candidates, &execution.context)?
        } else {
            (default, selection.cloned(), None)
        };
        execution.context.check()?;
        drop(key);

        let (state, IssuanceEffect::Promote) = aster_acme_core::issuance::next(
            IssuanceMachine::Settled(record.lifecycle.clone()),
            IssuanceEvent::ChainSelected,
        )?
        else {
            return Err(aster_acme_core::issuance::IssuanceRefusal::Unexpected.into());
        };
        record.lifecycle = state.persisted();
        record.selected_chain = Some(selected.identity);
        record.chain_selection = selection;
        record.chain_fallback = fallback;
        // Completion owns the durable transition. A failed or interrupted write
        // must leave the existing Downloading checkpoint available for recovery.
        let committed = session.complete(record, &selected.pem).await?;
        if let Some(identity) = &committed.selected_chain {
            self.observe(&IssueEvent::ChainSelected {
                chain: identity.dn.clone(),
            });
        }
        self.observe(&IssueEvent::CertificateSaved {
            name: committed.name.clone(),
        });
        Ok(self
            .plan_renewal_after_commit(session, committed, &execution.context)
            .await)
    }

    fn select_candidate(
        &self,
        selection: Option<&ChainSelection>,
        mut candidates: Vec<DownloadedChain>,
        execution: &crate::solver::ExecutionContext,
    ) -> Result<
        (
            DownloadedChain,
            Option<ChainSelection>,
            Option<ChainFallback>,
        ),
        IssueError,
    > {
        let first = candidates
            .first()
            .ok_or(IssueError::InvalidInput("no validated certificate chains"))?;
        let mut fallback = None;
        let (index, selection) = match selection {
            Some(
                selection @ ChainSelection::Named {
                    chain, remember, ..
                },
            ) => {
                let identities = candidates
                    .iter()
                    .map(|candidate| candidate.identity.clone())
                    .collect::<Vec<_>>();
                match chain::resolve_candidate(selection, &identities) {
                    chain::CandidateMatch::Matched(index) => (
                        index,
                        Some(pin_selection(selection, &candidates[index].identity)),
                    ),
                    resolution if *remember => {
                        let reason = if resolution == chain::CandidateMatch::Ambiguous {
                            ChainFallbackReason::Ambiguous
                        } else {
                            ChainFallbackReason::Unavailable
                        };
                        fallback = Some(ChainFallback {
                            requested: chain.clone(),
                            reason,
                        });
                        self.observe(&IssueEvent::ChainSelectionUnavailable {
                            requested: chain.as_str().to_owned(),
                            using: first.identity.dn.clone(),
                            reason,
                        });
                        (0, Some(selection.clone()))
                    }
                    chain::CandidateMatch::Missing | chain::CandidateMatch::Ambiguous => {
                        return Err(IssueError::ChainUnavailable {
                            requested: chain.as_str().to_owned(),
                            available: candidate_identities(&candidates),
                        });
                    }
                }
            }
            Some(ChainSelection::Default) => (0, Some(ChainSelection::Default)),
            None => {
                self.observe(&IssueEvent::ChainCandidatesObserved {
                    available: candidate_identities(&candidates),
                });
                self.decide_chain(&candidates, execution)?
            }
        };
        Ok((candidates.swap_remove(index), selection, fallback))
    }

    /// Fetch and validate every advertised alternate chain. A candidate that is
    /// unavailable or fails validation is dropped, never fatal: the default
    /// chain remains usable. Cancellation and the execution deadline still
    /// abort the stage, and the certificate URL itself is never re-fetched.
    async fn fetch_candidates(
        &self,
        key: &[u8],
        record: &IssueRecord,
        alternates: &[AcmeUrl],
        default: DownloadedChain,
        execution: &IssueExecution,
    ) -> Result<Vec<DownloadedChain>, IssueError> {
        let leaf = crate::issuance::certificate::leaf_der(&default.pem).map_err(downloaded)?;
        let mut candidates = vec![default];
        for url in alternates {
            match execution
                .context
                .run(self.post(url, b""))
                .await
                .map_err(IssueError::from)
                .flatten()
            {
                Ok(response) if Self::is_chain_response(&response) => {
                    let validated = crate::issuance::certificate::validate(
                        &response.body,
                        key,
                        &record.identifiers,
                    )
                    .and_then(|_| {
                        if crate::issuance::certificate::leaf_der(&response.body)? != leaf {
                            return Err(crate::issuance::certificate::CertificateError(
                                "alternate chain has a different leaf",
                            ));
                        }
                        chain::chain_identity(&response.body)
                    });
                    match validated {
                        Ok(identity) if identity.selection_name().is_ok() => {
                            if candidates.iter().any(|candidate| {
                                candidate
                                    .identity
                                    .fingerprint_sha256
                                    .eq_ignore_ascii_case(&identity.fingerprint_sha256)
                            }) {
                                continue;
                            }
                            candidates.push(DownloadedChain {
                                identity,
                                pem: response.body,
                            });
                        }
                        Ok(_) => {
                            tracing::warn!(
                                "rejected alternate certificate chain with an unaddressable top-level identity"
                            );
                        }
                        Err(_) => {
                            tracing::warn!("rejected invalid alternate certificate chain");
                        }
                    }
                }
                Ok(_) => {
                    tracing::warn!("alternate chain URL returned no certificate chain");
                }
                Err(error @ (IssueError::Cancelled | IssueError::TimedOut)) => return Err(error),
                Err(_) => {
                    tracing::warn!("alternate chain fetch failed");
                }
            }
        }
        Ok(candidates)
    }

    /// Surface validated candidates and defer to the product selector.
    fn decide_chain(
        &self,
        candidates: &[DownloadedChain],
        execution: &crate::solver::ExecutionContext,
    ) -> Result<(usize, Option<ChainSelection>), IssueError> {
        let Some(selector) = &self.chain_selector else {
            return Ok((0, None));
        };
        let offered = candidates
            .iter()
            .map(|chain| chain.identity.clone())
            .collect::<Vec<_>>();
        let decision = selector.select(&offered, execution)?;
        match decision {
            ChainDecision::DefaultChain => Ok((0, Some(ChainSelection::Default))),
            ChainDecision::Selected { index, remember } if index < candidates.len() => {
                let identity = &candidates[index].identity;
                let name = identity.selection_name()?;
                Ok((
                    index,
                    Some(ChainSelection::Named {
                        chain: name,
                        remember,
                        fingerprint_sha256: Some(identity.fingerprint_sha256.clone()),
                    }),
                ))
            }
            ChainDecision::Selected { .. } => Err(IssueError::SolverContract(
                "chain selector returned an out-of-range candidate index",
            )),
            ChainDecision::Abandon => Err(IssueError::Cancelled),
        }
    }

    fn is_chain_response(response: &crate::transport::AcmeResponse) -> bool {
        response.status == reqwest::StatusCode::OK
            && response
                .headers
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| {
                    value.split(';').next().is_some_and(|essence| {
                        essence
                            .trim()
                            .eq_ignore_ascii_case("application/pem-certificate-chain")
                    })
                })
    }

    // A cancelled ARI lookup must not turn an already committed issuance into failure.
    // Its six-hour query deadline is saved before GET; expose the latest durable plan.
    pub(super) async fn plan_renewal(
        &self,
        session: &mut dyn IssueSession,
        execution: &crate::solver::ExecutionContext,
    ) -> Result<IssueRecord, IssueError> {
        let generation = session.generation().await?;
        let session: &dyn crate::storage::issuance::ObservationSession = session;
        Ok(crate::renewal::refresh::refresh_discovered(
            &self.client,
            session,
            generation,
            execution,
            time::OffsetDateTime::now_utc,
        )
        .await?
        .generation
        .record)
    }

    /// Refresh the renewal plan of a certificate that is already committed.
    /// No refresh failure, including a failed save, turns that issuance into
    /// a failure: the saved plan stays and the next maintenance pass retries.
    /// The latest saved record is returned, or `committed` when it cannot be
    /// read back.
    pub(super) async fn plan_renewal_after_commit(
        &self,
        session: &mut dyn IssueSession,
        committed: IssueRecord,
        execution: &crate::solver::ExecutionContext,
    ) -> IssueRecord {
        let error = match self.plan_renewal(session, execution).await {
            Ok(record) => return record,
            Err(error) => error,
        };
        tracing::warn!(
            error = %error,
            "renewal plan was not refreshed after the certificate was committed"
        );
        match session.generation().await {
            Ok(generation) => generation.record,
            Err(readback) => {
                tracing::warn!(
                    error = %readback,
                    "the committed record could not be read back; reporting it as committed"
                );
                committed
            }
        }
    }
}

/// A downloaded chain that fails a certificate check is a CA protocol violation.
fn downloaded(error: crate::issuance::certificate::CertificateError) -> IssueError {
    IssueError::ProtocolViolation(ViolationKind::Certificate, error.0)
}

fn candidate_identities(candidates: &[DownloadedChain]) -> Vec<ChainIdentity> {
    candidates
        .iter()
        .map(|chain| chain.identity.clone())
        .collect()
}

fn pin_selection(selection: &ChainSelection, identity: &chain::ChainIdentity) -> ChainSelection {
    match selection {
        ChainSelection::Default => ChainSelection::Default,
        ChainSelection::Named {
            chain, remember, ..
        } => ChainSelection::Named {
            chain: chain.clone(),
            remember: *remember,
            fingerprint_sha256: Some(identity.fingerprint_sha256.clone()),
        },
    }
}
