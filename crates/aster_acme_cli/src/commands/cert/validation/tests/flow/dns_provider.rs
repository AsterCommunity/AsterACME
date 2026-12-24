//! Frozen-route and durable-receipt acceptance through the real ACME service.
use crate::commands::cert::validation::{
    dns_provider::ProviderDns,
    tests::flow::Fixture,
    tests::{execution, progress},
};
use aster_acme::{
    challenge::ChallengeMaterial,
    issuance::{IssueError, IssueExecution, IssueOutcome},
    solver::{
        ChallengePublication, ChallengeSolver, CleanupOutcome, DnsPublication, ExecutionContext,
        PublicationReceiptUpdate, PublicationReport, ReadyOutcome,
    },
};
use aster_acme_cli_storage::issuance::ValidationMethod;
use aster_acme_dns::{
    CleanupRequest, CleanupResult, CleanupStatus, DnsProvider, DnsRecord, HostErrorCode,
    PresentResult, ProviderContext, ProviderError, ProviderErrorCode, ProviderExecution,
    ProviderFailure, PublicationReceipt, RecordOwnership, SideEffect,
    propagation::PropagationPolicy,
    routing::{DnsLookup, LookupError},
};
use async_trait::async_trait;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

#[derive(Default)]
struct Dns {
    records: Mutex<BTreeMap<String, (DnsRecord, PublicationReceipt)>>,
    route_queries: AtomicUsize,
    writes: AtomicUsize,
    present_calls: AtomicUsize,
    rate_limited: AtomicBool,
    cleanups: AtomicUsize,
    lose_response: AtomicBool,
    fail_cleanup: AtomicBool,
    cancel_after_present: AtomicBool,
    preexisting: AtomicBool,
    hide_txt: AtomicBool,
    timeout_present: AtomicBool,
    cancel_during_present_timeout: AtomicBool,
    timeout_cleanup: AtomicBool,
    per_record_timeout: AtomicBool,
    received_ttls: Mutex<Vec<aster_acme_dns::RequestedTtl>>,
    /// Owner of every cleanup request, as the host sent it.
    cleaned_owners: Mutex<Vec<String>>,
}
#[async_trait]
impl DnsLookup for Dns {
    async fn cname(&self, name: &str) -> Result<Option<String>, LookupError> {
        self.route_queries.fetch_add(1, Ordering::SeqCst);
        Ok((name == "_acme-challenge.example.com.").then(|| "delegated.validation.net.".into()))
    }
    async fn txt(&self, _: &str) -> Result<Vec<Vec<u8>>, LookupError> {
        if self.hide_txt.load(Ordering::SeqCst) {
            return Ok(Vec::new());
        }
        Ok(self
            .records
            .lock()
            .unwrap()
            .values()
            .map(|(record, _)| record.value.as_bytes().to_vec())
            .collect())
    }
}
#[async_trait]
impl DnsProvider for Dns {
    async fn present(
        &self,
        _: &ProviderContext,
        records: &[DnsRecord],
        execution: &ProviderExecution,
    ) -> Result<Vec<PresentResult>, ProviderFailure> {
        self.present_calls.fetch_add(1, Ordering::SeqCst);
        self.received_ttls
            .lock()
            .unwrap()
            .extend(records.iter().map(|record| record.ttl_seconds));
        let timed_out = self.timeout_present.swap(false, Ordering::SeqCst);
        if timed_out {
            tokio::time::sleep_until(tokio::time::Instant::from_std(execution.deadline)).await;
            if self
                .cancel_during_present_timeout
                .swap(false, Ordering::SeqCst)
            {
                execution.cancellation.cancel();
            }
            if !self.per_record_timeout.load(Ordering::SeqCst) {
                return Err(timeout_error().into());
            }
        }
        if self.rate_limited.load(Ordering::SeqCst) {
            let mut throttled = ProviderError::new(
                ProviderErrorCode::RateLimited,
                "throttled",
                SideEffect::None,
            );
            throttled.retry_after_seconds = Some(60);
            return Err(throttled.into());
        }
        let mut remote = self.records.lock().unwrap();
        let mut output = Vec::new();
        for (index, record) in records.iter().enumerate() {
            if timed_out && index == records.len() - 1 {
                output.push(PresentResult {
                    publication_id: record.publication_id.clone(),
                    result: Err(timeout_error()),
                });
                continue;
            }
            let (_, receipt) = remote
                .entry(record.publication_id.to_string())
                .or_insert_with(|| {
                    self.writes.fetch_add(1, Ordering::SeqCst);
                    (
                        record.clone(),
                        PublicationReceipt {
                            effective_ttl_seconds: None,
                            record_id: format!("record-{}", record.publication_id),
                            ownership: if self.preexisting.load(Ordering::SeqCst) {
                                RecordOwnership::Preexisting
                            } else {
                                RecordOwnership::Created
                            },
                        },
                    )
                });
            output.push(PresentResult {
                publication_id: record.publication_id.clone(),
                result: Ok(receipt.clone()),
            });
        }
        if self.lose_response.swap(false, Ordering::SeqCst) {
            return Err(ProviderFailure::Host {
                code: HostErrorCode::ProcessTimeout,
                side_effect: SideEffect::Unknown,
            });
        }
        if self.cancel_after_present.load(Ordering::SeqCst) {
            execution.cancellation.cancel();
        }
        Ok(output)
    }
    async fn cleanup(
        &self,
        _: &ProviderContext,
        records: &[CleanupRequest],
        execution: &ProviderExecution,
    ) -> Result<Vec<CleanupResult>, ProviderFailure> {
        let timed_out = self.timeout_cleanup.swap(false, Ordering::SeqCst);
        if timed_out {
            tokio::time::sleep_until(tokio::time::Instant::from_std(execution.deadline)).await;
            if !self.per_record_timeout.load(Ordering::SeqCst) {
                return Err(timeout_error().into());
            }
        }
        self.cleanups.fetch_add(1, Ordering::SeqCst);
        self.cleaned_owners
            .lock()
            .unwrap()
            .extend(records.iter().map(|request| request.record.name.clone()));
        let mut remote = self.records.lock().unwrap();
        Ok(records
            .iter()
            .enumerate()
            .map(|(index, record)| {
                if timed_out && index == records.len() - 1 {
                    return CleanupResult {
                        publication_id: record.record.publication_id.clone(),
                        result: Err(timeout_error()),
                    };
                }
                if self.fail_cleanup.load(Ordering::SeqCst) {
                    return CleanupResult {
                        publication_id: record.record.publication_id.clone(),
                        result: Err(ProviderError::new(
                            ProviderErrorCode::ProviderUnavailable,
                            "API unavailable",
                            SideEffect::None,
                        )),
                    };
                }
                let saved = remote.remove(record.record.publication_id.as_str());
                assert!(
                    saved
                        .as_ref()
                        .is_none_or(|(_, receipt)| receipt == &record.receipt)
                );
                CleanupResult {
                    publication_id: record.record.publication_id.clone(),
                    result: Ok(if saved.is_some() {
                        CleanupStatus::Removed
                    } else {
                        CleanupStatus::AlreadyAbsent
                    }),
                }
            })
            .collect())
    }
}

fn timeout_error() -> ProviderError {
    ProviderError::new(
        ProviderErrorCode::ProviderTimeout,
        "provider operation timed out",
        SideEffect::Unknown,
    )
}

fn solver(dns: Arc<Dns>) -> ProviderDns {
    ProviderDns {
        ttl_seconds: 120.into(),
        context: ProviderContext {
            provider_instance_id: "test-provider".into(),
            provider_profile_version: 1,
            provider_custom: BTreeMap::from([(
                "token".into(),
                serde_json::json!("must-not-be-journaled"),
            )]),
        },
        provider: dns.clone(),
        lookup: dns,
        allowed_zones: vec!["validation.net".into()],
        dns_targets: std::collections::BTreeMap::new(),
        propagation: PropagationPolicy {
            initial_delay: Duration::from_millis(5),
            fallback_delay: Duration::from_millis(10),
            timeout: Duration::from_secs(1),
        },
        progress: progress(),
    }
}
fn controls() -> IssueExecution {
    IssueExecution {
        context: ExecutionContext {
            // Windows CI process creation and file I/O are slow enough that a tight
            // deadline turns normal issuance and cleanup paths into spurious timeouts.
            deadline: aster_acme::solver::Deadline::At(
                std::time::Instant::now() + Duration::from_secs(60),
            ),
            ..execution()
        },
        poll_interval: Duration::from_millis(1),
        max_polls: 30,
    }
}
async fn run(
    fixture: &mut Fixture,
    solver: &dyn ChallengeSolver,
    context: &IssueExecution,
) -> Result<IssueOutcome, IssueError> {
    fixture
        .service
        .run(fixture.session.as_mut().unwrap().as_mut(), solver, context)
        .await
}

mod cleanup;
#[cfg(feature = "dns-cloudflare")]
mod cloudflare;
mod present;
mod recovery;
#[cfg(any(
    feature = "dns-aliyun",
    feature = "dns-tencent-cloud",
    feature = "dns-huawei-cloud"
))]
mod signed_rpc;
mod timeouts;
mod ttl;
