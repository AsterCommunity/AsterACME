use crate::{
    DnsRecord, ProviderContext, ProviderError, ProviderErrorCode, ProviderExecution,
    RecordOwnership, SideEffect,
    backend::{
        BackendConfig, BackendDescriptor, BackendImplementation, BackendSettings, Configured,
        DnsBackend, ProviderRegistry, configuration_error,
    },
    operation::request_diagnostic,
    operation::{
        CredentialReader, HttpExecutor, HttpFailure, HttpRequest, HttpResponse, OperationError,
        OperationFactory, ProviderAction, ProviderEffect, ProviderEvent, ProviderHost,
        ProviderOperation, ProviderOutcome, PublicationSession, PublicationStore, RecoveryState,
        RequestKind,
    },
};
use async_trait::async_trait;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

mod owner;

#[test]
fn request_diagnostics_keep_safe_actions_and_status_but_never_url_queries() {
    let request = HttpRequest {
        operation: Some("DescribeRecordList".into()),
        method: crate::operation::HttpMethod::Post,
        url: "https://api.example.test/v2/zones?token=secret-sentinel".into(),
        headers: vec![],
        body: b"secret-sentinel".to_vec(),
        kind: RequestKind::Read,
    };
    assert_eq!(request_diagnostic(&request), "DescribeRecordList");

    let request = HttpRequest {
        operation: Some("unsafe action\nsecret".into()),
        ..request
    };
    let action = request_diagnostic(&request);
    assert_eq!(action, "POST /v2/zones");

    // A path that cannot be rendered safely leaves the method, which Display still shows.
    let request = HttpRequest {
        url: "https://api.example.test/v2/zones/a b".into(),
        ..request
    };
    assert_eq!(request_diagnostic(&request), "POST");
}

fn native_config() -> BackendConfig {
    BackendConfig {
        version: 1,
        settings: BackendSettings::Native {
            custom: serde_json::Map::new(),
        },
    }
}

#[derive(Default, PartialEq)]
enum CancellationPoint {
    #[default]
    Never,
    Response,
    Checkpoint,
}

#[derive(Clone, Copy)]
pub(super) enum SpecialMode {
    Secret,
    Wait,
    InvalidCheckpoint,
    MutationWithoutCheckpoint,
    WrongOutcome,
    InvariantBeforeWrite,
    InvariantAfterWrite,
    /// A local failure once a DNS write was sent.
    LocalAfterWrite,
    /// A local failure as the operation starts.
    LocalAtStart,
    /// The DNS service refuses, with proof, after an earlier write.
    RefusedAfterWrite,
}

const LOCAL: crate::operation::LocalFailure =
    crate::operation::LocalFailure::Runtime("the local random source is unavailable");

struct SpecialBackend(SpecialMode);
struct SpecialFactory(SpecialMode);
struct SpecialOperation {
    mode: SpecialMode,
}

impl DnsBackend for SpecialBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: "com.example.dns.special",
            label: "Special",
            config_version: 1,
            mutation_model: crate::backend::MutationModel::IndividualRecords,
            fields: &[],
        }
    }
    fn configure(&self, _: &BackendSettings) -> Result<Configured, ProviderError> {
        let mode = self.0;
        let implementation = BackendImplementation::Native(Arc::new(SpecialFactory(mode)));
        Ok(Configured {
            binding: "special".into(),
            implementation,
        })
    }
}

impl OperationFactory for SpecialFactory {
    fn start(
        &self,
        action: ProviderAction,
        _: Option<RecoveryState>,
    ) -> Result<Box<dyn ProviderOperation>, OperationError> {
        let ProviderAction::Present(_) = action else {
            return Err(configuration_error("special backend only presents").into());
        };
        Ok(Box::new(SpecialOperation { mode: self.0 }))
    }
}

impl ProviderOperation for SpecialOperation {
    fn advance(&mut self, event: ProviderEvent) -> Result<ProviderEffect, OperationError> {
        match (&self.mode, event) {
            (SpecialMode::Secret, ProviderEvent::Start) => {
                Ok(ProviderEffect::ReadSecret("/private/token".into()))
            }
            (SpecialMode::Secret, ProviderEvent::Secret(value)) => {
                if value == "token" {
                    Ok(ProviderEffect::Complete(ProviderOutcome::Presented(
                        crate::PublicationReceipt {
                            effective_ttl_seconds: None,
                            record_id: "secret-record".into(),
                            ownership: RecordOwnership::Created,
                        },
                    )))
                } else {
                    Err(configuration_error("unexpected secret").into())
                }
            }
            (SpecialMode::Wait, ProviderEvent::Start) => Ok(ProviderEffect::WaitUntil(
                Instant::now() + Duration::from_millis(1),
            )),
            (SpecialMode::Wait, ProviderEvent::Timer) => Ok(ProviderEffect::Complete(
                ProviderOutcome::Presented(crate::PublicationReceipt {
                    effective_ttl_seconds: None,
                    record_id: "wait-record".into(),
                    ownership: RecordOwnership::Created,
                }),
            )),
            (SpecialMode::InvalidCheckpoint, ProviderEvent::Start) => {
                Ok(ProviderEffect::Checkpoint(RecoveryState {
                    version: 0,
                    data: serde_json::json!({}),
                }))
            }
            (SpecialMode::MutationWithoutCheckpoint, ProviderEvent::Start) => {
                Ok(ProviderEffect::Http(HttpRequest {
                    operation: None,
                    method: crate::operation::HttpMethod::Post,
                    url: "https://dns.example/mutation".into(),
                    headers: vec![],
                    body: vec![],
                    kind: RequestKind::Mutation,
                }))
            }
            (SpecialMode::WrongOutcome, ProviderEvent::Start) => Ok(ProviderEffect::Complete(
                ProviderOutcome::Cleaned(crate::CleanupStatus::Removed),
            )),
            (SpecialMode::InvariantBeforeWrite, ProviderEvent::Start)
            | (SpecialMode::InvariantAfterWrite, ProviderEvent::Http(_)) => {
                Err(OperationError::Invariant("impossible event"))
            }
            (SpecialMode::LocalAfterWrite, ProviderEvent::Http(_))
            | (SpecialMode::LocalAtStart, ProviderEvent::Start) => {
                Err(OperationError::Local(LOCAL))
            }
            (SpecialMode::RefusedAfterWrite, ProviderEvent::Http(_)) => {
                Err(OperationError::Provider(ProviderError::new(
                    ProviderErrorCode::RecordConflict,
                    "the DNS service refused the request",
                    SideEffect::None,
                )))
            }
            (
                SpecialMode::InvariantAfterWrite
                | SpecialMode::LocalAfterWrite
                | SpecialMode::RefusedAfterWrite,
                ProviderEvent::Start,
            ) => Ok(ProviderEffect::Checkpoint(RecoveryState {
                version: 1,
                data: serde_json::json!({"intent":"write"}),
            })),
            (
                SpecialMode::InvariantAfterWrite
                | SpecialMode::LocalAfterWrite
                | SpecialMode::RefusedAfterWrite,
                ProviderEvent::CheckpointSaved,
            ) => Ok(ProviderEffect::Http(HttpRequest {
                operation: None,
                method: crate::operation::HttpMethod::Delete,
                url: "https://dns.example/record".into(),
                headers: vec![],
                body: vec![],
                kind: RequestKind::Mutation,
            })),
            _ => Err(configuration_error("unexpected special event").into()),
        }
    }
}

struct SecretReader;
#[async_trait]
impl CredentialReader for SecretReader {
    async fn read(
        &self,
        _: &std::path::Path,
        _: &ProviderExecution,
    ) -> Result<String, ProviderError> {
        Ok("token".into())
    }
}

fn special_provider(mode: SpecialMode, credentials: bool) -> Arc<dyn crate::DnsProvider> {
    special_provider_on(mode, credentials, Arc::new(Host::default()))
}

pub(super) fn special_provider_on(
    mode: SpecialMode,
    credentials: bool,
    host: Arc<Host>,
) -> Arc<dyn crate::DnsProvider> {
    let registry = ProviderRegistry::new(vec![Arc::new(SpecialBackend(mode))]).unwrap();
    let binding = registry
        .bind("com.example.dns.special", &native_config())
        .unwrap();
    registry
        .provider(
            "com.example.dns.special",
            &native_config(),
            &binding,
            ProviderHost {
                timeout: Duration::from_secs(1),
                credentials: credentials
                    .then(|| Arc::new(SecretReader) as Arc<dyn CredentialReader>),
                http: host.clone(),
                publications: Arc::new(Store(host)),
            },
        )
        .unwrap()
}
#[derive(Default)]
pub(super) struct Host {
    trace: Mutex<Vec<&'static str>>,
    states: Mutex<BTreeMap<String, RecoveryState>>,
    fail_save: bool,
    fail_record: bool,
    delay: bool,
    cancellation_point: CancellationPoint,
}
struct Session {
    host: Arc<Host>,
    id: String,
    cancellation: tokio_util::sync::CancellationToken,
}
pub(super) struct Store(pub(super) Arc<Host>);
#[async_trait]
impl PublicationStore for Store {
    async fn open(
        &self,
        _: &str,
        _: &str,
        record: &DnsRecord,
        execution: &ProviderExecution,
    ) -> Result<Box<dyn PublicationSession>, ProviderError> {
        self.0.trace.lock().unwrap().push("bind");
        Ok(Box::new(Session {
            host: self.0.clone(),
            id: record.publication_id.to_string(),
            cancellation: execution.cancellation.clone(),
        }))
    }
}
#[async_trait]
impl PublicationSession for Session {
    fn state(&self) -> Option<RecoveryState> {
        self.host.states.lock().unwrap().get(&self.id).cloned()
    }
    async fn save(&mut self, state: RecoveryState) -> Result<(), ProviderError> {
        self.host.trace.lock().unwrap().push("save");
        if self.host.fail_save {
            return Err(configuration_error("checkpoint failed"));
        }
        self.host
            .states
            .lock()
            .unwrap()
            .insert(self.id.clone(), state);
        if self.host.cancellation_point == CancellationPoint::Checkpoint {
            self.cancellation.cancel();
        }
        Ok(())
    }
}
#[async_trait]
impl HttpExecutor for Host {
    async fn execute(
        &self,
        request: HttpRequest,
        execution: &ProviderExecution,
    ) -> Result<HttpResponse, HttpFailure> {
        self.trace.lock().unwrap().push("http");
        if self.delay {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        if self.cancellation_point == CancellationPoint::Response {
            execution.cancellation.cancel();
        }
        Ok(HttpResponse {
            status: if self.fail_record && request.url.ends_with("second") {
                403
            } else {
                200
            },
            headers: vec![],
            body: vec![],
        })
    }
}
struct Backend {
    id: &'static str,
    checkpoint: bool,
}
impl DnsBackend for Backend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: self.id,
            label: "Test",
            config_version: 1,
            mutation_model: crate::backend::MutationModel::IndividualRecords,
            fields: &[],
        }
    }
    fn configure(&self, _: &BackendSettings) -> Result<Configured, ProviderError> {
        let implementation = BackendImplementation::Native(Arc::new(Factory(self.checkpoint)));
        Ok(Configured {
            binding: "zone".into(),
            implementation,
        })
    }
}
struct Factory(bool);
struct Operation {
    record: DnsRecord,
    checkpoint: bool,
}
impl OperationFactory for Factory {
    fn start(
        &self,
        action: ProviderAction,
        _: Option<RecoveryState>,
    ) -> Result<Box<dyn ProviderOperation>, OperationError> {
        let ProviderAction::Present(record) = action else {
            return Err(configuration_error("only present").into());
        };
        Ok(Box::new(Operation {
            record,
            checkpoint: self.0,
        }))
    }
}
impl ProviderOperation for Operation {
    fn advance(&mut self, event: ProviderEvent) -> Result<ProviderEffect, OperationError> {
        match event {
            ProviderEvent::Start if self.checkpoint => {
                Ok(ProviderEffect::Checkpoint(RecoveryState {
                    version: 1,
                    data: serde_json::json!({"intent":"present"}),
                }))
            }
            ProviderEvent::Start | ProviderEvent::CheckpointSaved => {
                Ok(ProviderEffect::Http(HttpRequest {
                    operation: None,
                    method: crate::operation::HttpMethod::Post,
                    url: format!("https://dns.example/{}", self.record.publication_id),
                    headers: vec![],
                    body: vec![],
                    kind: RequestKind::Mutation,
                }))
            }
            ProviderEvent::Http(Ok(response)) if response.status == 200 => Ok(
                ProviderEffect::Complete(ProviderOutcome::Presented(crate::PublicationReceipt {
                    effective_ttl_seconds: None,
                    record_id: "record".into(),
                    ownership: RecordOwnership::Created,
                })),
            ),
            ProviderEvent::Http(Err(failure)) => {
                Err(
                    ProviderError::new(failure.code, "HTTP execution failed", failure.side_effect)
                        .into(),
                )
            }
            ProviderEvent::Http(Ok(_)) => {
                Err(configuration_error("provider operation failed").into())
            }
            _ => Err(configuration_error("unexpected event").into()),
        }
    }
}
pub(super) fn record(id: &str) -> DnsRecord {
    DnsRecord {
        publication_id: id.parse().unwrap(),
        challenge_name: "_acme-challenge.example.com.".into(),
        cname_chain: vec!["_acme-challenge.example.com.".into()],
        name: "_acme-challenge.example.com.".into(),
        value: "value".into(),
        ttl_seconds: crate::RequestedTtl::ServiceDefault,
    }
}
pub(super) fn scope() -> ProviderExecution {
    ProviderExecution {
        cancellation: tokio_util::sync::CancellationToken::new(),
        deadline: Instant::now() + Duration::from_secs(2),
    }
}
pub(super) fn context() -> ProviderContext {
    ProviderContext {
        provider_instance_id: "test".into(),
        provider_profile_version: 1,
        provider_custom: BTreeMap::new(),
    }
}
fn provider(host: Arc<Host>, checkpoint: bool) -> Arc<dyn crate::DnsProvider> {
    let registry = ProviderRegistry::new(vec![Arc::new(Backend {
        id: "com.example.dns.test",
        checkpoint,
    })])
    .unwrap();
    let binding = registry
        .bind("com.example.dns.test", &native_config())
        .unwrap();
    registry
        .provider(
            "com.example.dns.test",
            &native_config(),
            &binding,
            ProviderHost {
                timeout: Duration::from_secs(1),
                credentials: None,
                http: host.clone(),
                publications: Arc::new(Store(host)),
            },
        )
        .unwrap()
}
#[tokio::test]
async fn writes_follow_durable_binding_and_checkpoint_and_partial_success_is_preserved() {
    let host = Arc::new(Host {
        fail_record: true,
        ..Host::default()
    });
    let result = provider(host.clone(), true)
        .present(&context(), &[record("first"), record("second")], &scope())
        .await
        .unwrap();
    assert!(result[0].result.is_ok());
    let error = result[1].result.as_ref().unwrap_err();
    // The runner fills the request context once; the message itself stays unchanged.
    assert_eq!(error.http_status, Some(403));
    assert_eq!(error.api_operation.as_deref(), Some("POST /second"));
    assert_eq!(error.message, "provider operation failed");
    assert_eq!(
        error.to_string(),
        "invalid_request: provider operation failed (owner: _acme-challenge.example.com.; API request: POST /second; HTTP 403)"
    );
    assert_eq!(
        *host.trace.lock().unwrap(),
        ["bind", "save", "http", "bind", "save", "http"]
    );
}
#[tokio::test]
async fn failed_checkpoint_or_missing_intent_never_sends_a_mutation() {
    for (fail_save, checkpoint) in [(true, true), (false, false)] {
        let host = Arc::new(Host {
            fail_save,
            ..Host::default()
        });
        let result = provider(host.clone(), checkpoint)
            .present(&context(), &[record("first")], &scope())
            .await
            .unwrap();
        assert!(result[0].result.is_err());
        assert!(!host.trace.lock().unwrap().contains(&"http"));
    }
}
#[tokio::test]
async fn cancellation_and_timeout_stop_even_a_transport_that_ignores_the_budget() {
    for cancelled in [false, true] {
        let host = Arc::new(Host {
            delay: true,
            ..Host::default()
        });
        let provider = provider(host, true);
        let mut execution = scope();
        execution.deadline = Instant::now() + Duration::from_millis(30);
        if cancelled {
            execution.cancellation.cancel();
        }
        let before = Instant::now();
        let result = provider
            .present(&context(), &[record("first")], &execution)
            .await
            .unwrap();
        assert!(before.elapsed() < Duration::from_secs(1));
        assert!(
            matches!(&result[0].result,Err(error) if error.code==ProviderErrorCode::ProviderTimeout && (cancelled || error.side_effect==SideEffect::Unknown))
        );
    }
}
#[test]
fn isolated_registry_rejects_duplicates_unknown_ids_and_invalid_descriptors() {
    assert!(
        ProviderRegistry::new(vec![
            Arc::new(Backend {
                id: "com.example.dns.test",
                checkpoint: true
            }),
            Arc::new(Backend {
                id: "com.example.dns.test",
                checkpoint: true
            })
        ])
        .is_err()
    );
    assert!(
        ProviderRegistry::new(vec![Arc::new(Backend {
            id: "bad",
            checkpoint: true
        })])
        .is_err()
    );
    let registry = ProviderRegistry::new(vec![
        Arc::new(Backend {
            id: "com.example.dns.z",
            checkpoint: true,
        }),
        Arc::new(Backend {
            id: "com.example.dns.a",
            checkpoint: true,
        }),
    ])
    .unwrap();
    assert_eq!(
        registry
            .descriptors()
            .iter()
            .map(|d| d.id)
            .collect::<Vec<_>>(),
        ["com.example.dns.a", "com.example.dns.z"]
    );
    assert!(registry.require("com.example.dns.missing").is_err());
    assert!(
        ProviderRegistry::new(vec![])
            .unwrap()
            .descriptors()
            .is_empty()
    );
}

#[tokio::test]
async fn invalid_batch_size_or_duplicate_identity_is_rejected_before_any_host_effect() {
    let host = Arc::new(Host::default());
    let provider = provider(host.clone(), true);
    for records in [
        vec![],
        vec![record("same"), record("same")],
        (0..101).map(|id| record(&format!("pub-{id}"))).collect(),
    ] {
        assert!(
            provider
                .present(&context(), &records, &scope())
                .await
                .is_err()
        );
        assert!(host.trace.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn cancellation_does_not_discard_an_already_observed_success() {
    let host = Arc::new(Host {
        cancellation_point: CancellationPoint::Response,
        ..Host::default()
    });
    let provider = provider(host.clone(), true);
    let execution = scope();
    let result = provider
        .present(&context(), &[record("first")], &execution)
        .await
        .unwrap();
    assert!(execution.cancellation.is_cancelled());
    assert!(result[0].result.is_ok());
    assert_eq!(*host.trace.lock().unwrap(), ["bind", "save", "http"]);
}

#[tokio::test]
async fn cancellation_after_checkpoint_synthesizes_no_effect_without_dispatch() {
    let host = Arc::new(Host {
        cancellation_point: CancellationPoint::Checkpoint,
        ..Host::default()
    });
    let provider = provider(host.clone(), true);
    let result = provider
        .present(&context(), &[record("first")], &scope())
        .await
        .unwrap();
    assert!(matches!(&result[0].result,Err(error) if error.side_effect==SideEffect::None));
    assert_eq!(*host.trace.lock().unwrap(), ["bind", "save"]);
}

#[tokio::test]
async fn special_operations_cover_secret_wait_checkpoint_and_outcome_boundaries() {
    let secret = special_provider(SpecialMode::Secret, true)
        .present(&context(), &[record("secret")], &scope())
        .await
        .unwrap();
    assert!(secret[0].result.is_ok());

    let missing = special_provider(SpecialMode::Secret, false)
        .present(&context(), &[record("missing")], &scope())
        .await
        .unwrap();
    assert!(matches!(
        missing[0].result,
        Err(ref error) if error.code == ProviderErrorCode::CredentialsUnavailable
    ));

    let waited = special_provider(SpecialMode::Wait, false)
        .present(&context(), &[record("wait")], &scope())
        .await
        .unwrap();
    assert!(waited[0].result.is_ok());

    // Protocol breaks the runner itself detects are internal errors, never configuration.
    for mode in [
        SpecialMode::InvalidCheckpoint,
        SpecialMode::MutationWithoutCheckpoint,
    ] {
        let failed = special_provider(mode, false)
            .present(&context(), &[record("invalid")], &scope())
            .await
            .unwrap();
        assert!(matches!(
            failed[0].result,
            Err(ref error) if error.code == ProviderErrorCode::InternalError
                && error.side_effect == SideEffect::None
        ));
    }

    let wrong = special_provider(SpecialMode::WrongOutcome, false)
        .present(&context(), &[record("wrong")], &scope())
        .await
        .unwrap();
    assert!(matches!(
        wrong[0].result,
        Err(ref error) if error.code == ProviderErrorCode::InternalError
    ));

    // An invariant break is reported by the runner, which knows whether DNS was written.
    for (mode, side_effect) in [
        (SpecialMode::InvariantBeforeWrite, SideEffect::None),
        (SpecialMode::InvariantAfterWrite, SideEffect::Unknown),
    ] {
        let failed = special_provider(mode, false)
            .present(&context(), &[record("invariant")], &scope())
            .await
            .unwrap();
        assert!(matches!(
            failed[0].result,
            Err(ref error) if error.code == ProviderErrorCode::InternalError
                && error.side_effect == side_effect
        ));
    }
}

/// A host whose publication already holds a checkpoint from an earlier invocation.
pub(super) fn resumed_host(id: &str) -> Arc<Host> {
    let host = Host::default();
    host.states.lock().unwrap().insert(
        record(id).publication_id.to_string(),
        RecoveryState {
            version: 1,
            data: serde_json::json!({"intent": "write"}),
        },
    );
    Arc::new(host)
}

#[tokio::test]
async fn failures_after_an_earlier_checkpoint_cannot_claim_nothing_was_written() {
    // Fresh: the missing credential reader proves nothing was written.
    let fresh = special_provider(SpecialMode::Secret, false)
        .present(&context(), &[record("secret")], &scope())
        .await
        .unwrap();
    assert!(matches!(
        fresh[0].result,
        Err(ref error) if error.code == ProviderErrorCode::CredentialsUnavailable
            && error.side_effect == SideEffect::None
    ));
    // Resumed: an earlier invocation may have written DNS before this one failed.
    let resumed = special_provider_on(SpecialMode::Secret, false, resumed_host("secret"))
        .present(&context(), &[record("secret")], &scope())
        .await
        .unwrap();
    assert!(matches!(
        resumed[0].result,
        Err(ref error) if error.code == ProviderErrorCode::CredentialsUnavailable
            && error.side_effect == SideEffect::Unknown
    ));
    for mode in [
        SpecialMode::InvariantBeforeWrite,
        SpecialMode::MutationWithoutCheckpoint,
    ] {
        let resumed = special_provider_on(mode, false, resumed_host("invariant"))
            .present(&context(), &[record("invariant")], &scope())
            .await
            .unwrap();
        assert!(matches!(
            resumed[0].result,
            Err(ref error) if error.code == ProviderErrorCode::InternalError
                && error.side_effect == SideEffect::Unknown
        ));
    }
}

#[tokio::test]
async fn local_failures_after_a_write_are_unknown_but_the_services_answer_is_kept() {
    let side_effect = |mode, host| async move {
        let results = special_provider_on(mode, false, host)
            .present(&context(), &[record("local")], &scope())
            .await
            .unwrap();
        results[0].result.as_ref().unwrap_err().side_effect
    };
    // A local failure after this run sent a write, or after an earlier run saved a
    // checkpoint, cannot prove nothing changed.
    assert_eq!(
        side_effect(SpecialMode::LocalAfterWrite, Arc::new(Host::default())).await,
        SideEffect::Unknown
    );
    assert_eq!(
        side_effect(SpecialMode::LocalAtStart, resumed_host("local")).await,
        SideEffect::Unknown
    );
    assert_eq!(
        side_effect(SpecialMode::LocalAtStart, Arc::new(Host::default())).await,
        SideEffect::None
    );
    // The DNS service's own answer keeps the side effect it proves.
    assert_eq!(
        side_effect(SpecialMode::RefusedAfterWrite, Arc::new(Host::default())).await,
        SideEffect::None
    );
}

struct ExternalBackend;
impl DnsBackend for ExternalBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: "com.example.dns.external",
            label: "External",
            config_version: 1,
            mutation_model: crate::backend::MutationModel::ExternalProtocol,
            fields: &[],
        }
    }
    fn configure(&self, _: &BackendSettings) -> Result<Configured, ProviderError> {
        Err(configuration_error("not constructed in this test"))
    }
}

#[test]
fn an_external_backend_refuses_native_settings() {
    let registry = ProviderRegistry::new(vec![Arc::new(ExternalBackend)]).unwrap();
    let refused = registry
        .bind("com.example.dns.external", &native_config())
        .unwrap_err();
    assert_eq!(refused.code, ProviderErrorCode::InvalidRequest);
    assert_eq!(
        refused.message,
        "external DNS backend requires an executable"
    );
}

#[test]
fn registry_binds_once_and_refuses_a_changed_binding_or_settings_kind() {
    let registry = ProviderRegistry::new(vec![Arc::new(Backend {
        id: "com.example.dns.test",
        checkpoint: true,
    })])
    .unwrap();
    let binding = registry
        .bind("com.example.dns.test", &native_config())
        .unwrap();
    assert_eq!(binding.backend_id, "com.example.dns.test");
    assert_eq!(binding.config_version, 1);
    assert_eq!(binding.binding, "zone");
    let host = Arc::new(Host::default());
    let host = ProviderHost {
        timeout: Duration::from_secs(1),
        credentials: None,
        http: host.clone(),
        publications: Arc::new(Store(host)),
    };
    let changed = crate::backend::Binding {
        binding: "other".into(),
        ..binding.clone()
    };
    assert!(matches!(
        registry.provider(
            "com.example.dns.test",
            &native_config(),
            &changed,
            host.clone()
        ),
        Err(crate::backend::BindingError::Changed)
    ));
    assert!(matches!(
        registry.check("com.example.dns.test", &native_config(), &changed),
        Err(crate::backend::BindingError::Changed)
    ));
    let error = registry
        .check("com.example.dns.test", &native_config(), &changed)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "DNS provider backend or remote scope differs from the saved binding"
    );
    assert!(std::error::Error::source(&error).is_none());
    let unsupported = BackendConfig {
        version: 2,
        ..native_config()
    };
    assert!(matches!(
        registry.check("com.example.dns.test", &unsupported, &binding),
        Err(crate::backend::BindingError::Configuration(ref error))
            if error.code == ProviderErrorCode::InvalidRequest
    ));
    let error = registry
        .check("com.example.dns.test", &unsupported, &binding)
        .unwrap_err();
    // Display says what failed; the provider error is the source, so a chain renders
    // each message once.
    assert_eq!(
        error.to_string(),
        "DNS provider configuration cannot be used for this binding"
    );
    assert_eq!(
        std::error::Error::source(&error).map(ToString::to_string),
        Some("invalid_request: unsupported DNS backend configuration version".to_owned())
    );
    let external = BackendConfig {
        version: 1,
        settings: BackendSettings::External {
            executable: "/bin/provider".into(),
            args: Vec::new(),
        },
    };
    assert!(registry.bind("com.example.dns.test", &external).is_err());
    let newer = BackendConfig {
        version: 2,
        ..native_config()
    };
    assert!(registry.bind("com.example.dns.test", &newer).is_err());
    assert!(
        registry
            .provider("com.example.dns.test", &native_config(), &binding, host)
            .is_ok()
    );
}
