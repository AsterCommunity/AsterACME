//! Every per-publication failure the runner reports names the publication's DNS owner.
use crate::{
    CleanupRequest, CleanupResult, DnsProvider, DnsRecord, PresentResult, ProviderContext,
    ProviderError, ProviderErrorCode, ProviderExecution, ProviderFailure, SideEffect,
    backend::{
        BackendConfig, BackendDescriptor, BackendImplementation, BackendSettings, Configured,
        DnsBackend, MutationModel, ProviderRegistry,
    },
    operation::{
        ProviderHost,
        tests::{
            Host, SpecialMode, Store, context, record, resumed_host, scope, special_provider_on,
        },
    },
};
use async_trait::async_trait;
use std::{sync::Arc, time::Duration};

const OWNER: &str = "_acme-challenge.example.com.";

async fn rendered(mode: SpecialMode, host: Arc<Host>) -> String {
    let results = special_provider_on(mode, false, host)
        .present(&context(), &[record("owner")], &scope())
        .await
        .unwrap();
    results[0].result.as_ref().unwrap_err().to_string()
}

#[tokio::test]
async fn local_invariant_and_service_failures_name_the_owner() {
    for (mode, host) in [
        (SpecialMode::LocalAtStart, Arc::new(Host::default())),
        (SpecialMode::LocalAfterWrite, Arc::new(Host::default())),
        (SpecialMode::LocalAtStart, resumed_host("owner")),
        (SpecialMode::InvariantAfterWrite, Arc::new(Host::default())),
        (SpecialMode::RefusedAfterWrite, Arc::new(Host::default())),
    ] {
        let message = rendered(mode, host).await;
        assert!(message.contains(&format!("(owner: {OWNER}")), "{message}");
    }
    assert_eq!(
        rendered(SpecialMode::LocalAtStart, Arc::new(Host::default())).await,
        format!("internal_error: the local random source is unavailable (owner: {OWNER})")
    );
    // Cleanup names the owner too; the special backend refuses to clean up at start.
    let request = CleanupRequest {
        record: record("cleanup"),
        receipt: crate::PublicationReceipt {
            record_id: "record".into(),
            effective_ttl_seconds: None,
            ownership: crate::RecordOwnership::Created,
        },
    };
    let results = special_provider_on(SpecialMode::LocalAtStart, false, Arc::new(Host::default()))
        .cleanup(&context(), &[request], &scope())
        .await
        .unwrap();
    assert_eq!(
        results[0].result.as_ref().unwrap_err().owner.as_deref(),
        Some(OWNER)
    );
}

/// An external provider answering each publication with a failure; the second one
/// already names an owner of its own.
struct Refusing;

fn refused(owner: Option<&str>) -> ProviderError {
    let mut error = ProviderError::new(
        ProviderErrorCode::RecordConflict,
        "refused",
        SideEffect::None,
    );
    error.owner = owner.map(str::to_owned);
    error
}

#[async_trait]
impl DnsProvider for Refusing {
    async fn present(
        &self,
        _: &ProviderContext,
        records: &[DnsRecord],
        _: &ProviderExecution,
    ) -> Result<Vec<PresentResult>, ProviderFailure> {
        Ok(records
            .iter()
            .enumerate()
            .map(|(index, record)| PresentResult {
                publication_id: record.publication_id.clone(),
                result: Err(refused((index == 1).then_some("set.by.provider."))),
            })
            .collect())
    }

    async fn cleanup(
        &self,
        _: &ProviderContext,
        records: &[CleanupRequest],
        _: &ProviderExecution,
    ) -> Result<Vec<CleanupResult>, ProviderFailure> {
        Ok(records
            .iter()
            .map(|request| CleanupResult {
                publication_id: request.record.publication_id.clone(),
                result: Err(refused(None)),
            })
            .collect())
    }
}

struct RefusingBackend;
impl DnsBackend for RefusingBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: "com.example.dns.refusing",
            label: "Refusing",
            config_version: 1,
            mutation_model: MutationModel::ExternalProtocol,
            fields: &[],
        }
    }
    fn configure(&self, _: &BackendSettings) -> Result<Configured, ProviderError> {
        Ok(Configured {
            binding: "external".into(),
            implementation: BackendImplementation::External(Arc::new(Refusing)),
        })
    }
}

#[tokio::test]
async fn external_failures_name_their_owner_unless_the_provider_already_did() {
    let registry = ProviderRegistry::new(vec![Arc::new(RefusingBackend)]).unwrap();
    let config = BackendConfig {
        version: 1,
        settings: BackendSettings::External {
            executable: "/bin/provider".into(),
            args: Vec::new(),
        },
    };
    let binding = registry.bind("com.example.dns.refusing", &config).unwrap();
    let host = Arc::new(Host::default());
    let provider = registry
        .provider(
            "com.example.dns.refusing",
            &config,
            &binding,
            ProviderHost {
                timeout: Duration::from_secs(1),
                credentials: None,
                http: host.clone(),
                publications: Arc::new(Store(host)),
            },
        )
        .unwrap();
    let mut other = record("other");
    other.name = "_acme-challenge.other.example.".into();
    let results = provider
        .present(&context(), &[record("first"), other], &scope())
        .await
        .unwrap();
    let owners = results
        .iter()
        .map(|item| item.result.as_ref().unwrap_err().owner.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        owners,
        [Some(OWNER.to_owned()), Some("set.by.provider.".to_owned())]
    );
    let request = CleanupRequest {
        record: record("cleanup"),
        receipt: crate::PublicationReceipt {
            record_id: "record".into(),
            effective_ttl_seconds: None,
            ownership: crate::RecordOwnership::Created,
        },
    };
    let results = provider
        .cleanup(&context(), &[request], &scope())
        .await
        .unwrap();
    assert_eq!(
        results[0].result.as_ref().unwrap_err().owner.as_deref(),
        Some(OWNER)
    );
}
