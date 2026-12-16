//! Loading the saved provider profile fails as a typed provider publication error.
use crate::commands::cert::validation::provider::{bound_provider_configuration, provider_adapter};
use crate::commands::cert::validation::tests::progress;
use aster_acme::issuance::{IssueError, IssueRecord, PublicationError};
use aster_acme_cli_storage::provider::{ProviderProfile, ProviderProfileStore};
use std::time::Duration;

#[tokio::test]
async fn removed_provider_profile_is_a_provider_error_naming_the_profile() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into(), Duration::from_secs(1));
    store
        .add(
            "gone".into(),
            ProviderProfile::new(std::env::current_exe().unwrap(), Vec::new(), Vec::new()).unwrap(),
        )
        .await
        .unwrap();
    let solver_config = bound_provider_configuration(Some("gone"), temp.path())
        .await
        .unwrap();
    store.remove("gone".into()).await.unwrap();
    let record: IssueRecord = serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":solver_config,"solver_id":"dns_provider",
        "operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"web",
        "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
        "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],
        "phase":"authorizing","new_order_intent_saved":false,"authorizations":[],"finalize_submitted":"not_submitted"
    }))
    .unwrap();
    let Err(error) = provider_adapter(
        &record,
        temp.path(),
        progress(),
        aster_acme_dns_http::ForgeDnsHttp::default(),
    )
    .await
    else {
        panic!("a removed provider profile must not build an adapter");
    };
    assert!(
        matches!(
            &error,
            IssueError::Publication(PublicationError::Provider { profile, .. }) if profile == "gone"
        ),
        "{error}"
    );
}
