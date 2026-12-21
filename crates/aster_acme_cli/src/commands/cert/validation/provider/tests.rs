//! Loading the saved provider profile fails as a typed provider publication error.
use crate::commands::cert::validation::provider::{bound_provider_configuration, provider_adapter};
use crate::commands::cert::validation::tests::progress;
use aster_acme::issuance::{IssueError, IssueRecord, PublicationError};
use aster_acme_cli_storage::provider::{ProviderProfile, ProviderProfileStore};

#[tokio::test]
async fn removed_provider_profile_is_a_provider_error_naming_the_profile() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into());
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
        "lifecycle":{"state":"authorizing","order_url":"https://ca.example/order"},"authorizations":[]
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

#[tokio::test]
async fn invalid_saved_profile_is_a_configuration_error_before_store_access() {
    use crate::commands::cert::validation::provider::{
        provider_configuration, validate_provider_binding,
    };
    let root = tempfile::tempdir().unwrap();
    let mut config = provider_configuration(Some("prod")).unwrap();
    assert_eq!(config["provider_instance_id"], "prod");
    for invalid in ["", "CON", "../prod", &"a".repeat(65)] {
        assert!(provider_configuration(Some(invalid)).is_err());
        config["provider_instance_id"] = invalid.into();
        assert!(matches!(
            validate_provider_binding(&config, root.path()).await,
            Err(IssueError::Publication(PublicationError::Configuration {
                field: "solver_config",
                ..
            }))
        ));
    }
}
