use crate::provider::*;

fn profile(executable: PathBuf) -> ProviderProfile {
    ProviderProfile::new(
        executable,
        vec!["--profile".into(), "prod".into()],
        vec!["example.net".into()],
    )
    .unwrap()
}

#[test]
fn allowed_zones_use_dns_owner_syntax_including_service_labels() {
    let profile = ProviderProfile::new(
        std::env::current_exe().unwrap(),
        Vec::new(),
        vec!["_acme-challenge.example.com".into(), "example.net.".into()],
    )
    .unwrap();
    assert_eq!(profile.allowed_zones[0], "_acme-challenge.example.com");
    assert!(profile.validate().is_ok());
    assert!(
        ProviderProfile::new(
            std::env::current_exe().unwrap(),
            Vec::new(),
            vec!["bad..zone".into()]
        )
        .is_err()
    );
}

#[test]
fn allowed_zone_validation_matches_dns_routing_normalization() {
    for value in ["_acme-challenge.example.com", "Example.COM."] {
        assert_eq!(
            validate_zone(value).is_ok(),
            aster_acme_dns::routing::absolute_name(value).is_ok(),
            "zone syntax drifted for {value}"
        );
    }
    for value in ["", "bad..zone", "-invalid.example", "invalid-.example"] {
        assert!(validate_zone(value).is_err(), "accepted {value:?}");
    }
}

#[tokio::test]
async fn profile_crud_uses_one_private_file_and_preserves_custom_values() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into());
    let mut original = profile(std::env::current_exe().unwrap());
    original
        .provider_custom
        .insert("api_token".into(), serde_json::json!("sentinel-secret"));
    store
        .add("dns-prod".into(), original.clone())
        .await
        .unwrap();

    let path = temp.path().join("providers/dns-prod.toml");
    let saved = store.get("dns-prod".into()).await.unwrap();
    assert_eq!(saved, original);
    assert_eq!(store.names().await.unwrap(), vec!["dns-prod"]);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("sentinel-secret"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let mut update = saved;
    update.executable = temp.path().join("updated-provider");
    store
        .update("dns-prod".into(), update.clone())
        .await
        .unwrap();
    assert_eq!(store.get("dns-prod".into()).await.unwrap(), update);
    store.remove("dns-prod".into()).await.unwrap();
    assert!(store.get("dns-prod".into()).await.is_err());
    assert_eq!(store.names().await.unwrap(), [] as [std::string::String; 0]);
}

#[tokio::test]
async fn invalid_profile_names_paths_zones_and_versions_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into());
    assert!(
        store
            .add(
                "../escape".into(),
                profile(std::env::current_exe().unwrap()),
            )
            .await
            .is_err()
    );
    assert!(
        ProviderProfile::new(
            PathBuf::from("relative/provider"),
            Vec::new(),
            vec!["example.net".into()]
        )
        .is_err()
    );
    assert!(
        ProviderProfile::new(
            std::env::current_exe().unwrap(),
            Vec::new(),
            vec!["-example.net".into()]
        )
        .is_err()
    );
    let mut profile = profile(std::env::current_exe().unwrap());
    profile.provider_profile_version = PROFILE_VERSION + 1;
    assert!(profile.validate().is_err());
}

#[tokio::test]
async fn registry_lease_blocks_removal_and_invalid_updates_keep_previous_secret() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into());
    let mut value = profile(std::env::current_exe().unwrap());
    value
        .provider_custom
        .insert("token".into(), serde_json::json!("secret-sentinel"));
    store.add("prod".into(), value.clone()).await.unwrap();
    assert!(!format!("{value:?}").contains("secret-sentinel"));
    assert!(store.add("prod".into(), value.clone()).await.is_err());
    let lease = store.lease().await.unwrap();
    // Removal needs the registry exclusively; the shared certificate lease
    // makes it wait, and it removes nothing until the lease is released.
    let mut removal = Box::pin(store.remove("prod".into()));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), &mut removal)
            .await
            .is_err(),
        "removal must wait for the shared registry lease"
    );
    assert_eq!(store.get("prod".into()).await.unwrap(), value);
    drop(lease);
    removal.await.unwrap();
    store.add("prod".into(), value.clone()).await.unwrap();
    assert!(
        store
            .edit("prod".into(), |profile| {
                profile.allowed_zones = vec!["bad..zone".into()];
                Ok(())
            })
            .await
            .is_err()
    );
    assert_eq!(store.get("prod".into()).await.unwrap(), value);
    store
        .edit("prod".into(), |profile| {
            profile.args.push("--new".into());
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        store.get("prod".into()).await.unwrap().provider_custom,
        value.provider_custom
    );
}
#[tokio::test]
async fn corrupt_oversized_or_unsafe_profile_input_never_appears_in_errors() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into());
    store
        .add("prod".into(), profile(std::env::current_exe().unwrap()))
        .await
        .unwrap();
    let path = temp.path().join("providers/prod.toml");
    for bad in [
        "token = ['secret-sentinel'".to_owned(),
        "secret-sentinel".repeat(65536),
    ] {
        std::fs::write(&path, bad).unwrap();
        let error = store.get("prod".into()).await.unwrap_err();
        assert!(!error.to_string().contains("secret-sentinel"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(&path, "provider_profile_version = 1").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            store.get("prod".into()).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(temp.path().join("absent"), &path).unwrap();
        assert!(store.get("prod".into()).await.is_err());
        assert!(store.names().await.is_err());
    }
}
#[tokio::test]
async fn referenced_profile_removal_is_checked_inside_registry_transaction() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into());
    store
        .add("prod".into(), profile(std::env::current_exe().unwrap()))
        .await
        .unwrap();
    let slot = temp.path().join("certs/test-cert");
    std::fs::create_dir_all(&slot).unwrap();
    let write_reference = |solver_id: &str| {
        let config = serde_json::json!({"version":1,"cert":{"name":"test-cert","identifiers":["example.com"],"key_algorithm":"ecdsa-p256","account_name":"default","account_id":"account","directory":"https://ca.example/directory","challenge":"dns-01","solver_id":solver_id,"solver_config":{"provider_instance_id":"prod"}}});
        crate::state_file::atomic_write(
            &slot.join("cert.toml"),
            toml::to_string(&config).unwrap().as_bytes(),
        )
        .unwrap();
    };
    write_reference("dns_provider");
    assert_eq!(
        store.remove("prod".into()).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(store.get("prod".into()).await.is_ok());
    // A provider_instance_id under any other solver is not a provider reference.
    write_reference("retired_solver");
    store.remove("prod".into()).await.unwrap();
    assert!(store.get("prod".into()).await.is_err());
}
#[tokio::test]
async fn profile_named_registry_does_not_collide_with_registry_lock() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into());
    store
        .add("registry".into(), profile(std::env::current_exe().unwrap()))
        .await
        .unwrap();
    store.remove("registry".into()).await.unwrap();
}
#[tokio::test]
async fn omitted_or_empty_profile_zones_mean_unrestricted_without_weakening_zone_validation() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProviderProfileStore::new(temp.path().into());
    let profile =
        ProviderProfile::new(std::env::current_exe().unwrap(), Vec::new(), Vec::new()).unwrap();
    store.add("prod".into(), profile.clone()).await.unwrap();
    assert_eq!(
        store.get("prod".into()).await.unwrap().allowed_zones,
        [] as [std::string::String; 0]
    );
    let path = temp.path().join("providers/prod.toml");
    let mut document: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    document.remove("allowed_zones");
    std::fs::write(&path, toml::to_string(&document).unwrap()).unwrap();
    assert_eq!(
        store.get("prod".into()).await.unwrap().allowed_zones,
        [] as [std::string::String; 0]
    );
    assert!(
        store
            .edit("prod".into(), |profile| {
                profile.allowed_zones = vec!["*".into()];
                Ok(())
            })
            .await
            .is_err()
    );
}

#[test]
fn ttl_defaults_roundtrip_and_boundaries() {
    let original = profile(std::env::current_exe().unwrap());
    let mut value = serde_json::to_value(&original).unwrap();
    value.as_object_mut().unwrap().remove("ttl_seconds");
    let defaulted: ProviderProfile = serde_json::from_value(value).unwrap();
    assert_eq!(defaulted.ttl_seconds.seconds(), Some(120));
    for ttl in [0, 1, 120, 2_147_483_647] {
        let mut profile = original.clone();
        profile.ttl_seconds = ttl.into();
        profile.validate().unwrap();
        let encoded = toml::to_string(&profile).unwrap();
        assert!(encoded.contains(&format!("ttl_seconds = {ttl}\n")));
        let decoded: ProviderProfile = toml::from_str(&encoded).unwrap();
        assert_eq!(u32::from(decoded.ttl_seconds), ttl);
    }
    let mut saved = toml::to_string(&original).unwrap();
    saved = saved.replace("ttl_seconds = 120\n", "ttl_seconds = 0\n");
    let decoded: ProviderProfile = toml::from_str(&saved).unwrap();
    assert_eq!(decoded.ttl_seconds, RequestedTtl::ServiceDefault);
    for ttl in [2_147_483_648, u32::MAX] {
        let mut profile = original.clone();
        profile.ttl_seconds = ttl.into();
        assert!(profile.validate().is_err());
    }
}
