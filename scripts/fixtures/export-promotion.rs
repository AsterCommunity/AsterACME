// Appended to issuance/tests.rs in a disposable checkout of each release tag.
#[tokio::test]
async fn emit_promotion_compatibility_fixture() {
    let fixture = fixture().await;
    let previous = completed_generation(&fixture).await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let mut config = selection(&slot).unwrap();
    config.cert.deployments = [
        ("deployed", DeploymentPhase::Deployed),
        ("reload-failed", DeploymentPhase::ReloadFailed),
        ("reload-uncertain", DeploymentPhase::ReloadUncertain),
        ("pending", DeploymentPhase::Configured),
    ]
    .into_iter()
    .map(|(name, phase)| deployment::DeploymentBinding {
        permissions: deployment::DeploymentPermissions::default(),
        id: name.into(),
        target: deployment::DeploymentTarget::Directory {
            path: "/tmp/acme-legacy-deployment".into(),
        },
        reload_command: vec!["reload-service".into()],
        timeout_seconds: 30,
        max_retries: 3,
        generation: if phase == DeploymentPhase::Configured {
            None
        } else {
            Some(current.generation_name())
        },
        pending_generation: if phase == DeploymentPhase::Configured {
            Some(current.generation_name())
        } else {
            None
        },
        phase,
        attempts: if phase == DeploymentPhase::Configured { 0 } else { 1 },
        retry_failures: if phase == DeploymentPhase::ReloadFailed { 1 } else { 0 },
        retry_at: if phase == DeploymentPhase::ReloadFailed {
            Some(time::OffsetDateTime::UNIX_EPOCH)
        } else {
            None
        },
        last_error: None,
    })
    .collect();
    write_selection(&slot, &config).unwrap();
    let mut pending = current.clone();
    pending.phase = IssuancePhase::Downloading;
    write_journal(
        &slot.join(current.generation_name()).join("operation.toml"),
        &pending,
    )
    .unwrap();
    let dest = std::path::PathBuf::from(std::env::var_os("ASTER_FIXTURE_OUTPUT").unwrap());
    fs::create_dir_all(&dest).unwrap();
    fs::copy(slot.join("cert.toml"), dest.join("cert.toml")).unwrap();
    for (folder, record) in [("current", &current), ("previous", &previous)] {
        let target = dest.join(folder);
        fs::create_dir_all(&target).unwrap();
        for name in [
            "operation.toml", "private-key.pk8", "request.der", "material.sha256",
            "fullchain.pem", "cert.pem", "ca.pem", "private-key.pem",
        ] {
            fs::copy(slot.join(record.generation_name()).join(name), target.join(name)).unwrap();
        }
    }
}
