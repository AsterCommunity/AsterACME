use crate::issuance::tests::maintenance::*;

#[tokio::test]
#[ignore = "subprocess renewal concurrency helper"]
async fn cross_process_renewal_child() {
    let Ok(root) = std::env::var("ASTER_ACME_RENEW_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let account: aster_acme::account::AccountRecord =
        serde_json::from_slice(&fs::read(root.join("account.json")).unwrap()).unwrap();
    let accounts = crate::account::CliAccountStore::open(&root, "default").unwrap();
    while !root.join("start-renewal").exists() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let account_lease = accounts
        .lock_account(&account.directory_url, &account.key_thumbprint)
        .await
        .unwrap();
    let store = CliIssueStore::new(root.clone());
    let name = CertificateName::new("concurrent").unwrap();
    if std::env::var("ASTER_ACME_RENEW_ROLE").as_deref() == Ok("daemon") {
        let selected = store
            .query(IssueQuery {
                in_use: Some(true),
                renewal_due_at: Some(OffsetDateTime::now_utc()),
                ..IssueQuery::default()
            })
            .await
            .unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected[0].record.operation_id,
            std::env::var("ASTER_ACME_RENEW_IN_USE").unwrap()
        );
    }
    let prep = store
        .renew(
            &name,
            &renewal(
                &std::env::var("ASTER_ACME_RENEW_IN_USE").unwrap(),
                true,
                None,
            ),
            &account,
        )
        .await
        .unwrap();
    let RenewalPreparation::Ready { session, .. } = prep else {
        panic!("immediate concurrent renewal unexpectedly not due")
    };
    fs::write(
        root.join(std::env::var("ASTER_ACME_RENEW_RESULT").unwrap()),
        session.generation().await.unwrap().record.operation_id,
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    drop(session);
    drop(account_lease);
}

#[tokio::test]
async fn daemon_candidate_selection_and_foreground_renew_share_one_cross_process_generation() {
    let f = fixture().await;
    let mut current = completed(&f, "concurrent").await;
    current.renewal.as_mut().unwrap().renew_at =
        OffsetDateTime::now_utc() - time::Duration::seconds(1);
    save(&f, &current).await;
    fs::write(
        f.temp.path().join("account.json"),
        serde_json::to_vec(&f.account).unwrap(),
    )
    .unwrap();
    let executable = std::env::current_exe().unwrap();
    let test_name = "issuance::tests::maintenance::renew_due::cross_process_renewal_child";
    let mut children = Vec::new();
    for role in ["daemon", "foreground-renew"] {
        let result = format!("renewal-result-{role}");
        let child = std::process::Command::new(&executable)
            .args(["--exact", test_name, "--ignored", "--nocapture"])
            .env("ASTER_ACME_RENEW_ROOT", f.temp.path())
            .env("ASTER_ACME_RENEW_IN_USE", &current.operation_id)
            .env("ASTER_ACME_RENEW_RESULT", &result)
            .env("ASTER_ACME_RENEW_ROLE", role)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        children.push((child, result));
    }
    fs::write(f.temp.path().join("start-renewal"), "start").unwrap();
    let mut identifiers = Vec::new();
    for (child, result) in children {
        let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "child process failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        identifiers.push(fs::read_to_string(f.temp.path().join(result)).unwrap());
    }
    assert_eq!(identifiers[0], identifiers[1]);
    let all = f.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(
        all.len(),
        2,
        "only one new operation generation may be created"
    );
    let renewals = all
        .iter()
        .filter(|record| {
            record
                .record
                .renewal_of
                .as_ref()
                .is_some_and(|previous| previous.operation_id == current.operation_id)
        })
        .collect::<Vec<_>>();
    assert_eq!(renewals.len(), 1);
    assert_eq!(renewals[0].record.operation_id, identifiers[0]);
    assert!(renewals[0].record.unfinished());
    assert!(
        all.iter()
            .any(|record| record.in_use() && record.record.operation_id == current.operation_id)
    );
}

#[tokio::test]
async fn renewal_due_inventory_query_prunes_history_revocation_and_time_boundaries() {
    let f = fixture().await;
    let first = completed(&f, "first").await;
    let second = completed(&f, "second").await;
    let eligible = completed(&f, "eligible").await;
    let now = OffsetDateTime::now_utc();
    for original in [&first, &second, &eligible] {
        let mut due = read(&f, original).await;
        due.renewal.as_mut().unwrap().renew_at = now;
        save(&f, &due).await;
    }
    let mut revoked = read(&f, &second).await;
    revoked.revocation = crate::issuance::tests::revocation_in(RevocationState::Pending);
    save(&f, &revoked).await;
    let due = f
        .store
        .query(IssueQuery {
            renewal_due_at: Some(now),
            ..IssueQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(due.len(), 2);
    assert!(
        due.iter()
            .any(|record| record.record.operation_id == first.operation_id)
    );
    assert!(
        due.iter()
            .any(|record| record.record.operation_id == eligible.operation_id)
    );
    assert!(
        f.store
            .query(IssueQuery {
                renewal_due_at: Some(now - time::Duration::nanoseconds(1)),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .is_empty()
    );
    let session = f.store.renew_now(&first.name, &f.account).await.unwrap();
    let mut current = session.generation().await.unwrap().record;
    let generation = f.store.slot(&current.name).join(current.generation_name());
    let chain = leaf_for(&generation, &current.identifiers);
    current.lifecycle = promoting();
    session.complete(&current, chain.as_bytes()).await.unwrap();
    assert!(session.generation().await.unwrap().in_use());
    drop(session);
    let historical = f
        .store
        .observe(&first.name, &first.operation_id)
        .await
        .unwrap()
        .generation()
        .await
        .unwrap();
    assert!(!historical.in_use());
    assert!(
        !IssueQuery {
            renewal_due_at: Some(now),
            ..IssueQuery::default()
        }
        .matches(&historical, &[])
    );
    let due = f
        .store
        .query(IssueQuery {
            renewal_due_at: Some(now),
            ..IssueQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].record.operation_id, eligible.operation_id);
}

// The scheduler reads the same generations as admission: an unfinished renewal
// that can be resumed makes the certificate due before renew_at, and one whose
// newOrder result is unknown keeps it out of the due list after renew_at.
#[tokio::test]
async fn due_query_follows_unfinished_renewals_like_admission() {
    let f = fixture().await;
    let current = completed(&f, "web").await;
    let now = OffsetDateTime::now_utc();
    assert!(read(&f, &current).await.renewal.unwrap().renew_at > now);
    let due_query = || IssueQuery {
        in_use: Some(true),
        renewal_due_at: Some(now),
        ..IssueQuery::default()
    };
    assert!(f.store.query(due_query()).await.unwrap().is_empty());
    let session = f.store.renew_now(&current.name, &f.account).await.unwrap();
    let mut child = session.generation().await.unwrap().record;
    drop(session);
    let due = f.store.query(due_query()).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].record.operation_id, current.operation_id);

    let mut parent = read(&f, &current).await;
    parent.renewal.as_mut().unwrap().renew_at = now;
    save(&f, &parent).await;
    child.lifecycle = IssueLifecycle::CreationFailed {
        failure: aster_acme::issuance::RequestFailure {
            status: 500,
            problem: None,
            retry_at: None,
        },
    };
    f.store
        .open(&child.name, &child.operation_id)
        .await
        .unwrap()
        .save(&child)
        .await
        .unwrap();
    assert!(f.store.query(due_query()).await.unwrap().is_empty());
}

// A due query reads every generation of each certificate. Its read budget is
// per certificate, so retained history spread over many certificates does not
// stop the scheduler, while an inventory-wide read keeps its global budget.
#[cfg(unix)]
#[tokio::test]
async fn due_query_budget_is_per_certificate() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = fixture().await;
    // 5 x 820 copies plus the five current generations: just over the global 4096.
    for name in ["a", "b", "c", "d", "e"] {
        let current = completed(&f, name).await;
        let slot = f.store.slot(&current.name);
        // Historical copies differ only in their operation ID; plain writes keep
        // thousands of journals fast to create.
        let journal =
            fs::read_to_string(slot.join(current.generation_name()).join("operation.toml"))
                .unwrap();
        for _ in 0..820 {
            let mut copy = current.clone();
            copy.operation_id = crate::issuance::new_operation_id().unwrap();
            let generation = slot.join(copy.generation_name());
            fs::create_dir(&generation).unwrap();
            fs::set_permissions(&generation, fs::Permissions::from_mode(0o700)).unwrap();
            let file = generation.join("operation.toml");
            fs::write(
                &file,
                journal.replace(&current.operation_id, &copy.operation_id),
            )
            .unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let now = OffsetDateTime::now_utc();
    assert!(
        f.store
            .query(IssueQuery {
                in_use: Some(true),
                renewal_due_at: Some(now),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        f.store.query(IssueQuery::default()).await,
        Err(aster_acme::issuance::IssueError::Store(
            aster_acme::storage::issuance::CertStoreError::Limit {
                limit: aster_acme::storage::issuance::StoreLimit::Scan,
                ..
            }
        ))
    ));
}
