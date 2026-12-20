//! Cleanup of old issued versions: which ones go, and interrupted deletion.
use crate::issuance::removal::{RemovalScope, RetainedReason};
use crate::issuance::tests::*;
use aster_acme_core::revocation::RevocationState;

/// Issue `count` versions of a certificate whose records a DNS provider
/// publishes, oldest first; the last one is `in_use`.
async fn issued(fixture: &Fixture, count: usize) -> Vec<IssueRecord> {
    let mut provider = request();
    provider.solver_id = "dns_provider".into();
    provider.solver_config = serde_json::json!({
        "provider_instance_id": "test-provider",
        "provider_profile_version": 1
    });
    let session = fixture
        .store
        .create(&provider, &fixture.account)
        .await
        .unwrap();
    let mut versions = vec![complete(fixture, session.as_ref()).await];
    drop(session);
    while versions.len() < count {
        versions.push(completed_generation(fixture).await);
    }
    versions
}

async fn cleanup(fixture: &Fixture, keep: usize) -> removal::CertificateRemoval {
    fixture
        .store
        .prepare_removal(
            &request().name,
            RemovalScope::History {
                keep: NonZeroUsize::new(keep).unwrap(),
            },
        )
        .await
        .unwrap()
}

fn ids(records: &[IssueRecord]) -> Vec<&str> {
    records
        .iter()
        .map(|record| record.operation_id.as_str())
        .collect()
}

async fn saved_ids(fixture: &Fixture) -> Vec<String> {
    let mut saved = fixture
        .store
        .query(IssueQuery::default())
        .await
        .unwrap()
        .into_iter()
        .map(|generation| generation.record.operation_id)
        .collect::<Vec<_>>();
    saved.sort();
    saved
}

fn rewrite(fixture: &Fixture, record: &IssueRecord) {
    let generation = fixture
        .store
        .slot(&record.name)
        .join(record.generation_name());
    write_journal(&generation.join("operation.toml"), record).unwrap();
}

/// Start a renewal of the current version that the CA then refuses.
async fn refused_renewal(fixture: &Fixture) -> IssueRecord {
    let session = fixture
        .store
        .renew_now(&request().name, &fixture.account)
        .await
        .unwrap();
    let mut record = session.generation().await.unwrap().record;
    record.finalize_rejection = Some(aster_acme::issuance::RequestFailure {
        status: 403,
        problem: None,
        retry_at: None,
    });
    session.save(&record).await.unwrap();
    record
}

#[cfg(unix)]
#[tokio::test]
async fn link_mode_history_ignores_a_previous_directory() {
    let fixture = fixture().await;
    let versions = issued(&fixture, 2).await;
    let slot = fixture.store.slot(&versions[0].name);
    let previous = slot.join(".in_use.previous");
    fs::create_dir(&previous).unwrap();
    fs::write(previous.join("user.txt"), b"keep").unwrap();
    let removal = cleanup(&fixture, 1).await;
    assert_eq!(
        ids(removal.records()),
        vec![versions[0].operation_id.as_str()]
    );
    removal.remove().await.unwrap();
    assert_eq!(fs::read(previous.join("user.txt")).unwrap(), b"keep");
}

#[tokio::test]
async fn the_newest_issued_versions_stay_and_in_use_is_one_of_them() {
    for keep in 1..=5 {
        let fixture = fixture().await;
        let versions = issued(&fixture, 4).await;
        let unfinished = refused_renewal(&fixture).await;
        let removal = cleanup(&fixture, keep).await;
        // Newest first, and the unfinished request takes no place.
        let mut expected = ids(&versions[..4_usize.saturating_sub(keep)]);
        expected.reverse();
        assert_eq!(ids(removal.records()), expected, "keep {keep}");
        assert_eq!(removal.retained(), []);
        assert!(!removal.removes_in_use());
        removal.remove().await.unwrap();
        let mut remaining = ids(&versions[4_usize.saturating_sub(keep)..]);
        remaining.push(&unfinished.operation_id);
        remaining.sort_unstable();
        assert_eq!(saved_ids(&fixture).await, remaining, "keep {keep}");
    }
}

#[tokio::test]
async fn keeping_more_versions_than_exist_deletes_nothing() {
    let fixture = fixture().await;
    let versions = issued(&fixture, 2).await;
    for keep in [2, 3, usize::MAX] {
        let removal = cleanup(&fixture, keep).await;
        assert_eq!(removal.generations(), 0, "keep {keep}");
        assert_eq!(removal.retained(), []);
        removal.remove().await.unwrap();
        let mut all = ids(&versions);
        all.sort_unstable();
        assert_eq!(saved_ids(&fixture).await, all);
    }
}

#[tokio::test]
async fn without_an_in_use_version_every_retention_count_is_refused() {
    let fixture = fixture().await;
    let versions = issued(&fixture, 2).await;
    fixture
        .store
        .prepare_removal(
            &versions[1].name,
            RemovalScope::Operation(versions[1].operation_id.clone()),
        )
        .await
        .unwrap()
        .remove()
        .await
        .unwrap();
    for keep in [1, 5] {
        let refused = fixture
            .store
            .prepare_removal(
                &versions[0].name,
                RemovalScope::History {
                    keep: NonZeroUsize::new(keep).unwrap(),
                },
            )
            .await
            .err();
        assert!(
            matches!(
                refused,
                Some(IssueError::Store(CertStoreError::NotFound {
                    entry: StoreEntry::InUse,
                    ..
                }))
            ),
            "keep {keep}: {refused:?}"
        );
    }
    assert_eq!(saved_ids(&fixture).await, ids(&versions[..1]));
}

// A resumed or re-selected older version is still the one in use: it takes one
// place, and the others go to the newest of the rest.
#[tokio::test]
async fn in_use_stays_even_when_other_issued_versions_are_newer() {
    let fixture = fixture().await;
    let mut versions = issued(&fixture, 3).await;
    versions[2].created_at = versions[0].created_at - time::Duration::days(1);
    let slot = fixture.store.slot(&versions[2].name);
    // The directory name carries the creation date, so rebuild the version.
    let old_name = fs::read_dir(&slot)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .find(|name| name.ends_with(&versions[2].operation_id[..8]) && !name.starts_with('.'))
        .unwrap();
    fs::rename(
        slot.join(old_name),
        slot.join(versions[2].generation_name()),
    )
    .unwrap();
    rewrite(&fixture, &versions[2]);
    publication::NATIVE.remove(&slot.join("in_use")).unwrap();
    publication::NATIVE.publish(&slot, &versions[2]).unwrap();
    for (keep, expected) in [
        (3, vec![]),
        (2, vec![&versions[0].operation_id]),
        (
            1,
            vec![&versions[1].operation_id, &versions[0].operation_id],
        ),
    ] {
        let removal = cleanup(&fixture, keep).await;
        assert_eq!(ids(removal.records()), expected, "keep {keep}");
        assert!(!removal.removes_in_use());
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one matrix walks each retained reason through the same assertion"
)]
async fn versions_something_still_needs_outlive_every_retention_count() {
    for reason in [
        RetainedReason::RevocationUnconfirmed,
        RetainedReason::Deployment,
        RetainedReason::UnfinishedRenewal,
        RetainedReason::DnsCleanup,
    ] {
        let fixture = fixture().await;
        let mut versions = issued(&fixture, 1).await;
        let slot = fixture.store.slot(&versions[0].name);
        // A refused renewal alone protects nothing and weakens no other reason.
        let mut renewal = refused_renewal(&fixture).await;
        for _ in 0..3 {
            versions.push(completed_generation(&fixture).await);
        }
        match reason {
            RetainedReason::UnfinishedRenewal => {
                renewal.finalize_rejection = None;
                rewrite(&fixture, &renewal);
            }
            RetainedReason::RevocationUnconfirmed => {
                versions[0].revocation = revocation_in(RevocationState::Pending);
                rewrite(&fixture, &versions[0]);
            }
            RetainedReason::Deployment => {
                // One binding last published the oldest version, the other is
                // still waiting to publish the second oldest.
                let mut config = selection(&slot).unwrap();
                for (id, generation, pending_generation) in [
                    ("published", Some(versions[0].generation_name()), None),
                    (
                        "waiting",
                        Some(versions[3].generation_name()),
                        Some(versions[1].generation_name()),
                    ),
                ] {
                    config.cert.deployments.push(DeploymentBinding {
                        permissions: DeploymentPermissions::default(),
                        id: id.into(),
                        target: DeploymentTarget::Directory {
                            path: fixture.temp.path().join(id),
                        },
                        reload_command: Vec::new(),
                        timeout_seconds: 30,
                        max_retries: 0,
                        checkpoint: aster_acme::deployment::DeploymentCheckpoint {
                            generation,
                            pending_generation,
                            phase: DeploymentPhase::PublishFailed,
                            attempts: 1,
                            backoff: aster_acme_core::retry::Backoff {
                                failures: 1,
                                retry_at: None,
                            },
                            last_error: None,
                        },
                    });
                }
                write_selection(&slot, &config).unwrap();
            }
            RetainedReason::PreviousView => {
                unreachable!("covered by the direct selection test")
            }
            RetainedReason::DnsCleanup => {
                let mut json = serde_json::to_value(&versions[0]).unwrap();
                json["authorizations"] = serde_json::json!([{
                    "url":"https://ca.example/auth/1",
                    "resource":{"identifier":{"type":"dns","value":"example.com"},"status":"valid","challenges":[]},
                    "challenge_url":null,
                    "validation_requirement":{"method":"dns-01","name":"_acme-challenge.example.com","value":"expected"},
                    "publication_id":"publication-1",
                    "publication_plan":{"publication_id":"publication-1","challenge_name":"_acme-challenge.example.com.","cname_chain":["_acme-challenge.example.com."],"name":"_acme-challenge.example.com.","value":"expected","ttl_seconds":120},
                    "cleanup_pending":true,
                    "acknowledgement":"not_submitted"
                }]);
                versions[0] = serde_json::from_value(json).unwrap();
                rewrite(&fixture, &versions[0]);
            }
        }
        let needed = if reason == RetainedReason::Deployment {
            2
        } else {
            1
        };
        for keep in [4, 3, 2, 1] {
            let removal = cleanup(&fixture, keep).await;
            let mut removed = ids(&versions[needed..(4 - keep).max(needed)]);
            removed.reverse();
            // Versions already removed for a higher count are gone by now.
            removed.truncate(1);
            assert_eq!(ids(removal.records()), removed, "{reason:?} keep {keep}");
            let mut retained = ids(&versions[..needed.min(4 - keep)]);
            retained.reverse();
            assert_eq!(
                removal
                    .retained()
                    .iter()
                    .map(|version| (version.operation_id.as_str(), version.reason))
                    .collect::<Vec<_>>(),
                retained
                    .into_iter()
                    .map(|id| (id, reason))
                    .collect::<Vec<_>>(),
                "keep {keep}"
            );
            removal.remove().await.unwrap();
        }
        for version in &versions[..needed] {
            assert!(
                slot.join(version.generation_name())
                    .join("private-key.pk8")
                    .exists(),
                "{reason:?}"
            );
        }
    }
}

/// A previous copy view protects the generation it names when the selector is
/// given that surviving state directly; lease reconciliation settles it first.
#[tokio::test]
async fn a_previous_copy_view_retains_its_generation_in_selection() {
    if crate::state_file::VIEW_KIND != crate::state_file::ViewKind::Copy {
        return;
    }
    let fixture = fixture().await;
    let versions = issued(&fixture, 4).await;
    let slot = fixture.store.slot(&versions[0].name);
    let previous = slot.join(".in_use.previous");
    fs::create_dir(&previous).unwrap();
    crate::state_file::prepare_directory(&previous).unwrap();
    atomic_write(
        &previous.join(".generation"),
        versions[0].generation_name().as_bytes(),
    )
    .unwrap();
    let config = selection(&slot).unwrap();
    let selected = crate::issuance::removal::history::select(
        &slot,
        &versions,
        &config,
        NonZeroUsize::new(3).unwrap(),
    )
    .unwrap();
    assert_eq!(ids(&selected.records), Vec::<&str>::new());
    assert_eq!(
        selected
            .retained
            .iter()
            .map(|version| (version.operation_id.as_str(), version.reason))
            .collect::<Vec<_>>(),
        vec![(
            versions[0].operation_id.as_str(),
            RetainedReason::PreviousView
        )]
    );
}

/// How a renewal ended, whether it protects its predecessor, and its record.
type End<'a> = (&'a str, bool, &'a dyn Fn(&mut IssueRecord));

#[tokio::test]
async fn only_a_proven_failure_stops_a_renewal_from_protecting_its_predecessor() {
    let failure = |status| aster_acme::issuance::RequestFailure {
        status,
        problem: Some(
            serde_json::from_value(
                serde_json::json!({"type": "urn:ietf:params:acme:error:malformed"}),
            )
            .unwrap(),
        ),
        retry_at: None,
    };
    let order = |expires: &str| {
        Some(
            serde_json::from_value(serde_json::json!({
                "status": "ready", "expires": expires,
                "identifiers": [{"type": "dns", "value": "example.com"}],
                "authorizations": [], "finalize": "https://ca.example/finalize"
            }))
            .unwrap(),
        )
    };
    let (past, future) = ("2000-01-01T00:00:00Z", "2099-01-01T00:00:00Z");
    let ends: [End<'_>; 8] = [
        ("order refused", false, &|r| {
            r.creation_failure = Some(failure(400));
        }),
        ("csr refused", false, &|r| {
            r.finalize_rejection = Some(failure(403));
        }),
        ("order expired", false, &|r| r.order = order(past)),
        ("resumable", true, &|r| r.order = order(future)),
        ("newOrder without an answer", true, &|r| {
            r.new_order_intent_saved = true;
        }),
        ("newOrder answered 500", true, &|r| {
            r.creation_failure = Some(failure(500));
        }),
        ("newOrder answered 429", true, &|r| {
            r.creation_failure = Some(failure(429));
        }),
        ("finalize without an answer", true, &|r| {
            r.order = order(past);
            r.finalize_submitted = SubmissionState::Submitted;
        }),
    ];
    let fixture = fixture().await;
    let old = issued(&fixture, 1).await.remove(0);
    let mut renewal = refused_renewal(&fixture).await;
    completed_generation(&fixture).await;
    renewal.finalize_rejection = None;
    for (end, protects, apply) in ends {
        let mut renewal = renewal.clone();
        apply(&mut renewal);
        rewrite(&fixture, &renewal);
        let removal = cleanup(&fixture, 1).await;
        let old = old.operation_id.as_str();
        let (removed, retained) = if protects {
            (vec![], vec![(old, RetainedReason::UnfinishedRenewal)])
        } else {
            (vec![old], vec![])
        };
        assert_eq!(ids(removal.records()), removed, "{end}");
        assert_eq!(
            removal
                .retained()
                .iter()
                .map(|version| (version.operation_id.as_str(), version.reason))
                .collect::<Vec<_>>(),
            retained,
            "{end}"
        );
    }
}

#[tokio::test]
async fn a_confirmed_revocation_does_not_retain_an_old_version() {
    let fixture = fixture().await;
    let mut versions = issued(&fixture, 2).await;
    versions[0].revocation = revocation_in(RevocationState::Confirmed);
    rewrite(&fixture, &versions[0]);
    let removal = cleanup(&fixture, 1).await;
    assert_eq!(ids(removal.records()), [&versions[0].operation_id]);
}

#[tokio::test]
async fn an_interrupted_cleanup_blocks_nothing_and_the_next_one_finishes_it() {
    for finish_with_all in [false, true] {
        let fixture = fixture().await;
        let versions = issued(&fixture, 3).await;
        let slot = fixture.store.slot(&versions[0].name);
        let removed = slot.join(".removed");
        let removal = cleanup(&fixture, 1).await;
        // Deleting the key fails after both versions left the certificate.
        let key = slot
            .join(versions[0].generation_name())
            .join("private-key.pk8");
        fs::remove_file(&key).unwrap();
        fs::create_dir(&key).unwrap();
        let error = removal.remove().await.unwrap_err();
        let left = removed.join(versions[0].generation_name());
        assert!(
            matches!(
                &error,
                IssueError::Store(CertStoreError::Io { file: StoreFile::Generation, path, .. })
                    if *path == shown(&fixture, left.join("private-key.pk8"))
            ),
            "{error:?}"
        );
        // The other version is deleted all the same, and neither is listed.
        assert!(!removed.join(versions[1].generation_name()).exists());
        assert!(left.join("request.der").exists());
        assert_eq!(saved_ids(&fixture).await, ids(&versions[2..]));
        assert!(!slot.join(".removing").exists());
        // The certificate renews and publishes as if nothing were left.
        let current = completed_generation(&fixture).await;
        assert_eq!(
            selected_view(&slot),
            PathBuf::from(current.generation_name())
        );
        assert!(left.exists());

        fs::remove_dir(left.join("private-key.pk8")).unwrap();
        if finish_with_all {
            fixture
                .store
                .prepare_removal(&current.name, RemovalScope::All)
                .await
                .unwrap()
                .remove()
                .await
                .unwrap();
            assert!(!slot.exists());
        } else {
            // Nothing new to select: the leftover alone is finished.
            let removal = cleanup(&fixture, 5).await;
            assert_eq!(removal.generations(), 0);
            removal.remove().await.unwrap();
            assert!(!removed.exists());
            assert_eq!(saved_ids(&fixture).await.len(), 2);
        }
    }
}

/// Interrupt a history cleanup of the older versions: the oldest one's key
/// cannot be deleted. Returns what is left of it.
async fn interrupted(fixture: &Fixture, oldest: &IssueRecord) -> PathBuf {
    let slot = fixture.store.slot(&oldest.name);
    let removal = cleanup(fixture, 1).await;
    let key = slot.join(oldest.generation_name()).join("private-key.pk8");
    fs::remove_file(&key).unwrap();
    fs::create_dir(&key).unwrap();
    removal.remove().await.unwrap_err();
    slot.join(".removed").join(oldest.generation_name())
}

// Deleting the leftovers comes before anything else of `--all` changes, so a
// failure there leaves a certificate the same command removes completely.
#[tokio::test]
async fn removing_everything_can_run_again_after_it_failed_on_a_leftover() {
    let fixture = fixture().await;
    let versions = issued(&fixture, 2).await;
    let slot = fixture.store.slot(&versions[0].name);
    let left = interrupted(&fixture, &versions[0]).await;
    let remove_all = || async {
        fixture
            .store
            .prepare_removal(&versions[0].name, RemovalScope::All)
            .await
            .unwrap()
            .remove()
            .await
    };
    assert!(remove_all().await.is_err());
    assert!(left.exists());
    assert!(!slot.join(".removing").exists());
    assert_eq!(saved_ids(&fixture).await, ids(&versions[1..]));
    fs::remove_dir(left.join("private-key.pk8")).unwrap();
    remove_all().await.unwrap();
    assert!(!slot.exists());
}

#[tokio::test]
async fn a_version_that_cannot_be_taken_out_does_not_keep_the_others() {
    let fixture = fixture().await;
    let versions = issued(&fixture, 3).await;
    let slot = fixture.store.slot(&versions[0].name);
    // The newer old version is taken out first; its place is occupied.
    let occupied = slot.join(".removed").join(versions[1].generation_name());
    fs::create_dir_all(&occupied).unwrap();
    fs::write(occupied.join("notes.txt"), "keep").unwrap();
    let removal = cleanup(&fixture, 1).await;
    assert_eq!(removal.generations(), 2);
    let error = removal.remove().await.unwrap_err();
    assert!(
        matches!(
            &error,
            IssueError::Store(CertStoreError::Io { path, .. })
                if *path == shown(&fixture, slot.join(versions[1].generation_name()))
        ),
        "{error:?}"
    );
    let mut remaining = ids(&versions[1..]);
    remaining.sort_unstable();
    assert_eq!(saved_ids(&fixture).await, remaining);
    assert!(
        !slot
            .join(".removed")
            .join(versions[0].generation_name())
            .exists()
    );
    assert!(occupied.join("notes.txt").exists());
}

#[tokio::test]
async fn leftovers_are_deleted_without_an_in_use_version() {
    let fixture = fixture().await;
    let versions = issued(&fixture, 3).await;
    let slot = fixture.store.slot(&versions[0].name);
    let left = interrupted(&fixture, &versions[0]).await;
    fs::remove_dir(left.join("private-key.pk8")).unwrap();
    // An unfinished request keeps the certificate once in_use is gone.
    refused_renewal(&fixture).await;
    fixture
        .store
        .prepare_removal(
            &versions[2].name,
            RemovalScope::Operation(versions[2].operation_id.clone()),
        )
        .await
        .unwrap()
        .remove()
        .await
        .unwrap();
    assert!(left.exists());
    let refused = fixture
        .store
        .prepare_removal(
            &versions[2].name,
            RemovalScope::History {
                keep: NonZeroUsize::MIN,
            },
        )
        .await
        .err();
    assert!(
        matches!(
            refused,
            Some(IssueError::Store(CertStoreError::NotFound { .. }))
        ),
        "{refused:?}"
    );
    assert!(!slot.join(".removed").exists());
}

#[tokio::test]
async fn temporary_files_of_an_interrupted_write_are_deleted_with_their_version() {
    let fixture = fixture().await;
    let versions = issued(&fixture, 2).await;
    let old = fixture
        .store
        .slot(&versions[0].name)
        .join(versions[0].generation_name());
    for nonce in [
        "3b241101-e2bb-4255-8caf-4136c566a962",
        "AAECAwQFBgcICQoLDA0ODw",
    ] {
        fs::write(old.join(format!(".private-key.pem.{nonce}.tmp")), "key").unwrap();
    }
    fs::write(old.join(".cert.pem.old.tmp"), "user file").unwrap();
    cleanup(&fixture, 1).await.remove().await.unwrap();
    let left = fs::read_dir(&old)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(left, [".cert.pem.old.tmp"]);
}

#[tokio::test]
async fn a_promotion_interrupted_before_its_last_write_is_completed_by_the_next_lease() {
    let fixture = fixture().await;
    let mut versions = issued(&fixture, 3).await;
    versions[2].phase = IssuancePhase::Downloading;
    rewrite(&fixture, &versions[2]);
    // Every command taking the certificate lease finishes the committed journal
    // before it decides anything, so the finished generation no longer protects
    // the version it replaced.
    let removal = cleanup(&fixture, 1).await;
    let mut removed = ids(removal.records());
    removed.sort_unstable();
    let mut expected = vec![
        versions[0].operation_id.as_str(),
        versions[1].operation_id.as_str(),
    ];
    expected.sort_unstable();
    assert_eq!(removed, expected);
    assert_eq!(removal.retained(), []);
    removal.remove().await.unwrap();
    let journal = fixture
        .store
        .slot(&versions[2].name)
        .join(versions[2].generation_name())
        .join("operation.toml");
    assert_eq!(
        read_journal(&journal).unwrap().phase,
        IssuancePhase::Completed
    );
}

#[cfg(unix)]
#[tokio::test]
async fn an_old_version_with_changed_permissions_is_deleted_like_the_others() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = fixture().await;
    let versions = issued(&fixture, 3).await;
    let generation = fixture
        .store
        .slot(&versions[0].name)
        .join(versions[0].generation_name());
    fs::set_permissions(
        generation.join("fullchain.pem"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    cleanup(&fixture, 1).await.remove().await.unwrap();
    assert!(!generation.exists());
    assert_eq!(saved_ids(&fixture).await, ids(&versions[2..]));
}

#[cfg(unix)]
#[tokio::test]
async fn removed_versions_are_as_private_as_generations() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = fixture().await;
    let versions = issued(&fixture, 2).await;
    let slot = fixture.store.slot(&versions[0].name);
    let left = interrupted(&fixture, &versions[0]).await;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    for path in [
        slot.join(versions[1].generation_name()),
        slot.join(".removed"),
        left,
    ] {
        assert_eq!(mode(&path), 0o700, "{}", path.display());
    }
}

#[tokio::test]
async fn files_the_store_does_not_manage_stay_where_they_were() {
    let fixture = fixture().await;
    let versions = issued(&fixture, 2).await;
    let slot = fixture.store.slot(&versions[0].name);
    let old = slot.join(versions[0].generation_name());
    fs::write(old.join("notes.txt"), "keep").unwrap();
    cleanup(&fixture, 1).await.remove().await.unwrap();
    assert_eq!(fs::read_to_string(old.join("notes.txt")).unwrap(), "keep");
    assert_eq!(fs::read_dir(&old).unwrap().count(), 1);
    assert!(!slot.join(".removed").exists());
    assert_eq!(saved_ids(&fixture).await, ids(&versions[1..]));
}
