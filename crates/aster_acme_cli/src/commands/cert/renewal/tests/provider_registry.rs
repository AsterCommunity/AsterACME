//! Provider registry contention is a lease wait, not a failed renewal attempt;
//! an unsafe registry is still a storage failure that advances backoff.

use crate::commands::cert::renewal::tests::LocalFixture;
use crate::commands::cert::renewal::{RenewalExecutor, RenewalRun, Transaction, execute_automatic};
use crate::commands::cert::report::RenewalResult;
use crate::commands::cert::validation::ValidationMethod;
use aster_acme::issuance::{IssueError, IssueRecord, LeaseKind};
use aster_acme::storage::issuance::IssueStore as _;
use aster_acme::storage::query::IssueQuery;
use std::path::Path;
use tokio_util::sync::CancellationToken;

/// Hold the registry exclusively, as `provider add/edit/remove` does, for the
/// whole renewal so every shared lease attempt waits through its deadline.
async fn hold_registry(data_dir: &Path) -> std::fs::File {
    // A shared lease creates the private lock directories and file first.
    drop(
        aster_acme_cli_storage::provider::ProviderProfileStore::new(data_dir.to_path_buf())
            .lease()
            .await
            .unwrap(),
    );
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(data_dir.join(".locks/providers/.registry.lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

async fn saved(fixture: &LocalFixture, record: &IssueRecord) -> IssueRecord {
    fixture
        .store
        .open_observation(&record.name, &record.operation_id)
        .await
        .unwrap()
        .record()
        .await
        .unwrap()
}

async fn make_due(fixture: &LocalFixture, record: &IssueRecord) {
    let session = fixture
        .store
        .open_observation(&record.name, &record.operation_id)
        .await
        .unwrap();
    let mut due = session.record().await.unwrap();
    due.renewal.as_mut().unwrap().renew_at =
        time::OffsetDateTime::now_utc() - time::Duration::seconds(1);
    session.save(&due).await.unwrap();
}

#[tokio::test]
async fn manual_renew_waiting_on_provider_registry_keeps_failure_count_and_retry_time() {
    let fixture = LocalFixture::create().await;
    let current = fixture.seed("registry-busy", true).await;
    make_due(&fixture, &current).await;
    let before = saved(&fixture, &current).await;
    let _registry = hold_registry(&fixture.settings.data_dir).await;
    // `cert renew <NAME>` runs one transaction without a batch cancellation token.
    let executor = Transaction {
        settings: &fixture.settings,
        store: &fixture.store,
        run: &fixture.run,
        renewal: RenewalRun::Single {
            immediate: false,
            key_algorithm: None,
        },
        cli: &fixture.cli,
    };
    let Err(error) = executor.run(&current).await else {
        panic!("a busy provider registry must fail this renewal attempt");
    };
    assert!(matches!(
        error.downcast_ref::<IssueError>(),
        Some(IssueError::LeaseUnavailable(LeaseKind::ProviderRegistry))
    ));
    let (message, hint) = crate::common::error::diagnostic(error.as_ref());
    assert_eq!(
        message,
        "provider registry execution lock is unavailable: lock wait timed out"
    );
    assert!(hint.unwrap().contains("does not advance renewal backoff"));
    let after = saved(&fixture, &current).await;
    assert_eq!(after.renewal_retry, before.renewal_retry);
    assert!(after.renewal_retry.is_none());
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1,
        "a lease wait must not create a renewal generation"
    );
}

/// The daemon runs renewals through the same transaction as `cert renew`, so
/// the timeout case above covers its backoff rule. Here the daemon is only
/// observed waiting on the held registry without recording anything; the batch
/// is then cancelled instead of waiting out the lock deadline a second time.
#[tokio::test]
async fn daemon_renewal_waits_on_provider_registry_without_recording_a_failure() {
    let fixture = LocalFixture::create().await;
    let current = fixture
        .seed_with_validation("registry-busy", true, ValidationMethod::Webroot)
        .await;
    make_due(&fixture, &current).await;
    let before = saved(&fixture, &current).await;
    let registry = hold_registry(&fixture.settings.data_dir).await;
    let cancellation = CancellationToken::new();
    let due = fixture
        .store
        .query(IssueQuery {
            in_use: Some(true),
            renewal_due_at: Some(time::OffsetDateTime::now_utc()),
            ..IssueQuery::default()
        })
        .await
        .unwrap();
    let mut batch = Box::pin(execute_automatic(
        fixture.settings.clone(),
        &fixture.store,
        &fixture.run,
        &fixture.cli,
        &cancellation,
        due,
    ));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(500), &mut batch)
            .await
            .is_err(),
        "the daemon renewal must wait for the provider registry"
    );
    // Still waiting on the registry: the certificate lease taken after it is
    // free and no renewal generation was created.
    let probe = std::fs::File::options()
        .read(true)
        .write(true)
        .open(
            fixture
                .settings
                .data_dir
                .join(".locks/certificates")
                .join(format!("{}.lock", current.name.as_str())),
        )
        .unwrap();
    probe.try_lock().unwrap();
    drop(probe);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        saved(&fixture, &current).await.renewal_retry,
        before.renewal_retry
    );
    cancellation.cancel();
    drop(registry);
    let report = batch.await;
    assert_eq!(report.summary().failed, 0);
    assert!(matches!(report.entries[0].result, RenewalResult::Cancelled));
    let after = saved(&fixture, &current).await;
    assert_eq!(after.renewal_retry, before.renewal_retry);
    assert!(after.renewal_retry.is_none());
}

#[tokio::test]
async fn unsafe_provider_registry_is_a_storage_failure_that_advances_backoff() {
    let fixture = LocalFixture::create().await;
    let current = fixture.seed("registry-unsafe", true).await;
    // Seeding already created the registry lock directory; a regular file in its
    // place cannot be made private.
    let registry = fixture.settings.data_dir.join(".locks/providers");
    std::fs::remove_dir_all(&registry).unwrap();
    std::fs::write(&registry, b"not a directory").unwrap();
    let executor = Transaction {
        settings: &fixture.settings,
        store: &fixture.store,
        run: &fixture.run,
        renewal: RenewalRun::Single {
            immediate: true,
            key_algorithm: None,
        },
        cli: &fixture.cli,
    };
    let Err(error) = executor.run(&current).await else {
        panic!("an unsafe provider registry must fail this renewal attempt");
    };
    assert!(matches!(
        error.downcast_ref::<IssueError>(),
        Some(IssueError::Store(_))
    ));
    let retry = saved(&fixture, &current).await.renewal_retry.unwrap();
    assert_eq!(retry.failures, 1);
    assert!(retry.retry_at.is_some());
}
