use crate::commands::cert::renewal::tests::LocalFixture;
use crate::commands::cert::renewal::tests::cleanup::{ids, removed};
use crate::commands::daemon::cleanup::{CleanupOutcome, CleanupScope, run};
use aster_acme::storage::issuance::IssueStore as _;
use std::num::NonZeroUsize;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn after_the_first_cycle_only_renewed_certificates_are_cleaned_up_and_a_busy_one_is_skipped()
{
    let fixture = LocalFixture::create().await;
    let busy = fixture.versions("busy", 2).await;
    let renewed = fixture.versions("renewed", 2).await;
    let other = fixture.versions("other", 2).await;
    let lease = fixture
        .store
        .open(&busy[1].name, &busy[1].operation_id)
        .await
        .unwrap();
    let entries = run(
        &fixture.store,
        CleanupScope::Renewed,
        vec![busy[0].name.clone(), renewed[0].name.clone()],
        Some(NonZeroUsize::MIN),
        &CancellationToken::new(),
    )
    .await;
    drop(lease);
    let [first, second] = entries.as_slice() else {
        panic!("both renewed certificates must be reported");
    };
    assert_eq!(first.name.as_deref(), Some("busy"));
    assert!(matches!(first.outcome, CleanupOutcome::Busy));
    assert_eq!(removed(second), ("renewed", ids(&renewed[..1])));
    assert_eq!(fixture.saved(&busy[0]).await, ids(&busy));
    assert_eq!(fixture.saved(&other[0]).await, ids(&other));
}
