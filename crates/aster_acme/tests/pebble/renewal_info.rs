//! ARI scenarios: renewalInfo discovery and query, a future suggested window
//! outside the current instant, and Pebble's immediate window after revocation.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use aster_acme::{
    issuance::{CertificateName, Generation, IssueOutcome, Selection},
    renewal::{
        RenewalSource, identifier_from_certificate,
        refresh::{RefreshCycle, RefreshStatus},
        refresh_due, renewal_due,
    },
    revocation::{
        RevocationIssuer, RevocationService, RevocationTarget, authority::RevocationAuthority,
    },
    solver::{Deadline, ExecutionContext},
    storage::issuance::IssueStore,
};
use aster_acme_protocol::{revocation::RevocationReason, url::AcmeUrl};
use tokio_util::sync::CancellationToken;

use crate::{certificates, harness, issuance, stores};

fn execution() -> ExecutionContext {
    ExecutionContext {
        cancellation: CancellationToken::new(),
        deadline: Deadline::At(Instant::now() + Duration::from_secs(60)),
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one linear ARI scenario asserts the future and post-revocation windows"
)]
async fn pebble_ari_suggests_future_window_then_immediate_window_after_revocation() {
    let Some(pebble) = harness::start_or_skip(&[]).await else {
        return;
    };
    let account_state = Arc::new(stores::AccountState::default());
    let account = issuance::register_account(&pebble, &account_state).await;
    let directory: AcmeUrl = pebble.directory.clone();
    let signer = stores::account_signer(&account_state, &directory).await;
    let issue_store = stores::issuance::IssueStoreState::new();
    let name = CertificateName::new("pebble-ari").expect("certificate name");
    let (outcome, _) = issuance::run_issuance(
        &pebble,
        account.clone(),
        &issue_store,
        &name,
        signer.clone(),
    )
    .await;
    let IssueOutcome::Completed { record, .. } = outcome else {
        panic!("initial issuance must complete");
    };
    let record = *record;
    let chain = issue_store.chain();
    let now = time::OffsetDateTime::now_utc();

    let client = pebble
        .pool
        .discover(directory.clone(), pebble.transport.clone())
        .await
        .expect("directory discovery");
    let endpoint = client
        .directory()
        .renewal_info
        .as_ref()
        .expect("Pebble advertises renewalInfo");
    assert!(
        endpoint
            .as_str()
            .ends_with("/draft-ietf-acme-ari-03/renewalInfo"),
        "unexpected Pebble ARI endpoint: {endpoint}"
    );

    let plan = record
        .renewal
        .clone()
        .expect("issuance records the renewal plan after commit");
    assert_eq!(
        plan.source,
        RenewalSource::Ari,
        "post-issuance plan uses CA advice"
    );
    assert_eq!(
        plan.certificate_id,
        identifier_from_certificate(&chain).expect("leaf ARI identifier")
    );
    let window = plan
        .suggested_window
        .clone()
        .expect("ARI query records the CA window");
    assert!(
        window.start > now,
        "Pebble's initial window lies in the future: start={:?} now={now:?}",
        window.start
    );
    assert!(window.start <= plan.renew_at && plan.renew_at < window.end);
    assert!(!plan.last_query_failed);
    let checked = plan.last_checked_at.expect("ARI query time");
    let next_check = plan
        .next_check_at
        .expect("ARI Retry-After schedules next check");
    assert!(next_check > checked + time::Duration::hours(5));
    assert!(next_check <= checked + time::Duration::hours(7));
    assert_eq!(plan.explanation_url, None);

    let current = Generation {
        record: record.clone(),
        selection: Selection::InUse,
        deployments: 0,
    };
    assert!(
        !refresh_due(&current, now),
        "the persisted check is not due yet"
    );
    assert!(
        !renewal_due(&current, std::slice::from_ref(&record), now),
        "the ARI window is outside the current instant"
    );

    let mut cycle = RefreshCycle::new(&pebble.pool, pebble.transport.clone());
    let skipped = {
        let session = issue_store
            .observe(&name, &record.operation_id)
            .await
            .expect("observe generation");
        cycle
            .refresh(&*session, &execution())
            .await
            .expect("not-due refresh")
    };
    assert_eq!(skipped.status, RefreshStatus::Skipped);

    // Revoke the certificate; Pebble then suggests an immediate renewal window.
    let client = Arc::new(client);
    let target = RevocationTarget {
        directory: directory.clone(),
        certificate_der: certificates::leaf_der(&chain),
        issuer: Some(RevocationIssuer {
            account_id: account.account_id.clone(),
            account_url: account.lifecycle.url().expect("account URL").clone(),
        }),
    };
    let mut revocation = stores::revocation::RevocationState::new(target);
    RevocationService::new(
        client.clone(),
        RevocationAuthority::Account {
            account: Arc::new(account),
            signer,
        },
    )
    .revoke(
        &mut revocation,
        Some(RevocationReason::CessationOfOperation),
        &execution(),
    )
    .await
    .expect("account revocation");

    let refreshed = {
        let session = issue_store
            .observe(&name, &record.operation_id)
            .await
            .expect("observe generation");
        let mut updated = session
            .generation()
            .await
            .expect("generation snapshot")
            .record;
        updated
            .renewal
            .as_mut()
            .expect("renewal plan")
            .next_check_at = Some(time::OffsetDateTime::now_utc() - time::Duration::seconds(1));
        session.save(&updated).await.expect("make ARI refresh due");
        cycle
            .refresh(&*session, &execution())
            .await
            .expect("post-revocation ARI refresh")
    };
    assert_eq!(refreshed.status, RefreshStatus::Refreshed);
    let generation = refreshed.generation;
    let plan = generation
        .record
        .renewal
        .as_ref()
        .expect("refreshed renewal plan");
    assert_eq!(plan.source, RenewalSource::Ari);
    let immediate = plan.suggested_window.clone().expect("immediate ARI window");
    let observed_at = time::OffsetDateTime::now_utc();
    assert!(immediate.start < observed_at);
    assert!(immediate.end <= observed_at);
    assert!(immediate.start <= plan.renew_at && plan.renew_at < immediate.end);
    assert!(
        plan.renew_at < observed_at,
        "the revoked certificate is due immediately"
    );
    assert!(
        plan.next_check_at
            .is_some_and(|at| at > observed_at + time::Duration::hours(5)),
        "Pebble's ARI Retry-After still schedules the next query"
    );
    assert!(
        renewal_due(
            &generation,
            std::slice::from_ref(&generation.record),
            observed_at
        ),
        "the suggested window has passed and renewal is due"
    );
}
