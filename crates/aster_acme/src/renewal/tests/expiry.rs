//! Intent is not an observation if expiry prevents the first dispatch.
use crate::renewal::refresh::{RefreshStatus, refresh_discovered};
use crate::renewal::tests::{execution, fixture};
use crate::storage::issuance::ObservationSession as _;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path},
};

#[tokio::test]
async fn ari_rechecks_expiry_before_each_get_without_losing_the_saved_plan() {
    for allowed in 0..=2 {
        let (server, service, session) = fixture(true, Duration::from_secs(5)).await;
        let mut generation = session.generation().await.unwrap();
        let prior = generation.record.renewal.as_mut().unwrap();
        prior.last_checked_at = Some(prior.not_after - time::Duration::days(1));
        prior.next_check_at = Some(prior.not_after - time::Duration::minutes(1));
        session.record.lock().await.renewal = Some(prior.clone());
        let initial = generation.record.renewal.as_ref().unwrap().clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        Mock::given(method("GET"))
            .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
            .respond_with(move |_: &wiremock::Request| {
                observed.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(503)
            })
            .mount(&server)
            .await;
        // Expire at the write boundary or after a particular HTTP response,
        // independently of runner speed. The first `allowed` requests are valid.
        let clock = || {
            if session.saves.load(Ordering::SeqCst) != 0 && calls.load(Ordering::SeqCst) >= allowed
            {
                initial.not_after
            } else {
                initial.not_after - time::Duration::nanoseconds(1)
            }
        };
        let result = refresh_discovered(&service.0, &session, generation, &execution(15), clock)
            .await
            .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            allowed,
            "GET after certificate expiry"
        );
        assert_eq!(result.status, RefreshStatus::Skipped);
        let saved = session.record.lock().await.renewal.clone().unwrap();
        let mut expected = initial.clone();
        if allowed > 0 {
            let attempted = initial.not_after - time::Duration::nanoseconds(1);
            expected.last_checked_at = Some(attempted);
            expected.next_check_at = Some(attempted + time::Duration::hours(6));
            expected.last_query_failed = true;
        }
        assert_eq!(
            saved, expected,
            "wrong durable evidence after {allowed} GETs"
        );
        assert_eq!(Some(saved), result.generation.record.renewal);
    }
}

#[tokio::test]
async fn expiry_before_intent_does_not_touch_the_journal() {
    let (server, service, session) = fixture(true, Duration::from_secs(5)).await;
    let generation = session.generation().await.unwrap();
    let initial = generation.record.renewal.clone().unwrap();
    let ticks = AtomicUsize::new(0);
    let clock = || {
        if ticks.fetch_add(1, Ordering::SeqCst) == 0 {
            initial.not_after - time::Duration::nanoseconds(1)
        } else {
            initial.not_after
        }
    };
    let result = refresh_discovered(&service.0, &session, generation, &execution(5), clock)
        .await
        .unwrap();
    assert_eq!(result.status, RefreshStatus::Skipped);
    assert_eq!(
        session.saves.load(Ordering::SeqCst),
        0,
        "already expired before intent"
    );
    assert_eq!(session.record.lock().await.renewal.as_ref(), Some(&initial));
    assert_eq!(result.generation.record.renewal, Some(initial));
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.url.path() == "/directory")
    );
}

#[tokio::test]
async fn a_failed_unsent_restore_must_not_report_a_clean_skip() {
    let (server, service, session) = fixture(true, Duration::from_secs(5)).await;
    let generation = session.generation().await.unwrap();
    let expiry = generation.record.renewal.as_ref().unwrap().not_after;
    session.fail_save_at.store(2, Ordering::SeqCst);
    let clock = || {
        if session.saves.load(Ordering::SeqCst) == 0 {
            expiry - time::Duration::nanoseconds(1)
        } else {
            expiry
        }
    };
    let result = refresh_discovered(&service.0, &session, generation, &execution(5), clock).await;
    assert!(matches!(
        result,
        Err(crate::issuance::IssueError::InvalidInput(
            "injected save failure"
        ))
    ));
    assert_eq!(session.saves.load(Ordering::SeqCst), 2);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.url.path() == "/directory")
    );
}
