//! ARI timing, RFC identifier, HTTP retry and durable schedule boundaries.
use crate::issuance::{Generation, IssueRecord, Selection};
use crate::renewal::refresh::{next_check, refresh_discovered};
use crate::renewal::*;
use crate::solver::ExecutionContext;
use crate::storage::issuance::ObservationSession;
use crate::transport::{AcmeClient, RetryAfter, TransportOptions};
use async_trait::async_trait;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}

fn plan() -> RenewalPlan {
    RenewalPlan::fallback(
        at(0),
        at(90 * 86400),
        at(0),
        Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".into()),
    )
    .unwrap()
}

fn info(start: i64, end: i64) -> RenewalInfo {
    RenewalInfo {
        suggested_window: SuggestedWindow {
            start: at(start),
            end: at(end),
        },
        explanation_url: Some("https://ca.example/notice".into()),
        extensions: std::collections::BTreeMap::new(),
    }
}

struct Session {
    record: Mutex<IssueRecord>,
    saves: AtomicUsize,
    reads: AtomicUsize,
    fail_save_at: AtomicUsize,
}

// The fixture's generation is the definition's `in_use` certificate.
#[async_trait]
impl ObservationSession for Session {
    async fn generation(&self) -> Result<Generation, IssueError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(in_use(self.record.lock().await.clone()))
    }
    async fn save(&self, record: &IssueRecord) -> Result<(), IssueError> {
        let attempt = self.saves.fetch_add(1, Ordering::SeqCst) + 1;
        if attempt == self.fail_save_at.load(Ordering::SeqCst) {
            return Err(IssueError::InvalidInput("injected save failure"));
        }
        *self.record.lock().await = record.clone();
        Ok(())
    }
}

fn in_use(record: IssueRecord) -> Generation {
    Generation {
        record,
        selection: Selection::InUse,
        deployments: 0,
    }
}

/// The discovered-CA refresh that issuance uses right after download.
struct Refresher(Arc<AcmeClient>);

impl Refresher {
    async fn refresh(
        &self,
        session: &mut Session,
        execution: &ExecutionContext,
    ) -> Result<IssueRecord, IssueError> {
        let generation = session.generation().await?;
        Ok(refresh_discovered(
            &self.0,
            session,
            generation,
            execution,
            OffsetDateTime::now_utc,
        )
        .await?
        .generation
        .record)
    }
}

async fn fixture(endpoint: bool, timeout: Duration) -> (MockServer, Refresher, Session) {
    let server = MockServer::start().await;
    let directory =
        aster_acme_protocol::url::AcmeUrl::new(&format!("{}/directory", server.uri())).unwrap();
    Mock::given(method("GET")).and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "newNonce":format!("{}/unused",server.uri()),"newAccount":format!("{}/unused",server.uri()),
            "keyChange":format!("{}/key-change",server.uri()),
            "renewalInfo":endpoint.then(|| format!("{}/custom/renewal",server.uri()))
        }))).mount(&server).await;
    let client = crate::transport::HttpPool::default()
        .discover(
            directory.clone(),
            TransportOptions {
                allow_loopback_http: true,
                request_timeout: timeout,
                ..TransportOptions::default()
            },
        )
        .await
        .unwrap();
    let mut record: IssueRecord = serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"example.com",
        "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
        "directory":directory,"account_url":"https://ca.example/account","identifiers":["example.com"],
        "lifecycle":{"state":"completed","order_url":"https://ca.example/order"},"authorizations":[]
    })).unwrap();
    let mut current_plan = plan();
    let shift = OffsetDateTime::now_utc() - at(60 * 86400);
    current_plan.not_before += shift;
    current_plan.not_after += shift;
    current_plan.renew_at += shift;
    record.renewal = Some(current_plan);
    (
        server,
        Refresher(Arc::new(client)),
        Session {
            record: Mutex::new(record),
            saves: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            fail_save_at: AtomicUsize::new(usize::MAX),
        },
    )
}

fn execution(seconds: u64) -> ExecutionContext {
    ExecutionContext {
        cancellation: CancellationToken::new(),
        deadline: crate::solver::Deadline::At(Instant::now() + Duration::from_secs(seconds)),
    }
}

#[test]
fn fallback_uses_original_validity_and_rejects_empty_intervals() {
    let ninety_day = plan();
    assert!(ninety_day.renew_at > at(59 * 86400));
    assert!(ninety_day.renew_at < at(60 * 86400));
    for seconds in [1, 2, 3, 6 * 86400, 90 * 86400] {
        let not_before = at(-100);
        let not_after = at(-100 + seconds);
        let p = RenewalPlan::fallback(not_before, not_after, not_before, None).unwrap();
        let target = not_before + time::Duration::seconds(seconds) * 2 / 3;
        assert!(p.renew_at >= not_before && p.renew_at <= target);
        assert!(p.renew_at >= p.not_before && p.renew_at < p.not_after);
    }
    assert!(RenewalPlan::fallback(at(1), at(1), at(0), None).is_err());
    assert!(RenewalPlan::fallback(at(2), at(1), at(0), None).is_err());
}

#[test]
fn windows_sample_in_range_keep_identical_selection_and_reject_invalid_intervals() {
    let mut p = plan();
    for _ in 0..100 {
        p.suggested_window = None;
        p.apply(info(5, 10)).unwrap();
        assert!((at(5)..at(10)).contains(&p.renew_at));
    }
    let chosen = p.renew_at;
    p.apply(info(5, 10)).unwrap();
    assert_eq!(p.renew_at, chosen);
    assert!(p.renew_at < OffsetDateTime::now_utc()); // Due now; no backwards waiting.
    for (start, end) in [(10, 10), (11, 10), (90 * 86400, 91 * 86400)] {
        assert!(p.apply(info(start, end)).is_err());
        assert_eq!(p.renew_at, chosen);
    }
    let tiny = SuggestedWindow {
        start: at(1),
        end: at(1) + time::Duration::nanoseconds(1),
    };
    assert_eq!(
        sample_in(tiny.start, tiny.end, Bounds::StartInclusive).unwrap(),
        Some(at(1))
    );
    let roundtrip: RenewalPlan = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!(roundtrip.renew_at, chosen);
}

#[test]
fn retry_after_delta_date_and_extremes_are_clamped() {
    let max = time::PrimitiveDateTime::MAX.assume_utc();
    assert_eq!(
        next_check(
            &RetryAfter::Delay(Duration::MAX),
            max - time::Duration::seconds(1)
        ),
        max
    );
    assert_eq!(
        next_check(
            &RetryAfter::At(at(3700).into()),
            at(100) + time::Duration::milliseconds(900)
        ),
        at(3700)
    );
    for (seconds, expected) in [
        (0, 60),
        (1, 60),
        (60, 60),
        (21600, 21600),
        (u64::MAX, 86400),
    ] {
        assert_eq!(
            next_check(&RetryAfter::Delay(Duration::from_secs(seconds)), at(100)),
            at(100 + expected)
        );
    }
    assert_eq!(
        next_check(
            &RetryAfter::At(std::time::SystemTime::from(at(99))),
            at(100)
        ),
        at(160)
    );
    assert_eq!(
        next_check(
            &RetryAfter::At(std::time::SystemTime::from(at(3700))),
            at(100)
        ),
        at(3700)
    );
}

#[tokio::test]
async fn unsigned_get_persists_window_and_respects_saved_query_deadline() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
    Mock::given(method("GET"))
        .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Retry-After", "21600")
                .set_body_json(info(100, 200)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let record = service.refresh(&mut session, &execution(5)).await.unwrap();
    assert_eq!(session.saves.load(Ordering::SeqCst), 2);
    let p = record.renewal.unwrap();
    assert_eq!(p.source, RenewalSource::Ari);
    assert!(!p.last_query_failed);
    assert!((at(100)..at(200)).contains(&p.renew_at));
    let second = service
        .refresh(&mut session, &execution(5))
        .await
        .unwrap()
        .renewal
        .unwrap();
    assert_eq!(p.renew_at, second.renew_at);
    assert_eq!(p.next_check_at, second.next_check_at);
    assert_eq!(session.saves.load(Ordering::SeqCst), 2);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let request = &requests[1];
    assert_eq!(request.body, Vec::<u8>::new());
    assert!(request.headers.get("authorization").is_none());
    assert!(request.headers.get("content-type").is_none());
}

#[tokio::test]
async fn absent_identifier_never_queries_or_saves() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
    session
        .record
        .lock()
        .await
        .renewal
        .as_mut()
        .unwrap()
        .certificate_id = None;
    service.refresh(&mut session, &execution(2)).await.unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    assert_eq!(session.saves.load(Ordering::SeqCst), 0);
}

// A CA without ARI defers the next check the same way after issuance as in a
// maintenance cycle: six hours, no query recorded.
#[tokio::test]
async fn unadvertised_ari_defers_the_next_check_on_both_refresh_paths() {
    use crate::renewal::refresh::{RefreshCycle, RefreshStatus};
    let (server, service, mut after_issuance) = fixture(false, Duration::from_secs(5)).await;
    let before = OffsetDateTime::now_utc();
    let record = service
        .refresh(&mut after_issuance, &execution(2))
        .await
        .unwrap();
    let issued_plan = record.renewal.unwrap();
    let (cycle_server, _, cycle_session) = fixture(false, Duration::from_secs(5)).await;
    let pool = crate::transport::HttpPool::default();
    let mut cycle = RefreshCycle::new(
        &pool,
        TransportOptions {
            allow_loopback_http: true,
            ..TransportOptions::default()
        },
    );
    let result = cycle.refresh(&cycle_session, &execution(2)).await.unwrap();
    assert_eq!(result.status, RefreshStatus::Unavailable);
    let cycle_plan = result.generation.record.renewal.unwrap();
    for plan in [&issued_plan, &cycle_plan] {
        let next = plan.next_check_at.unwrap();
        assert!(next >= before + time::Duration::hours(6));
        assert!(next <= OffsetDateTime::now_utc() + time::Duration::hours(6));
        assert_eq!(plan.last_checked_at, None);
        assert!(!plan.last_query_failed);
    }
    assert_eq!(after_issuance.saves.load(Ordering::SeqCst), 1);
    assert_eq!(cycle_session.saves.load(Ordering::SeqCst), 1);
    for server in [&server, &cycle_server] {
        assert!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| request.url.path() == "/directory")
        );
    }
}

#[tokio::test]
async fn bad_responses_preserve_existing_ari_and_set_six_hour_retry() {
    for (status, body, retry) in [
        (404, "{}", Some("60")),
        (200, "not json", Some("60")),
        (200, "{}", Some("60")),
        (
            200,
            "{\"suggestedWindow\":{\"start\":\"invalid\",\"end\":\"invalid\"}}",
            Some("60"),
        ),
        (200, "{}", None),
    ] {
        let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
        session
            .record
            .lock()
            .await
            .renewal
            .as_mut()
            .unwrap()
            .apply(info(10, 20))
            .unwrap();
        let before = session.record.lock().await.clone().renewal.unwrap();
        let mut response = ResponseTemplate::new(status).set_body_string(body);
        if let Some(retry) = retry {
            response = response.insert_header("Retry-After", retry);
        }
        Mock::given(method("GET"))
            .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let after = service
            .refresh(&mut session, &execution(2))
            .await
            .unwrap()
            .renewal
            .unwrap();
        assert_eq!(session.saves.load(Ordering::SeqCst), 1);
        assert_eq!(
            session.record.lock().await.clone().renewal.as_ref(),
            Some(&after)
        );
        assert_eq!(before.renew_at, after.renew_at);
        assert_eq!(after.source, RenewalSource::Ari);
        assert!(after.last_query_failed);
        assert_eq!(
            after.next_check_at.unwrap() - after.last_checked_at.unwrap(),
            time::Duration::hours(6)
        );
    }
}

#[tokio::test]
async fn server_errors_retry_with_bound_and_then_keep_fallback() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
    Mock::given(method("GET"))
        .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(ResponseTemplate::new(503))
        .expect(3)
        .mount(&server)
        .await;
    let p = service
        .refresh(&mut session, &execution(10))
        .await
        .unwrap()
        .renewal
        .unwrap();
    assert_eq!(p.source, RenewalSource::Fallback);
    assert!(
        p.renew_at > p.not_before + time::Duration::days(59)
            && p.renew_at < p.not_before + time::Duration::days(60)
    );
    assert!(p.last_query_failed);
}

#[tokio::test]
async fn transient_failure_then_success_updates_plan() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
    let count = AtomicUsize::new(0);
    Mock::given(method("GET"))
        .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(
            move |_: &wiremock::Request| match count.fetch_add(1, Ordering::SeqCst) {
                0 => ResponseTemplate::new(500),
                _ => ResponseTemplate::new(200)
                    .insert_header("Retry-After", "60")
                    .set_body_json(info(10, 20)),
            },
        )
        .expect(2)
        .mount(&server)
        .await;
    assert_eq!(
        service
            .refresh(&mut session, &execution(5))
            .await
            .unwrap()
            .renewal
            .unwrap()
            .source,
        RenewalSource::Ari
    );
}

#[tokio::test]
async fn cancellation_and_deadline_keep_persisted_plan_without_requery() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
    Mock::given(method("GET"))
        .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_json(info(10, 20)),
        )
        .mount(&server)
        .await;
    let cancelled = execution(5);
    cancelled.cancellation.cancel();
    assert!(matches!(
        service.refresh(&mut session, &cancelled).await,
        Err(IssueError::Cancelled)
    ));
    assert_eq!(session.saves.load(Ordering::SeqCst), 0);
    assert!(matches!(
        service.refresh(&mut session, &execution(1)).await,
        Err(IssueError::TimedOut)
    ));
    let saved = session.record.lock().await.clone().renewal.unwrap();
    assert!(saved.next_check_at.is_some());
    assert_eq!(saved.source, RenewalSource::Fallback);
    service.refresh(&mut session, &execution(5)).await.unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[test]
fn rfc9773_appendix_certificate_retains_serial_leading_zero() {
    let pem = b"-----BEGIN CERTIFICATE-----\nMIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt\ncGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS\nBgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu\n7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf\nqzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B\nyNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb\n+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK\n-----END CERTIFICATE-----\n";
    let der = leaf_der(pem).unwrap();
    assert_eq!(
        certificate_identifier(&parse_leaf(&der).unwrap()).as_deref(),
        Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
    );
}

#[tokio::test]
async fn request_timeouts_retry_but_do_not_erase_fallback() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(1)).await;
    Mock::given(method("GET"))
        .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_json(info(10, 20)),
        )
        .expect(3)
        .mount(&server)
        .await;
    let p = service
        .refresh(&mut session, &execution(10))
        .await
        .unwrap()
        .renewal
        .unwrap();
    assert!(p.last_query_failed);
    assert!(
        p.renew_at > p.not_before + time::Duration::days(59)
            && p.renew_at < p.not_before + time::Duration::days(60)
    );
    assert_eq!(p.source, RenewalSource::Fallback);
}

#[tokio::test]
async fn valid_window_with_missing_or_invalid_retry_after_still_updates_renewal_time() {
    for retry in [None, Some("not-a-date")] {
        let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
        let mut response = ResponseTemplate::new(200).set_body_json(info(100, 200));
        if let Some(retry) = retry {
            response = response.insert_header("Retry-After", retry);
        }
        Mock::given(method("GET"))
            .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let p = service
            .refresh(&mut session, &execution(5))
            .await
            .unwrap()
            .renewal
            .unwrap();
        assert_eq!(p.source, RenewalSource::Ari);
        assert!((at(100)..at(200)).contains(&p.renew_at));
        assert!(p.last_query_failed);
        assert_eq!(
            p.next_check_at.unwrap() - p.last_checked_at.unwrap(),
            time::Duration::hours(6)
        );
    }
}

#[tokio::test]
async fn cancellation_during_backoff_prevents_another_attempt() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
    Mock::given(method("GET"))
        .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    let execution = execution(5);
    let cancel = execution.cancellation.clone();
    let stop = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        cancel.cancel();
    });
    assert!(matches!(
        service.refresh(&mut session, &execution).await,
        Err(IssueError::Cancelled)
    ));
    stop.await.unwrap();
    assert!(
        session
            .record
            .lock()
            .await
            .clone()
            .renewal
            .unwrap()
            .last_query_failed
    );
}

#[tokio::test]
async fn expired_certificates_keep_the_plan_without_any_ari_request_or_write() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(1)).await;
    session
        .record
        .lock()
        .await
        .renewal
        .as_mut()
        .unwrap()
        .not_after = OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let before = serde_json::to_value(session.record.lock().await.clone()).unwrap();
    let result = service.refresh(&mut session, &execution(2)).await.unwrap();
    assert_eq!(serde_json::to_value(result).unwrap(), before);
    assert_eq!(session.saves.load(Ordering::SeqCst), 0);
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path().contains("/custom/renewal"))
    );
}

#[test]
fn expired_certificate_identifier_extraction_does_not_create_a_schedule() {
    let mut params = rcgen::CertificateParams::new(vec!["example.com".into()]).unwrap();
    params.not_before = OffsetDateTime::now_utc() - time::Duration::days(90);
    params.not_after = OffsetDateTime::now_utc() - time::Duration::days(1);
    let cert = params
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap()
        .pem();
    assert!(identifier_from_certificate(cert.as_bytes()).is_ok());
    assert!(RenewalPlan::from_certificate(cert.as_bytes()).is_err());
}

#[test]
fn ari_window_spanning_expiry_samples_only_its_usable_prefix_and_keeps_ca_window() {
    let mut p = plan();
    let expiry = p.not_after;
    for _ in 0..100 {
        p.suggested_window = None;
        p.apply(info(89 * 86400, 91 * 86400)).unwrap();
        assert!((at(89 * 86400)..expiry).contains(&p.renew_at));
        assert_eq!(p.suggested_window.as_ref().unwrap().end, at(91 * 86400));
    }
    let saved = p.renew_at;
    p.apply(info(89 * 86400, 91 * 86400)).unwrap();
    assert_eq!(saved, p.renew_at);
}

#[tokio::test]
async fn refresh_cycle_reads_once_and_persists_only_intent_and_changed_advice() {
    use crate::renewal::refresh::{RefreshCycle, RefreshStatus};
    for (endpoint, valid, expected_writes, status) in [
        (true, true, 2, RefreshStatus::Refreshed),
        (true, false, 1, RefreshStatus::RetryScheduled),
        (false, false, 1, RefreshStatus::Unavailable),
    ] {
        let (server, _, session) = fixture(endpoint, Duration::from_secs(5)).await;
        let response = if valid {
            ResponseTemplate::new(200)
                .insert_header("Retry-After", "60")
                .set_body_json(info(10, 20))
        } else {
            ResponseTemplate::new(400)
        };
        Mock::given(method("GET"))
            .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
            .respond_with(response)
            .expect(u64::from(endpoint))
            .mount(&server)
            .await;
        let pool = crate::transport::HttpPool::default();
        let mut cycle = RefreshCycle::new(
            &pool,
            TransportOptions {
                allow_loopback_http: true,
                ..TransportOptions::default()
            },
        );
        let refreshed = cycle.refresh(&session, &execution(5)).await.unwrap();
        assert_eq!(refreshed.status, status);
        assert_eq!(session.reads.load(Ordering::SeqCst), 1);
        assert_eq!(session.saves.load(Ordering::SeqCst), expected_writes);
        assert_eq!(
            refreshed.generation.record.renewal,
            session.record.lock().await.renewal
        );
        let skipped = cycle.refresh(&session, &execution(5)).await.unwrap();
        assert_eq!(skipped.status, RefreshStatus::Skipped);
        assert_eq!(session.saves.load(Ordering::SeqCst), expected_writes);
    }
}

#[tokio::test]
async fn identical_advice_without_retry_hint_does_not_repeat_saved_intent() {
    let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
    session
        .record
        .lock()
        .await
        .renewal
        .as_mut()
        .unwrap()
        .apply(info(10, 20))
        .unwrap();
    let before = session
        .record
        .lock()
        .await
        .renewal
        .as_ref()
        .unwrap()
        .renew_at;
    Mock::given(method("GET"))
        .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
        .respond_with(ResponseTemplate::new(200).set_body_json(info(10, 20)))
        .expect(1)
        .mount(&server)
        .await;
    let record = service.refresh(&mut session, &execution(5)).await.unwrap();
    assert_eq!(session.saves.load(Ordering::SeqCst), 1);
    assert_eq!(record.renewal, session.record.lock().await.renewal);
    assert_eq!(record.renewal.unwrap().renew_at, before);
}

#[tokio::test]
async fn persistence_failures_never_send_without_intent_or_claim_unsaved_advice() {
    for fail_at in [1, 2] {
        let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
        let before = session.record.lock().await.renewal.clone().unwrap();
        session.fail_save_at.store(fail_at, Ordering::SeqCst);
        Mock::given(method("GET"))
            .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Retry-After", "60")
                    .set_body_json(info(10, 20)),
            )
            .expect(u64::from(fail_at != 1))
            .mount(&server)
            .await;
        assert!(service.refresh(&mut session, &execution(5)).await.is_err());
        let saved = session.record.lock().await.renewal.clone().unwrap();
        assert_eq!(saved.renew_at, before.renew_at);
        assert_eq!(saved.suggested_window, before.suggested_window);
        if fail_at == 1 {
            assert_eq!(saved, before);
        } else {
            assert!(saved.last_query_failed);
            assert!(saved.next_check_at.is_some());
        }
    }
}

#[tokio::test]
async fn expiry_during_discovery_prevents_ari_query_and_writes() {
    use crate::renewal::refresh::{RefreshCycle, RefreshStatus};
    let (server, _, session) = fixture(true, Duration::from_secs(5)).await;
    let now = OffsetDateTime::now_utc();
    session
        .record
        .lock()
        .await
        .renewal
        .as_mut()
        .unwrap()
        .not_after = now + time::Duration::seconds(1);
    Mock::given(method("GET")).and(path("/directory"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(1200)).set_body_json(serde_json::json!({
            "newNonce":format!("{}/unused",server.uri()), "newAccount":format!("{}/unused",server.uri()),
            "keyChange":format!("{}/key-change",server.uri()),
            "renewalInfo":format!("{}/custom/renewal",server.uri())
        }))).with_priority(1).mount(&server).await;
    let pool = crate::transport::HttpPool::default();
    let mut cycle = RefreshCycle::new(
        &pool,
        TransportOptions {
            allow_loopback_http: true,
            ..TransportOptions::default()
        },
    );
    let result = cycle.refresh(&session, &execution(5)).await.unwrap();
    assert_eq!(result.status, RefreshStatus::Skipped);
    assert_eq!(session.saves.load(Ordering::SeqCst), 0);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.url.path() == "/directory")
    );
}

#[test]
fn renewal_due_requires_current_complete_unrevoked_and_instant_boundary() {
    let mut record: IssueRecord = serde_json::from_value(serde_json::json!({
        "key_algorithm":"ecdsa-p256","challenge":"dns-01","solver_config":{},"solver_id":"manual_dns","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"example.com",
        "created_at":"2026-01-01T00:00:00Z","account_name":"default","account_id":"id","account_thumbprint":"key",
        "directory":"https://ca.example/directory","account_url":"https://ca.example/account","identifiers":["example.com"],"lifecycle":{"state":"completed","order_url":"https://ca.example/order"},"authorizations":[]
    })).unwrap();
    let now = OffsetDateTime::now_utc();
    let mut due = plan();
    due.not_before = now - time::Duration::days(90);
    due.not_after = now + time::Duration::days(1);
    due.renew_at = now;
    record.renewal = Some(due);
    assert!(renewal_due(&in_use(record.clone()), &[], now));
    assert!(!renewal_due(
        &in_use(record.clone()),
        &[],
        now - time::Duration::nanoseconds(1)
    ));
    let retry_at = now + time::Duration::seconds(60);
    record.renewal_retry = Some(crate::issuance::RenewalRetryState {
        failures: 1,
        retry_at: Some(retry_at),
        ca_retry_at: Some(retry_at + time::Duration::seconds(60)),
        blocked_reason: None,
    });
    assert!(!renewal_due(
        &in_use(record.clone()),
        &[],
        retry_at - time::Duration::nanoseconds(1)
    ));
    assert!(!renewal_due(&in_use(record.clone()), &[], retry_at));
    assert!(renewal_due(
        &in_use(record.clone()),
        &[],
        retry_at + time::Duration::seconds(60)
    ));
    record.renewal_retry.as_mut().unwrap().blocked_reason =
        Some(crate::issuance::BlockedReason::NewOrderOutcomeUnknown);
    assert!(!renewal_due(
        &in_use(record.clone()),
        &[],
        retry_at + time::Duration::days(30)
    ));
    record.renewal_retry = None;
    assert!(!renewal_due(&historical(record.clone()), &[], now));
    record.lifecycle = crate::issuance::IssueLifecycle::Authorizing {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    assert!(!renewal_due(&in_use(record.clone()), &[], now));
    record.lifecycle = crate::issuance::IssueLifecycle::Downloading {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    assert!(!renewal_due(&in_use(record.clone()), &[], now));
    record.lifecycle = crate::issuance::IssueLifecycle::Promoting {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    record.selected_chain = Some(crate::issuance::ChainIdentity {
        dn: "CN=Committed CA".into(),
        common_name: Some("Committed CA".into()),
        fingerprint_sha256: "ab".repeat(32),
    });
    assert!(
        renewal_due(&in_use(record.clone()), &[], now),
        "catalog-committed download needs execution recovery"
    );
    assert!(!renewal_due(&historical(record.clone()), &[], now));
    record.lifecycle = crate::issuance::IssueLifecycle::Completed {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
    };
    for state in [
        aster_acme_core::revocation::RevocationState::Pending,
        aster_acme_core::revocation::RevocationState::Confirmed,
    ] {
        record.revocation = crate::tests::revocation_in(state);
        assert!(!renewal_due(&in_use(record.clone()), &[], now));
    }
    record.revocation =
        crate::tests::revocation_in(aster_acme_core::revocation::RevocationState::NotRequested);
    record.renewal = None;
    assert!(!renewal_due(&in_use(record.clone()), &[], now));
}

fn historical(record: IssueRecord) -> Generation {
    Generation {
        selection: Selection::Historical,
        ..in_use(record)
    }
}

#[tokio::test]
async fn retry_after_on_ari_failure_survives_restart_and_stops_immediate_retries() {
    for status in [429, 503, 200] {
        let (server, service, mut session) = fixture(true, Duration::from_secs(5)).await;
        let before = session.record.lock().await.renewal.clone().unwrap();
        Mock::given(method("GET"))
            .and(path("/custom/renewal/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Retry-After", "43200")
                    .set_body_string("{}"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let result = service.refresh(&mut session, &execution(10)).await.unwrap();
        let plan = result.renewal.unwrap();
        let deadline = plan.last_checked_at.unwrap() + time::Duration::hours(12);
        assert!(
            plan.next_check_at.unwrap() >= deadline,
            "lost ARI deadline on HTTP {status}"
        );
        assert!(plan.last_query_failed);
        assert_eq!(plan.renew_at, before.renew_at);
        assert_eq!(session.record.lock().await.renewal.as_ref(), Some(&plan));
        let reopened = session.generation().await.unwrap();
        assert!(!refresh_due(
            &reopened,
            deadline - time::Duration::nanoseconds(1)
        ));
        assert!(refresh_due(&reopened, plan.next_check_at.unwrap()));
    }
}

#[tokio::test]
async fn directory_retry_hint_delays_discovery_without_claiming_an_ari_get() {
    use crate::renewal::refresh::{RefreshCycle, RefreshStatus};
    let (server, _, session) = fixture(true, Duration::from_secs(5)).await;
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "43200"))
        .expect(1)
        .mount(&server)
        .await;
    let pool = crate::transport::HttpPool::default();
    let mut cycle = RefreshCycle::new(
        &pool,
        TransportOptions {
            allow_loopback_http: true,
            ..TransportOptions::default()
        },
    );
    let before = OffsetDateTime::now_utc();
    assert!(matches!(
        cycle.refresh(&session, &execution(3)).await,
        Err(IssueError::Transport(_))
    ));
    let result = cycle.refresh(&session, &execution(3)).await.unwrap();
    assert_eq!(result.status, RefreshStatus::Skipped);
    let p = result.generation.record.renewal.unwrap();
    assert!(p.next_check_at.unwrap() >= before + time::Duration::hours(12));
    assert_eq!(p.last_checked_at, None);
    assert!(p.last_query_failed);
}

#[tokio::test]
async fn ari_rechecks_expiry_before_each_get_without_losing_the_saved_plan() {
    use crate::renewal::refresh::RefreshStatus;
    for allowed in 0..=2 {
        let (server, service, session) = fixture(true, Duration::from_secs(5)).await;
        let generation = session.generation().await.unwrap();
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
        assert_eq!(session.saves.load(Ordering::SeqCst), 1);
        let saved = session.record.lock().await.renewal.clone().unwrap();
        assert_eq!(saved.renew_at, initial.renew_at);
        assert_eq!(Some(saved), result.generation.record.renewal);
    }
}
