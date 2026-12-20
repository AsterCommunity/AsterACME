use crate::issuance::tests::maintenance::*;

#[tokio::test]
async fn ari_due_query_has_exact_boundaries_and_excludes_noneligible_states() {
    let f = fixture().await;
    let base = completed(&f, "eligible").await;
    let now = OffsetDateTime::now_utc();
    assert!(aster_acme::renewal::refresh_due(&in_use(base.clone()), now));
    let mut at = base.clone();
    at.renewal.as_mut().unwrap().next_check_at = Some(now);
    assert!(aster_acme::renewal::refresh_due(&in_use(at.clone()), now));
    at.renewal.as_mut().unwrap().next_check_at = Some(now + time::Duration::nanoseconds(1));
    assert!(!aster_acme::renewal::refresh_due(&in_use(at.clone()), now));
    let mut variants = vec![historical(base.clone())];
    let mut r = base.clone();
    r.lifecycle = IssueLifecycle::Authorizing {
        order_url: order_url(),
    };
    variants.push(in_use(r));
    let mut r = base.clone();
    r.renewal = None;
    variants.push(in_use(r));
    let mut r = base.clone();
    r.renewal.as_mut().unwrap().certificate_id = None;
    variants.push(in_use(r));
    let mut r = base.clone();
    r.renewal.as_mut().unwrap().not_after = now;
    variants.push(in_use(r));
    for state in [RevocationState::Pending, RevocationState::Confirmed] {
        let mut r = base.clone();
        r.revocation = crate::issuance::tests::revocation_in(state);
        variants.push(in_use(r));
    }
    for r in variants {
        assert!(
            !IssueQuery {
                ari_due_at: Some(now),
                ..IssueQuery::default()
            }
            .matches(&r, &[])
        );
    }
    save(&f, &at).await;
    assert!(
        f.store
            .query(IssueQuery {
                ari_due_at: Some(now),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        f.store
            .query(IssueQuery {
                ari_due_at: Some(now + time::Duration::nanoseconds(1)),
                ..IssueQuery::default()
            })
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn refresh_is_unsigned_reuses_directory_and_retains_keys_artifacts_and_generations() {
    let f = fixture().await;
    let a = completed(&f, "a").await;
    let b = completed(&f, "b").await;
    directory(&f, true).await;
    let reply = response();
    ari(&f, &a, reply.clone()).await;
    ari(&f, &b, reply).await;
    let gen_path = f.store.slot(&a.name).join(a.generation_name());
    let key = fs::read(gen_path.join("private-key.pk8")).unwrap();
    let chain = fs::read(gen_path.join("fullchain.pem")).unwrap();
    let before = count(&f, "/directory").await;
    // No account is needed for discovery or RFC 9773 GETs.
    fs::rename(
        f.temp.path().join("accounts"),
        f.temp.path().join("offline-accounts"),
    )
    .unwrap();
    let report = cycle(&f).await;
    assert_eq!(report.entries.len(), 2);
    assert!(report.entries.iter().all(|e| matches!(
        e.outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Refreshed)
    )));
    assert_eq!(count(&f, "/directory").await - before, 1);
    assert_eq!(count(&f, "/ari/").await, 2);
    for r in f
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().starts_with("/ari/"))
    {
        assert_eq!(r.method, "GET");
        assert_eq!(r.body, [] as [u8; 0]);
        assert!(!r.headers.contains_key("authorization"));
    }
    let selected = read(&f, &a).await;
    assert_eq!(
        crate::issuance::selection(&f.store.slot(&a.name))
            .unwrap()
            .cert
            .in_use,
        Some(a.operation_id.clone())
    );
    assert_eq!(selected.operation_id, a.operation_id);
    let plan = selected.renewal.unwrap();
    assert!(plan.suggested_window.as_ref().unwrap().start <= plan.renew_at);
    assert!(plan.renew_at < plan.suggested_window.as_ref().unwrap().end);
    assert!(plan.next_check_at.unwrap() > OffsetDateTime::now_utc());
    assert_eq!(report.entries[0].next_check_at, plan.next_check_at);
    assert_eq!(fs::read(gen_path.join("private-key.pk8")).unwrap(), key);
    assert_eq!(fs::read(gen_path.join("fullchain.pem")).unwrap(), chain);
    assert_eq!(f.store.query(IssueQuery::default()).await.unwrap().len(), 2);
    let requests = f.server.received_requests().await.unwrap().len();
    assert!(cycle(&f).await.entries.is_empty());
    assert_eq!(f.server.received_requests().await.unwrap().len(), requests);
    // Reaching the next query with an identical window must not draw a new time.
    let mut selected = read(&f, &a).await;
    selected.renewal.as_mut().unwrap().next_check_at = None;
    save(&f, &selected).await;
    assert!(matches!(
        cycle(&f).await.entries[0].outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Refreshed)
    ));
    assert_eq!(read(&f, &a).await.renewal.unwrap().renew_at, plan.renew_at);
}

#[tokio::test]
async fn metadata_observation_does_not_load_certificate_private_key_or_csr() {
    let f = fixture().await;
    let r = completed(&f, "test").await;
    directory(&f, true).await;
    ari(&f, &r, response()).await;
    let generation = f.store.slot(&r.name).join(r.generation_name());
    fs::rename(
        generation.join("private-key.pk8"),
        generation.join("offline-key"),
    )
    .unwrap();
    fs::rename(
        generation.join("request.der"),
        generation.join("offline-csr"),
    )
    .unwrap();
    assert!(f.store.open(&r.name, &r.operation_id).await.is_err());
    assert!(matches!(
        cycle(&f).await.entries[0].outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Refreshed)
    ));
}

#[tokio::test]
async fn unavailable_ca_defers_discovery_and_keeps_fallback() {
    let f = fixture().await;
    let r = completed(&f, "test").await;
    let before = r.renewal.as_ref().unwrap();
    let report = cycle(&f).await;
    assert!(matches!(
        report.entries[0].outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Unavailable)
    ));
    let saved = read(&f, &r).await.renewal.unwrap();
    assert_eq!(saved.renew_at, before.renew_at);
    assert_eq!(saved.last_checked_at, before.last_checked_at);
    assert!(saved.next_check_at.unwrap() > OffsetDateTime::now_utc() + time::Duration::hours(5));
    assert!(cycle(&f).await.entries.is_empty());
    assert_eq!(count(&f, "/ari/").await, 0);
}

#[tokio::test]
async fn failed_or_malformed_ari_preserves_plan_and_schedules_retry() {
    for response in [
        ResponseTemplate::new(400),
        ResponseTemplate::new(200).set_body_string("{}"),
        ResponseTemplate::new(200).set_body_string("not json"),
    ] {
        let f = fixture().await;
        let r = completed(&f, "test").await;
        directory(&f, true).await;
        ari(&f, &r, response).await;
        let report = cycle(&f).await;
        assert!(matches!(
            report.entries[0].outcome,
            Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::RetryScheduled)
        ));
        let saved = read(&f, &r).await.renewal.unwrap();
        assert_eq!(saved.renew_at, r.renewal.unwrap().renew_at);
        assert!(saved.last_query_failed);
        assert_eq!(report.entries[0].next_check_at, saved.next_check_at);
        assert!(cycle(&f).await.entries.is_empty());
    }
}

#[tokio::test]
async fn missing_retry_after_keeps_valid_window_with_conservative_recheck() {
    let f = fixture().await;
    let r = completed(&f, "test").await;
    directory(&f, true).await;
    let now = OffsetDateTime::now_utc();
    ari(&f, &r, ResponseTemplate::new(200).set_body_json(serde_json::json!({"suggestedWindow": {
        "start": now.format(&time::format_description::well_known::Rfc3339).unwrap(),
        "end": (now+time::Duration::days(1)).format(&time::format_description::well_known::Rfc3339).unwrap()
    }}))).await;
    assert!(matches!(
        cycle(&f).await.entries[0].outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::RetryScheduled)
    ));
    assert!(
        read(&f, &r)
            .await
            .renewal
            .unwrap()
            .suggested_window
            .is_some()
    );
}

#[tokio::test]
async fn discovery_failure_is_durable_and_does_not_abort_other_certificates() {
    let f = fixture().await;
    let a = completed(&f, "a").await;
    let b = completed(&f, "b").await;
    directory(&f, true).await;
    // First request gets a definite discovery error, second succeeds.
    Mock::given(method("GET"))
        .and(path("/directory"))
        .respond_with(ResponseTemplate::new(400))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&f.server)
        .await;
    ari(&f, &b, response()).await;
    let report = cycle(&f).await;
    assert!(matches!(report.entries[0].outcome, Outcome::Failed(_)));
    assert!(matches!(
        report.entries[1].outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Refreshed)
    ));
    assert_eq!(
        read(&f, &a).await.renewal.unwrap().renew_at,
        a.renewal.unwrap().renew_at
    );
    assert!(report.entries[0].next_check_at.is_some());
    assert!(cycle(&f).await.entries.is_empty());
}

#[tokio::test]
async fn per_certificate_deadline_retains_saved_retry_and_continues() {
    let f = fixture().await;
    let a = completed(&f, "a").await;
    let b = completed(&f, "b").await;
    directory(&f, true).await;
    // Real filesystem syncs and loopback HTTP need room on a loaded Windows
    // runner. Keep the stalled response well beyond each fresh item budget.
    ari(&f, &a, response().set_delay(Duration::from_secs(30))).await;
    ari(&f, &b, response()).await;
    let report = run_maintenance(
        &f.store,
        &HttpPool::default(),
        &Options {
            certificate_timeout: Duration::from_secs(5),
            ..options()
        },
        &CancellationToken::new(),
        None,
    )
    .await
    .unwrap();
    assert!(!report.cancelled);
    assert!(
        matches!(
            report.entries[0].outcome,
            Outcome::Failed(IssueError::TimedOut)
        ),
        "first certificate must time out: {report:?}"
    );
    assert!(report.entries[0].next_check_at.is_some());
    assert!(
        matches!(
            report.entries[1].outcome,
            Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Refreshed)
        ),
        "second certificate must have its own execution budget: {report:?}"
    );
    assert_eq!(count(&f, "/ari/").await, 2);
}

#[tokio::test]
async fn pre_cancelled_cycle_never_contacts_ca() {
    let f = fixture().await;
    completed(&f, "a").await;
    let token = CancellationToken::new();
    token.cancel();
    let before = f.server.received_requests().await.unwrap().len();
    let report = run_maintenance(&f.store, &HttpPool::default(), &options(), &token, None)
        .await
        .unwrap();
    assert!(report.cancelled);
    assert!(matches!(report.entries[0].outcome, Outcome::NotStarted));
    assert_eq!(f.server.received_requests().await.unwrap().len(), before);
}

async fn wait_for_ari(f: &Fixture) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while count(f, "/ari/").await == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_during_get_retains_retry_intent_and_does_not_start_next_item() {
    let f = fixture().await;
    let a = completed(&f, "a").await;
    completed(&f, "b").await;
    directory(&f, true).await;
    ari(&f, &a, response().set_delay(Duration::from_secs(5))).await;
    let token = CancellationToken::new();
    let cancel = async {
        wait_for_ari(&f).await;
        token.cancel();
    };
    let pool = HttpPool::default();
    let opts = options();
    let (result, ()) = tokio::join!(
        run_maintenance(&f.store, &pool, &opts, &token, None),
        cancel
    );
    let report = result.unwrap();
    assert!(report.cancelled);
    assert!(matches!(report.entries[0].outcome, Outcome::Cancelled));
    assert!(matches!(report.entries[1].outcome, Outcome::NotStarted));
    let saved = read(&f, &a).await.renewal.unwrap();
    assert!(saved.last_query_failed);
    assert_eq!(saved.next_check_at, report.entries[0].next_check_at);
    assert_eq!(count(&f, "/ari/").await, 1);
}

#[tokio::test]
async fn overlapping_cycles_recheck_under_lease_and_only_one_refresh_occurs() {
    let f = fixture().await;
    let r = completed(&f, "a").await;
    directory(&f, true).await;
    ari(&f, &r, response().set_delay(Duration::from_millis(100))).await;
    let pool = HttpPool::default();
    let opts = options();
    let token = CancellationToken::new();
    // Both queries see a due snapshot before either obtains its execution lease.
    let held = f.store.observe(&r.name, &r.operation_id).await.unwrap();
    let release = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(held);
    };
    let (a, b, ()) = tokio::join!(
        run_maintenance(&f.store, &pool, &opts, &token, None),
        run_maintenance(&f.store, &pool, &opts, &token, None),
        release
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(count(&f, "/ari/").await, 1);
    assert!(a.entries.iter().chain(&b.entries).any(|e| matches!(
        e.outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Refreshed)
    )));
    // With the fixture's short lock budget the other cycle may be contended;
    // after release a fresh invocation is empty, never a duplicate query.
    assert!(cycle(&f).await.entries.is_empty());
}

#[tokio::test]
async fn invalid_cycle_settings_fail_before_storage_or_network_work() {
    let f = fixture().await;
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert!(
            run_maintenance(
                &f.store,
                &HttpPool::default(),
                &Options {
                    certificate_timeout: timeout,
                    ..options()
                },
                &CancellationToken::new(),
                None
            )
            .await
            .is_err()
        );
    }
    assert!(cycle(&f).await.entries.is_empty());
}

#[derive(Clone, Copy)]
enum Change {
    Defer,
    Revoke,
    Replace,
}
struct ChangedAfterQuery<'a> {
    f: &'a Fixture,
    change: Change,
}
#[async_trait::async_trait]
impl IssueStore for ChangedAfterQuery<'_> {
    async fn create(
        &self,
        r: &aster_acme::issuance::IssueRequest,
        a: &aster_acme::account::AccountRecord,
    ) -> Result<Box<dyn aster_acme::storage::issuance::IssueSession>, IssueError> {
        self.f.store.create(r, a).await
    }
    async fn renew(
        &self,
        n: &CertificateName,
        r: &aster_acme::renewal::admission::RenewalRequest,
        a: &aster_acme::account::AccountRecord,
    ) -> Result<RenewalPreparation, IssueError> {
        self.f.store.renew(n, r, a).await
    }
    async fn open(
        &self,
        n: &CertificateName,
        id: &str,
    ) -> Result<Box<dyn aster_acme::storage::issuance::IssueSession>, IssueError> {
        self.f.store.open(n, id).await
    }
    async fn observe(
        &self,
        n: &CertificateName,
        id: &str,
    ) -> Result<Box<dyn aster_acme::storage::issuance::ObservationSession>, IssueError> {
        self.f.store.observe(n, id).await
    }
    async fn certificate_names(&self) -> Result<Vec<CertificateName>, IssueError> {
        self.f.store.certificate_names().await
    }
    async fn query(
        &self,
        q: IssueQuery,
    ) -> Result<Vec<aster_acme::issuance::Generation>, IssueError> {
        // Only the ARI stage's snapshot goes stale; later cycle stages read as is.
        let ari = q.ari_due_at.is_some();
        let snapshots = self.f.store.query(q).await?;
        if !ari {
            return Ok(snapshots);
        }
        match self.change {
            Change::Replace => {
                crate::issuance::tests::completed_generation(self.f).await;
            }
            Change::Defer | Change::Revoke => {
                let mut updated = snapshots[0].clone();
                match self.change {
                    Change::Defer => {
                        updated.record.renewal.as_mut().unwrap().next_check_at =
                            Some(OffsetDateTime::now_utc() + time::Duration::days(1));
                    }
                    Change::Revoke => {
                        updated.record.revocation =
                            crate::issuance::tests::revocation_in(RevocationState::Pending);
                    }
                    Change::Replace => unreachable!(),
                }
                save(self.f, &updated.record).await;
            }
        }
        Ok(snapshots)
    }
}

#[tokio::test]
async fn stale_snapshot_is_revalidated_for_due_revocation_and_current_generation() {
    for change in [Change::Defer, Change::Revoke, Change::Replace] {
        let f = fixture().await;
        crate::issuance::tests::completed_generation(&f).await;
        let before = f.server.received_requests().await.unwrap().len();
        let report = run_maintenance(
            &ChangedAfterQuery { f: &f, change },
            &HttpPool::default(),
            &options(),
            &CancellationToken::new(),
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            report.entries[0].outcome,
            Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Skipped)
        ));
        assert_eq!(f.server.received_requests().await.unwrap().len(), before);
    }
}

#[tokio::test]
async fn lock_contention_is_an_item_failure_and_next_certificate_is_processed() {
    let f = fixture().await;
    let a = completed(&f, "a").await;
    let b = completed(&f, "b").await;
    directory(&f, true).await;
    ari(&f, &b, response()).await;
    let held = f.store.observe(&a.name, &a.operation_id).await.unwrap();
    let report = cycle(&f).await;
    assert!(matches!(report.entries[0].outcome, Outcome::Failed(_)));
    assert!(matches!(
        report.entries[1].outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Refreshed)
    ));
    assert_eq!(count(&f, "/ari/").await, 1);
    drop(held);
}

struct StopAfterFirst(CancellationToken);
impl maintenance::Observer for StopAfterFirst {
    fn observed(&self, _: &maintenance::Entry) {
        self.0.cancel();
    }
}
#[tokio::test]
async fn completed_entries_survive_cancellation_between_certificates() {
    let f = fixture().await;
    let a = completed(&f, "a").await;
    completed(&f, "b").await;
    directory(&f, true).await;
    ari(&f, &a, response()).await;
    let token = CancellationToken::new();
    let report = run_maintenance(
        &f.store,
        &HttpPool::default(),
        &options(),
        &token,
        Some(&StopAfterFirst(token.clone())),
    )
    .await
    .unwrap();
    assert!(report.cancelled);
    assert!(matches!(
        report.entries[0].outcome,
        Outcome::Refresh(aster_acme::renewal::refresh::RefreshStatus::Refreshed)
    ));
    assert!(matches!(report.entries[1].outcome, Outcome::NotStarted));
    assert_eq!(
        read(&f, &a).await.renewal.unwrap().next_check_at,
        report.entries[0].next_check_at
    );
    assert_eq!(count(&f, "/ari/").await, 1);
}
