//! Explicit key algorithm changes on renewal: admission barriers, conflicts and history.
use crate::issuance::selection;
use crate::issuance::tests::promoting;
use crate::issuance::tests::renewal;
use crate::issuance::tests::{
    Dns, Fixture, completed_generation, execution, fixture, leaf_for, mount_flow, ready,
};
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::issuance::IssueLifecycle;
use aster_acme::issuance::{IssueError, RenewalRetryState};
use aster_acme::renewal::admission::AdmissionError;
use aster_acme::storage::issuance::IssueStore;
use aster_acme::storage::issuance::RenewalPreparation;
use aster_acme::storage::query::IssueQuery;
use std::fs;

#[tokio::test]
async fn explicit_key_change_issues_a_new_generation_immediately_and_keeps_old_history() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    assert_eq!(current.key_algorithm, KeyAlgorithm::EcdsaP256);
    let slot = fixture.store.slot(&current.name);
    let old_generation = slot.join(current.generation_name());
    let old_key = fs::read(old_generation.join("private-key.pk8")).unwrap();
    let old_chain = fs::read(old_generation.join("fullchain.pem")).unwrap();
    // Not due: the unqualified renewal must stay NotDue and create nothing.
    assert!(matches!(
        fixture
            .store
            .renew(
                &current.name,
                &renewal(&current.operation_id, false, None),
                &fixture.account
            )
            .await,
        Ok(RenewalPreparation::NotDue(_))
    ));
    // A different algorithm ignores the saved renewal time and issues at once.
    let RenewalPreparation::Ready { session, .. } = fixture
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, false, Some(KeyAlgorithm::EcdsaP384)),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("explicit key change must not be NotDue")
    };
    let next = session.generation().await.unwrap().record;
    assert_ne!(next.operation_id, current.operation_id);
    assert_eq!(next.key_algorithm, KeyAlgorithm::EcdsaP384);
    assert_eq!(
        next.renewal_of.as_ref().unwrap().operation_id,
        current.operation_id
    );
    let next_generation = slot.join(next.generation_name());
    let next_key = fs::read(next_generation.join("private-key.pk8")).unwrap();
    KeyAlgorithm::EcdsaP384.validate_key(&next_key).unwrap();
    assert_ne!(next_key, old_key);
    // The definition only follows a promoted generation: until then it keeps P-256.
    assert_eq!(
        selection(&slot).unwrap().cert.key_algorithm,
        KeyAlgorithm::EcdsaP256
    );
    // The old generation's material and journal key choice are untouched and
    // still openable under its own algorithm. Drop the new generation's lease first.
    assert_eq!(
        fs::read(old_generation.join("private-key.pk8")).unwrap(),
        old_key
    );
    assert_eq!(
        fs::read(old_generation.join("fullchain.pem")).unwrap(),
        old_chain
    );
    // The new generation is unfinished and does not replace in_use yet.
    assert_eq!(
        selection(&slot).unwrap().cert.in_use.as_deref(),
        Some(current.operation_id.as_str())
    );
    drop(session);
    let old = fixture
        .store
        .open(&current.name, &current.operation_id)
        .await
        .unwrap();
    assert_eq!(
        old.generation().await.unwrap().record.key_algorithm,
        KeyAlgorithm::EcdsaP256
    );
    assert_eq!(
        old.csr().await.unwrap(),
        fs::read(old_generation.join("request.der")).unwrap()
    );
    drop(old);
    // Repeating the same explicit request resumes that same generation, never a second one.
    let RenewalPreparation::Ready {
        session: resumed, ..
    } = fixture
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, false, Some(KeyAlgorithm::EcdsaP384)),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("resumed generation expected")
    };
    assert_eq!(
        resumed.generation().await.unwrap().record.operation_id,
        next.operation_id
    );
    drop(resumed);
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn explicit_key_change_refuses_stale_in_use_and_unfinished_renewals_before_material() {
    let fixture = fixture().await;
    let first = completed_generation(&fixture).await;
    let pending = ready(
        fixture
            .store
            .renew(
                &first.name,
                &renewal(&first.operation_id, false, Some(KeyAlgorithm::EcdsaP384)),
                &fixture.account,
            )
            .await
            .unwrap(),
    );
    let pending_record = pending.generation().await.unwrap().record;
    drop(pending);
    let generations = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(generations.len(), 2);
    // A P-521 request must not silently reuse or replace the unfinished
    // P-384 renewal.
    let error = fixture
        .store
        .renew(
            &first.name,
            &renewal(&first.operation_id, false, Some(KeyAlgorithm::EcdsaP521)),
            &fixture.account,
        )
        .await
        .err()
        .expect("unfinished renewal with another key type must block a rekey");
    assert!(
        matches!(
            error,
            IssueError::RenewalAdmission(AdmissionError::KeyAlgorithmConflict {
                pending: KeyAlgorithm::EcdsaP384,
                requested: KeyAlgorithm::EcdsaP521,
            })
        ),
        "{error}"
    );
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        selection(&fixture.store.slot(&first.name))
            .unwrap()
            .cert
            .key_algorithm,
        KeyAlgorithm::EcdsaP256
    );
    // A selection that is not the live in_use one is stale regardless of the
    // algorithm request, even when it names a real generation.
    let child = fixture
        .store
        .query(IssueQuery::default())
        .await
        .unwrap()
        .into_iter()
        .find(|generation| generation.record.operation_id != first.operation_id)
        .unwrap()
        .record
        .operation_id;
    let error = fixture
        .store
        .renew(
            &first.name,
            &renewal(&child, false, Some(KeyAlgorithm::EcdsaP521)),
            &fixture.account,
        )
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            error,
            IssueError::Store(aster_acme::storage::issuance::CertStoreError::Stale {
                state: aster_acme::storage::issuance::StaleState::InUse,
                ..
            })
        ),
        "{error}"
    );
    // Same algorithm as the unfinished child resumes it instead of starting a new one.
    let resumed = ready(
        fixture
            .store
            .renew(
                &first.name,
                &renewal(&first.operation_id, false, Some(KeyAlgorithm::EcdsaP384)),
                &fixture.account,
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        resumed.generation().await.unwrap().record.operation_id,
        pending_record.operation_id
    );
}

#[tokio::test]
async fn explicit_key_change_to_same_algorithm_keeps_scheduled_renewal_semantics() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    // Same algorithm is not a change: the saved schedule (or --now) still decides.
    assert!(matches!(
        fixture
            .store
            .renew(
                &current.name,
                &renewal(&current.operation_id, false, Some(KeyAlgorithm::EcdsaP256)),
                &fixture.account
            )
            .await,
        Ok(RenewalPreparation::NotDue(_))
    ));
    assert_eq!(
        fixture
            .store
            .query(IssueQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    // An explicit early request is honoured with the same algorithm too.
    let RenewalPreparation::Ready { session, .. } = fixture
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, true, Some(KeyAlgorithm::EcdsaP256)),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("--now with the same key type must start a renewal")
    };
    let next = session.generation().await.unwrap().record;
    assert_ne!(next.operation_id, current.operation_id);
    assert_eq!(next.key_algorithm, KeyAlgorithm::EcdsaP256);
}

// A key change is an early request: it bypasses the saved renewal time and the
// local backoff, never the revocation, CA Retry-After or uncertain-result barriers.
#[tokio::test]
async fn explicit_key_change_respects_admission_barriers_before_material() {
    use aster_acme_core::revocation::RevocationState;
    type Barrier = fn(&mut aster_acme::issuance::IssueRecord, time::OffsetDateTime);
    type Refusal = fn(&IssueError) -> bool;
    let barriers: [(Barrier, Refusal); 3] = [
        (
            |record, _| {
                record.revocation = crate::issuance::tests::revocation_in(RevocationState::Pending);
            },
            |error| {
                matches!(
                    error,
                    IssueError::RenewalAdmission(AdmissionError::RevocationUncertain)
                )
            },
        ),
        (
            |record, now| {
                record.renewal_retry = Some(RenewalRetryState {
                    failures: 1,
                    retry_at: Some(now + time::Duration::hours(1)),
                    ca_retry_at: Some(now + time::Duration::hours(1)),
                    blocked_reason: None,
                });
            },
            |error| {
                matches!(
                    error,
                    IssueError::RenewalAdmission(AdmissionError::CaBackoff)
                )
            },
        ),
        (
            |record, _| {
                record.renewal_retry = Some(RenewalRetryState {
                    failures: 1,
                    retry_at: None,
                    ca_retry_at: None,
                    blocked_reason: Some(
                        aster_acme::issuance::BlockedReason::NewOrderOutcomeUnknown,
                    ),
                });
            },
            |error| {
                matches!(
                    error,
                    IssueError::RenewalAdmission(AdmissionError::Uncertain(_))
                )
            },
        ),
    ];
    for (apply, expected) in barriers {
        let fixture = fixture().await;
        let current = completed_generation(&fixture).await;
        let session = fixture
            .store
            .open(&current.name, &current.operation_id)
            .await
            .unwrap();
        let mut saved = session.generation().await.unwrap().record;
        apply(&mut saved, time::OffsetDateTime::now_utc());
        session.save(&saved).await.unwrap();
        drop(session);
        let error = fixture
            .store
            .renew(
                &current.name,
                &renewal(&current.operation_id, false, Some(KeyAlgorithm::EcdsaP384)),
                &fixture.account,
            )
            .await
            .err()
            .expect("a key change must not bypass the admission barrier");
        assert!(expected(&error), "{error}");
        // Refused before any key/CSR is generated; the definition is untouched.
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
            selection(&fixture.store.slot(&current.name))
                .unwrap()
                .cert
                .key_algorithm,
            KeyAlgorithm::EcdsaP256
        );
    }
}

#[tokio::test]
async fn completed_key_change_promotes_p384_and_definition_drives_future_renewals() {
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let RenewalPreparation::Ready {
        session: interrupted,
        ..
    } = fixture
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, false, Some(KeyAlgorithm::EcdsaP384)),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("explicit key change expected")
    };
    let started = interrupted.generation().await.unwrap().record;
    drop(interrupted);
    // Interrupted, then resumed without -k or --now: a pending renewal resumes
    // regardless of the saved renewal time, with its own P-384 material rather
    // than the definition's P-256.
    let RenewalPreparation::Ready { session, .. } = fixture
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, false, None),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("resumed key change expected")
    };
    let mut record = session.generation().await.unwrap().record;
    assert_eq!(record.operation_id, started.operation_id);
    assert_eq!(record.key_algorithm, KeyAlgorithm::EcdsaP384);
    // Before promotion the definition still names the in_use algorithm.
    assert_eq!(
        selection(&slot).unwrap().cert.key_algorithm,
        KeyAlgorithm::EcdsaP256
    );
    let chain = leaf_for(&slot.join(record.generation_name()), &record.identifiers);
    record.lifecycle = promoting();
    session.complete(&record, chain.as_bytes()).await.unwrap();
    drop(session);
    // Promotion writes in_use and the promoted generation's algorithm together.
    let config = selection(&slot).unwrap();
    assert_eq!(
        config.cert.in_use.as_deref(),
        Some(record.operation_id.as_str())
    );
    assert_eq!(config.cert.key_algorithm, KeyAlgorithm::EcdsaP384);
    // Now the definition targets P-384: a later scheduled renewal inherits it.
    let RenewalPreparation::Ready {
        session: renewal, ..
    } = fixture
        .store
        .renew(
            &current.name,
            &renewal(&record.operation_id, true, None),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("scheduled renewal expected")
    };
    let next = renewal.generation().await.unwrap().record;
    assert_eq!(next.key_algorithm, KeyAlgorithm::EcdsaP384);
    assert_eq!(
        next.renewal_of.as_ref().unwrap().operation_id,
        record.operation_id
    );
    let key = fs::read(slot.join(next.generation_name()).join("private-key.pk8")).unwrap();
    KeyAlgorithm::EcdsaP384.validate_key(&key).unwrap();
    // History keeps each generation's own recorded choice.
    let mut by_id = fixture
        .store
        .query(IssueQuery::default())
        .await
        .unwrap()
        .into_iter()
        .map(|record| (record.record.operation_id, record.record.key_algorithm))
        .collect::<Vec<_>>();
    by_id.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(by_id.len(), 3);
    assert!(by_id.contains(&(current.operation_id, KeyAlgorithm::EcdsaP256)));
    assert!(by_id.contains(&(record.operation_id, KeyAlgorithm::EcdsaP384)));
    assert!(by_id.contains(&(next.operation_id, KeyAlgorithm::EcdsaP384)));
}

// A CA that refuses the explicitly requested algorithm must not redirect
// unattended renewals: the rejected generation is terminal for resumption and
// the definition, never advanced before promotion, keeps the in_use algorithm.
#[tokio::test]
async fn ca_rejected_key_change_leaves_automatic_renewal_on_the_saved_algorithm() {
    use aster_acme_protocol::problem::ProblemKind;
    use std::sync::atomic::Ordering;
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path},
    };
    let fixture = fixture().await;
    let current = completed_generation(&fixture).await;
    let slot = fixture.store.slot(&current.name);
    let stage = mount_flow(&fixture).await;
    // The CA reports an already-ready order, so the next request is finalize.
    stage.store(2, Ordering::SeqCst);
    Mock::given(method("POST"))
        .and(path("/finalize/custom"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("Replay-Nonce", "rejected")
                .set_body_json(
                    serde_json::json!({"type":ProblemKind::BadCsr,"detail":"key type not supported"}),
                ),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    let RenewalPreparation::Ready { mut session, .. } = fixture
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, false, Some(KeyAlgorithm::EcdsaP384)),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("explicit key change expected")
    };
    let error = fixture
        .service
        .run(session.as_mut(), &Dns(true), &execution())
        .await
        .err()
        .expect("the CA rejects the P-384 CSR");
    assert!(
        matches!(error, IssueError::Transport(ref error) if error.is_problem(&ProblemKind::BadCsr)),
        "{error}"
    );
    let rejected = session.generation().await.unwrap().record;
    assert!(matches!(
        rejected.lifecycle,
        IssueLifecycle::CsrRejected { .. }
    ));
    // The CLI checkpoints the failed attempt on in_use, as after any renewal failure.
    let failure = rejected
        .renewal_failure(time::OffsetDateTime::now_utc())
        .expect("a rejected renewal is classified as a failed attempt");
    assert_eq!(
        failure.ca_retry_at, None,
        "the local 100 ms minimum is not a CA renewal barrier"
    );
    session.record_renewal_failure(failure).await.unwrap();
    drop(session);
    let config = selection(&slot).unwrap();
    assert_eq!(config.cert.key_algorithm, KeyAlgorithm::EcdsaP256);
    assert_eq!(
        config.cert.in_use.as_deref(),
        Some(current.operation_id.as_str())
    );
    // Once in_use is due and the local backoff has passed, the daemon's own
    // selection picks it again, and its renewal (no -k, no early request) does
    // not resume the rejected generation: a new one uses the saved P-256.
    elapse_backoff_and_make_due(&fixture, &current).await;
    let selected = fixture
        .store
        .query(IssueQuery {
            in_use: Some(true),
            renewal_due_at: Some(time::OffsetDateTime::now_utc()),
            ..IssueQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].record.operation_id, current.operation_id);
    let RenewalPreparation::Ready {
        session: renewal, ..
    } = fixture
        .store
        .renew(
            &current.name,
            &renewal(&current.operation_id, false, None),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("a due renewal must start after the rejected key change")
    };
    let next = renewal.generation().await.unwrap().record;
    assert_ne!(next.operation_id, rejected.operation_id);
    assert_eq!(next.key_algorithm, KeyAlgorithm::EcdsaP256);
    let key = fs::read(slot.join(next.generation_name()).join("private-key.pk8")).unwrap();
    KeyAlgorithm::EcdsaP256.validate_key(&key).unwrap();
}

// Move in_use past its renewal time and local backoff. The zero CA hint is elapsed.
async fn elapse_backoff_and_make_due(
    fixture: &Fixture,
    current: &aster_acme::issuance::IssueRecord,
) {
    let in_use = fixture
        .store
        .open(&current.name, &current.operation_id)
        .await
        .unwrap();
    let mut due = in_use.generation().await.unwrap().record;
    let past = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    due.renewal.as_mut().unwrap().renew_at = past;
    let retry = due
        .renewal_retry
        .as_mut()
        .expect("the failed attempt is checkpointed on in_use");
    // A definitive rejection is not an uncertain result.
    assert!(retry.blocked_reason.is_none());
    retry.retry_at = Some(past);
    assert_eq!(retry.ca_retry_at, None);
    in_use.save(&due).await.unwrap();
    drop(in_use);
}
