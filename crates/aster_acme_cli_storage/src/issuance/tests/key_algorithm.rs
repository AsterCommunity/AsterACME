//! Explicit key algorithm changes on renewal: admission barriers, conflicts and history.
use crate::issuance::tests::{completed_generation, fixture, leaf_for};
use crate::issuance::{IssuancePhase, RenewalPreparation, selection};
use aster_acme::crypto::key_algorithm::KeyAlgorithm;
use aster_acme::issuance::{IssueError, RenewalRetryState};
use aster_acme::renewal::admission::AdmissionError;
use aster_acme::storage::issuance::IssueStore;
use aster_acme::storage::query::IssueQuery;
use std::fs;

#[expect(
    clippy::too_many_lines,
    reason = "One scenario asserts immediate rekey, history preservation and resume"
)]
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
            .prepare_renewal(
                &current.name,
                &current.operation_id,
                false,
                None,
                &fixture.account
            )
            .await,
        Ok(RenewalPreparation::NotDue(_))
    ));
    // A different algorithm ignores the saved renewal time and issues at once.
    let RenewalPreparation::Ready(session) = fixture
        .store
        .prepare_renewal(
            &current.name,
            &current.operation_id,
            false,
            Some(KeyAlgorithm::EcdsaP384),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("explicit key change must not be NotDue")
    };
    let next = session.record().await.unwrap();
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
    // The definition now targets P-384 for future generations.
    assert_eq!(
        selection(&slot).unwrap().cert.key_algorithm,
        KeyAlgorithm::EcdsaP384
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
        old.record().await.unwrap().key_algorithm,
        KeyAlgorithm::EcdsaP256
    );
    assert_eq!(
        old.csr().await.unwrap(),
        fs::read(old_generation.join("request.der")).unwrap()
    );
    drop(old);
    // Repeating the same explicit request resumes that same generation, never a second one.
    let RenewalPreparation::Ready(resumed) = fixture
        .store
        .prepare_renewal(
            &current.name,
            &current.operation_id,
            false,
            Some(KeyAlgorithm::EcdsaP384),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("resumed generation expected")
    };
    assert_eq!(
        resumed.record().await.unwrap().operation_id,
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
    let stale = fixture
        .store
        .prepare_renewal(
            &first.name,
            &first.operation_id,
            false,
            Some(KeyAlgorithm::EcdsaP384),
            &fixture.account,
        )
        .await;
    assert!(matches!(stale, Ok(RenewalPreparation::Ready(_))));
    let RenewalPreparation::Ready(pending) = stale.unwrap() else {
        unreachable!()
    };
    let pending_record = pending.record().await.unwrap();
    drop(pending);
    let generations = fixture.store.query(IssueQuery::default()).await.unwrap();
    assert_eq!(generations.len(), 2);
    // A different explicit algorithm must not silently reuse or replace the
    // unfinished P-384 renewal that was generated for P-521.
    let error = fixture
        .store
        .prepare_renewal(
            &first.name,
            &first.operation_id,
            false,
            Some(KeyAlgorithm::EcdsaP521),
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
        KeyAlgorithm::EcdsaP384
    );
    // A stale in_use selection is rejected regardless of the algorithm request.
    assert!(
        fixture
            .store
            .prepare_renewal(
                &first.name,
                "stale",
                false,
                Some(KeyAlgorithm::EcdsaP521),
                &fixture.account
            )
            .await
            .is_err()
    );
    // Same algorithm as the unfinished child resumes it instead of starting a new one.
    let RenewalPreparation::Ready(resumed) = fixture
        .store
        .prepare_renewal(
            &first.name,
            &first.operation_id,
            false,
            Some(KeyAlgorithm::EcdsaP384),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("same algorithm must resume the pending renewal")
    };
    assert_eq!(
        resumed.record().await.unwrap().operation_id,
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
            .prepare_renewal(
                &current.name,
                &current.operation_id,
                false,
                Some(KeyAlgorithm::EcdsaP256),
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
    let RenewalPreparation::Ready(session) = fixture
        .store
        .prepare_renewal(
            &current.name,
            &current.operation_id,
            true,
            Some(KeyAlgorithm::EcdsaP256),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("--now with the same key type must start a renewal")
    };
    let next = session.record().await.unwrap();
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
            |record, _| record.revocation.state = RevocationState::Pending,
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
                    blocked_reason: Some("newOrder outcome unknown".into()),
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
        let mut saved = session.record().await.unwrap();
        apply(&mut saved, time::OffsetDateTime::now_utc());
        session.save(&saved).await.unwrap();
        drop(session);
        let error = fixture
            .store
            .prepare_renewal(
                &current.name,
                &current.operation_id,
                false,
                Some(KeyAlgorithm::EcdsaP384),
                &fixture.account,
            )
            .await
            .err()
            .expect("a key change must not bypass the admission barrier");
        assert!(expected(&error), "{error}");
        // Refused before the definition advances or any key/CSR is generated.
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
    let RenewalPreparation::Ready(session) = fixture
        .store
        .prepare_renewal(
            &current.name,
            &current.operation_id,
            false,
            Some(KeyAlgorithm::EcdsaP384),
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("explicit key change expected")
    };
    let mut record = session.record().await.unwrap();
    let chain = leaf_for(&slot.join(record.generation_name()), &record.identifiers);
    record.phase = IssuancePhase::Completed;
    session.complete(&record, chain.as_bytes()).await.unwrap();
    drop(session);
    // Now the definition targets P-384: a later scheduled renewal inherits it.
    let RenewalPreparation::Ready(renewal) = fixture
        .store
        .prepare_renewal(
            &current.name,
            &record.operation_id,
            true,
            None,
            &fixture.account,
        )
        .await
        .unwrap()
    else {
        panic!("scheduled renewal expected")
    };
    let next = renewal.record().await.unwrap();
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
        .map(|record| (record.operation_id, record.key_algorithm))
        .collect::<Vec<_>>();
    by_id.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(by_id.len(), 3);
    assert!(by_id.contains(&(current.operation_id, KeyAlgorithm::EcdsaP256)));
    assert!(by_id.contains(&(record.operation_id, KeyAlgorithm::EcdsaP384)));
    assert!(by_id.contains(&(next.operation_id, KeyAlgorithm::EcdsaP384)));
}
