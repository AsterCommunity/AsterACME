//! Shared scheduling, operator override and retained-child evidence boundaries.
use crate::issuance::{Generation, Selection};
use crate::issuance::{
    IssueError, IssueRecord, RenewalPredecessor, RenewalRetryState, RequestFailure,
};
use crate::renewal::{
    RenewalPlan, RenewalSource,
    admission::{self, AdmissionError, RenewalAdmission},
};
use aster_acme_core::renewal::RenewalTiming::{self, Now, Scheduled};
use aster_acme_core::revocation::RevocationState;
use time::{Duration, OffsetDateTime};

fn record() -> IssueRecord {
    let mut record: IssueRecord = serde_json::from_value(serde_json::json!({
        "operation_id":"a".repeat(43), "name":"example", "created_at":"2026-01-01T00:00:00Z",
        "account_name":"default", "account_id":"account", "directory":"https://ca.example/directory",
        "account_url":"https://ca.example/account/1", "account_thumbprint":"thumbprint",
        "key_algorithm":"ecdsa-p256", "identifiers":["example.com"], "solver_id":"manual_dns",
        "solver_config":{}, "challenge":"dns-01", "phase":"completed", "new_order_intent_saved":false,
        "authorizations":[], "finalize_submitted":"not_submitted"
    })).unwrap();
    record.renewal = Some(RenewalPlan {
        certificate_id: None,
        not_before: OffsetDateTime::UNIX_EPOCH,
        not_after: OffsetDateTime::UNIX_EPOCH + Duration::days(90),
        renew_at: OffsetDateTime::UNIX_EPOCH + Duration::nanoseconds(1),
        source: RenewalSource::Fallback,
        suggested_window: None,
        explanation_url: None,
        last_checked_at: None,
        next_check_at: None,
        last_query_failed: false,
    });
    record
}

/// What an admission decided, comparable in assertions.
#[derive(Debug, PartialEq, Eq)]
enum Admitted {
    NotDue,
    Start,
    Resume(String),
}

fn in_use(record: &IssueRecord) -> Generation {
    Generation {
        record: record.clone(),
        selection: Selection::InUse,
        deployments: 0,
    }
}

/// The checkpoint a failed preparation of this request writes: the
/// admission over the same generations decides it.
fn checkpoint(
    current: &IssueRecord,
    generations: &[IssueRecord],
    timing: RenewalTiming,
    key_algorithm: Option<crate::crypto::key_algorithm::KeyAlgorithm>,
    now: OffsetDateTime,
) -> Option<RenewalRetryState> {
    admission::evaluate(&in_use(current), generations, timing, key_algorithm, now)
        .ok()
        .and_then(|admitted| admission::preparation_failure(current, &admitted, now))
}

fn request(
    current: &IssueRecord,
    generations: &[IssueRecord],
    timing: RenewalTiming,
    key_algorithm: Option<crate::crypto::key_algorithm::KeyAlgorithm>,
    now: OffsetDateTime,
) -> Result<Admitted, IssueError> {
    admission::evaluate(&in_use(current), generations, timing, key_algorithm, now).map(
        |admission| match admission {
            RenewalAdmission::NotDue => Admitted::NotDue,
            RenewalAdmission::Start => Admitted::Start,
            RenewalAdmission::Resume(child) => Admitted::Resume(child.operation_id.clone()),
        },
    )
}

#[test]
fn exact_due_time_and_only_local_backoff_are_overridable() {
    let mut current = record();
    let now = current.renewal.as_ref().unwrap().renew_at;
    assert_eq!(
        request(
            &current,
            &[],
            Scheduled,
            None,
            now - Duration::nanoseconds(1)
        )
        .unwrap(),
        Admitted::NotDue
    );
    assert_eq!(
        request(&current, &[], Scheduled, None, now).unwrap(),
        Admitted::Start
    );
    assert_eq!(
        request(&current, &[], Now, None, now - Duration::nanoseconds(1)).unwrap(),
        Admitted::Start
    );
    current.renewal_retry = Some(RenewalRetryState {
        failures: 1,
        retry_at: Some(now + Duration::hours(1)),
        ca_retry_at: None,
        blocked_reason: None,
    });
    assert_eq!(
        request(&current, &[], Scheduled, None, now).unwrap(),
        Admitted::NotDue
    );
    assert!(checkpoint(&current, &[], Scheduled, None, now).is_none());
    assert_eq!(
        request(&current, &[], Now, None, now).unwrap(),
        Admitted::Start
    );
    assert!(checkpoint(&current, &[], Now, None, now).is_some());
    current.renewal_retry.as_mut().unwrap().ca_retry_at = Some(now + Duration::nanoseconds(1));
    for timing in [Scheduled, Now] {
        assert!(matches!(
            request(&current, &[], timing, None, now),
            Err(IssueError::RenewalAdmission(AdmissionError::CaBackoff))
        ));
        assert!(checkpoint(&current, &[], timing, None, now).is_none());
    }
    current.renewal_retry.as_mut().unwrap().ca_retry_at = Some(now);
    assert!(request(&current, &[], Now, None, now).is_ok());
    current.renewal_retry.as_mut().unwrap().blocked_reason = Some("unknown outcome".into());
    assert!(matches!(
        request(&current, &[], Now, None, now),
        Err(IssueError::RenewalAdmission(AdmissionError::Uncertain(_)))
    ));
    assert!(checkpoint(&current, &[], Now, None, now).is_none());
}

#[test]
fn missing_plans_and_revocation_never_turn_into_storage_failures() {
    let mut current = record();
    let now = OffsetDateTime::UNIX_EPOCH;
    current.revocation = crate::tests::revocation_in(RevocationState::Pending);
    assert!(matches!(
        request(&current, &[], Now, None, now),
        Err(IssueError::RenewalAdmission(
            AdmissionError::RevocationUncertain
        ))
    ));
    current.revocation = crate::tests::revocation_in(RevocationState::Confirmed);
    assert_eq!(
        request(&current, &[], Scheduled, None, now).unwrap(),
        Admitted::NotDue
    );
    assert_eq!(
        request(&current, &[], Now, None, now).unwrap(),
        Admitted::Start
    );
    // An admitted early renewal of a revoked certificate is delayed like any
    // other admitted renewal when it fails before its generation opens.
    assert!(checkpoint(&current, &[], Now, None, now).is_some());
    current.renewal = None;
    assert!(matches!(
        request(&current, &[], Now, None, now),
        Err(IssueError::RenewalAdmission(AdmissionError::MissingPlan))
    ));
}

#[test]
fn retained_children_block_replay_before_parent_retry_checkpoint_and_select_exact_predecessor() {
    let current = record();
    let now = OffsetDateTime::UNIX_EPOCH;
    let previous = RenewalPredecessor {
        operation_id: current.operation_id.clone(),
        certificate_id: None,
        retained_validation: vec![],
    };
    let mut child = current.clone();
    child.phase = aster_acme_core::workflow::IssuancePhase::CreatingOrder;
    child.operation_id = "b".repeat(43);
    child.renewal_of = Some(previous.clone());
    assert_eq!(
        request(&current, &[child.clone()], Scheduled, None, now).unwrap(),
        Admitted::Resume(child.operation_id.clone())
    );
    for status in [None, Some(408), Some(429), Some(500)] {
        let mut saved = child.clone();
        saved.new_order_intent_saved = true;
        saved.creation_failure = status.map(|status| RequestFailure {
            status,
            problem: None,
            retry_at: Some(now + Duration::hours(1)),
        });
        if let Some(status) = status {
            // The retry checkpoint uses the same table: only an unknown result blocks.
            let failure = saved.renewal_failure(now).unwrap();
            assert_eq!(failure.blocked_reason.is_some(), status == 500, "{status}");
        }
        let children = [saved];
        let error = request(&current, &children, Now, None, now).unwrap_err();
        match status {
            None => assert!(matches!(error, IssueError::CreationUncertain)),
            // 408 and 429 are both deferred: the CA deadline applies, not uncertainty.
            Some(408 | 429) => assert!(matches!(error, IssueError::Transport(_))),
            Some(_) => assert!(matches!(error, IssueError::MutationUncertain(_))),
        }
    }
    child.finalize_rejection = Some(RequestFailure {
        status: 429,
        problem: None,
        retry_at: Some(now + Duration::nanoseconds(1)),
    });
    assert!(matches!(
        request(&current, &[child.clone()], Now, None, now),
        Err(IssueError::Transport(_))
    ));
    child.finalize_rejection = None;
    assert!(matches!(
        request(&current, &[child.clone(), child.clone()], Now, None, now),
        Err(IssueError::RenewalAdmission(AdmissionError::Ambiguous))
    ));
    child.renewal_of.as_mut().unwrap().operation_id = "other".into();
    assert_eq!(
        request(&current, &[child], Now, None, now).unwrap(),
        Admitted::Start
    );
}

#[test]
fn failed_foreground_renewal_evidence_is_classified_by_the_library() {
    let now = OffsetDateTime::UNIX_EPOCH;
    let mut saved = record();
    assert!(saved.renewal_failure(now).is_none());
    saved.renewal_of = Some(RenewalPredecessor {
        operation_id: "predecessor".into(),
        certificate_id: None,
        retained_validation: vec![],
    });
    saved.phase = aster_acme_core::workflow::IssuancePhase::CreatingOrder;
    saved.new_order_intent_saved = true;
    let failure = saved.renewal_failure(now).unwrap();
    assert_eq!(
        failure.blocked_reason.as_deref(),
        Some("newOrder may have been accepted but no Location was saved")
    );

    saved.new_order_intent_saved = false;
    saved.creation_failure = Some(RequestFailure {
        status: 503,
        problem: None,
        retry_at: Some(now + Duration::hours(1)),
    });
    saved.finalize_rejection = Some(RequestFailure {
        status: 400,
        problem: None,
        retry_at: Some(now + Duration::hours(2)),
    });
    saved.poll_wait_source = Some(crate::issuance::PollWaitSource::LocalInterval);
    saved.next_poll_at = Some(now + Duration::hours(3));
    let failure = saved.renewal_failure(now).unwrap();
    assert_eq!(failure.ca_retry_at, Some(now + Duration::hours(2)));
    assert!(failure.blocked_reason.is_some());

    saved.creation_failure = None;
    saved.finalize_rejection = None;
    saved.poll_wait_source = Some(crate::issuance::PollWaitSource::RetryAfter);
    let failure = saved.renewal_failure(now).unwrap();
    assert_eq!(failure.ca_retry_at, saved.next_poll_at);
    saved.phase = aster_acme_core::workflow::IssuancePhase::Completed;
    assert!(saved.renewal_failure(now).is_none());
}

#[test]
fn explicit_key_algorithm_is_an_early_request_that_never_resumes_other_material() {
    use crate::crypto::key_algorithm::KeyAlgorithm;
    let mut current = record();
    let undue = current.renewal.as_ref().unwrap().renew_at - Duration::nanoseconds(1);
    // The current algorithm is not a change; another one starts at once.
    assert_eq!(
        request(
            &current,
            &[],
            Scheduled,
            Some(KeyAlgorithm::EcdsaP256),
            undue
        )
        .unwrap(),
        Admitted::NotDue
    );
    assert_eq!(
        request(
            &current,
            &[],
            Scheduled,
            Some(KeyAlgorithm::EcdsaP384),
            undue
        )
        .unwrap(),
        Admitted::Start
    );
    // Like --now, a key change never bypasses an unconfirmed revocation.
    current.revocation = crate::tests::revocation_in(RevocationState::Pending);
    assert!(matches!(
        request(
            &current,
            &[],
            Scheduled,
            Some(KeyAlgorithm::EcdsaP384),
            undue
        ),
        Err(IssueError::RenewalAdmission(
            AdmissionError::RevocationUncertain
        ))
    ));
    current.revocation = crate::tests::revocation_in(RevocationState::NotRequested);
    let previous = RenewalPredecessor {
        operation_id: current.operation_id.clone(),
        certificate_id: None,
        retained_validation: vec![],
    };
    let mut child = current.clone();
    child.phase = aster_acme_core::workflow::IssuancePhase::CreatingOrder;
    child.operation_id = "b".repeat(43);
    child.renewal_of = Some(previous.clone());
    child.key_algorithm = KeyAlgorithm::EcdsaP384;
    let children = [child];
    for requested in [None, Some(KeyAlgorithm::EcdsaP384)] {
        assert_eq!(
            request(&current, &children, Now, requested, undue).unwrap(),
            Admitted::Resume(children[0].operation_id.clone())
        );
    }
    assert!(matches!(
        request(
            &current,
            &children,
            Scheduled,
            Some(KeyAlgorithm::EcdsaP521),
            undue
        ),
        Err(IssueError::RenewalAdmission(
            AdmissionError::KeyAlgorithmConflict {
                pending: KeyAlgorithm::EcdsaP384,
                requested: KeyAlgorithm::EcdsaP521,
            }
        ))
    ));
}

mod attempt;
mod consistency;
