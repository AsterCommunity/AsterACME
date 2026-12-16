//! Shared scheduling, operator override and retained-child evidence boundaries.
use crate::issuance::{Generation, Selection};
use crate::issuance::{
    IssueError, IssueRecord, RenewalPredecessor, RenewalRetryState, RequestFailure,
};
use crate::renewal::{
    RenewalPlan, RenewalSource,
    admission::{self, AdmissionError, AttemptOutcome, RenewalAdmission},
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
    assert!(admission::preparation_failure(&current, Scheduled, now).is_none());
    assert_eq!(
        request(&current, &[], Now, None, now).unwrap(),
        Admitted::Start
    );
    assert!(admission::preparation_failure(&current, Now, now).is_some());
    current.renewal_retry.as_mut().unwrap().ca_retry_at = Some(now + Duration::nanoseconds(1));
    for timing in [Scheduled, Now] {
        assert!(matches!(
            request(&current, &[], timing, None, now),
            Err(IssueError::RenewalAdmission(AdmissionError::CaBackoff))
        ));
        assert!(admission::preparation_failure(&current, timing, now).is_none());
    }
    current.renewal_retry.as_mut().unwrap().ca_retry_at = Some(now);
    assert!(request(&current, &[], Now, None, now).is_ok());
    current.renewal_retry.as_mut().unwrap().blocked_reason = Some("unknown outcome".into());
    assert!(matches!(
        request(&current, &[], Now, None, now),
        Err(IssueError::RenewalAdmission(AdmissionError::Uncertain(_)))
    ));
    assert!(admission::preparation_failure(&current, Now, now).is_none());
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
    assert!(admission::preparation_failure(&current, Now, now).is_none());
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

#[test]
fn renewal_due_is_exactly_a_scheduled_start_or_resume() {
    let base = record();
    let renew_at = base.renewal.as_ref().unwrap().renew_at;
    let retry = |at, ca_at, blocked: Option<&str>| RenewalRetryState {
        failures: 1,
        retry_at: at,
        ca_retry_at: ca_at,
        blocked_reason: blocked.map(str::to_owned),
    };
    let mut snapshots = Vec::new();
    for selection in [Selection::InUse, Selection::Historical] {
        for phase in [
            aster_acme_core::workflow::IssuancePhase::Completed,
            aster_acme_core::workflow::IssuancePhase::Downloading,
            aster_acme_core::workflow::IssuancePhase::Authorizing,
        ] {
            for revocation in [
                RevocationState::NotRequested,
                RevocationState::Pending,
                RevocationState::Confirmed,
            ] {
                for backoff in [
                    None,
                    Some(retry(Some(renew_at + Duration::hours(1)), None, None)),
                    Some(retry(None, Some(renew_at + Duration::hours(1)), None)),
                    Some(retry(None, None, Some("unknown"))),
                ] {
                    for plan in [true, false] {
                        let mut current = base.clone();
                        current.phase = phase;
                        current.revocation = crate::tests::revocation_in(revocation);
                        current.renewal_retry = backoff.clone();
                        current.selected_chain = (phase
                            == aster_acme_core::workflow::IssuancePhase::Downloading)
                            .then(|| crate::issuance::ChainIdentity {
                                dn: "CN=Committed CA".into(),
                                common_name: None,
                                fingerprint_sha256: "ab".repeat(32),
                            });
                        if !plan {
                            current.renewal = None;
                        }
                        snapshots.push(Generation {
                            record: current,
                            selection,
                            deployments: 0,
                        });
                    }
                }
            }
        }
    }
    for snapshot in &snapshots {
        for now in [
            renew_at - Duration::nanoseconds(1),
            renew_at,
            renew_at + Duration::days(1),
        ] {
            let evaluated = matches!(
                admission::evaluate(snapshot, &[], Scheduled, None, now),
                Ok(RenewalAdmission::Start | RenewalAdmission::Resume(_))
            );
            assert_eq!(
                crate::renewal::renewal_due(snapshot, now),
                evaluated,
                "{:?} {:?} {now}",
                snapshot.selection,
                snapshot.record.phase
            );
        }
    }
    let due = &snapshots[0];
    assert!(crate::renewal::renewal_due(due, renew_at));
    let historical = Generation {
        selection: Selection::Historical,
        ..due.clone()
    };
    assert!(matches!(
        admission::evaluate(&historical, &[], Now, None, renew_at),
        Err(IssueError::RenewalAdmission(AdmissionError::NotInUse))
    ));
}

#[test]
fn only_refusals_before_any_material_or_ca_request_are_not_counted() {
    use crate::crypto::key_algorithm::KeyAlgorithm;
    use crate::issuance::{LeaseKind, ViolationKind};
    let not_counted = [
        IssueError::Cancelled,
        IssueError::LeaseUnavailable(LeaseKind::Certificate),
        IssueError::LeaseUnavailable(LeaseKind::ProviderRegistry),
        IssueError::RenewalAdmission(AdmissionError::KeyAlgorithmConflict {
            pending: KeyAlgorithm::EcdsaP256,
            requested: KeyAlgorithm::EcdsaP384,
        }),
    ];
    for error in &not_counted {
        assert_eq!(
            error.attempt_outcome(),
            AttemptOutcome::NotCounted,
            "{error}"
        );
    }
    let counted = [
        IssueError::TimedOut,
        IssueError::Expired,
        IssueError::CreationUncertain,
        IssueError::MutationUncertain("unknown"),
        IssueError::InvalidInput("local"),
        IssueError::SolverContract("contract"),
        IssueError::ProtocolViolation(ViolationKind::Order, "bad"),
        IssueError::PollLimit {
            completed: 1,
            limit: 1,
        },
        IssueError::InvalidOrder { problem: None },
        IssueError::DnsRetryAt(OffsetDateTime::UNIX_EPOCH),
        IssueError::RenewalAdmission(AdmissionError::NotInUse),
        IssueError::RenewalAdmission(AdmissionError::Uncertain("unknown".into())),
        IssueError::RenewalAdmission(AdmissionError::CaBackoff),
        IssueError::RenewalAdmission(AdmissionError::MissingPlan),
        IssueError::RenewalAdmission(AdmissionError::RevocationUncertain),
        IssueError::RenewalAdmission(AdmissionError::Ambiguous),
        IssueError::Store(crate::storage::issuance::CertStoreError::Worker),
        IssueError::MaintenanceReadback {
            operation: Box::new(IssueError::TimedOut),
            readback: Box::new(IssueError::TimedOut),
        },
    ];
    for error in &counted {
        assert_eq!(error.attempt_outcome(), AttemptOutcome::Counted, "{error}");
    }
}
