//! Admission, the backoff checkpoint and the scheduler share one timing rule
//! and one reading of unfinished renewals.
use crate::crypto::key_algorithm::KeyAlgorithm;
use crate::issuance::{
    Generation, IssueError, IssueRecord, PollWaitSource, RenewalPredecessor, RenewalRetryState,
    RequestFailure, Selection,
};
use crate::renewal::admission::tests::{checkpoint, record};
use crate::renewal::admission::{self, RenewalAdmission};
use aster_acme_core::renewal::RenewalTiming::{Now, Scheduled};
use aster_acme_core::revocation::RevocationState;

use time::{Duration, OffsetDateTime};

/// An unfinished renewal of `parent` that can be resumed.
fn child(parent: &IssueRecord, id: char) -> IssueRecord {
    let mut child = parent.clone();
    child.lifecycle = crate::issuance::IssueLifecycle::Planned;
    child.operation_id = id.to_string().repeat(43);
    child.renewal_of = Some(RenewalPredecessor {
        operation_id: parent.operation_id.clone(),
        certificate_id: None,
        retained_validation: vec![],
    });
    child.renewal = None;
    child.renewal_retry = None;
    child
}

fn failure(status: u16, retry_at: Option<OffsetDateTime>) -> RequestFailure {
    RequestFailure {
        status,
        problem: None,
        retry_at,
    }
}

/// The unfinished renewals the grid covers, by name.
fn children(parent: &IssueRecord, later: OffsetDateTime) -> Vec<(&'static str, Vec<IssueRecord>)> {
    let resumable = child(parent, 'b');
    let mut no_location = child(parent, 'b');
    no_location.lifecycle = crate::issuance::IssueLifecycle::OrderIntentSaved;
    let mut unknown = child(parent, 'b');
    unknown.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: failure(500, None),
    };
    let mut finalize_refused = child(parent, 'b');
    finalize_refused.lifecycle = crate::issuance::IssueLifecycle::CsrRejected {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        failure: failure(429, Some(later)),
    };
    let mut creation_refused = child(parent, 'b');
    creation_refused.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: failure(429, Some(later)),
    };
    let mut polling = child(parent, 'b');
    polling.poll_wait_source = Some(PollWaitSource::RetryAfter);
    polling.next_poll_at = Some(later);
    vec![
        ("none", vec![]),
        ("resumable", vec![resumable.clone()]),
        ("no order location", vec![no_location]),
        ("unknown newOrder", vec![unknown]),
        ("finalize refused", vec![finalize_refused]),
        ("newOrder refused", vec![creation_refused]),
        ("poll retry-after", vec![polling]),
        ("two resumable", vec![resumable, child(parent, 'c')]),
    ]
}

fn snapshots() -> Vec<Generation> {
    let base = record();
    let renew_at = base.renewal.as_ref().unwrap().renew_at;
    let retry = |at, ca_at, blocked: Option<&str>| RenewalRetryState {
        failures: 1,
        retry_at: at,
        ca_retry_at: ca_at,
        blocked_reason: blocked.map(|_| crate::issuance::BlockedReason::NewOrderOutcomeUnknown),
    };
    let mut snapshots = Vec::new();
    for selection in [Selection::InUse, Selection::Historical] {
        for phase in [
            crate::issuance::IssueLifecycle::Completed {
                order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order")
                    .unwrap(),
            },
            crate::issuance::IssueLifecycle::Promoting {
                order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order")
                    .unwrap(),
            },
            crate::issuance::IssueLifecycle::Authorizing {
                order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order")
                    .unwrap(),
            },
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
                        current.lifecycle = phase.clone();
                        current.revocation = crate::tests::revocation_in(revocation);
                        current.renewal_retry = backoff.clone();
                        current.selected_chain =
                            matches!(phase, crate::issuance::IssueLifecycle::Promoting { .. })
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
    snapshots
}

// The scheduler selects a certificate exactly when a failed preparation of
// that scheduled attempt writes a backoff checkpoint: a failure that recurs
// before anything opens (a removed local account) is counted once per backoff
// period, never on every pass.
#[test]
fn the_scheduler_and_the_backoff_checkpoint_agree_on_every_snapshot_and_child() {
    let renew_at = record().renewal.unwrap().renew_at;
    let later = renew_at + Duration::days(2);
    for snapshot in &snapshots() {
        for (name, generations) in children(&snapshot.record, later) {
            for now in [
                renew_at - Duration::nanoseconds(1),
                renew_at,
                renew_at + Duration::days(1),
            ] {
                let written = admission::evaluate(snapshot, &generations, Scheduled, None, now)
                    .ok()
                    .and_then(|admitted| {
                        admission::preparation_failure(&snapshot.record, &admitted, now)
                    });
                assert_eq!(
                    written.is_some(),
                    crate::renewal::renewal_due(snapshot, &generations, now),
                    "{name}: {:?} {:?} {now}",
                    snapshot.selection,
                    snapshot.record.lifecycle
                );
            }
        }
    }
    let current = record();
    let early = renew_at - Duration::nanoseconds(1);
    let generation = Generation {
        record: current.clone(),
        selection: Selection::InUse,
        deployments: 0,
    };
    // A resumable renewal is due before renew_at, and its failure is delayed.
    let resumable = [child(&current, 'b')];
    assert!(crate::renewal::renewal_due(&generation, &resumable, early));
    assert!(checkpoint(&current, &resumable, Scheduled, None, early).is_some());
    // A blocking one is not due after renew_at, and nothing is written for it.
    let mut unknown = child(&current, 'b');
    unknown.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: failure(500, None),
    };
    let blocking = [unknown];
    let after = renew_at + Duration::days(1);
    assert!(!crate::renewal::renewal_due(&generation, &blocking, after));
    assert!(checkpoint(&current, &blocking, Scheduled, None, after).is_none());
}

#[test]
fn a_key_change_is_an_early_request_for_admission_and_the_backoff_checkpoint() {
    let renew_at = record().renewal.unwrap().renew_at;
    for snapshot in snapshots()
        .iter()
        .filter(|snapshot| snapshot.selection == Selection::InUse)
    {
        let current = &snapshot.record;
        let other = KeyAlgorithm::EcdsaP384;
        assert_ne!(current.key_algorithm, other);
        for now in [
            renew_at - Duration::nanoseconds(1),
            renew_at,
            renew_at + Duration::days(1),
        ] {
            let written = |timing, key| checkpoint(current, &[], timing, key, now);
            assert_eq!(
                written(Scheduled, Some(other)),
                written(Now, None),
                "{:?} {now}",
                current.lifecycle
            );
            assert_eq!(
                written(Scheduled, Some(current.key_algorithm)),
                written(Scheduled, None),
                "{:?} {now}",
                current.lifecycle
            );
            let start = |timing, key| {
                matches!(
                    admission::evaluate(snapshot, &[], timing, key, now),
                    Ok(RenewalAdmission::Start)
                )
            };
            assert_eq!(start(Scheduled, Some(other)), start(Now, None), "{now}");
        }
    }
}

/// Expected reading of each unfinished renewal, written out by hand.
#[derive(Debug, PartialEq, Eq)]
enum Barrier {
    None,
    CreationUncertain,
    MutationUncertain,
    CaRefusal,
}

#[test]
fn child_evidence_matches_the_written_table_for_admission_and_checkpoint() {
    let current = record();
    let now = OffsetDateTime::UNIX_EPOCH;
    let later = now + Duration::hours(2);
    let earlier = now - Duration::hours(2);
    let no_location = "newOrder may have been accepted but no Location was saved";
    let unknown_order = "newOrder response does not establish whether the CA accepted the order";
    let mut cases = Vec::new();
    cases.push(("resumable", child(&current, 'b'), Barrier::None, None, None));
    let mut saved = child(&current, 'b');
    saved.lifecycle = crate::issuance::IssueLifecycle::OrderIntentSaved;
    cases.push((
        "no order location",
        saved,
        Barrier::CreationUncertain,
        None,
        Some(no_location),
    ));
    let mut saved = child(&current, 'b');
    saved.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: failure(500, Some(later)),
    };
    // Unknown wins over its own Retry-After, which is still kept for backoff.
    cases.push((
        "unknown newOrder",
        saved,
        Barrier::MutationUncertain,
        Some(later),
        Some(unknown_order),
    ));
    let mut saved = child(&current, 'b');
    saved.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: failure(429, Some(later)),
    };
    cases.push((
        "newOrder refused",
        saved,
        Barrier::CaRefusal,
        Some(later),
        None,
    ));
    let mut saved = child(&current, 'b');
    saved.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: failure(429, Some(earlier)),
    };
    cases.push((
        "newOrder refusal elapsed",
        saved,
        Barrier::None,
        Some(earlier),
        None,
    ));
    let mut saved = child(&current, 'b');
    saved.lifecycle = crate::issuance::IssueLifecycle::CsrRejected {
        order_url: aster_acme_protocol::url::AcmeUrl::new("https://ca.example/order").unwrap(),
        failure: failure(400, Some(later)),
    };
    cases.push((
        "finalize refused",
        saved,
        Barrier::CaRefusal,
        Some(later),
        None,
    ));
    // Equality ends the CA barrier, including at sub-second precision.
    let mut saved = child(&current, 'b');
    saved.lifecycle = crate::issuance::IssueLifecycle::CreationFailed {
        failure: failure(429, Some(now)),
    };
    cases.push(("deadline reached", saved, Barrier::None, Some(now), None));
    let mut saved = child(&current, 'b');
    saved.poll_wait_source = Some(PollWaitSource::RetryAfter);
    saved.next_poll_at = Some(later);
    // Polling later is not a refusal: it never blocks, but backoff keeps it.
    cases.push(("poll retry-after", saved, Barrier::None, Some(later), None));
    let mut saved = child(&current, 'b');
    saved.poll_wait_source = Some(PollWaitSource::LocalInterval);
    saved.next_poll_at = Some(later);
    cases.push(("local poll interval", saved, Barrier::None, None, None));
    for (name, saved, barrier, ca_retry_at, blocked) in cases {
        let observed = match admission::barrier(saved.status(now), now) {
            None => Barrier::None,
            Some(IssueError::CreationUncertain) => Barrier::CreationUncertain,
            Some(IssueError::MutationUncertain(_)) => Barrier::MutationUncertain,
            Some(IssueError::Transport(_)) => Barrier::CaRefusal,
            Some(other) => panic!("{name}: unexpected barrier {other}"),
        };
        assert_eq!(observed, barrier, "{name}");
        let failure = saved.renewal_failure(now).unwrap();
        assert_eq!(failure.ca_retry_at, ca_retry_at, "{name}");
        assert_eq!(
            failure
                .blocked_reason
                .map(crate::issuance::BlockedReason::description),
            blocked,
            "{name}"
        );
    }
}
