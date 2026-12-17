//! Pure renewal scheduling boundaries.
use crate::renewal::*;

#[test]
fn query_deadline_and_unavailable_boundaries() {
    assert_eq!(
        renewal_action(AriEndpoint::Unavailable, None, 0),
        RenewalAction::Unavailable
    );
    assert_eq!(
        renewal_action(AriEndpoint::Unavailable, Some(-1), 0),
        RenewalAction::Unavailable
    );
    assert_eq!(
        renewal_action(AriEndpoint::Advertised, None, 0),
        RenewalAction::Query
    );
    assert_eq!(
        renewal_action(AriEndpoint::Advertised, Some(0), 0),
        RenewalAction::Query
    );
    assert_eq!(
        renewal_action(AriEndpoint::Advertised, Some(-1), 0),
        RenewalAction::Query
    );
    assert_eq!(
        renewal_action(AriEndpoint::Advertised, Some(1), 0),
        RenewalAction::Wait
    );
}
#[test]
fn renewal_boundaries_keep_now_dns_and_uncertain_revocation_independent() {
    use crate::revocation::RevocationState;
    assert_eq!(
        renewal_decision(
            PendingRenewal::Absent,
            RevocationState::NotRequested,
            100,
            99,
            RenewalTiming::Scheduled
        ),
        RenewalDecision::NotDue
    );
    assert_eq!(
        renewal_decision(
            PendingRenewal::Absent,
            RevocationState::NotRequested,
            100,
            100,
            RenewalTiming::Scheduled
        ),
        RenewalDecision::Start
    );
    assert_eq!(
        renewal_decision(
            PendingRenewal::Absent,
            RevocationState::NotRequested,
            100,
            99,
            RenewalTiming::Now
        ),
        RenewalDecision::Start
    );
    assert_eq!(
        renewal_decision(
            PendingRenewal::Exists,
            RevocationState::NotRequested,
            100,
            99,
            RenewalTiming::Scheduled
        ),
        RenewalDecision::Resume
    );
    for pending in [PendingRenewal::Absent, PendingRenewal::Exists] {
        for now in [RenewalTiming::Scheduled, RenewalTiming::Now] {
            assert_eq!(
                renewal_decision(pending, RevocationState::Pending, 0, 100, now),
                RenewalDecision::RevocationUncertain
            );
        }
    }
    assert_eq!(
        renewal_decision(
            PendingRenewal::Absent,
            RevocationState::Confirmed,
            0,
            100,
            RenewalTiming::Scheduled
        ),
        RenewalDecision::NotDue
    );
    assert_eq!(
        renewal_decision(
            PendingRenewal::Absent,
            RevocationState::Confirmed,
            0,
            100,
            RenewalTiming::Now
        ),
        RenewalDecision::Start
    );
}

#[test]
fn renewal_retry_schedule_grows_then_caps_at_one_day() {
    assert_eq!(renewal_retry_delay_seconds(0), 60);
    assert_eq!(renewal_retry_delay_seconds(1), 60);
    assert_eq!(renewal_retry_delay_seconds(2), 600);
    assert_eq!(renewal_retry_delay_seconds(3), 6000);
    assert_eq!(renewal_retry_delay_seconds(4), 86400);
    assert_eq!(renewal_retry_delay_seconds(u32::MAX), 86400);
}

#[test]
fn uncertain_evidence_and_ca_deadlines_outrank_an_early_request() {
    use RetryEvidence::{Clear, Uncertain};
    for now in [RenewalTiming::Scheduled, RenewalTiming::Now] {
        assert_eq!(
            retry_admission(Uncertain, None, None, 0, now),
            RetryAdmission::Uncertain
        );
        assert_eq!(
            retry_admission(Clear, None, Some(1), 0, now),
            RetryAdmission::CaBackoff
        );
    }
    assert_eq!(
        retry_admission(Clear, Some(1), None, 0, RenewalTiming::Scheduled),
        RetryAdmission::LocalBackoff
    );
    assert_eq!(
        retry_admission(Clear, Some(1), None, 0, RenewalTiming::Now),
        RetryAdmission::Ready
    );
    assert_eq!(
        retry_admission(Clear, Some(0), Some(0), 0, RenewalTiming::Scheduled),
        RetryAdmission::Ready
    );
}
