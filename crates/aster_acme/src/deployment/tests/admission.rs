//! Boundary refusals and admission predicates of the deployment policy.
use crate::deployment::machine::MachineState;
use crate::deployment::tests::{checkpoint, phases};
use crate::deployment::{
    DeploymentCheckpoint, DeploymentEffect, DeploymentEvent, DeploymentIntent, DeploymentMachine,
    DeploymentPhase, DeploymentRefusal, SnapshotMatch, next,
};
use std::num::NonZeroU8;
use time::{Duration, OffsetDateTime};

const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

#[test]
fn overflow_and_gave_up_boundaries_are_typed_refusals() {
    let max = time::PrimitiveDateTime::MAX.assume_utc();
    let mut publishing = checkpoint();
    publishing.phase = DeploymentPhase::Publishing;
    assert_eq!(
        next(
            DeploymentMachine {
                state: MachineState::Publishing {
                    generation: "current".into(),
                    before: publishing.clone(),
                    checkpoint: publishing,
                }
            },
            DeploymentEvent::PublishFailed {
                error: "failed".into(),
                at: max,
            },
        ),
        Err(DeploymentRefusal::RetryOverflow)
    );
    let mut value = checkpoint();
    value.phase = DeploymentPhase::ReloadFailed;
    assert_eq!(
        next(
            DeploymentMachine {
                state: MachineState::Published {
                    generation: "current".into(),
                    checkpoint: value,
                }
            },
            DeploymentEvent::GaveUp {
                at: max,
                error: "failed".into()
            },
        ),
        Err(DeploymentRefusal::RetryOverflow)
    );
}

#[test]
fn gave_up_uses_the_executor_diagnostic_as_its_fallback() {
    let mut checkpoint = checkpoint();
    checkpoint.phase = DeploymentPhase::ReloadFailed;
    checkpoint.last_error = None;
    let (machine, effect) = next(
        DeploymentMachine {
            state: MachineState::Published {
                generation: "current".into(),
                checkpoint,
            },
        },
        DeploymentEvent::GaveUp {
            at: NOW,
            error: "host-specific diagnostic".into(),
        },
    )
    .unwrap();
    assert_eq!(effect, DeploymentEffect::Persist);
    assert_eq!(
        machine.persisted().last_error.as_deref(),
        Some("host-specific diagnostic")
    );
}

#[test]
fn admission_predicates_keep_generation_phase_and_snapshot_rules() {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::nanoseconds(1);
    for phase in phases() {
        let mut value = checkpoint();
        value.phase = phase;
        value.backoff.retry_at = Some(now);
        let eligible = matches!(
            phase,
            DeploymentPhase::Publishing
                | DeploymentPhase::PublishFailed
                | DeploymentPhase::PublicationComplete
                | DeploymentPhase::ReloadFailed
        );
        assert_eq!(value.due("current", now), eligible, "{phase:?}");
        assert!(!value.due("other", now));
        assert!(!value.due("current", now - Duration::nanoseconds(1)));
        assert_eq!(
            value.admits(
                "current",
                DeploymentIntent::Retry {
                    generation: "current"
                },
                SnapshotMatch::Same,
                now
            ),
            eligible
        );
        assert!(!value.admits(
            "current",
            DeploymentIntent::Retry {
                generation: "current"
            },
            SnapshotMatch::Changed,
            now
        ));
        assert!(value.admits(
            "current",
            DeploymentIntent::Explicit,
            SnapshotMatch::Changed,
            now
        ));
        assert_eq!(
            value.admits(
                "next",
                DeploymentIntent::AfterIssuance { generation: "next" },
                SnapshotMatch::Changed,
                now
            ),
            !phase.reload_uncertain()
        );
    }
    let mut value = checkpoint();
    value.phase = DeploymentPhase::Deployed;
    value.pending_generation = Some("next".into());
    assert!(value.due("next", now));
    value.phase = DeploymentPhase::ReloadUncertain;
    assert!(!value.due("next", now));
    assert!(!value.admits(
        "next",
        DeploymentIntent::AfterIssuance { generation: "next" },
        SnapshotMatch::Same,
        now
    ));
    value.phase = DeploymentPhase::Deployed;
    value.pending_generation = None;
    assert!(value.is_deployed());
    value.pending_generation = Some("next".into());
    assert!(!value.is_deployed());
}

#[test]
fn reload_attempts_follow_the_round_sequence() {
    let mut fresh = checkpoint();
    fresh.phase = DeploymentPhase::PublicationComplete;
    fresh.attempts = 0;
    let published = |checkpoint: DeploymentCheckpoint| DeploymentMachine {
        state: MachineState::Published {
            generation: "current".into(),
            checkpoint,
        },
    };
    assert_eq!(
        next(
            published(fresh.clone()),
            DeploymentEvent::ReloadStarted {
                attempt: NonZeroU8::new(2).unwrap(),
            },
        ),
        Err(DeploymentRefusal::Unexpected)
    );
    assert!(
        next(
            published(fresh.clone()),
            DeploymentEvent::ReloadStarted {
                attempt: NonZeroU8::new(1).unwrap(),
            },
        )
        .is_ok()
    );
    let mut failed = fresh.clone();
    failed.phase = DeploymentPhase::ReloadFailed;
    failed.attempts = 2;
    for wrong in [2, 4] {
        assert_eq!(
            next(
                published(failed.clone()),
                DeploymentEvent::ReloadStarted {
                    attempt: NonZeroU8::new(wrong).unwrap(),
                },
            ),
            Err(DeploymentRefusal::Unexpected)
        );
    }
    let (state, _) = next(
        published(failed.clone()),
        DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(3).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(state.persisted().attempts, 3);
    let mut exhausted = failed.clone();
    exhausted.attempts = u8::MAX;
    assert_eq!(
        next(
            published(exhausted),
            DeploymentEvent::ReloadStarted {
                attempt: NonZeroU8::new(1).unwrap(),
            },
        ),
        Err(DeploymentRefusal::Unexpected)
    );
    let mut barrier = fresh;
    barrier.phase = DeploymentPhase::ReloadUncertain;
    barrier.attempts = 4;
    assert_eq!(
        next(
            published(barrier.clone()),
            DeploymentEvent::ReloadStarted {
                attempt: NonZeroU8::new(5).unwrap(),
            },
        ),
        Err(DeploymentRefusal::Unexpected)
    );
    assert!(
        next(
            published(barrier),
            DeploymentEvent::ReloadStarted {
                attempt: NonZeroU8::new(1).unwrap(),
            },
        )
        .is_ok()
    );
}

#[test]
fn cancelled_reload_records_backoff_once() {
    let mut before = checkpoint();
    before.phase = DeploymentPhase::ReloadFailed;
    before.attempts = 1;
    let (state, _) = next(
        DeploymentMachine {
            state: MachineState::Published {
                generation: "current".into(),
                checkpoint: before.clone(),
            },
        },
        DeploymentEvent::ReloadStarted {
            attempt: NonZeroU8::new(2).unwrap(),
        },
    )
    .unwrap();
    let (state, _) = next(state, DeploymentEvent::NotStarted).unwrap();
    let MachineState::Published { checkpoint, .. } = &state.state else {
        panic!("expected published")
    };
    assert_eq!(checkpoint, &before);
    let (state, effect) = next(
        state,
        DeploymentEvent::GaveUp {
            at: NOW,
            error: "reload command exited unsuccessfully".into(),
        },
    )
    .unwrap();
    assert_eq!(effect, DeploymentEffect::Persist);
    assert_eq!(
        state.persisted().backoff.failures,
        before.backoff.failures + 1
    );
    assert_eq!(
        next(
            state,
            DeploymentEvent::GaveUp {
                at: NOW + Duration::seconds(60),
                error: "duplicate".into(),
            },
        ),
        Err(DeploymentRefusal::Unexpected)
    );
}
