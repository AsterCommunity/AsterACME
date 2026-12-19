//! Boundary refusals and admission predicates of the deployment policy.
use crate::deployment::machine::MachineState;
use crate::deployment::tests::{checkpoint, phases};
use crate::deployment::{
    DeploymentEffect, DeploymentEvent, DeploymentIntent, DeploymentMachine, DeploymentPhase,
    DeploymentRefusal, SnapshotMatch, next,
};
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
