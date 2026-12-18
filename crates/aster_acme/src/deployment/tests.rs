//! Deployment policy boundaries and the full state machine table.
use crate::deployment::{
    DeploymentCheckpoint, DeploymentEffect, DeploymentEvent, DeploymentIntent, DeploymentMachine,
    DeploymentPhase, DeploymentRefusal, ReloadPlan, SnapshotMatch, next,
};
use aster_acme_core::retry::Backoff;
use time::{Duration, OffsetDateTime};

const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

fn checkpoint() -> DeploymentCheckpoint {
    DeploymentCheckpoint {
        generation: Some("current".into()),
        pending_generation: None,
        phase: DeploymentPhase::ReloadFailed,
        attempts: 1,
        backoff: Backoff {
            failures: 1,
            retry_at: Some(NOW),
        },
        last_error: None,
    }
}

fn phases() -> [DeploymentPhase; 8] {
    [
        DeploymentPhase::Configured,
        DeploymentPhase::Publishing,
        DeploymentPhase::PublishFailed,
        DeploymentPhase::PublicationComplete,
        DeploymentPhase::Reloading,
        DeploymentPhase::ReloadFailed,
        DeploymentPhase::ReloadUncertain,
        DeploymentPhase::Deployed,
    ]
}

fn events() -> [DeploymentEvent; 14] {
    [
        DeploymentEvent::Queued {
            generation: "next".into(),
        },
        DeploymentEvent::Reconfigured,
        DeploymentEvent::PublishStarted {
            generation: "next".into(),
        },
        DeploymentEvent::NotStarted,
        DeploymentEvent::PublishFailed {
            error: "publication failed".into(),
            at: NOW,
        },
        DeploymentEvent::Published {
            reload: ReloadPlan::Configured,
        },
        DeploymentEvent::Published {
            reload: ReloadPlan::Absent,
        },
        DeploymentEvent::ReloadDeferred {
            error: "deferred".into(),
            at: NOW,
        },
        DeploymentEvent::ReloadStarted { attempt: 2 },
        DeploymentEvent::ReloadSucceeded,
        DeploymentEvent::ReloadFailed {
            error: "exited 1".into(),
        },
        DeploymentEvent::ReloadSpawnFailed {
            error: "missing program".into(),
        },
        DeploymentEvent::ReloadUnobservable {
            error: "unconfirmed".into(),
        },
        DeploymentEvent::GaveUp {
            at: NOW,
            error: "reload command exited unsuccessfully".into(),
        },
    ]
}

/// Every distinct machine state: idle for each phase with and without the
/// pending generation, publishing under each barrier, published under each
/// phase, and reloading under each prior barrier.
fn states() -> Vec<DeploymentMachine> {
    let mut states = Vec::new();
    for phase in phases() {
        for pending in [None, Some("pending".to_owned())] {
            let mut value = checkpoint();
            value.phase = phase;
            value.pending_generation = pending;
            states.push(DeploymentMachine::Idle(value));
        }
    }
    for phase in [
        DeploymentPhase::ReloadFailed,
        DeploymentPhase::Reloading,
        DeploymentPhase::ReloadUncertain,
    ] {
        let mut before = checkpoint();
        before.phase = phase;
        before.generation = Some("other".into());
        before.backoff = Backoff::default();
        before.pending_generation = Some("queued".into());
        let (publishing, effect) = next(
            DeploymentMachine::Idle(before.clone()),
            DeploymentEvent::PublishStarted {
                generation: "next".into(),
            },
        )
        .unwrap();
        if phase.reload_uncertain() {
            assert_eq!(publishing.persisted(), &before);
            assert_eq!(effect, DeploymentEffect::Nothing);
        } else {
            assert_eq!(publishing.persisted().phase, DeploymentPhase::Publishing);
            assert_eq!(effect, DeploymentEffect::Persist);
        }
        states.push(publishing);
    }
    for phase in phases() {
        let mut value = checkpoint();
        value.phase = phase;
        value.attempts = 2;
        states.push(DeploymentMachine::Published {
            generation: "current".into(),
            checkpoint: value,
        });
    }
    for phase in [DeploymentPhase::Reloading, DeploymentPhase::ReloadUncertain] {
        let mut before = checkpoint();
        before.phase = phase;
        before.backoff = Backoff::default();
        let mut checkpoint = before.clone();
        checkpoint.phase = DeploymentPhase::Reloading;
        checkpoint.attempts = 2;
        states.push(DeploymentMachine::Reloading {
            generation: "current".into(),
            attempt: 2,
            before,
            checkpoint,
        });
    }
    states
}

#[test]
fn every_state_event_pair_is_accepted_or_refused_without_mutation() {
    for state in states() {
        for event in events() {
            let before = state.clone();
            let result = next(state.clone(), event.clone());
            assert_eq!(
                result.is_ok(),
                accepts(&state, &event),
                "{state:?} {event:?}"
            );
            match result {
                Ok((next_state, effect)) => {
                    if matches!(event, DeploymentEvent::PublishFailed { .. }) {
                        let expected = if barrier(&before) {
                            DeploymentEffect::Nothing
                        } else {
                            DeploymentEffect::Persist
                        };
                        assert_eq!(effect, expected, "{state:?} {event:?}");
                    }
                    if effect == DeploymentEffect::Nothing {
                        assert_eq!(
                            next_state.persisted(),
                            before.persisted(),
                            "{state:?} {event:?}"
                        );
                    }
                    invariants(&before, &next_state, &event);
                }
                Err(refusal) => {
                    assert_eq!(state, before, "{event:?}");
                    match event {
                        DeploymentEvent::Queued { .. } if matches!(&before, DeploymentMachine::Idle(c) if c.phase.reload_uncertain()) =>
                        {
                            assert_eq!(refusal, DeploymentRefusal::UncertainReload);
                        }
                        _ => assert_eq!(
                            refusal,
                            DeploymentRefusal::Unexpected,
                            "{state:?} {event:?}"
                        ),
                    }
                }
            }
        }
    }
}

fn accepts(state: &DeploymentMachine, event: &DeploymentEvent) -> bool {
    use DeploymentEvent as E;
    match state {
        DeploymentMachine::Idle(c) => match event {
            E::Queued { .. } => !c.phase.reload_uncertain(),
            E::Reconfigured | E::PublishStarted { .. } => true,
            _ => false,
        },
        DeploymentMachine::Publishing { .. } => {
            matches!(
                event,
                E::NotStarted | E::PublishFailed { .. } | E::Published { .. }
            )
        }
        DeploymentMachine::Published { checkpoint, .. } => match event {
            E::ReloadStarted { .. } => true,
            E::ReloadDeferred { .. } => {
                checkpoint.phase.reload_uncertain()
                    || checkpoint.phase == DeploymentPhase::PublicationComplete
            }
            E::GaveUp { .. } => checkpoint.phase == DeploymentPhase::ReloadFailed,
            _ => false,
        },
        DeploymentMachine::Reloading { .. } => matches!(
            event,
            E::NotStarted
                | E::ReloadSucceeded
                | E::ReloadFailed { .. }
                | E::ReloadSpawnFailed { .. }
                | E::ReloadUnobservable { .. }
        ),
    }
}

fn barrier(machine: &DeploymentMachine) -> bool {
    machine.persisted().phase.reload_uncertain()
}

fn invariants(before: &DeploymentMachine, after: &DeploymentMachine, event: &DeploymentEvent) {
    let old = before.persisted();
    let next = after.persisted();
    match event {
        DeploymentEvent::Queued { .. } => {
            assert!(!barrier(after) || barrier(after) == barrier(before));
        }
        DeploymentEvent::Reconfigured
        | DeploymentEvent::PublishStarted { .. }
        | DeploymentEvent::Published {
            reload: ReloadPlan::Configured,
        } => {
            assert_eq!(old.phase.reload_uncertain(), next.phase.reload_uncertain());
        }
        DeploymentEvent::NotStarted => {
            if let DeploymentMachine::Publishing { before: prior, .. }
            | DeploymentMachine::Reloading { before: prior, .. } = before
            {
                assert_eq!(next, prior);
            }
        }
        DeploymentEvent::Published {
            reload: ReloadPlan::Absent,
        } => assert_eq!(next.phase, DeploymentPhase::Deployed),
        DeploymentEvent::ReloadSucceeded | DeploymentEvent::ReloadFailed { .. } => {
            assert_eq!(
                next.phase,
                if matches!(event, DeploymentEvent::ReloadSucceeded) {
                    DeploymentPhase::Deployed
                } else {
                    DeploymentPhase::ReloadFailed
                }
            );
        }
        DeploymentEvent::ReloadUnobservable { .. } => {
            assert_eq!(next.phase, DeploymentPhase::ReloadUncertain);
        }
        DeploymentEvent::PublishFailed { .. } if barrier(before) => assert_eq!(next, old),
        DeploymentEvent::GaveUp { .. } | DeploymentEvent::PublishFailed { .. } => {
            assert!(!old.phase.reload_uncertain());
            assert_eq!(
                next.backoff.failures,
                old.backoff.failures.saturating_add(1)
            );
        }
        DeploymentEvent::ReloadSpawnFailed { .. } => {
            if let DeploymentMachine::Reloading { .. } = before {
                if old.phase.reload_uncertain() {
                    assert!(barrier(after));
                } else {
                    assert_eq!(next.phase, DeploymentPhase::ReloadFailed);
                }
            } else {
                panic!("unexpected spawn failure");
            }
        }
        DeploymentEvent::ReloadDeferred { .. } | DeploymentEvent::ReloadStarted { .. } => {}
    }
    if !matches!(
        event,
        DeploymentEvent::PublishFailed { .. } | DeploymentEvent::GaveUp { .. }
    ) {
        if next.phase != DeploymentPhase::Deployed
            && old.generation == next.generation
            && matches!(event, DeploymentEvent::Queued { .. })
        {
            assert_eq!(next.backoff.failures, old.backoff.failures);
        } else if old.phase != DeploymentPhase::Deployed
            && old.generation == next.generation
            && !matches!(event, DeploymentEvent::Queued { .. })
        {
            assert_eq!(next.backoff, old.backoff, "{before:?} {event:?}");
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one flat test walks every documented transition row"
)]
fn every_legal_row_produces_its_documented_checkpoint_and_effect() {
    let base = checkpoint();
    let mut configured = base.clone();
    configured.phase = DeploymentPhase::Configured;
    configured.generation = None;
    let mut publication = base.clone();
    publication.phase = DeploymentPhase::PublicationComplete;
    publication.attempts = 0;
    let mut reloading = base.clone();
    reloading.phase = DeploymentPhase::Reloading;

    // 1. Queued under a barrier is refused.
    for phase in [DeploymentPhase::Reloading, DeploymentPhase::ReloadUncertain] {
        let mut idle = base.clone();
        idle.phase = phase;
        assert_eq!(
            next(
                DeploymentMachine::Idle(idle),
                DeploymentEvent::Queued {
                    generation: "next".into()
                }
            ),
            Err(DeploymentRefusal::UncertainReload)
        );
    }
    // 2. Already-deployed generation consumes a stale pending entry.
    let mut deployed = base.clone();
    deployed.phase = DeploymentPhase::Deployed;
    let mut with_pending = deployed.clone();
    with_pending.pending_generation = Some("next".into());
    let (state, effect) = next(
        DeploymentMachine::Idle(with_pending.clone()),
        DeploymentEvent::Queued {
            generation: "current".into(),
        },
    )
    .unwrap();
    assert_eq!(state, DeploymentMachine::Idle(deployed.clone()));
    assert_eq!(effect, DeploymentEffect::Persist);
    let (state, effect) = next(
        DeploymentMachine::Idle(deployed.clone()),
        DeploymentEvent::Queued {
            generation: "current".into(),
        },
    )
    .unwrap();
    assert_eq!(
        (state, effect),
        (
            DeploymentMachine::Idle(deployed.clone()),
            DeploymentEffect::Nothing
        )
    );
    // 3. Same generation or already pending is a no-write no-op.
    let (state, effect) = next(
        DeploymentMachine::Idle(base.clone()),
        DeploymentEvent::Queued {
            generation: "current".into(),
        },
    )
    .unwrap();
    assert_eq!(
        (state, effect),
        (
            DeploymentMachine::Idle(base.clone()),
            DeploymentEffect::Nothing
        )
    );
    let pending = {
        let mut value = base.clone();
        value.pending_generation = Some("next".into());
        value
    };
    let (state, effect) = next(
        DeploymentMachine::Idle(pending.clone()),
        DeploymentEvent::Queued {
            generation: "next".into(),
        },
    )
    .unwrap();
    assert_eq!(
        (state, effect),
        (DeploymentMachine::Idle(pending), DeploymentEffect::Nothing)
    );
    // 4. New generation queues pending and clears a retry deadline.
    let mut other = base.clone();
    other.phase = DeploymentPhase::Configured;
    other.generation = None;
    other.backoff.retry_at = Some(NOW + Duration::seconds(1));
    let mut expected = other.clone();
    expected.pending_generation = Some("next".into());
    expected.backoff.retry_at = None;
    assert_eq!(
        next(
            DeploymentMachine::Idle(other),
            DeploymentEvent::Queued {
                generation: "next".into()
            }
        ),
        Ok((DeploymentMachine::Idle(expected), DeploymentEffect::Persist))
    );
    // 5/6. Reconfigured
    let mut blocked = base.clone();
    blocked.phase = DeploymentPhase::ReloadUncertain;
    assert_eq!(
        next(
            DeploymentMachine::Idle(blocked.clone()),
            DeploymentEvent::Reconfigured
        ),
        Ok((
            DeploymentMachine::Idle(blocked.clone()),
            DeploymentEffect::Nothing
        ))
    );
    let mut expected = configured.clone();
    expected.attempts = 0;
    expected.backoff = base.backoff;
    assert_eq!(
        next(
            DeploymentMachine::Idle(base.clone()),
            DeploymentEvent::Reconfigured
        ),
        Ok((DeploymentMachine::Idle(expected), DeploymentEffect::Persist))
    );
    // 7/8. PublishStarted
    let observed = observation(&base, "next", DeploymentPhase::Publishing, 0, None);
    assert_eq!(
        next(
            DeploymentMachine::Idle(base.clone()),
            DeploymentEvent::PublishStarted {
                generation: "next".into()
            }
        ),
        Ok((
            DeploymentMachine::Publishing {
                generation: "next".into(),
                before: base.clone(),
                checkpoint: observed,
            },
            DeploymentEffect::Persist
        ))
    );
    assert_eq!(
        next(
            DeploymentMachine::Idle(blocked.clone()),
            DeploymentEvent::PublishStarted {
                generation: "next".into()
            }
        ),
        Ok((
            DeploymentMachine::Publishing {
                generation: "next".into(),
                before: blocked.clone(),
                checkpoint: blocked.clone(),
            },
            DeploymentEffect::Nothing
        ))
    );
    // 9-14. Publishing outcomes
    let publishing = DeploymentMachine::Publishing {
        generation: "next".into(),
        before: base.clone(),
        checkpoint: base.clone(),
    };
    assert_eq!(
        next(publishing.clone(), DeploymentEvent::NotStarted),
        Ok((
            DeploymentMachine::Idle(base.clone()),
            DeploymentEffect::Nothing
        ))
    );
    let failed_at = |checkpoint: DeploymentCheckpoint| {
        let (state, effect) = next(
            DeploymentMachine::Publishing {
                generation: "next".into(),
                before: base.clone(),
                checkpoint,
            },
            DeploymentEvent::PublishFailed {
                error: "failed".into(),
                at: NOW,
            },
        )
        .unwrap();
        assert_eq!(effect, DeploymentEffect::Persist);
        state
    };
    let mut publication_checkpoint = base.clone();
    publication_checkpoint.phase = DeploymentPhase::Publishing;
    let state = failed_at(publication_checkpoint);
    let DeploymentMachine::Idle(saved) = state else {
        panic!("expected idle")
    };
    assert_eq!(saved.phase, DeploymentPhase::PublishFailed);
    assert_eq!(saved.attempts, 0);
    assert_eq!(saved.generation.as_deref(), Some("current"));
    assert_eq!(saved.last_error.as_deref(), Some("failed"));
    assert_eq!(
        saved.backoff,
        Backoff {
            failures: 2,
            retry_at: Some(NOW + Duration::seconds(600))
        }
    );
    let (state, effect) = next(
        DeploymentMachine::Publishing {
            generation: "next".into(),
            before: base.clone(),
            checkpoint: blocked.clone(),
        },
        DeploymentEvent::PublishFailed {
            error: "failed".into(),
            at: NOW,
        },
    )
    .unwrap();
    assert_eq!(effect, DeploymentEffect::Nothing);
    let DeploymentMachine::Idle(saved) = state else {
        panic!("expected idle")
    };
    assert_eq!(saved.phase, DeploymentPhase::ReloadUncertain);
    let (state, effect) = next(
        publishing.clone(),
        DeploymentEvent::Published {
            reload: ReloadPlan::Absent,
        },
    )
    .unwrap();
    let DeploymentMachine::Idle(saved) = state else {
        panic!("expected idle")
    };
    assert_eq!(effect, DeploymentEffect::Persist);
    assert_eq!(saved.phase, DeploymentPhase::Deployed);
    assert_eq!(saved.backoff, Backoff::default());
    let (state, effect) = next(
        publishing.clone(),
        DeploymentEvent::Published {
            reload: ReloadPlan::Configured,
        },
    )
    .unwrap();
    assert_eq!(effect, DeploymentEffect::Persist);
    assert_eq!(
        state,
        DeploymentMachine::Published {
            generation: "next".into(),
            checkpoint: observation(&base, "next", DeploymentPhase::PublicationComplete, 0, None),
        }
    );
    let barrier_publishing = DeploymentMachine::Publishing {
        generation: "current".into(),
        before: blocked.clone(),
        checkpoint: blocked.clone(),
    };
    assert_eq!(
        next(
            barrier_publishing.clone(),
            DeploymentEvent::Published {
                reload: ReloadPlan::Configured
            }
        ),
        Ok((
            DeploymentMachine::Published {
                generation: "current".into(),
                checkpoint: blocked.clone(),
            },
            DeploymentEffect::Nothing
        ))
    );
    // 15/16. ReloadDeferred
    let published = DeploymentMachine::Published {
        generation: "current".into(),
        checkpoint: publication.clone(),
    };
    let (state, effect) = next(
        published,
        DeploymentEvent::ReloadDeferred {
            error: "cancelled".into(),
            at: NOW,
        },
    )
    .unwrap();
    let DeploymentMachine::Idle(saved) = state else {
        panic!("expected idle")
    };
    assert_eq!(effect, DeploymentEffect::Persist);
    assert_eq!(saved.phase, DeploymentPhase::PublicationComplete);
    assert_eq!(saved.backoff.retry_at, Some(NOW));
    assert_eq!(saved.last_error.as_deref(), Some("cancelled"));
    assert_eq!(
        next(
            DeploymentMachine::Published {
                generation: "current".into(),
                checkpoint: blocked.clone()
            },
            DeploymentEvent::ReloadDeferred {
                error: "cancelled".into(),
                at: NOW
            }
        ),
        Ok((
            DeploymentMachine::Idle(blocked.clone()),
            DeploymentEffect::Nothing
        ))
    );
    assert_eq!(
        next(
            DeploymentMachine::Published {
                generation: "current".into(),
                checkpoint: base.clone()
            },
            DeploymentEvent::ReloadDeferred {
                error: "cancelled".into(),
                at: NOW
            }
        ),
        Err(DeploymentRefusal::Unexpected)
    );
    // 17/18/19/20/21/22/23. Reloading
    let reloading_state = DeploymentMachine::Reloading {
        generation: "current".into(),
        attempt: 2,
        before: base.clone(),
        checkpoint: reloading.clone(),
    };
    let (state, effect) = next(
        published_for_attempt(),
        DeploymentEvent::ReloadStarted { attempt: 2 },
    )
    .unwrap();
    assert_eq!(effect, DeploymentEffect::Persist);
    assert_eq!(
        state,
        DeploymentMachine::Reloading {
            generation: "current".into(),
            attempt: 2,
            before: publication.clone(),
            checkpoint: observation(&publication, "current", DeploymentPhase::Reloading, 2, None),
        }
    );
    assert_eq!(
        next(reloading_state.clone(), DeploymentEvent::NotStarted),
        Ok((
            DeploymentMachine::Idle(base.clone()),
            DeploymentEffect::Persist
        ))
    );
    let (state, effect) = next(
        reloading_state.clone(),
        DeploymentEvent::ReloadSpawnFailed {
            error: "missing".into(),
        },
    )
    .unwrap();
    assert_eq!(effect, DeploymentEffect::Persist);
    let DeploymentMachine::Published { checkpoint, .. } = state else {
        panic!("expected published")
    };
    assert_eq!(checkpoint.phase, DeploymentPhase::ReloadFailed);
    assert_eq!(checkpoint.attempts, 2);
    assert_eq!(checkpoint.last_error.as_deref(), Some("missing"));
    let mut barrier_before = base.clone();
    barrier_before.phase = DeploymentPhase::ReloadUncertain;
    let barrier_reload = DeploymentMachine::Reloading {
        generation: "current".into(),
        attempt: 2,
        before: barrier_before.clone(),
        checkpoint: reloading.clone(),
    };
    assert_eq!(
        next(
            barrier_reload,
            DeploymentEvent::ReloadSpawnFailed {
                error: "missing".into()
            }
        ),
        Ok((
            DeploymentMachine::Idle(barrier_before),
            DeploymentEffect::Persist
        ))
    );
    let (state, _) = next(reloading_state.clone(), DeploymentEvent::ReloadSucceeded).unwrap();
    let DeploymentMachine::Idle(saved) = state else {
        panic!("expected idle")
    };
    assert_eq!(saved.phase, DeploymentPhase::Deployed);
    assert_eq!(saved.attempts, 2);
    assert_eq!(saved.backoff, Backoff::default());
    let (state, _) = next(
        reloading_state.clone(),
        DeploymentEvent::ReloadFailed {
            error: "exited 1".into(),
        },
    )
    .unwrap();
    let DeploymentMachine::Published { checkpoint, .. } = state else {
        panic!("expected published")
    };
    assert_eq!(checkpoint.phase, DeploymentPhase::ReloadFailed);
    assert_eq!(checkpoint.backoff, base.backoff);
    assert_eq!(checkpoint.last_error.as_deref(), Some("exited 1"));
    let (state, _) = next(
        reloading_state,
        DeploymentEvent::ReloadUnobservable {
            error: "unknown".into(),
        },
    )
    .unwrap();
    let DeploymentMachine::Idle(saved) = state else {
        panic!("expected idle")
    };
    assert_eq!(saved.phase, DeploymentPhase::ReloadUncertain);
    assert_eq!(saved.attempts, 2);
    // 24. GaveUp
    let (state, effect) = next(
        DeploymentMachine::Published {
            generation: "current".into(),
            checkpoint: {
                let mut value = publication.clone();
                value.phase = DeploymentPhase::ReloadFailed;
                value.last_error = None;
                value
            },
        },
        DeploymentEvent::GaveUp {
            at: NOW,
            error: "reload command exited unsuccessfully".into(),
        },
    )
    .unwrap();
    assert_eq!(effect, DeploymentEffect::Persist);
    let DeploymentMachine::Idle(saved) = state else {
        panic!("expected idle")
    };
    assert_eq!(saved.phase, DeploymentPhase::ReloadFailed);
    assert_eq!(saved.backoff.failures, base.backoff.failures + 1);
    assert_eq!(
        saved.last_error.as_deref(),
        Some("reload command exited unsuccessfully")
    );
    let (state, _) = next(
        DeploymentMachine::Published {
            generation: "current".into(),
            checkpoint: {
                let mut value = publication.clone();
                value.phase = DeploymentPhase::ReloadFailed;
                value.last_error = Some("actual executor diagnostic".into());
                value
            },
        },
        DeploymentEvent::GaveUp {
            at: NOW,
            error: "must not overwrite".into(),
        },
    )
    .unwrap();
    assert_eq!(
        state.persisted().last_error.as_deref(),
        Some("actual executor diagnostic")
    );
}

fn published_for_attempt() -> DeploymentMachine {
    let mut value = checkpoint();
    value.phase = DeploymentPhase::PublicationComplete;
    value.attempts = 0;
    DeploymentMachine::Published {
        generation: "current".into(),
        checkpoint: value,
    }
}

fn observation(
    checkpoint: &DeploymentCheckpoint,
    generation: &str,
    phase: DeploymentPhase,
    attempts: u8,
    error: Option<&str>,
) -> DeploymentCheckpoint {
    let reset =
        checkpoint.generation.as_deref() != Some(generation) || phase == DeploymentPhase::Deployed;
    DeploymentCheckpoint {
        generation: Some(generation.into()),
        pending_generation: None,
        phase,
        attempts,
        backoff: if reset {
            Backoff::default()
        } else {
            checkpoint.backoff
        },
        last_error: error.map(str::to_owned),
    }
}

#[test]
fn overflow_and_gave_up_boundaries_are_typed_refusals() {
    let max = time::PrimitiveDateTime::MAX.assume_utc();
    let mut publishing = checkpoint();
    publishing.phase = DeploymentPhase::Publishing;
    assert_eq!(
        next(
            DeploymentMachine::Publishing {
                generation: "current".into(),
                before: publishing.clone(),
                checkpoint: publishing,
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
            DeploymentMachine::Published {
                generation: "current".into(),
                checkpoint: value,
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
        DeploymentMachine::Published {
            generation: "current".into(),
            checkpoint,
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
