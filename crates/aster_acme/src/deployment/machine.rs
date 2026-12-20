//! Deployment transition table: every state change goes through [`next`].
//!
//! Commanders drive this table with observed side-effect events; storage persists
//! [`DeploymentMachine::persisted`] when the returned effect is [`DeploymentEffect::Persist`].
//! See the transition table in the module tests for every legal row.
use crate::deployment::{DeploymentCheckpoint, DeploymentPhase};
use aster_acme_core::retry::Backoff;
use std::num::NonZeroU8;
use thiserror::Error;
use time::OffsetDateTime;

/// Whether a publication needs a configured reload after files are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadPlan {
    /// A reload command is configured; reload must succeed before deployment completes.
    Configured,
    /// Publication alone completes the deployment.
    Absent,
}

/// State machine carrying the durable checkpoint plus pre-side-effect recovery snapshots.
///
/// Only [`DeploymentMachine::idle`] and [`next`] construct a machine, so a
/// transient state always comes from a legal transition; [`DeploymentMachine::persisted`]
/// exposes the durable checkpoint.
///
/// ```text
/// State / condition                                | Event                  | Next state / effect
/// Idle(c), barrier                                 | Queued(g)              | Err(UncertainReload)
/// Idle(c), !barrier, c.gen=g, Deployed             | Queued(g)              | Idle(pending=None); Persist iff pending was Some
/// Idle(c), !barrier, c.gen=g or c.pending=g        | Queued(g)              | Idle(c); Nothing
/// Idle(c), !barrier, other                         | Queued(g)              | Idle(pending=g, retry_at=None); Persist
/// Idle(c), barrier                                 | Reconfigured           | Idle(c); Nothing
/// Idle(c), !barrier                                | Reconfigured           | Idle(Configured, gen/pending=None, attempts=0, last_error=None, backoff kept); Persist
/// Idle(c), !barrier                                | PublishStarted(g)      | Publishing(g, before=c, obs(Publishing,0,None)); Persist
/// Idle(c), barrier                                 | PublishStarted(g)      | Publishing(g, before=c, checkpoint=c); Nothing
/// Publishing                                       | NotStarted             | Idle(before); Persist iff checkpoint != before
/// Publishing, !barrier                             | PublishFailed(e,at)    | Idle(PublishFailed, attempts=0, last_error=e, after_failure(at)); Persist (overflow RetryOverflow)
/// Publishing, barrier                              | PublishFailed(e,at)    | Idle(checkpoint); Nothing
/// Publishing, !barrier                             | Published(Absent)      | Idle(obs(Deployed,0,None)); Persist
/// Publishing, barrier                              | Published(Absent)      | Idle(checkpoint); Nothing
/// Publishing, !barrier                             | Published(Configured)  | Published(g, obs(PublicationComplete,0,None)); Persist
/// Publishing, barrier                              | Published(Configured)  | Published(g, checkpoint); Nothing
/// Published, !barrier, phase=PublicationComplete   | ReloadDeferred(e,at)   | Idle(obs(PublicationComplete,0,e) retry_at=at); Persist
/// Published, barrier                               | ReloadDeferred(e,at)   | Idle(checkpoint); Nothing
/// Published (expected next n)                      | ReloadStarted(n≥1)     | Reloading(g, n, before=checkpoint, obs(Reloading,n,None)); Persist
/// Reloading                                        | NotStarted             | Published(g, before); Persist
/// Reloading, before barrier                        | ReloadSpawnFailed(e)   | Idle(before); Persist
/// Reloading, before !barrier                       | ReloadSpawnFailed(e)   | Published(g, obs(ReloadFailed,n,e)); Persist
/// Reloading                                        | ReloadSucceeded        | Idle(obs(Deployed,n,None)); Persist
/// Reloading                                        | ReloadFailed(e)        | Published(g, obs(ReloadFailed,n,e)); Persist
/// Reloading                                        | ReloadUnobservable(e)  | Idle(obs(ReloadUncertain,n,e)); Persist
/// Published, phase=ReloadFailed                    | GaveUp(at,error)       | Idle(after_failure(at), keep prior last_error or use error); Persist (overflow RetryOverflow)
/// anything else                                    | any                    | Err(Unexpected)
/// ```
///
/// `obs(g,P,n,e)` sets generation=g, clears pending, phase=P, attempts=n and
/// `last_error=e`; it resets backoff iff the generation differs or P is Deployed.
/// The expected next reload attempt is `attempts + 1` after `ReloadFailed` and
/// `1` otherwise (a new round, including one after a reload barrier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentMachine {
    pub(in crate::deployment) state: MachineState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::deployment) enum MachineState {
    /// No side effect is in flight; the checkpoint is durable.
    Idle(DeploymentCheckpoint),
    /// Publication intent was recorded; `NotStarted` restores `before`.
    Publishing {
        /// Generation being published.
        generation: String,
        /// Snapshot from before publication started.
        before: DeploymentCheckpoint,
        /// Latest durable checkpoint.
        checkpoint: DeploymentCheckpoint,
    },
    /// Files are published and no reload is running.
    Published {
        /// Generation whose files were published.
        generation: String,
        /// Latest durable checkpoint.
        checkpoint: DeploymentCheckpoint,
    },
    /// A reload attempt intent was recorded; `NotStarted` restores `before`.
    Reloading {
        /// Generation whose reload is running.
        generation: String,
        /// One-based reload attempt number.
        attempt: NonZeroU8,
        /// Snapshot from before this reload attempt started.
        before: DeploymentCheckpoint,
        /// Latest durable checkpoint.
        checkpoint: DeploymentCheckpoint,
    },
}

impl DeploymentMachine {
    /// A machine at rest with its durable checkpoint.
    #[must_use]
    pub fn idle(checkpoint: DeploymentCheckpoint) -> Self {
        Self {
            state: MachineState::Idle(checkpoint),
        }
    }

    /// The checkpoint that is persisted or would be persisted for this state.
    #[must_use]
    pub fn persisted(&self) -> &DeploymentCheckpoint {
        match &self.state {
            MachineState::Idle(checkpoint)
            | MachineState::Published { checkpoint, .. }
            | MachineState::Publishing { checkpoint, .. }
            | MachineState::Reloading { checkpoint, .. } => checkpoint,
        }
    }
}

/// Observed outcome of a deployment side effect; the executor builds error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeploymentEvent {
    /// An issued generation awaits publication.
    Queued {
        /// Generation identifier to remember as pending.
        generation: String,
    },
    /// Saved configuration changed and resets a non-barrier checkpoint.
    Reconfigured,
    /// Publication intent is about to be recorded before any file side effect.
    PublishStarted {
        /// Generation being published.
        generation: String,
    },
    /// A recorded intent never reached its side effect (cancelled before start).
    NotStarted,
    /// Publication failed before completing.
    PublishFailed {
        /// Host diagnostic stored as `last_error`.
        error: String,
        /// Time the failure was observed; drives retry backoff.
        at: OffsetDateTime,
    },
    /// Publication completed; says whether reload is configured.
    Published {
        /// Reload plan of the binding.
        reload: ReloadPlan,
    },
    /// Files were published but reload is deferred by cancellation or deadline.
    ReloadDeferred {
        /// Host diagnostic stored as `last_error`.
        error: String,
        /// Retry time recorded in the same write.
        at: OffsetDateTime,
    },
    /// A reload attempt process is about to start.
    ReloadStarted {
        /// One-based reload attempt number.
        attempt: NonZeroU8,
    },
    /// The reload process exited successfully.
    ReloadSucceeded,
    /// The reload process exited unsuccessfully.
    ReloadFailed {
        /// Host diagnostic stored as `last_error`.
        error: String,
    },
    /// The reload process could not be started and execution was still valid.
    ReloadSpawnFailed {
        /// Host diagnostic stored as `last_error`.
        error: String,
    },
    /// The reload result is unknown (timeout, cancellation or unobservable wait).
    ReloadUnobservable {
        /// Host diagnostic stored as `last_error`.
        error: String,
    },
    /// This run exhausted its retry attempts or expired between them.
    GaveUp {
        /// Time the give-up was recorded; drives retry backoff.
        at: OffsetDateTime,
        /// Executor diagnostic used only when no earlier failure was recorded.
        error: String,
    },
}

/// Durable write required by a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentEffect {
    /// The persisted checkpoint changed; write it before the next side effect.
    Persist,
    /// The persisted checkpoint is unchanged.
    Nothing,
}

/// Transition refusal; the input state is unchanged and nothing is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeploymentRefusal {
    /// A previous reload outcome is uncertain and blocks automatic deployment.
    #[error("uncertain reload outcome blocks automatic deployment")]
    UncertainReload,
    /// The computed retry deadline does not fit in the representable time range.
    #[error("deployment retry deadline overflow")]
    RetryOverflow,
    /// The event does not apply to the current state.
    #[error("deployment event does not apply to the current state")]
    Unexpected,
}

/// Next state and required write for one deployment event.
///
/// # Errors
/// Returns [`DeploymentRefusal::UncertainReload`] for queueing under a reload
/// barrier, [`DeploymentRefusal::RetryOverflow`] for an unrepresentable retry
/// deadline, and [`DeploymentRefusal::Unexpected`] for any pair not in the table.
#[expect(
    clippy::too_many_lines,
    reason = "the transition table is written as one flat match over state and event"
)]
pub fn next(
    state: DeploymentMachine,
    event: DeploymentEvent,
) -> Result<(DeploymentMachine, DeploymentEffect), DeploymentRefusal> {
    use DeploymentEvent as E;
    use MachineState as M;
    match (state.state, event) {
        // Queued: barrier stays untouched only by refusing the intent.
        (M::Idle(c), E::Queued { generation }) => {
            if c.phase.reload_uncertain() {
                return Err(DeploymentRefusal::UncertainReload);
            }
            if c.generation.as_deref() == Some(generation.as_str())
                && c.phase == DeploymentPhase::Deployed
            {
                let mut next = c;
                let effect = if next.pending_generation.take().is_some() {
                    DeploymentEffect::Persist
                } else {
                    DeploymentEffect::Nothing
                };
                Ok((
                    DeploymentMachine {
                        state: M::Idle(next),
                    },
                    effect,
                ))
            } else if c.generation.as_deref() == Some(generation.as_str())
                || c.pending_generation.as_deref() == Some(generation.as_str())
            {
                Ok((
                    DeploymentMachine { state: M::Idle(c) },
                    DeploymentEffect::Nothing,
                ))
            } else {
                let mut next = c;
                next.pending_generation = Some(generation);
                next.backoff.retry_at = None;
                Ok((
                    DeploymentMachine {
                        state: M::Idle(next),
                    },
                    DeploymentEffect::Persist,
                ))
            }
        }
        // Reconfigured
        (M::Idle(c), E::Reconfigured) => {
            if c.phase.reload_uncertain() {
                Ok((
                    DeploymentMachine { state: M::Idle(c) },
                    DeploymentEffect::Nothing,
                ))
            } else {
                let next = DeploymentCheckpoint {
                    generation: None,
                    pending_generation: None,
                    phase: DeploymentPhase::Configured,
                    attempts: 0,
                    backoff: c.backoff,
                    last_error: None,
                };
                Ok((
                    DeploymentMachine {
                        state: M::Idle(next),
                    },
                    DeploymentEffect::Persist,
                ))
            }
        }
        // PublishStarted
        (M::Idle(c), E::PublishStarted { generation }) => {
            if c.phase.reload_uncertain() {
                let checkpoint = c.clone();
                Ok((
                    DeploymentMachine {
                        state: M::Publishing {
                            generation,
                            before: c,
                            checkpoint,
                        },
                    },
                    DeploymentEffect::Nothing,
                ))
            } else {
                let checkpoint = observed(&c, &generation, DeploymentPhase::Publishing, 0, None);
                Ok((
                    DeploymentMachine {
                        state: M::Publishing {
                            generation,
                            before: c,
                            checkpoint,
                        },
                    },
                    DeploymentEffect::Persist,
                ))
            }
        }
        // Publishing
        (
            M::Publishing {
                generation: _,
                before,
                checkpoint,
            },
            E::NotStarted,
        ) => {
            let effect = if checkpoint == before {
                DeploymentEffect::Nothing
            } else {
                DeploymentEffect::Persist
            };
            Ok((
                DeploymentMachine {
                    state: M::Idle(before),
                },
                effect,
            ))
        }
        (
            M::Publishing {
                generation: _,
                before: _,
                checkpoint,
            },
            E::PublishFailed { error, at },
        ) => {
            if checkpoint.phase.reload_uncertain() {
                Ok((
                    DeploymentMachine {
                        state: M::Idle(checkpoint),
                    },
                    DeploymentEffect::Nothing,
                ))
            } else {
                let backoff = checkpoint
                    .backoff
                    .after_failure(at)
                    .map_err(|_| DeploymentRefusal::RetryOverflow)?;
                let next = DeploymentCheckpoint {
                    phase: DeploymentPhase::PublishFailed,
                    attempts: 0,
                    backoff,
                    last_error: Some(error),
                    ..checkpoint
                };
                Ok((
                    DeploymentMachine {
                        state: M::Idle(next),
                    },
                    DeploymentEffect::Persist,
                ))
            }
        }
        (
            M::Publishing {
                generation,
                before: _,
                checkpoint,
            },
            E::Published {
                reload: ReloadPlan::Absent,
            },
        ) => {
            if checkpoint.phase.reload_uncertain() {
                Ok((
                    DeploymentMachine {
                        state: M::Idle(checkpoint),
                    },
                    DeploymentEffect::Nothing,
                ))
            } else {
                let checkpoint =
                    observed(&checkpoint, &generation, DeploymentPhase::Deployed, 0, None);
                Ok((
                    DeploymentMachine {
                        state: M::Idle(checkpoint),
                    },
                    DeploymentEffect::Persist,
                ))
            }
        }
        (
            M::Publishing {
                generation,
                before: _,
                checkpoint,
            },
            E::Published {
                reload: ReloadPlan::Configured,
            },
        ) => {
            if checkpoint.phase.reload_uncertain() {
                Ok((
                    DeploymentMachine {
                        state: M::Published {
                            generation,
                            checkpoint,
                        },
                    },
                    DeploymentEffect::Nothing,
                ))
            } else {
                let next = observed(
                    &checkpoint,
                    &generation,
                    DeploymentPhase::PublicationComplete,
                    0,
                    None,
                );
                Ok((
                    DeploymentMachine {
                        state: M::Published {
                            generation,
                            checkpoint: next,
                        },
                    },
                    DeploymentEffect::Persist,
                ))
            }
        }
        // Published
        (
            M::Published {
                generation,
                checkpoint,
            },
            E::ReloadDeferred { error, at },
        ) => {
            if checkpoint.phase.reload_uncertain() {
                Ok((
                    DeploymentMachine {
                        state: M::Idle(checkpoint),
                    },
                    DeploymentEffect::Nothing,
                ))
            } else if checkpoint.phase == DeploymentPhase::PublicationComplete {
                let mut next = observed(
                    &checkpoint,
                    &generation,
                    DeploymentPhase::PublicationComplete,
                    0,
                    Some(error),
                );
                next.backoff.retry_at = Some(at);
                Ok((
                    DeploymentMachine {
                        state: M::Idle(next),
                    },
                    DeploymentEffect::Persist,
                ))
            } else {
                Err(DeploymentRefusal::Unexpected)
            }
        }
        (
            M::Published {
                generation,
                checkpoint,
            },
            E::ReloadStarted { attempt },
        ) if next_attempt(&checkpoint) == Some(attempt.get()) => {
            let next = observed(
                &checkpoint,
                &generation,
                DeploymentPhase::Reloading,
                attempt.get(),
                None,
            );
            Ok((
                DeploymentMachine {
                    state: M::Reloading {
                        generation,
                        attempt,
                        before: checkpoint,
                        checkpoint: next,
                    },
                },
                DeploymentEffect::Persist,
            ))
        }
        (
            M::Published {
                generation: _,
                checkpoint,
            },
            E::GaveUp { at, error },
        ) if checkpoint.phase == DeploymentPhase::ReloadFailed => Ok((
            DeploymentMachine {
                state: M::Idle(gave_up(checkpoint, at, error)?),
            },
            DeploymentEffect::Persist,
        )),
        // Reloading
        (
            M::Reloading {
                generation,
                attempt: _,
                before,
                checkpoint: _,
            },
            E::NotStarted,
        ) => Ok((
            DeploymentMachine {
                state: M::Published {
                    generation,
                    checkpoint: before,
                },
            },
            DeploymentEffect::Persist,
        )),
        (
            M::Reloading {
                generation,
                attempt,
                before,
                checkpoint,
            },
            E::ReloadSpawnFailed { error },
        ) => {
            if before.phase.reload_uncertain() {
                Ok((
                    DeploymentMachine {
                        state: M::Idle(before),
                    },
                    DeploymentEffect::Persist,
                ))
            } else {
                let next = observed(
                    &checkpoint,
                    &generation,
                    DeploymentPhase::ReloadFailed,
                    attempt.get(),
                    Some(error),
                );
                Ok((
                    DeploymentMachine {
                        state: M::Published {
                            generation,
                            checkpoint: next,
                        },
                    },
                    DeploymentEffect::Persist,
                ))
            }
        }
        (
            M::Reloading {
                generation,
                attempt,
                before: _,
                checkpoint,
            },
            E::ReloadSucceeded,
        ) => {
            let next = observed(
                &checkpoint,
                &generation,
                DeploymentPhase::Deployed,
                attempt.get(),
                None,
            );
            Ok((
                DeploymentMachine {
                    state: M::Idle(next),
                },
                DeploymentEffect::Persist,
            ))
        }
        (
            M::Reloading {
                generation,
                attempt,
                before: _,
                checkpoint,
            },
            E::ReloadFailed { error },
        ) => {
            let next = observed(
                &checkpoint,
                &generation,
                DeploymentPhase::ReloadFailed,
                attempt.get(),
                Some(error),
            );
            Ok((
                DeploymentMachine {
                    state: M::Published {
                        generation,
                        checkpoint: next,
                    },
                },
                DeploymentEffect::Persist,
            ))
        }
        (
            M::Reloading {
                generation,
                attempt,
                before: _,
                checkpoint,
            },
            E::ReloadUnobservable { error },
        ) => {
            let next = observed(
                &checkpoint,
                &generation,
                DeploymentPhase::ReloadUncertain,
                attempt.get(),
                Some(error),
            );
            Ok((
                DeploymentMachine {
                    state: M::Idle(next),
                },
                DeploymentEffect::Persist,
            ))
        }
        _ => Err(DeploymentRefusal::Unexpected),
    }
}

/// One-based number the next reload attempt must carry for this checkpoint.
/// A new round or a barrier leaves the round at one; consecutive failures
/// continue the numbering within the round.
fn next_attempt(checkpoint: &DeploymentCheckpoint) -> Option<u8> {
    if checkpoint.phase == DeploymentPhase::ReloadFailed {
        checkpoint.attempts.checked_add(1)
    } else {
        Some(1)
    }
}

/// Advance a failed checkpoint with one more failure and its retry deadline.
fn gave_up(
    mut checkpoint: DeploymentCheckpoint,
    at: OffsetDateTime,
    error: String,
) -> Result<DeploymentCheckpoint, DeploymentRefusal> {
    checkpoint.backoff = checkpoint
        .backoff
        .after_failure(at)
        .map_err(|_| DeploymentRefusal::RetryOverflow)?;
    if checkpoint.last_error.is_none() {
        checkpoint.last_error = Some(error);
    }
    Ok(checkpoint)
}

/// Build the checkpoint observation for `generation`: consume pending intent,
/// reset backoff only when the generation changed or a deployment completed.
fn observed(
    checkpoint: &DeploymentCheckpoint,
    generation: &str,
    phase: DeploymentPhase,
    attempts: u8,
    error: Option<String>,
) -> DeploymentCheckpoint {
    let reset =
        checkpoint.generation.as_deref() != Some(generation) || phase == DeploymentPhase::Deployed;
    DeploymentCheckpoint {
        generation: Some(generation.to_owned()),
        pending_generation: None,
        phase,
        attempts,
        backoff: if reset {
            Backoff::default()
        } else {
            checkpoint.backoff
        },
        last_error: error,
    }
}
