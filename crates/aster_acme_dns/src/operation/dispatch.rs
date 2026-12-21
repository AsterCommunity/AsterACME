//! Native DNS dispatch: recovery evidence is not a write permit.
use crate::{SideEffect, operation::RequestKind};

/// A saved checkpoint from another invocation can establish risk but never authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No unconsumed checkpoint in this invocation.
    Unarmed(SideEffect),
    /// The host acknowledged a durable checkpoint for one write.
    Armed(SideEffect),
}

impl State {
    /// Evidence for failures produced by the host, not a provider's own answer.
    #[must_use]
    pub const fn risk(self) -> SideEffect {
        match self {
            Self::Unarmed(risk) | Self::Armed(risk) => risk,
        }
    }
}

/// Only successful persistence authorizes a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The checkpoint is durable in this invocation.
    Saved,
    /// The transport may dispatch this request.
    Send(RequestKind),
    /// The execution budget has already expired.
    Expired(RequestKind),
}

/// Host action, independent of vendor-specific protocol decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Deliver the acknowledgement to the provider.
    Acknowledge,
    /// Execute the request within its remaining budget.
    Dispatch,
    /// Deliver a timeout without polling the transport.
    Interrupted,
    /// The provider requested a write without saving intent.
    Refuse,
}

/// A mutation consumes its permit even when cancellation prevents dispatch.
#[doc = include_str!("dispatch/transitions.md")]
#[must_use]
pub const fn next(state: State, event: Event) -> (State, Effect) {
    use RequestKind::{Mutation, Read};
    use State::{Armed, Unarmed};
    match (state, event) {
        (_, Event::Saved) => (Armed(state.risk()), Effect::Acknowledge),
        (_, Event::Send(Read)) => (state, Effect::Dispatch),
        (_, Event::Expired(Read)) => (state, Effect::Interrupted),
        (Unarmed(_), Event::Send(Mutation) | Event::Expired(Mutation)) => (state, Effect::Refuse),
        (Armed(_), Event::Send(Mutation)) => (Unarmed(SideEffect::Unknown), Effect::Dispatch),
        (Armed(risk), Event::Expired(Mutation)) => (Unarmed(risk), Effect::Interrupted),
    }
}

#[cfg(test)]
mod tests;
