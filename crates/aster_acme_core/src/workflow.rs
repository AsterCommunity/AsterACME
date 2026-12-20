//! Durable submission intent and the challenge acknowledgement protocol.
aster_forge_macros::str_enum! {
    /// Whether a protocol mutation has a durable submission intent.
    pub enum SubmissionState {
        /// The orchestrator may persist intent and send the request.
        NotSubmitted => "not_submitted",
        /// Observe without automatically replaying the request.
        Submitted => "submitted",
    }
}

/// Challenge notification, including the attempt that owns the intent write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acknowledgement {
    /// No local submission is in progress.
    Settled(SubmissionState),
    /// The current invocation requested submission.
    Sending,
}
impl Acknowledgement {
    /// Sending is never reconstructed after a restart.
    #[must_use]
    pub const fn persisted(self) -> SubmissionState {
        match self {
            Self::Settled(s) => s,
            Self::Sending => SubmissionState::Submitted,
        }
    }
}
/// Notification and classified submission results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckEvent {
    /// A prepared challenge needs acknowledgement.
    Requested,
    /// Preparation failed.
    Unsent,
    /// The intent write failed before sending.
    IntentFailed,
    /// The CA explicitly refused the notification.
    Rejected,
    /// Keep intent and wait for the retry deadline.
    Deferred,
    /// No usable response.
    Unknown,
    /// The CA returned the expected challenge.
    Accepted,
}
/// Side effect required by a challenge transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckEffect {
    /// No durable change.
    Nothing,
    /// Save the outcome and any retry schedule.
    Persist,
    /// Save intent before sending the acknowledgement.
    Submit,
}
/// An executor event did not belong to its challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AckRefusal {
    /// Duplicate notification or outcome without a request.
    #[error("acknowledgement event does not apply to the current state")]
    Unexpected,
}
/// | From | Event | To / effect |
/// |---|---|---|
/// | NotSubmitted | Requested | Sending / submit |
/// | Sending | Unsent | NotSubmitted / nothing |
/// | Sending | IntentFailed, Rejected | NotSubmitted / persist |
/// | Sending | Deferred, Accepted | Submitted / persist |
/// | Sending | Unknown | Submitted / nothing |
///
/// # Errors
/// Rejects replay and results without an in-flight notification.
pub const fn next(
    state: Acknowledgement,
    event: AckEvent,
) -> Result<(Acknowledgement, AckEffect), AckRefusal> {
    use Acknowledgement::{Sending, Settled};
    use SubmissionState::{NotSubmitted, Submitted};
    match (state, event) {
        (Settled(NotSubmitted), AckEvent::Requested) => Ok((Sending, AckEffect::Submit)),
        (Sending, AckEvent::Unsent) => Ok((Settled(NotSubmitted), AckEffect::Nothing)),
        (Sending, AckEvent::IntentFailed | AckEvent::Rejected) => {
            Ok((Settled(NotSubmitted), AckEffect::Persist))
        }
        (Sending, AckEvent::Unknown) => Ok((Settled(Submitted), AckEffect::Nothing)),
        (Sending, AckEvent::Accepted | AckEvent::Deferred) => {
            Ok((Settled(Submitted), AckEffect::Persist))
        }
        _ => Err(AckRefusal::Unexpected),
    }
}
#[cfg(test)]
mod tests;
