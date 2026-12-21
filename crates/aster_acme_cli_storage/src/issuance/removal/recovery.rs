//! The removal marker authorizes recovery; a missing catalog alone never does.
use aster_acme::storage::issuance::RemovalMarker;

/// Which removal was prepared under the lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// A valid catalog, no prior removal.
    Fresh,
    /// A matching `--all` marker, with or without a remaining catalog.
    Resuming,
    /// No catalog, marker or generations. Only an empty directory may be removed.
    DirectoryOnly,
    /// The prepared authorization has been consumed.
    Consumed,
}

/// Re-observe the marker after confirmation, before any deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The scope uses a durable marker.
    Confirm(Option<RemovalMarker>),
    /// History cleanup uses its own rename journal.
    History(Option<RemovalMarker>),
}

/// Exactly one action may start the deletion sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Persist the requested scope before deleting its managed files.
    CreateMarker,
    /// Continue with the existing marker; never recreate a lost one.
    ContinueAll,
    /// Only try to remove an empty directory.
    FinishDirectory,
    /// Move old generations into `.removed`.
    MoveHistory,
}

/// The prepared removal no longer matches the durable marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changed;

/// Confirm the original scope without widening it as files disappear.
#[doc = include_str!("recovery/transitions.md")]
/// # Errors
/// Refuses a changed or foreign marker, mismatched history scope or duplicate confirmation.
pub const fn next(state: State, event: Event) -> Result<(State, Effect), Changed> {
    let action = match (state, event) {
        (State::Fresh, Event::Confirm(None)) => Effect::CreateMarker,
        (State::Fresh, Event::History(None)) => Effect::MoveHistory,
        (State::Resuming, Event::Confirm(Some(RemovalMarker::All))) => Effect::ContinueAll,
        (State::DirectoryOnly, Event::Confirm(None)) => Effect::FinishDirectory,
        _ => return Err(Changed),
    };
    Ok((State::Consumed, action))
}

#[cfg(test)]
mod tests;
