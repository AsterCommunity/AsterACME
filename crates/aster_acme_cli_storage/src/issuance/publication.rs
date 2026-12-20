//! Stable certificate view: relative Unix links or a recoverable complete-copy swap.
//!
//! Copy publication never overwrites four live files one by one. A prepared
//! sibling directory is exchanged using a retained previous directory, and the
//! catalog selection decides rollback/cleanup after interruption.
//!
//! TODO(AsterFs #4): evaluate published complete-directory replacement/recovery
//! mechanisms to remove duplicated platform mechanics. ACME still owns the selected
//! generation, catalog commit and rollback decision. Two renames are recoverable,
//! not a cross-platform atomic exchange; preserve that distinction in the public contract.
//! <https://github.com/AsterCommunity/AsterFs/issues/4>
mod inspect;
mod ownership;
mod publish;
mod recovery;

use crate::state_file::{self, ViewKind};

const FILES: [&str; 4] = ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"];
const MARKER: &str = ".generation";
const PREVIOUS: &str = ".in_use.previous";

pub(super) struct Publication {
    pub(super) kind: ViewKind,
}
pub(super) const NATIVE: Publication = Publication {
    kind: state_file::VIEW_KIND,
};

/// What [`Publication::restore`] executes for one observed slot. Promotion's
/// recovery plan derives it once from the catalog/view topology; restore
/// consumes it instead of re-deriving that decision from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ViewAction {
    /// The visible view already shows the catalog selection, or nothing is
    /// published and the catalog is empty.
    Settled,
    /// Remove the retained previous copy view; the active view already shows
    /// the selection.
    SettlePrevious,
    /// Make the retained previous copy view active again.
    RestorePrevious,
    /// Install the fully prepared staging copy as the active view and drop the
    /// retained backup.
    InstallStaged,
    /// Rebuild the active view from the selected generation's journal.
    Republish,
    /// Withdraw the active view of an interrupted promotion the catalog does
    /// not select.
    Withdraw,
}

#[cfg(test)]
mod tests;
