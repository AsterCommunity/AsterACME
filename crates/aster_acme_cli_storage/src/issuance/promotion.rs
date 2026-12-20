//! Generation promotion and crash reconciliation state machine.
//!
//! A generation moves from validated artifacts to the catalog selection in
//! ordered effects. Crashes leave only disk-observable combinations of catalog
//! selection, visible view and journal phase. The exported transition table
//! [`next`] handles the durable promotion states; storage derives crash actions
//! from its disk observations before applying that same table.
//!
//! * [`machine`] owns the transition table.
//! * [`observe`] reads a slot and derives the one recovery plan every
//!   consumer shares.
//! * [`verify`] checks committed generations, recovery plans and artifacts.
//! * [`recovery`] runs the reconcile loop and the storage entry gates.
//! * [`execute`] applies forward promotion effects.
mod execute;
mod machine;
mod observe;
mod recovery;
mod verify;

pub(super) use execute::PromotionRun;
pub use machine::{Promotion, PromotionEffect, PromotionEvent, PromotionRefusal, next};
pub use observe::{CatalogObservation, SlotObservation, ViewObservation};
pub use recovery::Reconciled;
pub(super) use recovery::{reconcile, require_completed, require_settled};
pub(super) use verify::{
    committed_mismatch, validate_generation_artifacts, verify_committed, verify_committed_download,
    view_matches_after_reconcile,
};

#[cfg(test)]
mod tests;
