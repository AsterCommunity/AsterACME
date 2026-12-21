//! Generation promotion and crash reconciliation state machine.
//!
//! A generation moves from validated artifacts to the catalog selection in
//! ordered effects. Crashes leave only disk-observable combinations of catalog
//! selection, visible view and journal lifecycle. The exported transition table
//! [`next`] handles the durable promotion states; storage derives crash actions
//! from its disk observations before applying that same table.
//!
//! Internally the module splits by responsibility: the transition table,
//! read-only observation with the shared recovery plan, plan-driven
//! verification, the reconcile loop with the storage entry gates, and the
//! forward promotion executor.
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
