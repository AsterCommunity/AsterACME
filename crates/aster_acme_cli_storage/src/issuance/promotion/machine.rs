//! The promotion transition table: states, events, effects and refusals.
use thiserror::Error;

/// Single-generation promotion progress inferred from disk state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Promotion {
    /// Validated chain is ready; artifact files have not been written.
    Prepared,
    /// fullchain, leaf, CA and private-key files are durable.
    ArtifactsWritten,
    /// The Downloading journal with selected chain and renewal plan is durable.
    Staged,
    /// The visible view names this generation; the catalog has not selected it.
    ViewPublished,
    /// The catalog selects this generation; a copy view may retain a previous directory.
    CatalogCommitted,
    /// Only this generation is visible; its journal still says Downloading.
    ViewSettled,
    /// Catalog selects this generation and its journal says Completed.
    Completed,
}

/// Observation or recovery event driving [`next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionEvent {
    /// Begin forward promotion from `Prepared`, or finish an already committed generation.
    Promote,
    /// The effect returned by the previous transition completed successfully.
    Applied,
    /// Writing cert.toml returned an error and its durable result is unknown.
    CommitFailed,
    /// Recover from an observed disk state.
    Reconcile,
}

/// Durable side effect required by a promotion transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionEffect {
    /// W1: write fullchain, leaf, CA and private-key PEM files.
    WriteArtifacts,
    /// W2: write the Downloading journal with selected chain and renewal plan.
    StageJournal,
    /// W3: publish the staged view for this generation.
    PublishView,
    /// W4: commit `in_use`, `key_algorithm` and remembered chain in `cert.toml`.
    CommitCatalog,
    /// W5: remove the retained previous copy view.
    SettleView,
    /// W6: write the Completed journal.
    CompleteJournal,
    /// Restore the view to the catalog selection.
    RestoreView,
    /// Read-only identity, artifact, view and phase verification.
    VerifyCommitted,
}

/// Refusal of an observation or transition; the input state is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PromotionRefusal {
    /// A copy view retains only a previous generation that disagrees with the catalog.
    #[error("previous certificate view does not match selection")]
    PreviousViewMismatch,
    /// A copy view contains active and previous generations neither matching the catalog.
    #[error("certificate view swap does not match selection")]
    ViewSwapMismatch,
    /// The catalog selects a generation whose journal is not in a publishable phase.
    #[error("catalog selects an incomplete certificate generation")]
    IncompleteSelection,
    /// The event does not apply to the current promotion state.
    #[error("promotion event does not apply to the current state")]
    Unexpected,
}

/// Transition table for generation promotion and reconciliation.
///
/// ```text
/// State                  | Event        | Next state                         | Effects
/// Prepared               | Promote      | Prepared                           | WriteArtifacts
/// Prepared               | Applied      | ArtifactsWritten                   | StageJournal
/// ArtifactsWritten       | Applied      | Staged                             | PublishView
/// Staged                 | Applied      | ViewPublished                      | CommitCatalog
/// ViewPublished          | Applied      | CatalogCommitted                   | SettleView
/// ViewPublished          | CommitFailed | ViewPublished, then reclassified   | RestoreView
/// CatalogCommitted       | Applied      | ViewSettled                        | CompleteJournal
/// ViewSettled            | Applied      | Completed                          | —
/// CatalogCommitted       | Promote / Reconcile | ViewSettled                 | SettleView
/// ViewSettled            | Promote / Reconcile | Completed                   | VerifyCommitted, CompleteJournal
/// Completed              | Promote / Reconcile | Completed                   | —
/// ViewPublished          | Reconcile    | ViewPublished, then reclassified   | RestoreView
/// anything else          | any          | Err(Unexpected), state unchanged   | —
/// ```
///
/// Reconcile rows re-observe and classify after each effect; their returned
/// state is provisional when the next state depends on the resulting disk.
///
/// # Errors
/// Returns [`PromotionRefusal::Unexpected`] for any pair not in the table.
pub fn next(
    state: Promotion,
    event: PromotionEvent,
) -> Result<(Promotion, Vec<PromotionEffect>), PromotionRefusal> {
    use Promotion as P;
    use PromotionEffect as F;
    use PromotionEvent as E;
    Ok(match (state, event) {
        (P::Prepared, E::Promote) => (P::Prepared, vec![F::WriteArtifacts]),
        (P::Prepared, E::Applied) => (P::ArtifactsWritten, vec![F::StageJournal]),
        (P::ArtifactsWritten, E::Applied) => (P::Staged, vec![F::PublishView]),
        (P::Staged, E::Applied) => (P::ViewPublished, vec![F::CommitCatalog]),
        (P::ViewPublished, E::Applied) => (P::CatalogCommitted, vec![F::SettleView]),
        (P::CatalogCommitted, E::Applied) => (P::ViewSettled, vec![F::CompleteJournal]),
        (P::ViewSettled, E::Applied) | (P::Completed, E::Promote | E::Reconcile) => {
            (P::Completed, Vec::new())
        }
        (P::ViewPublished, E::CommitFailed | E::Reconcile) => {
            (P::ViewPublished, vec![F::RestoreView])
        }
        (P::CatalogCommitted, E::Promote | E::Reconcile) => (P::ViewSettled, vec![F::SettleView]),
        (P::ViewSettled, E::Promote | E::Reconcile) => {
            (P::Completed, vec![F::VerifyCommitted, F::CompleteJournal])
        }
        _ => return Err(PromotionRefusal::Unexpected),
    })
}
