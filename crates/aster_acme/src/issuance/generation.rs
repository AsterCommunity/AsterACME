//! A saved generation together with the certificate definition's view of it.
use crate::issuance::IssueRecord;
use aster_acme_core::workflow::IssuancePhase;

/// Whether the certificate definition currently selects a generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// The definition's `in_use` generation.
    InUse,
    /// Any other generation, completed or not.
    Historical,
}

/// One generation as storage returns it: the journal plus the definition's
/// selection and deployment bindings, read in the same snapshot. Renewal,
/// refresh and listing rules take this instead of fields the store would
/// otherwise have to fill in afterwards.
#[derive(Debug, Clone)]
pub struct Generation {
    /// The generation's issuance journal.
    pub record: IssueRecord,
    /// Whether this generation is the definition's `in_use` selection.
    pub selection: Selection,
    /// Deployment bindings configured on the certificate definition.
    pub deployments: usize,
}

impl Generation {
    /// Whether this is the definition's `in_use` generation.
    #[must_use]
    pub fn in_use(&self) -> bool {
        self.selection == Selection::InUse
    }

    /// Catalog commitment may precede the final journal phase write. This is
    /// only a recovery candidate: the execution adapter must validate the saved
    /// artifacts and finish publication before admitting another renewal.
    pub(crate) fn publication_recovery_pending(&self) -> bool {
        self.in_use()
            && self.record.phase == IssuancePhase::Downloading
            && self.record.selected_chain.is_some()
            && self.record.renewal.is_some()
    }
}
