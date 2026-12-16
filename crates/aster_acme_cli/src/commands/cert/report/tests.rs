//! Report values for tests outside `commands::cert`, which cannot reach the
//! batch fields directly.
use crate::commands::cert::report::RenewalBatch;

/// A completed renewal pass that selected no certificates.
pub(crate) fn empty_batch() -> RenewalBatch {
    RenewalBatch {
        entries: Vec::new(),
        cancelled: false,
    }
}
