//! In-memory revocation checkpoint store for one certificate target.

use std::sync::Mutex;

use aster_acme::{
    issuance::IssueError,
    revocation::{RevocationRecord, RevocationTarget},
    storage::revocation::RevocationSession,
};
use async_trait::async_trait;

/// In-memory revocation checkpoint store for one certificate target.
pub struct RevocationState {
    target: RevocationTarget,
    record: Mutex<RevocationRecord>,
}

impl RevocationState {
    /// Bind one target with a fresh `NotRequested` checkpoint.
    #[must_use]
    pub fn new(target: RevocationTarget) -> Self {
        Self {
            target,
            record: Mutex::new(RevocationRecord::default()),
        }
    }

    /// Latest persisted revocation checkpoint.
    #[must_use]
    pub fn record(&self) -> RevocationRecord {
        self.record.lock().expect("revocation lock").clone()
    }
}

#[async_trait]
impl RevocationSession for RevocationState {
    async fn target(&self) -> Result<RevocationTarget, IssueError> {
        Ok(self.target.clone())
    }

    async fn revocation(&self) -> Result<RevocationRecord, IssueError> {
        Ok(self.record())
    }

    async fn save_revocation(&self, record: &RevocationRecord) -> Result<(), IssueError> {
        *self
            .record
            .lock()
            .map_err(|_| IssueError::InvalidInput("revocation state unavailable"))? =
            record.clone();
        Ok(())
    }
}
