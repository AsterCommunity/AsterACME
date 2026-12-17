//! Compare-and-update renewal failure checkpoints for errors before a generation opens.
use crate::issuance::data_dir;
use crate::issuance::snapshot::RenewalSnapshot;
use crate::issuance::{CliIssueStore, IssueError, IssueRecord, write_journal};
use aster_acme::issuance::RenewalRetryState;
use aster_acme::renewal::admission::preparation_failure;

impl CliIssueStore {
    /// Record a preparation failure only if the selected generation and retry
    /// snapshot are unchanged. A concurrent success/failure wins over this stale
    /// result; no CA request is sent. A checkpoint is written exactly when the
    /// failed request is admitted over the certificate's renewal snapshot, the
    /// same evaluation that makes the scheduler select it. Like `renew`, it
    /// first finishes a committed download under the lease.
    ///
    /// # Errors
    /// Returns lock, catalog or persistence errors. `None` means no update was due.
    pub async fn record_renewal_preparation_failure(
        &self,
        snapshot: &IssueRecord,
        request: &aster_acme::renewal::admission::RenewalRequest,
        now: time::OffsetDateTime,
    ) -> Result<Option<RenewalRetryState>, IssueError> {
        let lease = self.lease(&snapshot.name).await?;
        let slot = self.slot(&snapshot.name);
        let snapshot = snapshot.clone();
        let request = request.clone();
        let task_slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            crate::issuance::session::recover_catalog_download(&slot)?;
            let renewal = RenewalSnapshot::read(&slot, &snapshot.name)?;
            let Some(current) = renewal.current()? else {
                return Ok(None);
            };
            // Compare under the same lease as issue/renew. Do not count the
            // same failed invocation twice or overwrite another worker's result.
            if current.record.operation_id != snapshot.operation_id
                || current.record.renewal_retry != snapshot.renewal_retry
            {
                return Ok(None);
            }
            let Some(state) = renewal
                .admission(current, request.timing, request.key_algorithm, now)
                .ok()
                .and_then(|admitted| preparation_failure(&current.record, &admitted, now))
            else {
                return Ok(None);
            };
            let mut record = current.record.clone();
            record.renewal_retry = Some(state.clone());
            write_journal(
                &slot.join(record.generation_name()).join("operation.toml"),
                &record,
            )?;
            Ok(Some(state))
        })
        .await
        .map_err(|_| crate::issuance::worker(data_dir(&task_slot), &task_slot))?
    }
}
