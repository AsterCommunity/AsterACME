//! Operation construction: validate the request, the saved phase and the receipt once.
use crate::provider::common::{
    individual::decision::Mark,
    individual::{
        api::{IndividualApi, Zone},
        decision::{MAX_SNAPSHOT, Phase, not_owned},
        lifecycle::{Checkpoint, IndividualFactory, Operation, Scan, Stage, cleanup_backed, mark},
    },
    marker::marker,
    retry::ReadRetry,
};
use aster_acme_dns::{
    backend::configuration_error,
    operation::{
        OperationError, OperationFactory, ProviderAction, ProviderOperation, RecoveryState,
    },
    routing::absolute_name,
};
use std::time::Duration;

/// Where an operation starts.
pub(in crate::provider) enum Resume {
    /// Nothing saved yet.
    Fresh,
    /// A checkpoint written by this lifecycle.
    Saved(RecoveryState),
    /// A converted legacy checkpoint without the zone name: the zone is resolved again
    /// and must have this ID when one was saved.
    #[cfg_attr(
        not(feature = "cloudflare"),
        expect(dead_code, reason = "only Cloudflare converts legacy checkpoints")
    )]
    Unresolved {
        zone_id: Option<String>,
        phase: Phase,
    },
}

const INVALID_CHECKPOINT: &str = "invalid or incompatible DNS record checkpoint";

impl<A: IndividualApi + 'static> OperationFactory for IndividualFactory<A> {
    fn start(
        &self,
        action: ProviderAction,
        saved: Option<RecoveryState>,
    ) -> Result<Box<dyn ProviderOperation>, OperationError> {
        self.open(action, saved.map_or(Resume::Fresh, Resume::Saved))
    }
}

impl<A: IndividualApi + 'static> IndividualFactory<A> {
    pub(in crate::provider) fn open(
        &self,
        action: ProviderAction,
        resume: Resume,
    ) -> Result<Box<dyn ProviderOperation>, OperationError> {
        let record = match &action {
            ProviderAction::Present(record) => record,
            ProviderAction::Cleanup(request) => &request.record,
        };
        let owner =
            absolute_name(&record.name).map_err(|_| configuration_error("invalid DNS owner"))?;
        if record.publication_id.is_empty()
            || record.publication_id.len() > 90
            || !record
                .publication_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || record.value.is_empty()
            || record.value.len() > 255
        {
            return Err(configuration_error("invalid publication identity or TXT value").into());
        }
        let marker = marker(A::MARKER_PREFIX, &record.publication_id);
        if marker.len() > A::MARKER_MAX {
            return Err(configuration_error(
                "publication marker exceeds the DNS service's record note limit",
            )
            .into());
        }
        let (zone, expected_zone, phase) = match resume {
            Resume::Fresh => (None, None, Phase::Resolved),
            Resume::Saved(state) => {
                if state.version != 1 {
                    return Err(OperationError::Invariant(INVALID_CHECKPOINT));
                }
                let checkpoint: Checkpoint = serde_json::from_value(state.data)
                    .map_err(|_| OperationError::Invariant(INVALID_CHECKPOINT))?;
                if Zone::new(checkpoint.zone.id.clone(), &checkpoint.zone.name)
                    .ok()
                    .as_ref()
                    != Some(&checkpoint.zone)
                    || checkpoint.zone.relative(&owner).is_none()
                {
                    return Err(OperationError::Invariant(INVALID_CHECKPOINT));
                }
                (Some(checkpoint.zone), None, checkpoint.phase)
            }
            Resume::Unresolved { zone_id, phase } => (None, zone_id, phase),
        };
        if !valid_phase::<A>(mark(&*self.0), &phase) {
            return Err(OperationError::Invariant(INVALID_CHECKPOINT));
        }
        match &action {
            ProviderAction::Present(_) if matches!(phase, Phase::DeleteIntent { .. }) => {
                return Err(OperationError::Invariant(
                    "cannot present a publication whose cleanup has started",
                ));
            }
            ProviderAction::Cleanup(request) => {
                if !A::valid_record_id(&request.receipt.record_id) {
                    return Err(configuration_error("invalid DNS cleanup receipt").into());
                }
                if !cleanup_backed(
                    request.receipt.ownership,
                    &phase,
                    &request.receipt.record_id,
                ) {
                    return Err(not_owned(false).into());
                }
            }
            ProviderAction::Present(_) => {}
        }
        Ok(Box::new(Operation {
            api: self.0.clone(),
            action,
            owner,
            marker,
            zone,
            expected_zone,
            phase,
            stage: Stage::Start,
            scan: Scan::default(),
            minimum_ttl: None,
            read_retry: ReadRetry::new(6, Duration::from_secs(5)),
        }))
    }
}

fn valid_phase<A: IndividualApi>(mark: Mark, phase: &Phase) -> bool {
    match phase {
        Phase::Preexisting { ids } => {
            !ids.is_empty()
                && ids.len() <= MAX_SNAPSHOT
                && ids.iter().all(|id| A::valid_record_id(id))
        }
        Phase::Created { id } => mark == Mark::Inline && A::valid_record_id(id),
        Phase::RemarkIntent { id } | Phase::Marked { id } => {
            mark == Mark::AfterCreate && A::valid_record_id(id)
        }
        Phase::DeleteIntent { id } => A::valid_record_id(id),
        Phase::Resolved | Phase::CreateIntent | Phase::Rejected => true,
    }
}
