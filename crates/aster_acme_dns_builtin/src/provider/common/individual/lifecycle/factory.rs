//! Operation construction: validate the request, the saved phase and the receipt once.
use crate::provider::common::{
    individual::{
        api::{IndividualApi, Marking, Zone},
        decision::{MAX_SNAPSHOT, Phase, not_owned},
        lifecycle::{Checkpoint, IndividualFactory, Operation, Scan, Stage, cleanup_backed},
    },
    marker::marker,
    retry::ReadRetry,
};
use aster_acme_dns::{
    operation::LocalFailure,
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
    // TODO(v0.1.0-beta.1): remove together with `cloudflare::legacy_checkpoint`.
    /// A converted alpha.4 checkpoint.
    #[cfg_attr(
        not(feature = "cloudflare"),
        expect(dead_code, reason = "only Cloudflare converts alpha.4 checkpoints")
    )]
    Legacy(LegacyResume),
}

// TODO(v0.1.0-beta.1): remove together with `cloudflare::legacy_checkpoint`.
/// An alpha.4 checkpoint saved no zone name, so the zone is resolved again and must
/// have `zone_id` when one was saved.
pub(in crate::provider) struct LegacyResume {
    pub zone_id: Option<String>,
    pub phase: Phase,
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
        // Configuration refused here is local: the runner reports `unknown` when a
        // checkpoint shows this publication may already have written DNS.
        let owner = absolute_name(&record.name)
            .map_err(|_| OperationError::Local(LocalFailure::Configuration("invalid DNS owner")))?;
        if record.value.is_empty() || record.value.len() > 255 {
            return Err(OperationError::Local(LocalFailure::Configuration(
                "invalid TXT value",
            )));
        }
        let marker = marker(A::MARKER_PREFIX, &record.publication_id);
        if marker.len() > A::MARKER_MAX {
            return Err(OperationError::Local(LocalFailure::Configuration(
                "publication marker exceeds the DNS service's record note limit",
            )));
        }
        let (zone, legacy_zone, phase) = match resume {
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
                    || !A::valid_zone_id(&checkpoint.zone.id)
                    || checkpoint.zone.relative(&owner).is_none()
                {
                    return Err(OperationError::Invariant(INVALID_CHECKPOINT));
                }
                (Some(checkpoint.zone), None, checkpoint.phase)
            }
            Resume::Legacy(LegacyResume { zone_id, phase }) => (None, zone_id, phase),
        };
        let marking = self.0.marking();
        if !valid_phase::<A>(&marking, &phase) {
            return Err(OperationError::Invariant(INVALID_CHECKPOINT));
        }
        match &action {
            ProviderAction::Present(_) if matches!(phase, Phase::DeleteIntent { .. }) => {
                return Err(OperationError::Invariant(
                    "cannot present a publication whose cleanup has started",
                ));
            }
            ProviderAction::Cleanup(request) => {
                // The receipt is saved state, like the checkpoint.
                if !A::valid_record_id(&request.receipt.record_id) {
                    return Err(OperationError::Invariant("invalid DNS cleanup receipt"));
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
            marking,
            zone,
            legacy_zone,
            phase,
            stage: Stage::Start,
            scan: Scan::default(),
            zone_facts: None,
            read_retry: ReadRetry::new(6, Duration::from_secs(5)),
        }))
    }
}

fn valid_phase<A: IndividualApi>(mark: &Marking<A>, phase: &Phase) -> bool {
    match phase {
        Phase::Preexisting { ids } => {
            !ids.is_empty()
                && ids.len() <= MAX_SNAPSHOT
                && ids.iter().all(|id| A::valid_record_id(id))
        }
        Phase::Created { id } => mark.inline() && A::valid_record_id(id),
        Phase::RemarkIntent { id } | Phase::Marked { id } => {
            !mark.inline() && A::valid_record_id(id)
        }
        Phase::DeleteIntent { id } => A::valid_record_id(id),
        Phase::Resolved | Phase::CreateIntent | Phase::Rejected => true,
    }
}
