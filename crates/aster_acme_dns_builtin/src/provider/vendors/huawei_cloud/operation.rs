//! Best-effort Huawei `RRset` lifecycle; it never invents an atomic revision.
//!
//! The executor here reads and writes; [`plan::decide`] is the decision table and
//! [`checkpoint`] owns what is saved.
mod checkpoint;
mod discovery;
mod plan;
mod write;
use crate::provider::{
    common::{
        marker::{ASTERACME, marker},
        native::transport,
        retry::ReadRetry,
        rpc::sha256,
    },
    vendors::huawei_cloud::{
        Config,
        api::{HwsDate, SignedRequest},
        operation::{
            checkpoint::{Checkpoint, Phase},
            plan::{Action, Context, Decision, Observation, Then, WriteKind, not_owned},
        },
    },
};
use aster_acme_dns::{
    DnsRecord, ProviderError, ProviderErrorCode, RecordOwnership, SideEffect,
    operation::LocalFailure,
    operation::{
        HttpMethod, HttpRequest, OperationError, OperationFactory, ProviderAction, ProviderEffect,
        ProviderEvent, ProviderOperation, ProviderOutcome, RecoveryState, RequestKind,
    },
    routing::absolute_name,
};
use serde::Deserialize;
const MAX_PAGES: usize = 100;
/// Publication writes retried after a structured conflict, within one invocation.
const MAX_WRITES: u8 = 4;

pub(super) struct Factory {
    pub(super) config: Config,
}

enum Stage {
    Start,
    Project,
    ZonePage(usize),
    Recordsets(usize),
    Poll,
    Saved(After),
    Write(WriteKind),
    Done,
}

/// Work that follows a durable checkpoint.
enum After {
    DiscoverZones,
    List,
    Write(HttpRequest, WriteKind),
    Finish(Result<ProviderOutcome, ProviderError>),
}

#[derive(Clone, Deserialize)]
struct Recordset {
    id: String,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    description: String,
    records: Vec<String>,
    #[serde(default)]
    ttl: u32,
    status: String,
    zone_id: String,
    #[serde(default)]
    line: Option<String>,
}

struct Operation {
    config: Config,
    action: ProviderAction,
    /// The publication owner, checked when the operation started.
    owner: String,
    /// Last saved state; `None` before the first checkpoint.
    saved: Option<Checkpoint>,
    stage: Stage,
    zones: Vec<checkpoint::Zone>,
    recordsets: Vec<Recordset>,
    next_marker: Option<String>,
    read_retry: ReadRetry,
    writes: u8,
}

impl OperationFactory for Factory {
    fn start(
        &self,
        action: ProviderAction,
        saved: Option<RecoveryState>,
    ) -> Result<Box<dyn ProviderOperation>, OperationError> {
        let record = match &action {
            ProviderAction::Present(record) => record,
            ProviderAction::Cleanup(request) => &request.record,
        };
        // Configuration refused here is local: the runner reports `unknown` when a
        // checkpoint shows this publication may already have written DNS. The marker always
        // fits an empty description (`txt::MAX_DESCRIPTION`); whether it fits the remote
        // description is the decision table's call.
        let owner = absolute_name(&record.name).map_err(|_| {
            OperationError::Local(LocalFailure::Configuration("invalid Huawei DNS owner"))
        })?;
        if record.value.is_empty() || record.value.len() > 255 {
            return Err(OperationError::Local(LocalFailure::Configuration(
                "invalid Huawei DNS TXT value",
            )));
        }
        let saved = saved
            .map(|state| Checkpoint::load(state, &owner))
            .transpose()?;
        let mut config = self.config.clone();
        if let Some(saved) = &saved {
            match &config.project_id {
                Some(configured) if *configured != saved.project_id => {
                    return Err(OperationError::Local(LocalFailure::Configuration(
                        "saved Huawei project differs from current configuration",
                    )));
                }
                Some(_) => {}
                None => config.project_id = Some(saved.project_id.clone()),
            }
        }
        let phase = saved.as_ref().map(|saved| &saved.phase);
        match &action {
            ProviderAction::Present(_)
                if matches!(
                    phase,
                    Some(
                        Phase::CleanupIntent { .. }
                            | Phase::CleanupWritten { .. }
                            | Phase::Cleaned { .. }
                    )
                ) =>
            {
                return Err(OperationError::Invariant(
                    "cannot present Huawei DNS publication after cleanup starts",
                ));
            }
            ProviderAction::Cleanup(request) => {
                // The receipt is saved state, like the checkpoint.
                if !valid_id(&request.receipt.record_id) {
                    return Err(OperationError::Invariant(
                        "invalid Huawei DNS cleanup receipt",
                    ));
                }
                let backed = request.receipt.ownership == RecordOwnership::Preexisting
                    || matches!(
                        phase,
                        Some(
                            Phase::Presented {
                                recordset_id,
                                ownership: RecordOwnership::Created,
                            }
                            | Phase::CleanupIntent { recordset_id }
                            | Phase::CleanupWritten { recordset_id }
                            | Phase::Cleaned { recordset_id, .. }
                        ) if *recordset_id == request.receipt.record_id
                    );
                if !backed {
                    return Err(not_owned().into());
                }
            }
            ProviderAction::Present(_) => {}
        }
        Ok(Box::new(Operation {
            config,
            action,
            owner,
            saved,
            stage: Stage::Start,
            zones: Vec::new(),
            recordsets: Vec::new(),
            next_marker: None,
            read_retry: ReadRetry::new(8, std::time::Duration::from_secs(1)),
            writes: 0,
        }))
    }
}

impl Operation {
    fn record(&self) -> &DnsRecord {
        match &self.action {
            ProviderAction::Present(record) => record,
            ProviderAction::Cleanup(request) => &request.record,
        }
    }

    const fn plan_action(&self) -> Action {
        match self.action {
            ProviderAction::Present(_) => Action::Present,
            ProviderAction::Cleanup(_) => Action::Cleanup,
        }
    }

    /// Value-bound marker: the publication ID and the SHA-256 of the exact value.
    fn marker(&self) -> String {
        format!(
            "{}={}",
            marker(ASTERACME, &self.record().publication_id),
            sha256(self.record().value.as_bytes())
        )
    }

    fn endpoint(&self) -> String {
        format!("https://dns.{}.myhuaweicloud.com", self.config.region)
    }

    fn phase(&self) -> &Phase {
        self.saved
            .as_ref()
            .map_or(&Phase::Resolved, |saved| &saved.phase)
    }

    fn zone(&self) -> Result<&checkpoint::Zone, OperationError> {
        self.saved
            .as_ref()
            .and_then(|saved| saved.zone.as_ref())
            .ok_or(OperationError::Invariant("Huawei DNS zone is not resolved"))
    }

    fn request(
        &self,
        method: HttpMethod,
        path: &str,
        query: &[(&str, &str)],
        body: &[u8],
        kind: RequestKind,
    ) -> HttpRequest {
        SignedRequest {
            endpoint: &self.endpoint(),
            method,
            path,
            query,
            body,
            kind,
            project_id: self.config.project_id.as_deref(),
        }
        .sign(
            &self.config.access_key_id,
            &self.config.access_key_secret,
            &HwsDate::now(),
        )
    }

    /// Save `phase` (and `zone`, when given) and continue with `after`.
    fn save(
        &mut self,
        zone: Option<checkpoint::Zone>,
        phase: Phase,
        after: After,
    ) -> Result<ProviderEffect, OperationError> {
        let project_id = self
            .config
            .project_id
            .clone()
            .ok_or(OperationError::Invariant("Huawei project is not resolved"))?;
        let zone = zone.or_else(|| self.saved.as_ref().and_then(|saved| saved.zone.clone()));
        let checkpoint = Checkpoint {
            project_id,
            zone,
            phase,
        };
        let state = checkpoint.encode()?;
        self.saved = Some(checkpoint);
        self.stage = Stage::Saved(after);
        Ok(ProviderEffect::Checkpoint(state))
    }

    fn after(&mut self, after: After) -> Result<ProviderEffect, OperationError> {
        match after {
            After::DiscoverZones => Ok(self.discover(1)),
            After::List => self.list_recordsets(1),
            After::Write(request, kind) => {
                self.writes += 1;
                self.stage = Stage::Write(kind);
                Ok(ProviderEffect::Http(request))
            }
            After::Finish(result) => {
                self.stage = Stage::Done;
                Ok(ProviderEffect::Complete(result?))
            }
        }
    }

    fn poll(&mut self) -> Result<ProviderEffect, OperationError> {
        let until = self.read_retry.next().ok_or_else(|| {
            ProviderError::new(
                ProviderErrorCode::ProviderUnavailable,
                "Huawei DNS RRset remains pending",
                SideEffect::Unknown,
            )
        })?;
        self.stage = Stage::Poll;
        Ok(ProviderEffect::WaitUntil(until))
    }

    fn decide(&self, target: &str, observation: Observation) -> Decision {
        let context = Context {
            action: self.plan_action(),
            receipt: match &self.action {
                ProviderAction::Present(_) => None,
                ProviderAction::Cleanup(request) => Some(request.receipt.ownership),
            },
            writes_left: self.writes < MAX_WRITES,
            target,
        };
        plan::decide(context, self.phase(), observation)
    }

    /// Carry out a decision; `recordset` is the `RRset` the decision observed, if any.
    fn apply(
        &mut self,
        decision: Decision,
        recordset: Option<Recordset>,
    ) -> Result<ProviderEffect, OperationError> {
        match decision {
            Decision::Read => self.read(),
            Decision::Complete(status) => {
                self.stage = Stage::Done;
                Ok(ProviderEffect::Complete(ProviderOutcome::Cleaned(status)))
            }
            Decision::Save { phase, then } => self.save(
                None,
                phase,
                match then {
                    Then::List => After::List,
                    Then::Fail(failure) => After::Finish(Err(failure)),
                },
            ),
            Decision::Poll => self.poll(),
            Decision::Reject(error) => Err(error.into()),
            Decision::Invariant(message) => Err(OperationError::Invariant(message)),
            Decision::Present { ownership } => self.presented(ownership, recordset),
            Decision::Cleaned(status) => self.cleaned(status),
            Decision::Write { kind, desired } => self.save_write(recordset, kind, &desired),
        }
    }

    fn read(&mut self) -> Result<ProviderEffect, OperationError> {
        if self.zone().is_ok() {
            self.list_recordsets(1)
        } else if self.config.project_id.is_some() {
            Ok(self.discover(1))
        } else {
            Ok(self.discover_project())
        }
    }
}

impl ProviderOperation for Operation {
    fn advance(&mut self, event: ProviderEvent) -> Result<ProviderEffect, OperationError> {
        match (std::mem::replace(&mut self.stage, Stage::Done), event) {
            (Stage::Start, ProviderEvent::Start) => {
                let decision = self.decide("", Observation::Started);
                self.apply(decision, None)
            }
            (Stage::Project, ProviderEvent::Http(response)) => {
                self.project_response(&response.map_err(transport)?)
            }
            (Stage::ZonePage(page), ProviderEvent::Http(response)) => {
                self.parse_zones(&response.map_err(transport)?, page)
            }
            (Stage::Poll, ProviderEvent::Timer) => self.list_recordsets(1),
            (Stage::Recordsets(page), ProviderEvent::Http(response)) => {
                self.parse_recordsets(&response.map_err(transport)?, page)
            }
            (Stage::Saved(after), ProviderEvent::CheckpointSaved) => self.after(after),
            (Stage::Write(kind), ProviderEvent::Http(response)) => {
                self.finish_write(kind, response)
            }
            _ => Err(OperationError::Invariant(
                "invalid Huawei DNS state machine event",
            )),
        }
    }
}

pub(super) fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
