//! Executor for individual-record publications: I/O, pagination and persistence around
//! the pure decisions in `decision`.
mod discovery;
pub(in crate::provider) mod factory;
use crate::provider::common::{
    individual::{
        api::{BeforeCreate, IndividualApi, Marking, Parse, Record, Zone, ZoneList, ZoneLookup},
        decision::{
            Context, Decision, Facts, Listing, Mark, MarkerState, Observation, Outcome, Phase,
            Then, next,
        },
    },
    marker::marked_id,
    native::{invalid, transport},
    retry::ReadRetry,
};
use aster_acme_dns::{
    DnsRecord, ProviderError, PublicationReceipt, RecordOwnership,
    operation::{
        HttpRequest, HttpResponse, OperationError, ProviderAction, ProviderEffect, ProviderEvent,
        ProviderOperation, ProviderOutcome, RecoveryState, RequestKind,
    },
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};
const MAX_PAGES: u32 = 100;

pub(in crate::provider) struct IndividualFactory<A>(pub Arc<A>);

/// Saved publication state; the serialized form is the published checkpoint format.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    zone: Zone,
    phase: Phase,
}

/// What the executor waits for. Stages that wait for a vendor response carry the
/// vendor's parser, so a response is never matched against a capability again.
enum Stage<A: IndividualApi> {
    Start,
    Zones {
        page: u32,
        list: ZoneList<A>,
    },
    ZoneByName {
        candidate: String,
        lookup: ZoneLookup<A>,
    },
    PinnedZone(Parse<A, Zone>),
    /// The create-time zone read; `phase` is saved once the facts are known.
    ZoneRead {
        parse: fn(&A, HttpResponse, &Zone) -> Result<A::ZoneFacts, ProviderError>,
        phase: Phase,
    },
    List(u32),
    Inspect,
    Waiting,
    ZoneSaved,
    Saved(After<A>),
    Create,
    Remark(Parse<A, ()>),
    Delete,
    Done,
}

/// What follows a durably saved checkpoint.
enum After<A> {
    Read,
    Finish(Result<Outcome, ProviderError>),
    /// A write built before its intent was saved.
    Send(HttpRequest, Sent<A>),
}

/// The write in flight.
enum Sent<A> {
    Create,
    Remark(Parse<A, ()>),
    Delete,
}

impl<A: IndividualApi> Sent<A> {
    fn stage(self) -> Stage<A> {
        match self {
            Self::Create => Stage::Create,
            Self::Remark(parse) => Stage::Remark(parse),
            Self::Delete => Stage::Delete,
        }
    }
}

/// Paged reads accumulate here until the listing is complete.
#[derive(Default)]
struct Scan {
    seen: BTreeSet<String>,
    total: Option<u32>,
    zones: Vec<Zone>,
    listing: Listing,
}

struct Operation<A: IndividualApi> {
    api: Arc<A>,
    action: ProviderAction,
    owner: String,
    marker: String,
    marking: Marking<A>,
    /// Known once resolved or loaded from a checkpoint.
    zone: Option<Zone>,
    // TODO(v0.1.0-beta.1): remove with `factory::LegacyResume`.
    /// Zone ID a converted alpha.4 checkpoint expects zone resolution to find again.
    legacy_zone: Option<String>,
    phase: Phase,
    stage: Stage<A>,
    scan: Scan,
    /// Read before the first create of this operation; never saved.
    zone_facts: Option<A::ZoneFacts>,
    read_retry: ReadRetry,
}

impl<A: IndividualApi> Operation<A> {
    fn record(&self) -> &DnsRecord {
        match &self.action {
            ProviderAction::Present(record) => record,
            ProviderAction::Cleanup(request) => &request.record,
        }
    }

    fn zone(&self) -> Result<&Zone, OperationError> {
        self.zone
            .as_ref()
            .ok_or(OperationError::Invariant("DNS zone is not resolved"))
    }

    fn relative(&self) -> Result<&str, OperationError> {
        self.zone()?
            .relative(&self.owner)
            .ok_or(OperationError::Invariant(
                "DNS zone does not contain the owner",
            ))
    }

    fn context(&self) -> Context {
        let (cleanup, receipt) = match &self.action {
            ProviderAction::Present(_) => (false, None),
            ProviderAction::Cleanup(request) => (true, Some(request.receipt.ownership)),
        };
        Context {
            cleanup,
            mark: mark(&self.marking),
            receipt,
            retry: self.read_retry.available(),
        }
    }

    fn http(&mut self, request: HttpRequest, next: Stage<A>) -> ProviderEffect {
        self.stage = next;
        ProviderEffect::Http(request)
    }

    fn checkpoint(&mut self, next: Stage<A>) -> Result<ProviderEffect, OperationError> {
        let checkpoint = Checkpoint {
            zone: self.zone()?.clone(),
            phase: self.phase.clone(),
        };
        let data = serde_json::to_value(&checkpoint)
            .map_err(|_| OperationError::Invariant("cannot encode DNS record checkpoint"))?;
        self.stage = next;
        Ok(ProviderEffect::Checkpoint(RecoveryState {
            version: 1,
            data,
        }))
    }

    fn decide(&mut self, observation: Observation) -> Result<ProviderEffect, OperationError> {
        match next(self.context(), &self.phase, observation) {
            Decision::Read => self.read(),
            Decision::Wait => {
                let until = self
                    .read_retry
                    .next()
                    .ok_or(OperationError::Invariant("read retry budget exhausted"))?;
                self.stage = Stage::Waiting;
                Ok(ProviderEffect::WaitUntil(until))
            }
            Decision::Save { phase, then } => self.save(phase, then),
            Decision::Finish(result) => self.finish(result),
            Decision::Invariant(message) => Err(OperationError::Invariant(message)),
        }
    }

    /// Persist `phase`, then do `then`. A write is built first, so a request that cannot
    /// be built leaves no saved intent behind.
    fn save(&mut self, phase: Phase, then: Then) -> Result<ProviderEffect, OperationError> {
        let after = match then {
            Then::Read => After::Read,
            Then::Finish(result) => After::Finish(result),
            Then::Create => {
                let Some(facts) = &self.zone_facts else {
                    return self.before_create(phase);
                };
                let request = self.api.create(
                    self.zone()?,
                    self.relative()?,
                    self.record(),
                    &self.marker,
                    facts,
                )?;
                After::Send(request, Sent::Create)
            }
            Then::Remark => {
                let id = phase
                    .record_id()
                    .ok_or(OperationError::Invariant("remark without a record"))?;
                // The decision table only asks to remark when the vendor marks after create.
                let Marking::AfterCreate(remark) = &self.marking else {
                    return Err(OperationError::Invariant(
                        "remark requested for an inline-marked record",
                    ));
                };
                let request = (remark.request)(&self.api, id, &self.marker)?;
                After::Send(request, Sent::Remark(remark.parse))
            }
            Then::Delete => {
                let id = phase
                    .record_id()
                    .ok_or(OperationError::Invariant("delete without a record"))?;
                After::Send(self.api.delete(self.zone()?, id)?, Sent::Delete)
            }
        };
        self.phase = phase;
        self.checkpoint(Stage::Saved(after))
    }

    /// The first create of this operation, including one resumed from any saved phase:
    /// get the vendor's zone facts, then save `phase` with the create.
    fn before_create(&mut self, phase: Phase) -> Result<ProviderEffect, OperationError> {
        match self.api.before_create(self.zone()?)? {
            BeforeCreate::Ready(facts) => {
                self.zone_facts = Some(facts);
                self.save(phase, Then::Create)
            }
            BeforeCreate::ReadZone { request, parse } => {
                Ok(self.http(request, Stage::ZoneRead { parse, phase }))
            }
        }
    }

    fn finish(
        &mut self,
        result: Result<Outcome, ProviderError>,
    ) -> Result<ProviderEffect, OperationError> {
        self.stage = Stage::Done;
        Ok(ProviderEffect::Complete(match result? {
            Outcome::Presented { record, ownership } => {
                ProviderOutcome::Presented(PublicationReceipt {
                    record_id: record.id,
                    effective_ttl_seconds: Some(record.ttl),
                    ownership,
                })
            }
            Outcome::Cleaned(status) => ProviderOutcome::Cleaned(status),
        }))
    }

    fn read(&mut self) -> Result<ProviderEffect, OperationError> {
        if let Some(id) = self.phase.record_id() {
            let request = self.api.inspect(self.zone()?, id)?;
            return Ok(self.http(request, Stage::Inspect));
        }
        self.scan = Scan::default();
        let request = self.api.list(self.zone()?, self.relative()?, 1)?;
        Ok(self.http(request, Stage::List(1)))
    }

    fn facts(&self, record: Record) -> Result<Facts, OperationError> {
        let marker = match record.marker.as_deref() {
            None | Some("") => MarkerState::Absent,
            Some(marker) => match marked_id(A::MARKER_PREFIX, marker) {
                Some(id) if id == self.record().publication_id.as_str() => MarkerState::Ours,
                Some(_) => MarkerState::OtherPublication,
                None => MarkerState::Operator,
            },
        };
        Ok(Facts {
            same_value: record.relative_name.eq_ignore_ascii_case(self.relative()?)
                && record.kind == "TXT"
                && record.value == self.record().value,
            id: record.id,
            default_line: record.default_line,
            enabled: record.enabled,
            ttl: record.ttl,
            marker,
        })
    }

    fn listed(
        &mut self,
        response: HttpResponse,
        page: u32,
    ) -> Result<ProviderEffect, OperationError> {
        let page_records = self.api.records(response, self.zone()?, page)?;
        let more = self.has_more(page, page_records.entries.len(), page_records.total)?;
        let mark = mark(&self.marking);
        for record in page_records.entries {
            if !A::valid_record_id(&record.id) || !self.scan.seen.insert(record.id.clone()) {
                return Err(invalid(RequestKind::Read).into());
            }
            let facts = self.facts(record)?;
            if !self.scan.listing.add(mark, facts) {
                return Err(invalid(RequestKind::Read).into());
            }
        }
        if more {
            let request = self.api.list(self.zone()?, self.relative()?, page + 1)?;
            return Ok(self.http(request, Stage::List(page + 1)));
        }
        let listing = std::mem::take(&mut self.scan.listing);
        self.decide(Observation::Listed(listing))
    }

    fn inspected(&mut self, response: HttpResponse) -> Result<ProviderEffect, OperationError> {
        let record = self
            .api
            .inspected(response, self.zone()?)?
            .map(|record| self.facts(record))
            .transpose()?;
        self.decide(Observation::Inspected(record))
    }

    /// Validate page bookkeeping; `true` when another page follows.
    fn has_more(&mut self, page: u32, len: usize, total: u32) -> Result<bool, OperationError> {
        let offset = (page - 1) * A::PAGE_SIZE;
        let expected = total.saturating_sub(offset).min(A::PAGE_SIZE);
        if total > MAX_PAGES * A::PAGE_SIZE
            || self.scan.total.is_some_and(|previous| previous != total)
            || usize::try_from(expected).ok() != Some(len)
        {
            return Err(invalid(RequestKind::Read).into());
        }
        self.scan.total = Some(total);
        Ok(total > offset + A::PAGE_SIZE)
    }
}

const fn mark<A>(marking: &Marking<A>) -> Mark {
    match marking {
        Marking::Inline => Mark::Inline,
        Marking::AfterCreate(_) => Mark::AfterCreate,
    }
}

impl<A: IndividualApi> ProviderOperation for Operation<A> {
    fn advance(&mut self, event: ProviderEvent) -> Result<ProviderEffect, OperationError> {
        match (std::mem::replace(&mut self.stage, Stage::Done), event) {
            // A borrowed value is retained without reading anything, zone included.
            (Stage::Start, ProviderEvent::Start)
                if self.zone.is_some()
                    || self.context().receipt == Some(RecordOwnership::Preexisting) =>
            {
                self.decide(Observation::Resumed)
            }
            (Stage::Start, ProviderEvent::Start) => self.resolve_zone(),
            (Stage::Zones { page, list }, ProviderEvent::Http(response)) => {
                self.discovered(response.map_err(transport)?, page, list)
            }
            (Stage::ZoneByName { candidate, lookup }, ProviderEvent::Http(response)) => {
                self.looked_up(response.map_err(transport)?, &candidate, lookup)
            }
            (Stage::PinnedZone(parse), ProviderEvent::Http(response)) => {
                let zone = parse(&self.api, response.map_err(transport)?)?;
                self.pinned(zone)
            }
            (Stage::ZoneRead { parse, phase }, ProviderEvent::Http(response)) => {
                let facts = parse(&self.api, response.map_err(transport)?, self.zone()?)?;
                self.zone_facts = Some(facts);
                self.save(phase, Then::Create)
            }
            (Stage::List(page), ProviderEvent::Http(response)) => {
                self.listed(response.map_err(transport)?, page)
            }
            (Stage::Inspect, ProviderEvent::Http(response)) => {
                self.inspected(response.map_err(transport)?)
            }
            (Stage::Waiting, ProviderEvent::Timer) => self.read(),
            (Stage::ZoneSaved, ProviderEvent::CheckpointSaved) => self.decide(Observation::Resumed),
            (Stage::Saved(after), ProviderEvent::CheckpointSaved) => match after {
                After::Read => self.read(),
                After::Finish(result) => self.finish(result),
                After::Send(request, sent) => Ok(self.http(request, sent.stage())),
            },
            (Stage::Create, ProviderEvent::Http(response)) => {
                let created = response
                    .map_err(transport)
                    .and_then(|response| self.api.created(response))
                    .and_then(|id| {
                        if A::valid_record_id(&id) {
                            Ok(id)
                        } else {
                            Err(invalid(RequestKind::Mutation))
                        }
                    });
                self.decide(Observation::Created(created))
            }
            (Stage::Remark(parse), ProviderEvent::Http(response)) => {
                parse(&self.api, response.map_err(transport)?)?;
                self.decide(Observation::Remarked)
            }
            (Stage::Delete, ProviderEvent::Http(response)) => {
                let id = self
                    .phase
                    .record_id()
                    .ok_or(OperationError::Invariant("delete without a record"))?;
                let status = self.api.deleted(response.map_err(transport)?, id)?;
                self.decide(Observation::Deleted(status))
            }
            _ => Err(OperationError::Invariant(
                "invalid DNS record operation event",
            )),
        }
    }
}

/// Receipt ownership must be backed by the saved phase before cleanup touches DNS.
fn cleanup_backed(ownership: RecordOwnership, phase: &Phase, record_id: &str) -> bool {
    ownership == RecordOwnership::Preexisting
        || matches!(
            phase,
            Phase::Created { id } | Phase::Marked { id } | Phase::DeleteIntent { id }
                if id == record_id
        )
}
