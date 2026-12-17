//! Zone resolution before any record is read: complete discovery, exact lookup by
//! candidate name, or the pinned zone.
use crate::provider::common::individual::{
    api::{IndividualApi, Page, Zone, ZoneList, ZoneLookup, ZoneSource},
    lifecycle::{Operation, Scan, Stage},
};
use crate::provider::common::native::invalid;
use aster_acme_dns::{
    ProviderError, ProviderErrorCode, SideEffect,
    operation::LocalFailure,
    operation::{HttpResponse, OperationError, ProviderEffect, RequestKind},
    routing::{ZoneMatch, longest_zone},
};

fn not_found() -> ProviderError {
    ProviderError::new(
        ProviderErrorCode::ZoneNotFound,
        "no DNS zone contains the publication target",
        SideEffect::None,
    )
}

fn ambiguous() -> ProviderError {
    ProviderError::new(
        ProviderErrorCode::ZoneAmbiguous,
        "multiple DNS zones match the publication target",
        SideEffect::None,
    )
}

/// The next shorter candidate, or `None` when only a top-level name would remain.
fn parent(candidate: &str) -> Option<&str> {
    let (_, parent) = candidate.split_once('.')?;
    // Absolute names end with the root dot: "com." is a single label.
    parent.trim_end_matches('.').contains('.').then_some(parent)
}

impl<A: IndividualApi> Operation<A> {
    pub(super) fn resolve_zone(&mut self) -> Result<ProviderEffect, OperationError> {
        match self.api.zone_source()? {
            ZoneSource::Discover(list) => self.discover(1, list),
            ZoneSource::ByName(lookup) => {
                if !self.owner.trim_end_matches('.').contains('.') {
                    return Err(not_found().into());
                }
                let owner = self.owner.clone();
                self.look_up(owner, lookup)
            }
            ZoneSource::Pinned { request, parse } => {
                Ok(self.http(request, Stage::PinnedZone(parse)))
            }
        }
    }

    fn discover(&mut self, page: u32, list: ZoneList<A>) -> Result<ProviderEffect, OperationError> {
        let request = (list.request)(&self.api, page)?;
        Ok(self.http(request, Stage::Zones { page, list }))
    }

    pub(super) fn discovered(
        &mut self,
        response: HttpResponse,
        page: u32,
        list: ZoneList<A>,
    ) -> Result<ProviderEffect, OperationError> {
        let Page { entries, total } = (list.parse)(&self.api, response, page)?;
        let more = self.has_more(page, entries.len(), total)?;
        for zone in entries {
            if !self.scan.seen.insert(zone.id.clone()) {
                return Err(invalid(RequestKind::Read).into());
            }
            self.scan.zones.push(zone);
        }
        if more {
            return self.discover(page + 1, list);
        }
        let zones = std::mem::take(&mut self.scan.zones);
        let zone = longest_zone(&zones, |zone: &Zone| zone.name.as_str(), &self.owner)
            .map_err(|error| match error {
                ZoneMatch::NotFound => not_found(),
                ZoneMatch::Ambiguous => ambiguous(),
            })?
            .clone();
        self.resolved(zone)
    }

    /// Ask for `candidate`; walking from the full owner down, the first name that exists
    /// is the longest containing zone. A top-level name is never asked for.
    fn look_up(
        &mut self,
        candidate: String,
        lookup: ZoneLookup<A>,
    ) -> Result<ProviderEffect, OperationError> {
        let request = (lookup.request)(&self.api, &candidate)?;
        Ok(self.http(request, Stage::ZoneByName { candidate, lookup }))
    }

    pub(super) fn looked_up(
        &mut self,
        response: HttpResponse,
        candidate: &str,
        lookup: ZoneLookup<A>,
    ) -> Result<ProviderEffect, OperationError> {
        let mut zones = (lookup.parse)(&self.api, response)?;
        let zone = match zones.len() {
            0 => {
                let next = parent(candidate).ok_or_else(not_found)?.to_owned();
                return self.look_up(next, lookup);
            }
            1 => zones.remove(0),
            _ => return Err(ambiguous().into()),
        };
        if zone.name != candidate {
            return Err(invalid(RequestKind::Read).into());
        }
        self.resolved(zone)
    }

    pub(super) fn pinned(&mut self, zone: Zone) -> Result<ProviderEffect, OperationError> {
        if zone.relative(&self.owner).is_none() {
            return Err(ProviderError::new(
                ProviderErrorCode::ZoneNotFound,
                "the configured DNS zone does not contain the publication target",
                SideEffect::None,
            )
            .into());
        }
        self.resolved(zone)
    }

    /// Persist the zone with the pending phase before any record is read.
    fn resolved(&mut self, zone: Zone) -> Result<ProviderEffect, OperationError> {
        // TODO(v0.1.0-beta.1): remove with `factory::LegacyResume`.
        if self
            .legacy_zone
            .as_ref()
            .is_some_and(|expected| !expected.eq_ignore_ascii_case(&zone.id))
        {
            return Err(OperationError::Local(LocalFailure::Configuration(
                "the DNS zone saved by this publication is no longer the zone that contains it",
            )));
        }
        self.scan = Scan::default();
        self.zone = Some(zone);
        self.checkpoint(Stage::ZoneSaved)
    }
}
