//! Zone resolution before any record is read: complete discovery or the pinned zone.
use crate::provider::common::individual::{
    api::{IndividualApi, Page, Zone, ZoneSource},
    lifecycle::{Operation, Scan, Stage},
};
use crate::provider::common::native::invalid;
use aster_acme_dns::{
    ProviderError, ProviderErrorCode, SideEffect,
    backend::configuration_error,
    operation::{HttpResponse, OperationError, ProviderEffect, RequestKind},
    routing::{ZoneMatch, longest_zone},
};

impl<A: IndividualApi> Operation<A> {
    pub(super) fn resolve_zone(&mut self) -> Result<ProviderEffect, OperationError> {
        match self.api.zone_source() {
            ZoneSource::Discover => self.discover(1),
            ZoneSource::Pinned(api) => {
                let request = api.pinned()?;
                Ok(self.http(request, Stage::PinnedZone))
            }
        }
    }

    fn discover(&mut self, page: u32) -> Result<ProviderEffect, OperationError> {
        let request = self.api.discover(page)?;
        Ok(self.http(request, Stage::Zones(page)))
    }

    pub(super) fn discovered(
        &mut self,
        response: HttpResponse,
        page: u32,
    ) -> Result<ProviderEffect, OperationError> {
        let Page { entries, total } = self.api.zones(response, page)?;
        let more = self.has_more(page, entries.len(), total)?;
        for zone in entries {
            if !self.scan.seen.insert(zone.id.clone()) {
                return Err(invalid(RequestKind::Read).into());
            }
            self.scan.zones.push(zone);
        }
        if more {
            return self.discover(page + 1);
        }
        let zones = std::mem::take(&mut self.scan.zones);
        let zone = longest_zone(&zones, |zone: &Zone| zone.name.as_str(), &self.owner)
            .map_err(|error| match error {
                ZoneMatch::NotFound => ProviderError::new(
                    ProviderErrorCode::ZoneNotFound,
                    "no DNS zone contains the publication target",
                    SideEffect::None,
                ),
                ZoneMatch::Ambiguous => ProviderError::new(
                    ProviderErrorCode::ZoneAmbiguous,
                    "multiple DNS zones match the publication target",
                    SideEffect::None,
                ),
            })?
            .clone();
        self.resolved(zone)
    }

    pub(super) fn pinned(
        &mut self,
        response: HttpResponse,
    ) -> Result<ProviderEffect, OperationError> {
        let ZoneSource::Pinned(api) = self.api.zone_source() else {
            return Err(OperationError::Invariant(
                "pinned zone response without a pinned zone",
            ));
        };
        let zone = api.pinned_zone(response)?;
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
        if self
            .expected_zone
            .as_ref()
            .is_some_and(|expected| !expected.eq_ignore_ascii_case(&zone.id))
        {
            return Err(configuration_error(
                "the DNS zone saved by this publication is no longer the zone that contains it",
            )
            .into());
        }
        self.scan = Scan::default();
        self.zone = Some(zone);
        self.checkpoint(Stage::ZoneSaved)
    }
}
