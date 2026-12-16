//! IAM project, zone and `RRset` reads; each complete read ends in one decision.
use crate::provider::{
    common::native::{decode, invalid},
    vendors::huawei_cloud::{
        api::{IAM_ENDPOINT, SignedRequest, hws_date, marker_from_next, payload},
        operation::{
            After, MAX_PAGES, Operation, Recordset, Stage,
            checkpoint::{Phase, Zone},
            plan::{Decision, Observation, Observed, conflict, decide},
            valid_id,
        },
        txt::{has_foreign_marker, has_marker, txt_decode, txt_encode},
        valid_project_id,
    },
};
use aster_acme_dns::{
    ProviderError, ProviderErrorCode, PublicationReceipt, SideEffect,
    operation::{
        HttpMethod, HttpResponse, OperationError, ProviderAction, ProviderEffect, ProviderOutcome,
        RequestKind,
    },
    routing::{ZoneMatch, absolute_name, longest_zone},
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;

const READ: RequestKind = RequestKind::Read;

impl Operation {
    pub(super) fn discover_project(&mut self) -> Result<ProviderEffect, OperationError> {
        self.stage = Stage::Project;
        // KeystoneListProjects filtered by the region name, which is the project name.
        // <https://support.huaweicloud.com/api-iam/iam_06_0001.html>
        let request = SignedRequest {
            endpoint: IAM_ENDPOINT,
            method: HttpMethod::Get,
            path: "/v3/projects",
            query: &[("name", self.config.region.as_str())],
            body: &[],
            kind: READ,
            project_id: None,
        }
        .sign(
            &self.config.access_key_id,
            &self.config.access_key_secret,
            &hws_date(),
        )?;
        Ok(ProviderEffect::Http(request))
    }

    pub(super) fn project_response(
        &mut self,
        response: &HttpResponse,
    ) -> Result<ProviderEffect, OperationError> {
        #[derive(Deserialize)]
        struct IamProject {
            id: String,
            name: String,
        }
        let body = payload(response, READ)?;
        let projects: Vec<IamProject> =
            decode(body.get("projects").cloned().unwrap_or_default(), READ)?;
        let mut matches = projects
            .into_iter()
            .filter(|project| project.name == self.config.region)
            .collect::<Vec<_>>();
        if matches.len() != 1 || !valid_project_id(&matches[0].id) {
            return Err(ProviderError::new(
                ProviderErrorCode::RecordConflict,
                "Huawei IAM project discovery returned zero or multiple projects for this region",
                SideEffect::None,
            )
            .into());
        }
        self.config.project_id = Some(matches.remove(0).id.to_ascii_lowercase());
        self.save(None, Phase::Resolved, After::DiscoverZones)
    }

    pub(super) fn discover(&mut self, page: usize) -> Result<ProviderEffect, OperationError> {
        if page == 1 {
            self.zones.clear();
            self.next_marker = None;
        }
        let marker = self.next_marker.clone().unwrap_or_default();
        self.stage = Stage::ZonePage(page);
        // ListPublicZones pages hold at most 500 zones and continue from `marker`.
        // <https://support.huaweicloud.com/api-dns/dns_api_62003.html>
        let request = self.request(
            HttpMethod::Get,
            "/v2/zones",
            &[
                ("type", "public"),
                ("limit", "500"),
                ("marker", marker.as_str()),
            ],
            &[],
            READ,
        )?;
        Ok(ProviderEffect::Http(request))
    }

    pub(super) fn parse_zones(
        &mut self,
        response: &HttpResponse,
        page: usize,
    ) -> Result<ProviderEffect, OperationError> {
        let body = payload(response, READ)?;
        let entries: Vec<Zone> = decode(body.get("zones").cloned().unwrap_or_default(), READ)?;
        if page > MAX_PAGES || entries.len() > 500 || self.zones.len() + entries.len() > 10000 {
            return Err(invalid(READ).into());
        }
        for zone in entries {
            let name = absolute_name(&zone.name).map_err(|_| invalid(READ))?;
            if !valid_id(&zone.id) || self.zones.iter().any(|prior| prior.id == zone.id) {
                return Err(invalid(READ).into());
            }
            self.zones.push(Zone { id: zone.id, name });
        }
        if self.next_page(&body, page)? {
            return self.discover(page + 1);
        }
        let owner = absolute_name(&self.record().name).map_err(|_| invalid(READ))?;
        let zone = longest_zone(&self.zones, |zone: &Zone| zone.name.as_str(), &owner)
            .map_err(|error| {
                ProviderError::new(
                    match error {
                        ZoneMatch::NotFound => ProviderErrorCode::ZoneNotFound,
                        ZoneMatch::Ambiguous => ProviderErrorCode::ZoneAmbiguous,
                    },
                    "Huawei DNS zone discovery was missing or ambiguous",
                    SideEffect::None,
                )
            })?
            .clone();
        self.zones.clear();
        let phase = self.phase().clone();
        self.save(Some(zone), phase, After::List)
    }

    /// Follow `links.next` within the bounds; `true` when another page was queued.
    fn next_page(&mut self, body: &Value, page: usize) -> Result<bool, OperationError> {
        let Some(next) = body
            .pointer("/links/next")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            return Ok(false);
        };
        if page >= MAX_PAGES {
            return Err(invalid(READ).into());
        }
        let marker = marker_from_next(next, &self.endpoint())?;
        if self.next_marker.as_ref() == Some(&marker) {
            return Err(invalid(READ).into());
        }
        self.next_marker = Some(marker);
        Ok(true)
    }

    pub(super) fn list_recordsets(
        &mut self,
        page: usize,
    ) -> Result<ProviderEffect, OperationError> {
        if page == 1 {
            self.recordsets.clear();
            self.next_marker = None;
        }
        let zone_id = self.zone()?.id.clone();
        let marker = self.next_marker.clone().unwrap_or_default();
        self.stage = Stage::Recordsets(page);
        // ListRecordSetsByZone with exact name and type matching.
        // <https://support.huaweicloud.com/api-dns/ListRecordSetsByZone.html>
        let request = self.request(
            HttpMethod::Get,
            &format!("/v2/zones/{zone_id}/recordsets"),
            &[
                ("name", self.record().name.trim_end_matches('.')),
                ("type", "TXT"),
                ("search_mode", "equal"),
                ("limit", "500"),
                ("marker", marker.as_str()),
            ],
            &[],
            READ,
        )?;
        Ok(ProviderEffect::Http(request))
    }

    pub(super) fn parse_recordsets(
        &mut self,
        response: &HttpResponse,
        page: usize,
    ) -> Result<ProviderEffect, OperationError> {
        let body = payload(response, READ)?;
        if page > MAX_PAGES {
            return Err(invalid(READ).into());
        }
        let entries: Vec<Recordset> =
            decode(body.get("recordsets").cloned().unwrap_or_default(), READ)?;
        let zone_id = self.zone()?.id.clone();
        for entry in &entries {
            // The documented TTL range is 1..=2147483647.
            // <https://support.huaweicloud.com/api-dns/CreateRecordSet.html>
            if !valid_id(&entry.id)
                || entry.zone_id != zone_id
                || entry.ttl == 0
                || entry.ttl > 2_147_483_647
                || absolute_name(&entry.name).is_err()
                || self.recordsets.iter().any(|prior| prior.id == entry.id)
                || entry.records.len() > 1000
            {
                return Err(invalid(READ).into());
            }
        }
        if entries.len() > 500 || self.recordsets.len() + entries.len() > 10000 {
            return Err(invalid(READ).into());
        }
        self.recordsets.extend(entries);
        if self.next_page(&body, page)? {
            return self.list_recordsets(page + 1);
        }
        let owner = absolute_name(&self.record().name).map_err(|_| invalid(READ))?;
        let mut found = std::mem::take(&mut self.recordsets)
            .into_iter()
            .filter(|recordset| {
                absolute_name(&recordset.name).ok().as_deref() == Some(&owner)
                    && recordset.kind == "TXT"
                    // The v2 API has no lines; line-aware listings name the default
                    // line `default_view`.
                    // <https://support.huaweicloud.com/api-dns/zh-cn_topic_0085546214.html>
                    && recordset
                        .line
                        .as_deref()
                        .is_none_or(|line| line == "default_view")
            })
            .collect::<Vec<_>>();
        if found.len() > 1 {
            return Err(conflict("multiple Huawei TXT RRsets match the owner").into());
        }
        let recordset = found.pop();
        let observation = self.observe(recordset.as_ref())?;
        let target = txt_encode(&self.record().value);
        match decide(self.plan_action(), observation, self.phase(), &target) {
            Decision::Poll => self.poll(),
            Decision::Reject(error) => Err(error.into()),
            Decision::Present { ownership } => {
                let recordset = recordset.ok_or(OperationError::Invariant(
                    "Huawei presence decided without an RRset",
                ))?;
                let outcome = ProviderOutcome::Presented(PublicationReceipt {
                    record_id: recordset.id.clone(),
                    ownership,
                    effective_ttl_seconds: Some(recordset.ttl),
                });
                self.save(
                    None,
                    Phase::Presented {
                        recordset_id: recordset.id,
                        ownership,
                    },
                    After::Finish(Ok(outcome)),
                )
            }
            Decision::Cleaned(status) => {
                let ProviderAction::Cleanup(request) = &self.action else {
                    return Err(OperationError::Invariant(
                        "cleanup decided for a publication",
                    ));
                };
                let recordset_id = request.receipt.record_id.clone();
                self.save(
                    None,
                    Phase::Cleaned {
                        recordset_id,
                        status,
                    },
                    After::Finish(Ok(ProviderOutcome::Cleaned(status))),
                )
            }
            Decision::Write { kind, desired } => self.save_write(recordset, kind, &desired),
        }
    }

    /// Reduce the owner's TXT `RRset` to the facts the decision table reads.
    fn observe(&self, recordset: Option<&Recordset>) -> Result<Observation, OperationError> {
        let Some(recordset) = recordset else {
            return Ok(Observation::Missing);
        };
        // Status values: ACTIVE, PENDING_CREATE/UPDATE/DELETE/FREEZE/DISABLE, FREEZE,
        // ILLEGAL, POLICE, DISABLE, ERROR.
        // <https://support.huaweicloud.com/api-dns/ListRecordSetsByZone.html>
        if recordset.status.starts_with("PENDING_") {
            return Ok(Observation::Pending);
        }
        if recordset.status != "ACTIVE" {
            return Ok(Observation::Inactive);
        }
        let values = recordset.records.iter().cloned().collect::<BTreeSet<_>>();
        let mut matching = Vec::new();
        for wire in &values {
            // Reject malformed TXT observations rather than rewriting a lossy set.
            let logical = txt_decode(wire).ok_or_else(|| invalid(READ))?;
            if logical == self.record().value.as_bytes() {
                matching.push(wire.clone());
            }
        }
        if matching.len() > 1 {
            return Err(invalid(READ).into());
        }
        let marker = self.marker();
        Ok(Observation::Found(Observed {
            id: recordset.id.clone(),
            values,
            matching: matching.pop(),
            owned: has_marker(&recordset.description, &marker),
            foreign: has_foreign_marker(&recordset.description, &marker),
        }))
    }
}
