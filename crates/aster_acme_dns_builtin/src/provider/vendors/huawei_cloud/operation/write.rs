//! `RRset` writes: intent first, then the request, then a read that confirms it.
use crate::provider::{
    common::native::{decode, invalid, transport},
    vendors::huawei_cloud::{
        api::payload,
        operation::{
            After, MAX_WRITES, Operation, Recordset,
            checkpoint::Phase,
            plan::WriteKind,
            valid_id,
        },
        txt::{add_marker, remove_marker},
    },
};
use aster_acme_dns::{
    ProviderError, ProviderErrorCode, SideEffect,
    backend::configuration_error,
    operation::{
        HttpFailure, HttpMethod, HttpResponse, OperationError, ProviderAction,
        ProviderEffect, RequestKind,
    },
    routing::absolute_name,
};
use serde::Serialize;
use std::collections::BTreeSet;

const WRITE: RequestKind = RequestKind::Mutation;

#[derive(Serialize)]
struct RecordsetCreateBody<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<u32>,
    records: &'a BTreeSet<String>,
    description: &'a str,
}

#[derive(Serialize)]
struct RecordsetUpdateBody<'a> {
    records: &'a BTreeSet<String>,
    description: &'a str,
}

impl Operation {
    /// Prepare the request, save the intent, then send it.
    pub(super) fn save_write(
        &mut self,
        recordset: Option<Recordset>,
        kind: WriteKind,
        desired: &BTreeSet<String>,
    ) -> Result<ProviderEffect, OperationError> {
        let zone_id = self.zone()?.id.clone();
        let marker = self.marker();
        let cleanup = matches!(self.action, ProviderAction::Cleanup(_));
        let current = recordset
            .as_ref()
            .map_or("", |recordset| recordset.description.as_str());
        let description = if cleanup {
            remove_marker(current, &marker)
        } else {
            add_marker(current, &marker)?
        };
        let recordset_id = recordset.map(|recordset| recordset.id);
        let existing = || {
            recordset_id
                .as_deref()
                .ok_or(OperationError::Invariant("Huawei RRset write without an RRset"))
        };
        let request = match kind {
            WriteKind::Create => {
                let owner = absolute_name(&self.record().name)
                    .map_err(|_| configuration_error("invalid Huawei DNS owner"))?;
                let body = serde_json::to_vec(&RecordsetCreateBody {
                    name: &owner,
                    kind: "TXT",
                    // CreateRecordSet's `ttl` is optional (default 300, range
                    // 1~2147483647), so the DNS service's default omits it and requested
                    // values are capped at the documented maximum.
                    // <https://support.huaweicloud.com/api-dns/CreateRecordSet.html>
                    ttl: self
                        .record()
                        .ttl_seconds
                        .seconds()
                        .map(|ttl| ttl.min(2_147_483_647)),
                    records: desired,
                    description: &description,
                })
                .map_err(|_| configuration_error("cannot encode Huawei DNS request"))?;
                self.request(
                    HttpMethod::Post,
                    &format!("/v2/zones/{zone_id}/recordsets"),
                    &[],
                    &body,
                    WRITE,
                )?
            }
            WriteKind::Update => {
                let body = serde_json::to_vec(&RecordsetUpdateBody {
                    records: desired,
                    description: &description,
                })
                .map_err(|_| configuration_error("cannot encode Huawei DNS request"))?;
                self.request(
                    HttpMethod::Put,
                    &format!("/v2/zones/{zone_id}/recordsets/{}", existing()?),
                    &[],
                    &body,
                    WRITE,
                )?
            }
            WriteKind::Delete => self.request(
                HttpMethod::Delete,
                &format!("/v2/zones/{zone_id}/recordsets/{}", existing()?),
                &[],
                &[],
                WRITE,
            )?,
        };
        let phase = if cleanup {
            Phase::CleanupIntent {
                recordset_id: existing()?.to_owned(),
            }
        } else {
            Phase::PresentIntent { recordset_id }
        };
        self.save(None, phase, After::Write(request, kind))
    }

    pub(super) fn finish_write(
        &mut self,
        kind: WriteKind,
        response: Result<HttpResponse, HttpFailure>,
    ) -> Result<ProviderEffect, OperationError> {
        let response = match response {
            Ok(response) => response,
            Err(failure) => return self.write_failure(transport(failure)),
        };
        if response.status / 100 != 2 {
            let failure = payload(&response, WRITE)
                .err()
                .ok_or_else(|| invalid(WRITE))?;
            return self.write_failure(failure);
        }
        let saved_id = self.phase().recordset_id().map(str::to_owned);
        let recordset_id = if kind == WriteKind::Delete {
            saved_id.ok_or(OperationError::Invariant("Huawei delete without an RRset"))?
        } else {
            let observed: Recordset = decode(payload(&response, WRITE)?, WRITE)?;
            if !valid_id(&observed.id)
                || observed.zone_id != self.zone()?.id
                || absolute_name(&observed.name).ok() != absolute_name(&self.record().name).ok()
                || observed.kind != "TXT"
                || saved_id.is_some_and(|id| id != observed.id)
            {
                return Err(invalid(WRITE).into());
            }
            observed.id
        };
        // An accepted write is not a receipt: re-read until the RRset is active.
        let phase = match self.action {
            ProviderAction::Present(_) => Phase::PresentIntent {
                recordset_id: Some(recordset_id),
            },
            ProviderAction::Cleanup(_) => Phase::CleanupWritten { recordset_id },
        };
        self.save(None, phase, After::List)
    }

    /// A refused publication write is saved; a structured conflict is re-read a few times.
    fn write_failure(&mut self, failure: ProviderError) -> Result<ProviderEffect, OperationError> {
        if failure.side_effect != SideEffect::None
            || !matches!(self.action, ProviderAction::Present(_))
        {
            return Err(failure.into());
        }
        let after = if failure.code == ProviderErrorCode::RecordConflict && self.writes < MAX_WRITES {
            After::List
        } else {
            After::Finish(Err(failure))
        };
        self.save(None, Phase::Rejected, after)
    }
}
