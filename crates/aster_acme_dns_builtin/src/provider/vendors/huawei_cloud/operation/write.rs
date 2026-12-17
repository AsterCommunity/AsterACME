//! `RRset` writes: intent first, then the request, then a read that confirms it.
use crate::provider::{
    common::native::{decode, invalid, transport},
    vendors::huawei_cloud::{
        api::{payload, request_ttl},
        operation::{
            After, Operation, Recordset,
            checkpoint::Phase,
            plan::{Observation, WriteKind},
            valid_id,
        },
        txt::{add_marker, remove_marker},
    },
};
use aster_acme_dns::{
    ProviderError,
    operation::{
        HttpFailure, HttpMethod, HttpResponse, OperationError, ProviderAction, ProviderEffect,
        RequestKind,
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
            recordset_id.as_deref().ok_or(OperationError::Invariant(
                "Huawei RRset write without an RRset",
            ))
        };
        let request = match kind {
            WriteKind::Create => {
                // The owner was checked when the operation started.
                let owner = absolute_name(&self.record().name)
                    .map_err(|_| OperationError::Invariant("invalid Huawei DNS owner"))?;
                let body = serde_json::to_vec(&RecordsetCreateBody {
                    name: &owner,
                    kind: "TXT",
                    ttl: request_ttl(self.record().ttl_seconds),
                    records: desired,
                    description: &description,
                })
                .map_err(|_| OperationError::Invariant("cannot encode Huawei DNS request"))?;
                self.request(
                    HttpMethod::Post,
                    &format!("/v2/zones/{zone_id}/recordsets"),
                    &[],
                    &body,
                    WRITE,
                )
            }
            WriteKind::Update => {
                let body = serde_json::to_vec(&RecordsetUpdateBody {
                    records: desired,
                    description: &description,
                })
                .map_err(|_| OperationError::Invariant("cannot encode Huawei DNS request"))?;
                self.request(
                    HttpMethod::Put,
                    &format!("/v2/zones/{zone_id}/recordsets/{}", existing()?),
                    &[],
                    &body,
                    WRITE,
                )
            }
            WriteKind::Delete => self.request(
                HttpMethod::Delete,
                &format!("/v2/zones/{zone_id}/recordsets/{}", existing()?),
                &[],
                &[],
                WRITE,
            ),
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

    /// Reduce the write response to its outcome and let the decision table judge it.
    pub(super) fn finish_write(
        &mut self,
        kind: WriteKind,
        response: Result<HttpResponse, HttpFailure>,
    ) -> Result<ProviderEffect, OperationError> {
        let written = self.written(kind, response)?;
        let decision = self.decide("", Observation::Written(written));
        self.apply(decision, None)
    }

    /// The `RRset` ID an accepted write acknowledged, or why it was not accepted.
    fn written(
        &self,
        kind: WriteKind,
        response: Result<HttpResponse, HttpFailure>,
    ) -> Result<Result<String, ProviderError>, OperationError> {
        let response = match response {
            Ok(response) => response,
            Err(failure) => return Ok(Err(transport(failure))),
        };
        if response.status / 100 != 2 {
            return Ok(Err(payload(&response, WRITE)
                .err()
                .unwrap_or_else(|| invalid(WRITE))));
        }
        if kind == WriteKind::Delete {
            // A delete acknowledges the RRset the intent saved.
            return self
                .phase()
                .recordset_id()
                .map(|id| Ok(id.to_owned()))
                .ok_or(OperationError::Invariant("Huawei delete without an RRset"));
        }
        let observed: Recordset =
            match payload(&response, WRITE).and_then(|body| decode(body, WRITE)) {
                Ok(observed) => observed,
                Err(failure) => return Ok(Err(failure)),
            };
        if !valid_id(&observed.id)
            || observed.zone_id != self.zone()?.id
            || absolute_name(&observed.name).ok() != absolute_name(&self.record().name).ok()
            || observed.kind != "TXT"
        {
            return Ok(Err(invalid(WRITE)));
        }
        Ok(Ok(observed.id))
    }
}
