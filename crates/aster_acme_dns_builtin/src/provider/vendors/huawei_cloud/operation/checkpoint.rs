//! Durable Huawei publication state: one project, one zone, one phase.
use crate::provider::vendors::huawei_cloud::{operation::valid_id, valid_project_id};
use aster_acme_dns::{
    CleanupStatus, DnsRecord, RecordOwnership,
    operation::{OperationError, RecoveryState},
    routing::{absolute_name, zone_contains},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const INVALID: OperationError = OperationError::Invariant("invalid Huawei DNS checkpoint");

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Zone {
    pub(super) id: String,
    /// Absolute, normalized zone name.
    pub(super) name: String,
}

/// Saved state; each fact is stored once.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checkpoint {
    /// IAM project the DNS requests are scoped to; known before anything is saved.
    pub(super) project_id: String,
    /// Zone containing the owner; absent only before zone discovery or once cleaned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) zone: Option<Zone>,
    pub(super) phase: Phase,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state", deny_unknown_fields)]
pub(super) enum Phase {
    /// Nothing was written by this publication.
    Resolved,
    /// A publication write may be in flight; the ID is set once the RRset is known.
    PresentIntent { recordset_id: Option<String> },
    /// The value is published in this RRset.
    Presented {
        recordset_id: String,
        ownership: RecordOwnership,
    },
    /// A cleanup write may be in flight.
    CleanupIntent { recordset_id: String },
    /// The cleanup write was acknowledged; absence now means it was removed.
    CleanupWritten { recordset_id: String },
    Cleaned {
        recordset_id: String,
        status: CleanupStatus,
    },
    /// The DNS service refused a publication write; nothing changed.
    Rejected,
}

impl Phase {
    pub(super) fn recordset_id(&self) -> Option<&str> {
        match self {
            Self::PresentIntent { recordset_id } => recordset_id.as_deref(),
            Self::Presented { recordset_id, .. }
            | Self::CleanupIntent { recordset_id }
            | Self::CleanupWritten { recordset_id }
            | Self::Cleaned { recordset_id, .. } => Some(recordset_id),
            Self::Resolved | Self::Rejected => None,
        }
    }
}

impl Checkpoint {
    pub(super) fn encode(&self) -> Result<RecoveryState, OperationError> {
        Ok(RecoveryState {
            version: 1,
            data: serde_json::to_value(self)
                .map_err(|_| OperationError::Invariant("cannot encode Huawei DNS checkpoint"))?,
        })
    }

    /// Load and validate a saved checkpoint for `record`.
    pub(super) fn load(state: RecoveryState, record: &DnsRecord) -> Result<Self, OperationError> {
        if state.version != 1 {
            return Err(INVALID);
        }
        // TODO(v0.1.0-beta.1): drop with the alpha.4 checkpoint shape, whose `phase` is a string.
        let mut checkpoint = if state.data.get("phase").is_some_and(Value::is_string) {
            legacy_checkpoint(state.data)?
        } else {
            serde_json::from_value::<Self>(state.data).map_err(|_| INVALID)?
        };
        checkpoint.project_id.make_ascii_lowercase();
        let owner = absolute_name(&record.name).map_err(|_| INVALID)?;
        let zone_ok = match &checkpoint.zone {
            Some(zone) => {
                valid_id(&zone.id)
                    && absolute_name(&zone.name).ok().as_deref() == Some(zone.name.as_str())
                    && zone_contains(&zone.name, &owner)
            }
            None => matches!(checkpoint.phase, Phase::Resolved | Phase::Cleaned { .. }),
        };
        if !valid_project_id(&checkpoint.project_id)
            || !zone_ok
            || checkpoint
                .phase
                .recordset_id()
                .is_some_and(|id| !valid_id(id))
        {
            return Err(INVALID);
        }
        Ok(checkpoint)
    }
}

/// Convert a checkpoint written by v0.1.0-alpha.4: seven `phase`-tagged variants with the
/// zone repeated in most of them, plus a `resolved_project_id` key added beside the tag.
// TODO(v0.1.0-beta.1): remove together with alpha.4 checkpoint support.
fn legacy_checkpoint(data: Value) -> Result<Checkpoint, OperationError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case", tag = "phase", deny_unknown_fields)]
    enum Legacy {
        ProjectResolved {
            project_id: String,
            resolved_project_id: Option<String>,
        },
        ZoneResolved {
            zone_id: String,
            zone_name: String,
            resolved_project_id: Option<String>,
        },
        PresentIntent {
            zone_id: String,
            zone_name: String,
            recordset_id: Option<String>,
            #[expect(dead_code, reason = "alpha.4 echo of the RRset text, read and dropped")]
            original_description: String,
            resolved_project_id: Option<String>,
        },
        Presented {
            zone_id: String,
            zone_name: String,
            recordset_id: String,
            #[expect(dead_code, reason = "alpha.4 echo of the RRset text, read and dropped")]
            original_description: String,
            created: bool,
            resolved_project_id: Option<String>,
        },
        CleanupIntent {
            zone_id: String,
            zone_name: String,
            recordset_id: String,
            #[expect(dead_code, reason = "alpha.4 echo of the RRset text, read and dropped")]
            original_description: String,
            resolved_project_id: Option<String>,
        },
        Cleaned {
            recordset_id: String,
            status: CleanupStatus,
            resolved_project_id: Option<String>,
        },
        Rejected {
            zone_id: String,
            zone_name: String,
            resolved_project_id: Option<String>,
        },
    }
    let zone = |id: String, name: String| -> Result<Option<Zone>, OperationError> {
        Ok(Some(Zone {
            id,
            name: absolute_name(&name).map_err(|_| INVALID)?,
        }))
    };
    // `original_description` only echoed the RRset's text; the next read sees it again.
    let (project, zone, phase) =
        match serde_json::from_value::<Legacy>(data).map_err(|_| INVALID)? {
            Legacy::ProjectResolved {
                project_id,
                resolved_project_id,
            } => {
                if resolved_project_id
                    .as_ref()
                    .is_some_and(|resolved| !resolved.eq_ignore_ascii_case(&project_id))
                {
                    return Err(INVALID);
                }
                (Some(project_id), None, Phase::Resolved)
            }
            Legacy::ZoneResolved {
                zone_id,
                zone_name,
                resolved_project_id,
            } => (
                resolved_project_id,
                zone(zone_id, zone_name)?,
                Phase::Resolved,
            ),
            Legacy::PresentIntent {
                zone_id,
                zone_name,
                recordset_id,
                resolved_project_id,
                ..
            } => (
                resolved_project_id,
                zone(zone_id, zone_name)?,
                Phase::PresentIntent { recordset_id },
            ),
            Legacy::Presented {
                zone_id,
                zone_name,
                recordset_id,
                created,
                resolved_project_id,
                ..
            } => (
                resolved_project_id,
                zone(zone_id, zone_name)?,
                Phase::Presented {
                    recordset_id,
                    ownership: if created {
                        RecordOwnership::Created
                    } else {
                        RecordOwnership::Preexisting
                    },
                },
            ),
            Legacy::CleanupIntent {
                zone_id,
                zone_name,
                recordset_id,
                resolved_project_id,
                ..
            } => (
                resolved_project_id,
                zone(zone_id, zone_name)?,
                Phase::CleanupIntent { recordset_id },
            ),
            Legacy::Cleaned {
                recordset_id,
                status,
                resolved_project_id,
            } => (
                resolved_project_id,
                None,
                Phase::Cleaned {
                    recordset_id,
                    status,
                },
            ),
            Legacy::Rejected {
                zone_id,
                zone_name,
                resolved_project_id,
            } => (
                resolved_project_id,
                zone(zone_id, zone_name)?,
                Phase::Rejected,
            ),
        };
    Ok(Checkpoint {
        // alpha.4 added the resolved project to every checkpoint it wrote.
        project_id: project.ok_or(INVALID)?,
        zone,
        phase,
    })
}
