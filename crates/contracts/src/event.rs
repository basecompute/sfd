//! Event: a normalised unit of incoming telemetry.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{Attributes, EntityRef, PayloadRef};
use crate::conventions::{Classification, SchemaVersion};
use crate::error::ContractError;
use crate::ids::{EventId, EventKind, SourceId, TenantId};

/// A normalised event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub schema_version: SchemaVersion,
    pub event_id: EventId,
    pub tenant_id: TenantId,
    pub source_id: SourceId,
    pub kind: EventKind,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    #[serde(default)]
    pub entities: Vec<EntityRef>,
    #[serde(default)]
    pub attributes: Attributes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_ref: Option<PayloadRef>,
    #[serde(default, skip_serializing_if = "Classification::is_unknown")]
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corrects: Option<EventId>,
}

impl Event {
    pub fn is_correction(&self) -> bool {
        self.corrects.is_some()
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        self.schema_version.check_supported()?;
        if self.corrects.as_ref() == Some(&self.event_id) {
            return Err(ContractError::invalid(
                "corrects",
                "an event cannot correct itself",
            ));
        }
        Ok(())
    }
}
