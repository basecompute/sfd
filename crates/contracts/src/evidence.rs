//! Evidence.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{ContentHash, TimeRange, is_false};
use crate::conventions::{Classification, SchemaVersion};
use crate::error::ContractError;
use crate::ids::{CapabilityName, EventId, EvidenceId, ObservationId, SourceId, TenantId};

/// Whether the evidence could be (and still can be) retrieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAvailability {
    Available,
    Partial,
    Stale,
    Unavailable,
    Expired,
}

/// What the evidence points at: an event or a query result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceReference {
    Event {
        event_id: EventId,
    },
    Observation {
        observation_id: ObservationId,
    },
    Query {
        capability: CapabilityName,
        query: String,
    },
    External {
        uri: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Excerpt {
    pub content: serde_json::Value,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub schema_version: SchemaVersion,
    pub evidence_id: EvidenceId,
    pub tenant_id: TenantId,
    pub source_id: SourceId,
    pub reference: EvidenceReference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_range: Option<TimeRange>,
    pub retrieved_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<ContentHash>,
    #[serde(default, skip_serializing_if = "Classification::is_unknown")]
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<Excerpt>,
    pub availability: EvidenceAvailability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_expires_at: Option<DateTime<Utc>>,
}

impl Evidence {
    /// The deterministic id for this record's identity fields (see [`EvidenceId::derive`]).
    pub fn derived_id(&self) -> EvidenceId {
        EvidenceId::derive(
            &self.tenant_id,
            &self.source_id,
            &self.reference,
            self.time_range.as_ref(),
            self.content_hash.as_ref(),
        )
    }

    pub fn availability_at(&self, at: DateTime<Utc>) -> EvidenceAvailability {
        match self.availability {
            EvidenceAvailability::Unavailable | EvidenceAvailability::Expired => self.availability,
            other => {
                let source_gone = self.source_expires_at.is_some_and(|e| at >= e);
                if source_gone && self.excerpt.is_none() {
                    EvidenceAvailability::Expired
                } else {
                    other
                }
            }
        }
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        self.schema_version.check_supported()?;
        if let Some(r) = &self.time_range {
            r.validate()?;
        }
        if self.availability == EvidenceAvailability::Unavailable && self.excerpt.is_some() {
            return Err(ContractError::invalid(
                "availability",
                "unavailable evidence cannot carry an excerpt",
            ));
        }
        Ok(())
    }
}
