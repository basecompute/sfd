//! Entity and state: any observable subject, with aliases, attributes, relationships,
//! observation history and baselines.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{Attributes, EntityRef};
use crate::conventions::{Classification, SchemaVersion};
use crate::error::ContractError;
use crate::ids::{EntityId, EntityType, ObservationId, RelationKind, SourceId, TenantId};

/// Another name for the entity seen in some source (e.g. a hostname for an IP-keyed host).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityAlias {
    #[serde(rename = "type")]
    pub alias_type: EntityType,
    pub value: String,
    pub source_id: SourceId,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// A typed edge to another entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityRelationship {
    pub kind: RelationKind,
    pub target: EntityRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<SourceId>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Where the entity has been seen (provenance, spec 6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityProvenance {
    pub source_id: SourceId,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Whether a baseline has enough history to be trusted (spec 9.2: mark insufficient coverage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineCoverage {
    WarmingUp,
    Sufficient,
}

/// Reference to a baseline kept by the state store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineRef {
    pub name: String,
    pub state_version: u64,
    pub coverage: BaselineCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trained_from: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trained_to: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entity {
    pub schema_version: SchemaVersion,
    pub tenant_id: TenantId,
    #[serde(rename = "type")]
    pub entity_type: EntityType,
    pub id: EntityId,
    #[serde(default)]
    pub aliases: Vec<EntityAlias>,
    #[serde(default)]
    pub attributes: Attributes,
    #[serde(default)]
    pub relationships: Vec<EntityRelationship>,
    #[serde(default)]
    pub provenance: Vec<EntityProvenance>,
    #[serde(default)]
    pub observation_refs: Vec<ObservationId>,
    #[serde(default)]
    pub baselines: Vec<BaselineRef>,
    #[serde(default, skip_serializing_if = "Classification::is_unknown")]
    pub classification: Classification,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

impl Entity {
    pub fn entity_ref(&self) -> EntityRef {
        EntityRef::new(self.entity_type.clone(), self.id.clone())
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        self.schema_version.check_supported()?;
        if self.first_seen > self.last_seen {
            return Err(ContractError::invalid(
                "first_seen",
                "must not be after last_seen",
            ));
        }
        for r in &self.relationships {
            if let Some(c) = r.confidence
                && !(0.0..=1.0).contains(&c)
            {
                return Err(ContractError::invalid(
                    "relationships",
                    "confidence must be in [0, 1]",
                ));
            }
        }
        Ok(())
    }
}
