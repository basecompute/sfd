//! Observation: detector or correlator output that may warrant investigation.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{Attributes, EntityRef, TimeRange, is_false};
use crate::conventions::{Classification, SchemaVersion, Severity};
use crate::error::ContractError;
use crate::ids::{DedupeKey, DetectorId, EvidenceId, ObservationId, PackId, SignalType, TenantId};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub schema_version: SchemaVersion,
    pub observation_id: ObservationId,
    pub tenant_id: TenantId,
    pub detector_id: DetectorId,
    pub detector_version: String,
    pub window: TimeRange,
    pub entities: Vec<EntityRef>,
    pub signal_type: SignalType,
    /// Detector-specific unless `score_calibrated` is true.
    pub score: f64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub score_calibrated: bool,
    pub evidence_refs: Vec<EvidenceId>,
    pub dedupe_key: DedupeKey,
    pub created_at: DateTime<Utc>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observation_refs: Vec<ObservationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_confidence: Option<f64>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<serde_json::Value>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<PackId>,
    #[serde(default, skip_serializing_if = "Classification::is_unknown")]
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub attributes: Attributes,
}

impl Observation {
    /// The deterministic id for this observation's identity fields.
    pub fn derived_id(&self) -> Result<ObservationId, crate::error::InvalidId> {
        if self.is_composite() {
            return ObservationId::derive_composite(
                &self.tenant_id,
                &self.detector_id,
                &self.detector_version,
                &self.dedupe_key,
                &self.window,
                &self.observation_refs,
            );
        }
        ObservationId::derive(
            &self.tenant_id,
            &self.detector_id,
            &self.detector_version,
            &self.dedupe_key,
            &self.window,
        )
    }

    /// True for a correlator's composite observation.
    pub fn is_composite(&self) -> bool {
        !self.observation_refs.is_empty()
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        self.schema_version.check_supported()?;
        self.window.validate()?;
        if self.detector_version.trim().is_empty() {
            return Err(ContractError::invalid(
                "detector_version",
                "must not be empty",
            ));
        }
        if !self.score.is_finite() {
            return Err(ContractError::invalid("score", "must be finite"));
        }
        if let Some(c) = self.join_confidence {
            if !(0.0..=1.0).contains(&c) {
                return Err(ContractError::invalid(
                    "join_confidence",
                    "must be within [0, 1]",
                ));
            }
            if !self.is_composite() {
                return Err(ContractError::invalid(
                    "join_confidence",
                    "only a composite observation (with observation_refs) has a join confidence",
                ));
            }
        }
        if self.observation_refs.contains(&self.observation_id) {
            return Err(ContractError::invalid(
                "observation_refs",
                "must not reference itself",
            ));
        }
        Ok(())
    }
}
