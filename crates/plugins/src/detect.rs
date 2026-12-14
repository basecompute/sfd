//! Detector and correlator contracts (spec sections 6.2, 7, 9.1, 9.2).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sfd_contracts::common::{Attributes, EntityRef, TimeRange};
use sfd_contracts::{
    Classification, Clock, DedupeKey, DetectorId, EntityType, EventId, EventKind, Observation,
    Severity, SignalType, SourceId, TenantId,
};
use sfd_core::processor::{ClassifiedEvent, DataGap};

use crate::{PluginError, ScopedState};

/// What a detector is and what it needs.
#[derive(Debug, Clone, PartialEq)]
pub struct DetectorDescriptor {
    pub id: DetectorId,
    pub version: String,
    /// Event kinds this detector must receive.
    pub required_kinds: Vec<EventKind>,
    pub optional_kinds: Vec<EventKind>,
    pub signals: Vec<SignalType>,
}

/// One batch of input for a detector.
pub struct DetectorInput<'a> {
    pub tenant: &'a TenantId,
    pub events: &'a [ClassifiedEvent],
    pub gaps: &'a [DataGap],
    pub clock: &'a dyn Clock,
}

/// Evidence a detector attaches to an observation.
#[derive(Debug, Clone, PartialEq)]
pub struct EvidenceDraft {
    pub source_id: SourceId,
    pub event_id: Option<EventId>,
    pub time_range: Option<TimeRange>,
    pub excerpt: Option<serde_json::Value>,
    pub classification: Classification,
}

/// An observation as a detector produces it.
#[derive(Debug, Clone, PartialEq)]
pub struct ObservationDraft {
    pub window: TimeRange,
    pub entities: Vec<EntityRef>,
    pub signal_type: SignalType,
    /// Detector-specific unless `score_calibrated`.
    pub score: f64,
    pub score_calibrated: bool,
    pub dedupe_key: DedupeKey,
    pub expected_value: Option<serde_json::Value>,
    pub observed_value: Option<serde_json::Value>,
    pub threshold: Option<serde_json::Value>,
    pub severity: Option<Severity>,
    pub classification: Classification,
    pub evidence: Vec<EvidenceDraft>,
    pub attributes: Attributes,
}

/// A detector (spec 7 `Detector`, tiers L0 and L1 of spec 9.1).
#[async_trait]
pub trait Detector: Send + Sync + 'static {
    fn descriptor(&self) -> &DetectorDescriptor;

    /// Optional diagnostics for health and the dashboard (for example per-rule error counts).
    fn diagnostics(&self) -> Option<serde_json::Value> {
        None
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError>;
}

#[derive(Debug, Clone, PartialEq)]
pub struct CorrelatorDescriptor {
    pub id: DetectorId,
    pub version: String,
    pub input_signals: Vec<SignalType>,
    pub output_signals: Vec<SignalType>,
    pub max_lookback: chrono::Duration,
}

/// A bounded query for stored observations, always within the caller's tenant.
#[derive(Debug, Clone, PartialEq)]
pub struct ObservationQuery {
    pub entity: Option<EntityRef>,
    pub entity_type: Option<EntityType>,
    pub signal_types: Vec<SignalType>,
    pub window: TimeRange,
    pub limit: usize,
}

/// Read access to stored observations, including those written earlier in the same transaction.
#[async_trait]
pub trait ObservationLookup: Send {
    async fn find(&mut self, query: &ObservationQuery) -> Result<Vec<Observation>, PluginError>;
}

pub struct CorrelatorInput<'a> {
    pub tenant: &'a TenantId,
    pub observations: &'a [Observation],
    pub clock: &'a dyn Clock,
    pub low_watermark: Option<DateTime<Utc>>,
}

/// A composite observation as a correlator produces it.
#[derive(Debug, Clone, PartialEq)]
pub struct CompositeDraft {
    pub observation_refs: Vec<sfd_contracts::ObservationId>,
    pub join_confidence: f64,
    pub window: TimeRange,
    pub entities: Vec<EntityRef>,
    pub signal_type: SignalType,
    pub score: f64,
    pub dedupe_key: DedupeKey,
    pub severity: Option<Severity>,
    pub attributes: Attributes,
}

/// A correlator: a detector over the observation stream.
#[async_trait]
pub trait Correlator: Send + Sync + 'static {
    fn descriptor(&self) -> &CorrelatorDescriptor;

    /// Optional diagnostics for health and the dashboard (for example per-rule error counts).
    fn diagnostics(&self) -> Option<serde_json::Value> {
        None
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        lookup: &mut dyn ObservationLookup,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError>;
}

pub const ATTR_MANDATORY: &str = "mandatory";

/// Attribute naming an observation's role when it is not an ordinary detection.
pub const ATTR_KIND: &str = "kind";

/// Value of [`ATTR_KIND`] for a condition observation (holds / violated / unknown).
pub const KIND_CONDITION: &str = "condition";

/// True when the observation came from a rule marked mandatory.
pub fn is_mandatory(observation: &Observation) -> bool {
    observation
        .attributes
        .get(ATTR_MANDATORY)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// True when the observation is a condition, not a detection.
pub fn is_condition(observation: &Observation) -> bool {
    observation
        .attributes
        .get(ATTR_KIND)
        .and_then(serde_json::Value::as_str)
        == Some(KIND_CONDITION)
}
