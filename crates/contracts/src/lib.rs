//! Versioned, serialisable contracts shared by every SFD crate (spec section 6).

pub mod canonical;
pub mod clock;
pub mod common;
pub mod conventions;
pub mod entity;
pub mod error;
pub mod escalation;
pub mod event;
pub mod evidence;
pub mod finding;
pub mod ids;
pub mod indicator;
pub mod investigation;
pub mod observation;
pub mod ops_change;
pub mod schema;
pub mod text;
pub mod triage;

pub use clock::{Clock, ManualClock, SharedClock, SystemClock};
pub use common::{
    Attributes, ContentHash, EntityRef, ModelRef, PayloadRef, TimeRange, TokenUsage, TrustZone,
    UsdMicros,
};
pub use conventions::{
    Classification, Confidence, ConfidenceLevel, EffectiveClassification, SchemaVersion, Severity,
    Uncertainty,
};
pub use entity::Entity;
pub use error::{ContractError, InvalidId, ModelOutputError, TransitionError};
pub use escalation::{EscalationDecision, EscalationRequest, ModelEscalationRequest};
pub use event::Event;
pub use evidence::{Evidence, EvidenceAvailability};
pub use finding::{AnalysisState, Finding, FindingStatus};
pub use ids::{
    AttemptId, CapabilityName, CitedRef, ConfigRevision, DedupeKey, DetectorId, EntityId,
    EntityType, EscalationId, EventId, EventIdBasis, EventKind, EvidenceId, FindingId, FindingType,
    IdempotencyKey, InvalidTenantId, InvestigationId, MonitorId, ObservationId, PackId, PolicyId,
    ProviderId, ReasonCode, RelationKind, SignalType, SinkId, SourceId, StageId, TenantId,
};
pub use indicator::{Indicator, IndicatorKind};
pub use investigation::{Investigation, InvestigationStatus, WaitingReason};
pub use observation::Observation;
pub use ops_change::{ChangeKind, ChangeRecord, EntitySelector};
pub use triage::{TriageAction, TriageDecision};
