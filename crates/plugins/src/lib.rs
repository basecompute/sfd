//! Plugin contracts (spec section 7): the stable interfaces that detectors, correlators and sinks
//! implement, and the host-side seams that connect the stages of the intelligence pipeline.

pub mod detect;
pub mod host;
pub mod query;
pub mod sink;
pub mod state;

pub use detect::{
    ATTR_KIND, ATTR_MANDATORY, CompositeDraft, Correlator, CorrelatorDescriptor, CorrelatorInput,
    Detector, DetectorDescriptor, DetectorInput, EvidenceDraft, KIND_CONDITION, ObservationDraft,
    ObservationLookup, ObservationQuery, is_condition, is_mandatory,
};
pub use host::{ObservationConsumer, ObservationContext};
pub use query::{QueryCapability, QueryError, QueryProvider, QueryRequest, QueryResult};
pub use sink::{DeliveryReceipt, DeliveryRequest, FindingEventType, OriginMarker, Sink, SinkError};
pub use state::ScopedState;

/// A plugin failure.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("state: {0}")]
    State(String),
    #[error("invalid plugin output: {0}")]
    InvalidOutput(String),
    #[error("{0}")]
    Failed(String),
}
