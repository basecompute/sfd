//! Telemetry sources (spec sections 7, 8.1): JSONL files, generic HTTP/JSON and OTLP.

pub mod auth;
pub mod capture;
pub mod delivery;
pub(crate) mod files;
pub mod formats;
pub mod health;
pub mod http;
pub mod jsonl;
pub mod kafka;
pub mod limits;
pub mod loop_guard;
pub mod metrics;
pub mod nats;
pub mod netpolicy;
pub mod normalise;
pub mod otlp;
pub mod pipeline;
pub mod presets;
pub mod push_server;
pub mod schema;
pub mod stream_input;
pub mod syslog;
#[cfg(feature = "test-support")]
pub mod test_support;

pub use auth::{IngestAuthorizer, LoopbackOnly, SharedAuthorizer};
pub use delivery::RetryPolicy;
pub use http::{HttpIngest, HttpIngestConfig, HttpSource};
pub use jsonl::{FilePosition, JsonlConfig, JsonlMode, JsonlSource, LineFormat, RecordFormat};
pub use limits::RecordLimits;
pub use loop_guard::{
    ExternalRefLookup, LoopGuard, ReconcileError, ReconciliationSink, ReturnedFinding,
};
pub use metrics::{IngestMetrics, IngestMetricsSnapshot, RecordLocation, RecordRejection};
pub use normalise::{MappingConfig, Normaliser, RecordContext};
pub use otlp::{OtlpMappingConfig, OtlpNormaliser, OtlpReceiver, OtlpReceiverConfig, OtlpSource};
pub use pipeline::{
    LineShape, OutcomeCounters, Prepared, RecordInput, RecordOutcome, RecordPipeline,
};

use std::sync::Arc;

use sfd_contracts::{Classification, SharedClock, SourceId, TenantId};
use sfd_core::source::{SharedEventSink, SourceContext};

/// What a push endpoint needs at request time.
#[derive(Clone)]
pub struct PushContext {
    pub tenant_id: TenantId,
    pub source_id: SourceId,
    pub clock: SharedClock,
    pub default_classification: Classification,
    pub sink: SharedEventSink,
    pub authorizer: SharedAuthorizer,
    pub metrics: Arc<IngestMetrics>,
}

impl PushContext {
    pub fn from_source_context(
        source_id: SourceId,
        ctx: &SourceContext,
        sink: SharedEventSink,
        authorizer: SharedAuthorizer,
        metrics: Arc<IngestMetrics>,
    ) -> Self {
        Self {
            tenant_id: ctx.tenant_id.clone(),
            source_id,
            clock: ctx.clock.clone(),
            default_classification: ctx.default_classification,
            sink,
            authorizer,
            metrics,
        }
    }
}
