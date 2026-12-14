//! Source and sink-side contracts for ingestion (spec sections 7 and 13.3).

use std::sync::Arc;

use async_trait::async_trait;
use sfd_contracts::{Classification, Event, SharedClock, SourceId, TenantId};
use tokio_util::sync::CancellationToken;

/// Where a pull-based source has read up to, within one partition (a file, a topic partition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePosition {
    pub partition: String,
    pub value: Vec<u8>,
}

/// A batch of events from one source.
#[derive(Debug, Clone)]
pub struct EventBatch {
    pub source_id: SourceId,
    pub events: Vec<Event>,
    pub position: Option<SourcePosition>,
}

/// What the sink did with a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AcceptReceipt {
    pub accepted: usize,
    /// Events already seen (same deterministic `event_id`); counted, not an error.
    pub duplicates: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    #[error("ingestion overloaded: {0}")]
    Overloaded(String),
    #[error("ingestion unavailable: {0}")]
    Unavailable(String),
    #[error("batch rejected: {0}")]
    Rejected(String),
}

impl SinkError {
    pub fn is_retryable(&self) -> bool {
        !matches!(self, Self::Rejected(_))
    }
}

/// The durability boundary for ingestion.
#[async_trait]
pub trait EventSink: Send + Sync + 'static {
    async fn accept(&self, batch: EventBatch) -> Result<AcceptReceipt, SinkError>;
}

pub type SharedEventSink = Arc<dyn EventSink>;

/// Everything a source is given to run.
#[derive(Clone)]
pub struct SourceContext {
    pub tenant_id: TenantId,
    pub clock: SharedClock,
    pub default_classification: Classification,
    pub resume: Vec<SourcePosition>,
    pub shutdown: CancellationToken,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("source configuration invalid: {0}")]
    Config(String),
    #[error("source i/o failed: {0}")]
    Io(String),
    #[error(transparent)]
    Sink(#[from] SinkError),
}

/// A telemetry source (spec section 7, `Source`).
#[async_trait]
pub trait Source: Send + 'static {
    fn id(&self) -> &SourceId;
    async fn run(
        self: Box<Self>,
        ctx: SourceContext,
        sink: SharedEventSink,
    ) -> Result<(), SourceError>;
}
