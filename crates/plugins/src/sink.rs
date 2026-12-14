//! Output adapter contract (spec sections 7 `Sink`, 8.2, 15).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{Finding, FindingId, IdempotencyKey, SinkId, TenantId};

/// Finding lifecycle events published to sinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FindingEventType {
    #[serde(rename = "finding.created")]
    Created,
    #[serde(rename = "finding.updated")]
    Updated,
    #[serde(rename = "finding.resolved")]
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginMarker {
    pub deployment_id: String,
    pub finding_id: FindingId,
    pub revision: u32,
}

/// One delivery attempt's input.
#[derive(Debug, Clone)]
pub struct DeliveryRequest {
    pub tenant: TenantId,
    pub sink_id: SinkId,
    pub event_id: String,
    pub event_type: FindingEventType,
    pub finding: Finding,
    pub origin: OriginMarker,
    pub idempotency_key: IdempotencyKey,
    pub external_id: Option<String>,
    pub attempt: u32,
    pub now: DateTime<Utc>,
    pub synthetic_test: bool,
    pub incident_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    pub external_id: Option<String>,
    pub external_url: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    #[error("retryable delivery failure: {message}")]
    Retryable {
        message: String,
        retry_after: Option<std::time::Duration>,
    },
    #[error("permanent delivery failure: {0}")]
    Permanent(String),
}

/// An output adapter.
#[async_trait]
pub trait Sink: Send + Sync + 'static {
    fn id(&self) -> &SinkId;

    /// A short type name such as `webhook` or `slack`.
    fn kind(&self) -> &'static str;

    async fn deliver(&self, request: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError>;
}
