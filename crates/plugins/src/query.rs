//! Federated evidence retrieval (spec sections 5 "Federated", 7 `QueryProvider`, 9.3).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::common::TimeRange;
use sfd_contracts::{CapabilityName, Classification, SourceId};

/// One kind of bounded query a provider can answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryCapability {
    pub name: CapabilityName,
    pub scope: String,
    pub description: String,
    pub params_schema: serde_json::Value,
    pub max_lookback_seconds: u64,
    pub max_rows: u32,
    pub classification: Classification,
}

/// A bounded, read-only query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryRequest {
    pub capability: CapabilityName,
    pub params: serde_json::Value,
    pub time_range: TimeRange,
    pub limit: u32,
}

/// What came back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    pub source_id: SourceId,
    pub rows: Vec<serde_json::Value>,
    pub truncated: bool,
    pub partial: bool,
    pub data_until: Option<DateTime<Utc>>,
    pub classification: Classification,
    pub retrieved_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_query: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    #[error("query source unavailable: {0}")]
    Unavailable(String),
    #[error("query rejected: {0}")]
    Rejected(String),
    #[error("query failed: {0}")]
    Failed(String),
}

/// A source of on-demand evidence.
#[async_trait]
pub trait QueryProvider: Send + Sync + 'static {
    fn id(&self) -> &SourceId;

    async fn capabilities(&self) -> Vec<QueryCapability>;

    async fn query(&self, request: &QueryRequest) -> Result<QueryResult, QueryError>;
}
