//! The `InferenceProvider` interface and the policy-approved requests it accepts.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::{AttemptId, Classification, IdempotencyKey, ProviderId, TrustZone, UsdMicros};
use std::fmt;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::capability::{Capability, ModelCapabilities};
use crate::content::{OutputSchema, PartSource, ToolCall, ToolDefinition};
use crate::request::{Priority, Sampling};

/// Provider implementation family (configuration `type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderKind {
    Superfluid,
    OpenaiCompatible,
    Anthropic,
    Mock,
}

impl ProviderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Superfluid => "superfluid",
            Self::OpenaiCompatible => "openai-compatible",
            Self::Anthropic => "anthropic",
            Self::Mock => "mock",
        }
    }
}

/// The destination a request was approved for.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteTarget {
    pub provider: ProviderId,
    pub model: String,
    pub trust_zone: TrustZone,
}

impl fmt::Display for RouteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.provider, self.model)
    }
}

#[derive(Clone, PartialEq)]
pub struct SentPart {
    pub(crate) text: String,
    pub(crate) classification: Classification,
    pub(crate) source: PartSource,
}

impl fmt::Debug for SentPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentPart")
            .field("classification", &self.classification)
            .field("source", &self.source)
            .field("bytes", &self.text.len())
            .finish_non_exhaustive()
    }
}

impl SentPart {
    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn classification(&self) -> Classification {
        self.classification
    }
    pub fn source(&self) -> &PartSource {
        &self.source
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SentToolResult {
    pub(crate) call_id: String,
    pub(crate) part: SentPart,
    pub(crate) is_error: bool,
}

impl SentToolResult {
    pub fn call_id(&self) -> &str {
        &self.call_id
    }
    pub fn part(&self) -> &SentPart {
        &self.part
    }
    pub fn is_error(&self) -> bool {
        self.is_error
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SentMessage {
    User(Vec<SentPart>),
    Assistant {
        parts: Vec<SentPart>,
        tool_calls: Vec<ToolCall>,
    },
    ToolResults(Vec<SentToolResult>),
}

/// A generation request approved by the policy gate for exactly one route.
#[derive(Debug, Clone)]
pub struct ApprovedGenerate {
    pub(crate) target: RouteTarget,
    pub(crate) system: Vec<SentPart>,
    pub(crate) messages: Vec<SentMessage>,
    pub(crate) tools: Vec<ToolDefinition>,
    pub(crate) output_schema: Option<OutputSchema>,
    pub(crate) max_output_tokens: u32,
    pub(crate) sampling: Sampling,
    pub(crate) classification: Classification,
}

impl ApprovedGenerate {
    pub fn target(&self) -> &RouteTarget {
        &self.target
    }
    pub fn system(&self) -> &[SentPart] {
        &self.system
    }
    pub fn messages(&self) -> &[SentMessage] {
        &self.messages
    }
    pub fn tools(&self) -> &[ToolDefinition] {
        &self.tools
    }
    pub fn output_schema(&self) -> Option<&OutputSchema> {
        self.output_schema.as_ref()
    }
    pub fn max_output_tokens(&self) -> u32 {
        self.max_output_tokens
    }
    pub fn sampling(&self) -> Sampling {
        self.sampling
    }
    /// Classification of what is sent (the join of the approved parts).
    pub fn classification(&self) -> Classification {
        self.classification
    }

    /// The system prompt as one string (parts joined by blank lines).
    pub fn system_text(&self) -> Option<String> {
        if self.system.is_empty() {
            None
        } else {
            Some(join_parts(&self.system))
        }
    }

    /// Every sent part, in order.
    pub fn all_parts(&self) -> Vec<&SentPart> {
        let mut out: Vec<&SentPart> = self.system.iter().collect();
        for m in &self.messages {
            match m {
                SentMessage::User(p) => out.extend(p.iter()),
                SentMessage::Assistant { parts, .. } => out.extend(parts.iter()),
                SentMessage::ToolResults(r) => out.extend(r.iter().map(|r| &r.part)),
            }
        }
        out
    }

    /// The text an exact token count covers: every sent part and every tool definition.
    pub fn token_count_text(&self) -> String {
        let mut text: Vec<String> = self
            .all_parts()
            .iter()
            .map(|p| p.text().to_owned())
            .collect();
        text.extend(
            self.tools
                .iter()
                .map(|t| format!("{} {} {}", t.name(), t.description(), t.parameters())),
        );
        text.join("\n")
    }
}

/// Parts joined with a blank line, in order.
pub fn join_parts(parts: &[SentPart]) -> String {
    parts
        .iter()
        .map(|p| p.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// An embedding request approved for one route.
#[derive(Debug, Clone)]
pub struct ApprovedEmbed {
    pub(crate) target: RouteTarget,
    pub(crate) inputs: Vec<SentPart>,
    pub(crate) classification: Classification,
}

impl ApprovedEmbed {
    pub fn target(&self) -> &RouteTarget {
        &self.target
    }
    pub fn inputs(&self) -> &[SentPart] {
        &self.inputs
    }
    pub fn classification(&self) -> Classification {
        self.classification
    }
}

/// A rerank request approved for one route.
#[derive(Debug, Clone)]
pub struct ApprovedRerank {
    pub(crate) target: RouteTarget,
    pub(crate) query: SentPart,
    pub(crate) documents: Vec<SentPart>,
    pub(crate) top_n: Option<u32>,
    pub(crate) classification: Classification,
}

impl ApprovedRerank {
    pub fn target(&self) -> &RouteTarget {
        &self.target
    }
    pub fn query(&self) -> &SentPart {
        &self.query
    }
    pub fn documents(&self) -> &[SentPart] {
        &self.documents
    }
    pub fn top_n(&self) -> Option<u32> {
        self.top_n
    }
    pub fn classification(&self) -> Classification {
        self.classification
    }
}

/// Per-call execution context handed to a provider.
#[derive(Debug, Clone)]
pub struct CallContext {
    pub attempt_id: AttemptId,
    pub priority: Priority,
    pub cancel: CancellationToken,
    pub timeout: Duration,
    pub idempotency_key: Option<IdempotencyKey>,
}

impl CallContext {
    pub fn new(attempt_id: AttemptId, priority: Priority, timeout: Duration) -> Self {
        Self {
            attempt_id,
            priority,
            cancel: CancellationToken::new(),
            timeout,
            idempotency_key: None,
        }
    }
}

/// Why a model stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    Length,
    ToolCalls,
    Refusal,
    ContentFilter,
    Other(String),
}

/// Token usage as reported by the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReportedUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
}

/// What a provider returns for a generation, before the gateway validates it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderGeneration {
    pub model_reported: Option<String>,
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub finish: FinishReason,
    pub usage: Option<ReportedUsage>,
    pub provider_request_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replayed: bool,
}

impl fmt::Debug for ProviderGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderGeneration")
            .field("model_reported", &self.model_reported)
            .field("text_bytes", &self.text.len())
            .field("tool_calls", &self.tool_calls)
            .field("finish", &self.finish)
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderEmbeddings {
    pub model_reported: Option<String>,
    pub vectors: Vec<Vec<f32>>,
    pub usage: Option<ReportedUsage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RerankScore {
    pub index: usize,
    pub score: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderRerank {
    pub model_reported: Option<String>,
    pub results: Vec<RerankScore>,
    pub usage: Option<ReportedUsage>,
}

/// A validated generation as returned to callers by the gateway.
#[derive(Clone)]
pub struct Generation {
    pub attempt_id: AttemptId,
    pub target: RouteTarget,
    pub model_reported: String,
    pub model_revision: Option<String>,
    pub text: String,
    pub structured: Option<Value>,
    pub tool_calls: Vec<ToolCall>,
    pub finish: FinishReason,
    pub usage: Option<ReportedUsage>,
    pub estimated_cost: Option<UsdMicros>,
    pub latency: Duration,
    pub classification: Classification,
    pub provider_request_id: Option<String>,
    pub replayed: bool,
}

impl fmt::Debug for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generation")
            .field("attempt_id", &self.attempt_id)
            .field("target", &self.target)
            .field("model_reported", &self.model_reported)
            .field("text_bytes", &self.text.len())
            .field("structured", &self.structured.is_some())
            .field("tool_calls", &self.tool_calls)
            .field("finish", &self.finish)
            .field("usage", &self.usage)
            .field("classification", &self.classification)
            .finish_non_exhaustive()
    }
}

/// Provider health.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthReport {
    pub healthy: bool,
    pub detail: String,
}

/// Whether an attempt may have been charged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Charge {
    NotCharged,
    Unknown,
}

/// A typed provider failure.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ProviderError {
    #[error("the request timed out after {0:?}")]
    Timeout(Duration),
    #[error("the request was cancelled")]
    Cancelled,
    #[error("connection failed: {0}")]
    Connect(String),
    #[error("{0}")]
    EgressDenied(String),
    #[error("transport failure after the request may have been sent: {0}")]
    Transport(String),
    #[error("rate limited by the provider{}", fmt_code(.code))]
    RateLimited {
        retry_after: Option<Duration>,
        code: Option<String>,
    },
    #[error("the provider is overloaded")]
    Overloaded { retry_after: Option<Duration> },
    #[error("the provider refused a reused idempotency key: it was sent with a different request")]
    IdempotencyConflict,
    #[error("the local endpoint limiter is saturated")]
    LocalBusy { retry_after: Option<Duration> },
    #[error("the response stream ended before completion: {0}")]
    StreamIncomplete(String),
    #[error("provider server error (HTTP {status}){}", fmt_code(.code))]
    Server { status: u16, code: Option<String> },
    #[error("the provider rejected the credentials (HTTP {status}){}", fmt_code(.code))]
    Auth { status: u16, code: Option<String> },
    #[error("the provider refused the request (HTTP {status}){}: {message}", fmt_code(.code))]
    BadRequest {
        status: u16,
        code: Option<String>,
        message: String,
    },
    #[error("the prompt is longer than the model's context window")]
    ContextLengthExceeded,
    #[error("the model does not serve this request{}", fmt_code(.code))]
    UnsupportedByModel { code: Option<String> },
    #[error("the backend could not compile the response schema")]
    SchemaRejected,
    #[error("unknown model or endpoint (HTTP 404)")]
    NotFound,
    #[error("the response exceeded the {limit}-byte limit")]
    ResponseTooLarge { limit: usize },
    #[error("malformed response: {0}")]
    MalformedResponse(String),
    #[error("structured output invalid: {0}")]
    InvalidStructuredOutput(String),
    #[error(
        "the model returned reasoning only ({reasoning_chars} characters of reasoning, empty answer)"
    )]
    ReasoningOnly {
        reasoning_chars: usize,
        usage: Option<ReportedUsage>,
    },
    #[error(
        "structured output invalid: the model produced {run} consecutive whitespace characters (whitespace loop); attempt aborted"
    )]
    WhitespaceLoop { run: usize },
    #[error("invalid tool call: {0}")]
    InvalidToolCall(String),
    #[error("{0} is not supported by this provider")]
    Unsupported(Capability),
    #[error("request approved for {approved} was handed to provider {provider}")]
    Misrouted { approved: String, provider: String },
    #[error("credential unavailable: {0}")]
    Credential(String),
    #[error("replay fixture missing for request key {key}")]
    ReplayMiss { key: String },
    #[error("replay fixture error: {0}")]
    Replay(String),
    #[error("{0}")]
    Other(String),
}

fn fmt_code(code: &Option<String>) -> String {
    code.as_ref().map(|c| format!(" [{c}]")).unwrap_or_default()
}

/// Stable error categories for records and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Timeout,
    Cancelled,
    Connect,
    EgressDenied,
    Transport,
    RateLimited,
    Overloaded,
    IdempotencyConflict,
    LocalBusy,
    StreamIncomplete,
    Server,
    Auth,
    BadRequest,
    ContextLength,
    UnsupportedByModel,
    SchemaRejected,
    NotFound,
    ResponseTooLarge,
    MalformedResponse,
    InvalidStructuredOutput,
    ReasoningOnly,
    InvalidToolCall,
    Unsupported,
    Misrouted,
    Credential,
    ReplayMiss,
    Replay,
    Other,
}

impl ProviderError {
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Timeout(_) => ErrorKind::Timeout,
            Self::Cancelled => ErrorKind::Cancelled,
            Self::Connect(_) => ErrorKind::Connect,
            Self::EgressDenied(_) => ErrorKind::EgressDenied,
            Self::Transport(_) => ErrorKind::Transport,
            Self::RateLimited { .. } => ErrorKind::RateLimited,
            Self::Overloaded { .. } => ErrorKind::Overloaded,
            Self::IdempotencyConflict => ErrorKind::IdempotencyConflict,
            Self::LocalBusy { .. } => ErrorKind::LocalBusy,
            Self::StreamIncomplete(_) => ErrorKind::StreamIncomplete,
            Self::Server { .. } => ErrorKind::Server,
            Self::Auth { .. } => ErrorKind::Auth,
            Self::BadRequest { .. } => ErrorKind::BadRequest,
            Self::ContextLengthExceeded => ErrorKind::ContextLength,
            Self::UnsupportedByModel { .. } => ErrorKind::UnsupportedByModel,
            Self::SchemaRejected => ErrorKind::SchemaRejected,
            Self::NotFound => ErrorKind::NotFound,
            Self::ResponseTooLarge { .. } => ErrorKind::ResponseTooLarge,
            Self::MalformedResponse(_) => ErrorKind::MalformedResponse,
            Self::InvalidStructuredOutput(_) | Self::WhitespaceLoop { .. } => {
                ErrorKind::InvalidStructuredOutput
            }
            Self::ReasoningOnly { .. } => ErrorKind::ReasoningOnly,
            Self::InvalidToolCall(_) => ErrorKind::InvalidToolCall,
            Self::Unsupported(_) => ErrorKind::Unsupported,
            Self::Misrouted { .. } => ErrorKind::Misrouted,
            Self::Credential(_) => ErrorKind::Credential,
            Self::ReplayMiss { .. } => ErrorKind::ReplayMiss,
            Self::Replay(_) => ErrorKind::Replay,
            Self::Other(_) => ErrorKind::Other,
        }
    }

    /// Whether the attempt may have been charged.
    pub fn charge(&self) -> Charge {
        match self {
            Self::Connect(_)
            | Self::EgressDenied(_)
            | Self::RateLimited { .. }
            | Self::Overloaded { .. }
            | Self::LocalBusy { .. }
            | Self::IdempotencyConflict
            | Self::Auth { .. }
            | Self::BadRequest { .. }
            | Self::ContextLengthExceeded
            | Self::UnsupportedByModel { .. }
            | Self::SchemaRejected
            | Self::NotFound
            | Self::Unsupported(_)
            | Self::Misrouted { .. }
            | Self::Credential(_)
            | Self::ReplayMiss { .. }
            | Self::Replay(_) => Charge::NotCharged,
            Self::Timeout(_)
            | Self::Cancelled
            | Self::StreamIncomplete(_)
            | Self::Transport(_)
            | Self::Server { .. }
            | Self::ResponseTooLarge { .. }
            | Self::MalformedResponse(_)
            | Self::InvalidStructuredOutput(_)
            | Self::WhitespaceLoop { .. }
            | Self::ReasoningOnly { .. }
            | Self::InvalidToolCall(_)
            | Self::Other(_) => Charge::Unknown,
        }
    }

    /// Usage the backend reported even though the attempt failed.
    pub fn reported_usage(&self) -> Option<ReportedUsage> {
        match self {
            Self::ReasoningOnly { usage, .. } => *usage,
            _ => None,
        }
    }

    /// A stable code for records, where the kind alone is not specific enough.
    pub fn code(&self) -> Option<String> {
        match self {
            Self::RateLimited { code, .. }
            | Self::Server { code, .. }
            | Self::Auth { code, .. }
            | Self::BadRequest { code, .. }
            | Self::UnsupportedByModel { code } => code.clone(),
            Self::WhitespaceLoop { .. } => Some("whitespace_loop".into()),
            Self::ReasoningOnly { .. } => Some("reasoning_only".into()),
            Self::IdempotencyConflict => Some("idempotency_key".into()),
            _ => None,
        }
    }

    /// The provider's retry hint, if any.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::RateLimited { retry_after, .. } | Self::Overloaded { retry_after } => {
                *retry_after
            }
            _ => None,
        }
    }

    pub fn is_provider_fault(&self) -> bool {
        matches!(
            self,
            Self::Timeout(_)
                | Self::Connect(_)
                | Self::Transport(_)
                | Self::StreamIncomplete(_)
                | Self::Server { .. }
                | Self::Overloaded { .. }
                | Self::RateLimited { .. }
                | Self::MalformedResponse(_)
        )
    }
}

/// The provider interface.
#[async_trait]
pub trait InferenceProvider: Send + Sync + 'static {
    fn id(&self) -> &ProviderId;
    fn kind(&self) -> ProviderKind;

    async fn capabilities(
        &self,
        model: &str,
        cancel: &CancellationToken,
    ) -> Result<ModelCapabilities, ProviderError>;

    async fn health(&self, cancel: &CancellationToken) -> Result<HealthReport, ProviderError>;

    async fn generate(
        &self,
        req: &ApprovedGenerate,
        cx: &CallContext,
    ) -> Result<ProviderGeneration, ProviderError>;

    async fn embed(
        &self,
        _req: &ApprovedEmbed,
        _cx: &CallContext,
    ) -> Result<ProviderEmbeddings, ProviderError> {
        Err(ProviderError::Unsupported(Capability::Embeddings))
    }

    async fn rerank(
        &self,
        _req: &ApprovedRerank,
        _cx: &CallContext,
    ) -> Result<ProviderRerank, ProviderError> {
        Err(ProviderError::Unsupported(Capability::Reranking))
    }

    /// Whether [`Self::count_tokens`] is implemented.
    fn counts_tokens(&self) -> bool {
        false
    }

    async fn count_tokens(
        &self,
        _req: &ApprovedGenerate,
        _cx: &CallContext,
    ) -> Result<Option<u64>, ProviderError> {
        Ok(None)
    }

    async fn classify(
        &self,
        _req: &ApprovedEmbed,
        _labels: &[String],
        _cx: &CallContext,
    ) -> Result<Vec<f64>, ProviderError> {
        Err(ProviderError::Unsupported(Capability::Classification))
    }

    /// Best-effort cancellation of an in-flight request by backend request id.
    async fn cancel(&self, _provider_request_id: &str) -> Result<(), ProviderError> {
        Ok(())
    }
}

/// Checks that an approved request is addressed to this provider.
pub(crate) fn check_target(me: &ProviderId, target: &RouteTarget) -> Result<(), ProviderError> {
    if &target.provider == me {
        Ok(())
    } else {
        Err(ProviderError::Misrouted {
            approved: target.provider.to_string(),
            provider: me.to_string(),
        })
    }
}
