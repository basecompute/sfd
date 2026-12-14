//! sfd-inference: the inference layer (spec 9.4, 9.5 routing/budgets, 7 `InferenceProvider`).

pub mod adapters;
pub mod admin;
pub mod budget;
pub mod capability;
pub mod config;
pub mod content;
pub mod embedding;
pub mod gateway;
pub mod grant;
pub mod mock;
pub mod policy;
pub mod provider;
pub mod replay;
pub mod request;
pub mod routing;
pub mod scheduler;
pub mod usage;

pub use capability::{Capability, ModelCapabilities};
pub use config::InferenceConfig;
pub use content::{
    AssistantTurn, ContentPart, Message, OutputSchema, PartSource, ToolCall, ToolDefinition,
    ToolResult,
};
pub use embedding::{EmbeddingNamespace, Embeddings, Reranked};
pub use gateway::{
    ActivationError, ActivationReport, CallOptions, Completion, GatewayDeps, InferenceFailure,
    InferenceGateway,
};
pub use grant::{EscalationGrant, GrantIssuer, RoleAccess};
pub use policy::{DenyReason, PolicyDecision, PolicyOutcome};
pub use provider::{FinishReason, Generation, InferenceProvider, ProviderError};
pub use request::{EmbedRequest, GenerateRequest, Priority, RerankRequest, Sampling};
pub use routing::{Ineligible, PinnedRoutes};
pub use usage::{AttemptOutcome, UsageRecord};
