//! Output adapters (sinks, spec 8.2) and the machinery every outbound connector shares.

pub mod config;
pub mod description;
pub mod egress;
pub mod endpoint;
pub mod http;
pub mod limits;
pub mod origin;
pub mod otlp;
pub mod outbound;
pub mod output;
pub mod payload;
pub mod query;
pub mod schema;
pub mod secret;
pub mod signing;
pub mod sinks;
pub mod slack;
pub mod text;
pub mod tls;
pub mod webhook;

pub use config::{ConfigDuration, ConfigError};
pub use description::SinkDescription;
pub use egress::{
    AddressClass, DenialReason, EgressDenial, EgressGuard, EgressPolicy, EgressPolicyConfig,
    EgressRule, EgressRuleConfig, NetworkMode, Transport,
};
pub use otlp::{OtlpSink, OtlpSinkConfig};
pub use outbound::SinkDeps;
pub use output::OutputSink;
pub use payload::{RedactionAction, RedactionPolicy};
pub use secret::{
    EnvFileSecretResolver, InMemorySecretResolver, SecretBytes, SecretError, SecretRef,
    SecretResolver,
};
pub use slack::{SlackSink, SlackSinkConfig};
pub use webhook::{WebhookSink, WebhookSinkConfig};
