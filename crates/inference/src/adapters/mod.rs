//! Provider adapters: OpenAI-compatible (also Superfluid) and Anthropic.

pub mod anthropic;
pub mod openai;
pub(crate) mod transport;

use sfd_connectors::SecretResolver;
use sfd_connectors::egress::EgressGuard;
use sfd_contracts::{ProviderId, SharedClock};
use std::sync::Arc;

use crate::config::{ProviderConfig, ProviderType};
use crate::provider::InferenceProvider;
use transport::{AuthStyle, HttpEndpoint};

pub use anthropic::AnthropicAdapter;
pub use openai::{Flavor, OpenAiAdapter};

/// Builds the adapter for a provider (its endpoint is egress-checked again here).
pub(crate) fn build(
    id: ProviderId,
    cfg: &ProviderConfig,
    guard: &Arc<EgressGuard>,
    secrets: Arc<dyn SecretResolver>,
    clock: SharedClock,
) -> Result<Arc<dyn InferenceProvider>, String> {
    Ok(match cfg.kind {
        ProviderType::Superfluid | ProviderType::OpenaiCompatible => {
            let http = HttpEndpoint::new(id, cfg, guard, secrets, AuthStyle::Bearer, clock)?;
            let flavor = if cfg.kind == ProviderType::Superfluid {
                Flavor::Superfluid
            } else {
                Flavor::Generic
            };
            Arc::new(OpenAiAdapter::new(
                http,
                flavor,
                cfg.models.clone(),
                cfg.qos.clone().unwrap_or_default(),
                cfg.discovery(),
                cfg.max_whitespace_run(),
            ))
        }
        ProviderType::Anthropic => {
            let http = HttpEndpoint::new(id, cfg, guard, secrets, AuthStyle::XApiKey, clock)?;
            Arc::new(AnthropicAdapter::new(
                http,
                cfg.anthropic_version
                    .clone()
                    .unwrap_or_else(|| ProviderConfig::DEFAULT_ANTHROPIC_VERSION.to_owned()),
                cfg.models.clone(),
                cfg.discovery(),
            ))
        }
    })
}
