//! Explicit model capabilities.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    Generation,
    StructuredOutput,
    ToolCalling,
    Embeddings,
    Classification,
    Reranking,
    Batching,
    Cancellation,
}

impl Capability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generation => "generation",
            Self::StructuredOutput => "structured-output",
            Self::ToolCalling => "tool-calling",
            Self::Embeddings => "embeddings",
            Self::Classification => "classification",
            Self::Reranking => "reranking",
            Self::Batching => "batching",
            Self::Cancellation => "cancellation",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a capability record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySource {
    Declared,
    Discovered,
    DeclaredAndDiscovered,
}

/// What one model on one provider can do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCapabilities {
    pub capabilities: BTreeSet<Capability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub source: CapabilitySource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_switch: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<u64>,
}

impl ModelCapabilities {
    pub fn declared(caps: impl IntoIterator<Item = Capability>) -> Self {
        Self {
            capabilities: caps.into_iter().collect(),
            context_limit: None,
            max_output_tokens: None,
            revision: None,
            source: CapabilitySource::Declared,
            reasoning_switch: None,
            lanes: None,
        }
    }

    pub fn has(&self, c: Capability) -> bool {
        self.capabilities.contains(&c)
    }

    /// Capabilities in `required` that this model lacks.
    pub fn missing(&self, required: &BTreeSet<Capability>) -> Vec<Capability> {
        required
            .iter()
            .filter(|c| !self.capabilities.contains(c))
            .copied()
            .collect()
    }
}
