use serde::{Deserialize, Serialize};
use sfd_contracts::canonical::sha256_hex;
use sfd_contracts::{AttemptId, Classification, ModelRef, TenantId};
use std::fmt;
use std::time::Duration;

use crate::provider::{ReportedUsage, RerankScore, RouteTarget};

/// A vector namespace: vectors with different namespaces must never be compared.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EmbeddingNamespace(String);

impl EmbeddingNamespace {
    pub fn derive(model: &ModelRef, model_reported: &str, dims: usize) -> Self {
        let doc = format!(
            "sfd-embedding-namespace-v1\n{}\n{}\n{}\n{}\n{}",
            model.provider_id,
            model.model,
            model_reported,
            model.revision.as_deref().unwrap_or(""),
            dims
        );
        Self(format!("emb_{}", &sha256_hex(doc.as_bytes())[..32]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EmbeddingNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub fn embedding_cache_key(
    tenant: &TenantId,
    ns: &EmbeddingNamespace,
    policy_fingerprint: &str,
    input: &str,
) -> String {
    format!(
        "{tenant}/{ns}/{policy_fingerprint}/{}",
        sha256_hex(input.as_bytes())
    )
}

/// Validated embeddings.
#[derive(Clone, PartialEq)]
pub struct Embeddings {
    pub attempt_id: AttemptId,
    pub target: RouteTarget,
    pub model: ModelRef,
    pub model_reported: String,
    pub dims: usize,
    pub namespace: EmbeddingNamespace,
    pub vectors: Vec<Vec<f32>>,
    pub classification: Classification,
    pub policy_fingerprint: String,
    pub usage: Option<ReportedUsage>,
    pub latency: Duration,
}

impl fmt::Debug for Embeddings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Embeddings")
            .field("target", &self.target)
            .field("namespace", &self.namespace)
            .field("dims", &self.dims)
            .field("count", &self.vectors.len())
            .field("classification", &self.classification)
            .finish_non_exhaustive()
    }
}

/// Validated rerank scores.
#[derive(Debug, Clone, PartialEq)]
pub struct Reranked {
    pub attempt_id: AttemptId,
    pub target: RouteTarget,
    pub model_reported: String,
    pub results: Vec<RerankScore>,
    pub classification: Classification,
    pub usage: Option<ReportedUsage>,
    pub latency: Duration,
}
