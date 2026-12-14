//! Record/replay provider (spec 17.1: "Replay uses pinned providers/models or recorded fixtures,
//! and does not make hosted calls by default").

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sfd_contracts::{ProviderId, TrustZone};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use crate::capability::ModelCapabilities;
use crate::provider::{
    ApprovedEmbed, ApprovedGenerate, ApprovedRerank, CallContext, HealthReport, InferenceProvider,
    ProviderEmbeddings, ProviderError, ProviderGeneration, ProviderKind, ProviderRerank,
    SentMessage, SentPart,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayMode {
    Record,
    Replay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayFlags {
    pub allow_live_on_miss: bool,
    pub allow_hosted_live: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "response", rename_all = "snake_case")]
enum Fixture {
    Generate(ProviderGeneration),
    Embed(ProviderEmbeddings),
    Rerank(ProviderRerank),
}

pub struct RecordReplayProvider {
    id: ProviderId,
    mode: ReplayMode,
    flags: ReplayFlags,
    dir: PathBuf,
    inner: Option<(Arc<dyn InferenceProvider>, TrustZone)>,
    revisions: HashMap<String, String>,
    capabilities: HashMap<String, ModelCapabilities>,
}

impl std::fmt::Debug for RecordReplayProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordReplayProvider")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn parts_json(parts: &[SentPart]) -> Value {
    Value::Array(parts.iter().map(|p| json!(p.text())).collect())
}

impl RecordReplayProvider {
    pub fn new(id: ProviderId, dir: impl Into<PathBuf>, mode: ReplayMode) -> Self {
        Self {
            id,
            mode,
            flags: ReplayFlags::default(),
            dir: dir.into(),
            inner: None,
            revisions: HashMap::new(),
            capabilities: HashMap::new(),
        }
    }

    /// The provider to record from (and to call on a permitted miss), with its trust zone.
    pub fn with_inner(mut self, inner: Arc<dyn InferenceProvider>, zone: TrustZone) -> Self {
        self.inner = Some((inner, zone));
        self
    }

    pub fn with_flags(mut self, flags: ReplayFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Pins a model revision; part of every key for that model.
    pub fn with_model_revision(mut self, model: &str, revision: &str) -> Self {
        self.revisions.insert(model.to_owned(), revision.to_owned());
        self
    }

    /// Capabilities reported in replay (no inner call needed).
    pub fn with_capabilities(mut self, model: &str, caps: ModelCapabilities) -> Self {
        self.capabilities.insert(model.to_owned(), caps);
        self
    }

    pub fn fixture_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.json"))
    }

    fn revision(&self, model: &str) -> Value {
        self.revisions.get(model).map_or(Value::Null, |r| json!(r))
    }

    /// The request key for a generation.
    pub fn generate_key(&self, req: &ApprovedGenerate) -> String {
        let messages: Vec<Value> = req
            .messages()
            .iter()
            .map(|m| match m {
                SentMessage::User(p) => json!({"user": parts_json(p)}),
                SentMessage::Assistant { parts, tool_calls } => json!({
                    "assistant": parts_json(parts),
                    "tool_calls": tool_calls.iter().map(|c| json!([c.id(), c.name(), c.arguments()])).collect::<Vec<_>>(),
                }),
                SentMessage::ToolResults(r) => json!({
                    "tool_results": r.iter().map(|r| json!([r.call_id(), r.part().text(), r.is_error()])).collect::<Vec<_>>(),
                }),
            })
            .collect();
        let doc = json!({
            "v": 1,
            "kind": "generate",
            "provider": req.target().provider.as_str(),
            "model": req.target().model,
            "revision": self.revision(&req.target().model),
            "system": parts_json(req.system()),
            "messages": messages,
            "tools": req.tools().iter().map(|t| json!([t.name(), t.description(), t.parameters()])).collect::<Vec<_>>(),
            "schema": req.output_schema().map(|s| json!([s.name(), s.schema()])),
            "max_output_tokens": req.max_output_tokens(),
            "temperature": req.sampling().temperature.to_string(),
            "seed": req.sampling().seed,
        });
        sha256_hex(canonical_json(&doc).as_bytes())
    }

    fn embed_key(&self, req: &ApprovedEmbed) -> String {
        let doc = json!({
            "v": 1, "kind": "embed",
            "provider": req.target().provider.as_str(),
            "model": req.target().model,
            "revision": self.revision(&req.target().model),
            "inputs": parts_json(req.inputs()),
        });
        sha256_hex(canonical_json(&doc).as_bytes())
    }

    fn rerank_key(&self, req: &ApprovedRerank) -> String {
        let doc = json!({
            "v": 1, "kind": "rerank",
            "provider": req.target().provider.as_str(),
            "model": req.target().model,
            "revision": self.revision(&req.target().model),
            "query": req.query().text(),
            "documents": parts_json(req.documents()),
            "top_n": req.top_n(),
        });
        sha256_hex(canonical_json(&doc).as_bytes())
    }

    fn load(&self, key: &str) -> Result<Option<Fixture>, ProviderError> {
        let path = self.fixture_path(key);
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| ProviderError::Replay(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ProviderError::Replay(format!(
                "{}: {}",
                path.display(),
                e.kind()
            ))),
        }
    }

    fn store(&self, key: &str, f: &Fixture) -> Result<(), ProviderError> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| ProviderError::Replay(format!("{}: {}", self.dir.display(), e.kind())))?;
        let v = serde_json::to_value(f).map_err(|e| ProviderError::Replay(e.to_string()))?;
        write_atomic(&self.fixture_path(key), canonical_json(&v).as_bytes())
    }

    fn live(&self, key: &str) -> Result<&Arc<dyn InferenceProvider>, ProviderError> {
        let miss = || ProviderError::ReplayMiss {
            key: key.to_owned(),
        };
        if self.mode == ReplayMode::Replay && !self.flags.allow_live_on_miss {
            return Err(miss());
        }
        let (inner, zone) = self.inner.as_ref().ok_or_else(miss)?;
        if *zone == TrustZone::ExternalHosted && !self.flags.allow_hosted_live {
            return Err(ProviderError::Replay(format!(
                "request {key} would contact external-hosted provider {}; set allow_hosted_live \
                 to permit live hosted calls",
                inner.id()
            )));
        }
        Ok(inner)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ProviderError> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| ProviderError::Replay(format!("{}: {}", path.display(), e.kind())))
}

#[async_trait]
impl InferenceProvider for RecordReplayProvider {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Mock
    }

    async fn capabilities(
        &self,
        model: &str,
        cancel: &CancellationToken,
    ) -> Result<ModelCapabilities, ProviderError> {
        if let Some(c) = self.capabilities.get(model) {
            return Ok(c.clone());
        }
        match (&self.inner, self.mode) {
            (Some((inner, zone)), ReplayMode::Record)
                if *zone != TrustZone::ExternalHosted || self.flags.allow_hosted_live =>
            {
                inner.capabilities(model, cancel).await
            }
            _ => Err(ProviderError::NotFound),
        }
    }

    async fn health(&self, _cancel: &CancellationToken) -> Result<HealthReport, ProviderError> {
        Ok(HealthReport {
            healthy: true,
            detail: format!("record/replay ({:?})", self.mode),
        })
    }

    async fn generate(
        &self,
        req: &ApprovedGenerate,
        cx: &CallContext,
    ) -> Result<ProviderGeneration, ProviderError> {
        crate::provider::check_target(&self.id, req.target())?;
        let key = self.generate_key(req);
        if self.mode == ReplayMode::Replay
            && let Some(f) = self.load(&key)?
        {
            return match f {
                Fixture::Generate(g) => Ok(g),
                _ => Err(ProviderError::Replay(format!(
                    "fixture {key} is not a generation"
                ))),
            };
        }
        let inner = self.live(&key)?;
        let g = inner.generate(req, cx).await?;
        self.store(&key, &Fixture::Generate(g.clone()))?;
        Ok(g)
    }

    async fn embed(
        &self,
        req: &ApprovedEmbed,
        cx: &CallContext,
    ) -> Result<ProviderEmbeddings, ProviderError> {
        crate::provider::check_target(&self.id, req.target())?;
        let key = self.embed_key(req);
        if self.mode == ReplayMode::Replay
            && let Some(f) = self.load(&key)?
        {
            return match f {
                Fixture::Embed(e) => Ok(e),
                _ => Err(ProviderError::Replay(format!(
                    "fixture {key} is not an embedding"
                ))),
            };
        }
        let inner = self.live(&key)?;
        let e = inner.embed(req, cx).await?;
        self.store(&key, &Fixture::Embed(e.clone()))?;
        Ok(e)
    }

    async fn rerank(
        &self,
        req: &ApprovedRerank,
        cx: &CallContext,
    ) -> Result<ProviderRerank, ProviderError> {
        crate::provider::check_target(&self.id, req.target())?;
        let key = self.rerank_key(req);
        if self.mode == ReplayMode::Replay
            && let Some(f) = self.load(&key)?
        {
            return match f {
                Fixture::Rerank(r) => Ok(r),
                _ => Err(ProviderError::Replay(format!(
                    "fixture {key} is not a rerank"
                ))),
            };
        }
        let inner = self.live(&key)?;
        let r = inner.rerank(req, cx).await?;
        self.store(&key, &Fixture::Rerank(r.clone()))?;
        Ok(r)
    }
}
