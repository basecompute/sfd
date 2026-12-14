//! Anthropic Messages API adapter (`POST /v1/messages`).

use async_trait::async_trait;
use http::Method;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value, json};
use sfd_contracts::ProviderId;
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;

use super::transport::{
    HttpEndpoint, as_u64, header_str, is_replay, json_body, ok_status, with_idempotency,
};
use crate::capability::{Capability, CapabilitySource, ModelCapabilities};
use crate::config::ModelConfig;
use crate::content::ToolCall;
use crate::provider::{
    ApprovedGenerate, CallContext, FinishReason, HealthReport, InferenceProvider, ProviderError,
    ProviderGeneration, ProviderKind, ReportedUsage, SentMessage, check_target,
};

#[derive(Debug)]
pub struct AnthropicAdapter {
    http: HttpEndpoint,
    version: String,
    models: BTreeMap<String, ModelConfig>,
    discovery: bool,
}

impl AnthropicAdapter {
    pub(crate) fn new(
        http: HttpEndpoint,
        version: String,
        models: BTreeMap<String, ModelConfig>,
        discovery: bool,
    ) -> Self {
        Self {
            http,
            version,
            models,
            discovery,
        }
    }

    fn headers(&self) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&self.version) {
            h.insert(HeaderName::from_static("anthropic-version"), v);
        }
        h
    }
}

fn push_turn(out: &mut Vec<Value>, role: &str, blocks: Vec<Value>) {
    if blocks.is_empty() {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.get("role").and_then(Value::as_str) == Some(role)
        && let Some(Value::Array(content)) = last.get_mut("content")
    {
        content.extend(blocks);
        return;
    }
    out.push(json!({"role": role, "content": blocks}));
}

/// The Messages API request body.
pub(crate) fn messages_body(req: &ApprovedGenerate) -> Value {
    let mut messages: Vec<Value> = Vec::new();
    for m in req.messages() {
        match m {
            SentMessage::User(parts) => {
                let blocks = parts
                    .iter()
                    .map(|p| json!({"type": "text", "text": p.text()}))
                    .collect();
                push_turn(&mut messages, "user", blocks);
            }
            SentMessage::Assistant { parts, tool_calls } => {
                let mut blocks: Vec<Value> = parts
                    .iter()
                    .map(|p| json!({"type": "text", "text": p.text()}))
                    .collect();
                blocks.extend(tool_calls.iter().map(|c| {
                    json!({"type": "tool_use", "id": c.id(), "name": c.name(), "input": c.arguments()})
                }));
                push_turn(&mut messages, "assistant", blocks);
            }
            SentMessage::ToolResults(results) => {
                let blocks = results
                    .iter()
                    .map(|r| {
                        json!({
                            "type": "tool_result",
                            "tool_use_id": r.call_id(),
                            "content": r.part().text(),
                            "is_error": r.is_error(),
                        })
                    })
                    .collect();
                push_turn(&mut messages, "user", blocks);
            }
        }
    }
    let mut body = Map::new();
    body.insert("model".into(), json!(req.target().model));
    body.insert("max_tokens".into(), json!(req.max_output_tokens()));
    if let Some(s) = req.system_text() {
        body.insert("system".into(), json!(s));
    }
    body.insert("messages".into(), Value::Array(messages));
    if !req.tools().is_empty() {
        let tools: Vec<Value> = req
            .tools()
            .iter()
            .map(|t| {
                json!({"name": t.name(), "description": t.description(), "input_schema": t.parameters()})
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }
    if let Some(schema) = req.output_schema() {
        body.insert(
            "output_config".into(),
            json!({"format": {"type": "json_schema", "schema": schema.schema()}}),
        );
    }
    Value::Object(body)
}

/// Parses a Messages API response.
pub(crate) fn parse_message(
    v: &Value,
    req_id: Option<String>,
) -> Result<ProviderGeneration, ProviderError> {
    let bad = |m: &str| ProviderError::MalformedResponse(m.to_owned());
    let content = v
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("the response has no content array"))?;
    let mut text = String::new();
    let mut tool_calls = Vec::new();
    for (i, b) in content.iter().enumerate() {
        match b.get("type").and_then(Value::as_str) {
            Some("text") => text.push_str(b.get("text").and_then(Value::as_str).unwrap_or("")),
            Some("tool_use") => {
                let name = b
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| bad("a tool_use block has no name"))?;
                let id = b
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("toolu_{i}"));
                let input = b.get("input").cloned().unwrap_or(Value::Object(Map::new()));
                tool_calls.push(ToolCall::new(id, name, input));
            }
            // Reasoning is never returned to callers (no hidden chain-of-thought).
            _ => {}
        }
    }
    let finish = match v.get("stop_reason").and_then(Value::as_str) {
        Some("end_turn") | Some("stop_sequence") | None => FinishReason::Stop,
        Some("max_tokens") => FinishReason::Length,
        Some("tool_use") => FinishReason::ToolCalls,
        Some("refusal") => FinishReason::Refusal,
        Some(o) => FinishReason::Other(o.chars().take(32).collect()),
    };
    let usage = v.get("usage").and_then(|u| {
        let input = as_u64(u.get("input_tokens"))?;
        let read = as_u64(u.get("cache_read_input_tokens")).unwrap_or(0);
        let created = as_u64(u.get("cache_creation_input_tokens")).unwrap_or(0);
        Some(ReportedUsage {
            input_tokens: input.saturating_add(read).saturating_add(created),
            output_tokens: as_u64(u.get("output_tokens")).unwrap_or(0),
            cached_input_tokens: Some(read),
        })
    });
    Ok(ProviderGeneration {
        model_reported: v.get("model").and_then(Value::as_str).map(str::to_owned),
        text,
        tool_calls,
        finish,
        usage,
        provider_request_id: req_id
            .or_else(|| v.get("id").and_then(Value::as_str).map(str::to_owned)),
        replayed: false,
    })
}

#[async_trait]
impl InferenceProvider for AnthropicAdapter {
    fn id(&self) -> &ProviderId {
        &self.http.provider
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Anthropic
    }

    async fn capabilities(
        &self,
        model: &str,
        cancel: &CancellationToken,
    ) -> Result<ModelCapabilities, ProviderError> {
        let m = self.models.get(model).ok_or(ProviderError::NotFound)?;
        let mut caps = ModelCapabilities {
            capabilities: m.capabilities.iter().copied().collect(),
            context_limit: m.context_limit,
            max_output_tokens: m.max_output_tokens,
            revision: m.revision.clone(),
            source: CapabilitySource::Declared,
            reasoning_switch: None,
            lanes: None,
        };
        if !self.discovery {
            return Ok(caps);
        }
        let path = format!("/v1/models/{}", url_segment(model));
        let resp = self
            .http
            .send(
                Method::GET,
                &path,
                self.headers(),
                None,
                std::time::Duration::from_secs(30),
                cancel,
            )
            .await?;
        if resp.status.as_u16() == 404 {
            return Ok(caps);
        }
        if !ok_status(resp.status) {
            return Err(self.http.status_error(&resp));
        }
        let v = json_body(&resp)?;
        let mut refined = false;
        if let Some(n) = as_u64(v.get("max_input_tokens")) {
            caps.context_limit = Some(caps.context_limit.map_or(n, |c| c.min(n)));
            refined = true;
        }
        if let Some(n) = as_u64(v.get("max_tokens")) {
            caps.max_output_tokens = Some(caps.max_output_tokens.map_or(n, |c| c.min(n)));
            refined = true;
        }
        if let Some(s) = v
            .get("capabilities")
            .and_then(|c| c.get("structured_outputs"))
            .and_then(|s| s.get("supported"))
            .and_then(Value::as_bool)
        {
            if !s {
                caps.capabilities.remove(&Capability::StructuredOutput);
            }
            refined = true;
        }
        if refined {
            caps.source = CapabilitySource::DeclaredAndDiscovered;
        }
        Ok(caps)
    }

    async fn health(&self, cancel: &CancellationToken) -> Result<HealthReport, ProviderError> {
        let resp = self
            .http
            .send(
                Method::GET,
                "/v1/models",
                self.headers(),
                None,
                std::time::Duration::from_secs(10),
                cancel,
            )
            .await?;
        if ok_status(resp.status) {
            Ok(HealthReport {
                healthy: true,
                detail: format!("/v1/models answered {}", resp.status.as_u16()),
            })
        } else {
            Err(self.http.status_error(&resp))
        }
    }

    async fn generate(
        &self,
        req: &ApprovedGenerate,
        cx: &CallContext,
    ) -> Result<ProviderGeneration, ProviderError> {
        check_target(&self.http.provider, req.target())?;
        let body = messages_body(req);
        let resp = self
            .http
            .send(
                Method::POST,
                "/v1/messages",
                with_idempotency(self.headers(), cx.idempotency_key.as_ref()),
                Some(&body),
                cx.timeout,
                &cx.cancel,
            )
            .await?;
        if !ok_status(resp.status) {
            return Err(self.http.status_error(&resp));
        }
        let req_id = header_str(&resp.headers, "request-id");
        let replayed = is_replay(&resp.headers);
        let v = json_body(&resp)?;
        if v.get("type").and_then(Value::as_str) == Some("error") {
            return Err(ProviderError::Server {
                status: resp.status.as_u16(),
                code: v
                    .get("error")
                    .and_then(|e| e.get("type"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            });
        }
        let mut g = parse_message(&v, req_id)?;
        g.replayed = replayed;
        Ok(g)
    }
}

fn url_segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
