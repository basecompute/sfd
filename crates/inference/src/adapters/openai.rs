use async_trait::async_trait;
use http::Method;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value, json};
use sfd_contracts::ProviderId;
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;

use super::transport::{
    HttpEndpoint, Streamed, as_u64, header_str, is_replay, json_body, map_stream, ok_status,
    with_idempotency,
};
use crate::capability::{Capability, CapabilitySource, ModelCapabilities};
use crate::config::{ModelConfig, QosConfig, ReasoningMode};
use crate::content::ToolCall;
use crate::provider::{
    ApprovedEmbed, ApprovedGenerate, ApprovedRerank, CallContext, FinishReason, HealthReport,
    InferenceProvider, ProviderEmbeddings, ProviderError, ProviderGeneration, ProviderKind,
    ProviderRerank, ReportedUsage, RerankScore, SentMessage, check_target, join_parts,
};
use crate::request::Priority;
use sfd_connectors::endpoint::LineReader;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Generic,
    Superfluid,
}

#[derive(Debug)]
pub struct OpenAiAdapter {
    http: HttpEndpoint,
    flavor: Flavor,
    models: BTreeMap<String, ModelConfig>,
    qos: QosConfig,
    discovery: bool,
    max_whitespace_run: usize,
    reasoning_switch: std::sync::RwLock<std::collections::HashMap<String, bool>>,
}

impl OpenAiAdapter {
    pub(crate) fn new(
        http: HttpEndpoint,
        flavor: Flavor,
        models: BTreeMap<String, ModelConfig>,
        qos: QosConfig,
        discovery: bool,
        max_whitespace_run: usize,
    ) -> Self {
        Self {
            http,
            flavor,
            models,
            qos,
            discovery,
            max_whitespace_run,
            reasoning_switch: Default::default(),
        }
    }

    fn reasoning_flag(&self, req: &ApprovedGenerate) -> Option<bool> {
        let model = &req.target().model;
        let configured = self.models.get(model).and_then(|m| m.reasoning);
        let mode = configured.unwrap_or(ReasoningMode::Auto);
        let want = match mode {
            ReasoningMode::Off => false,
            ReasoningMode::On => true,
            ReasoningMode::Auto if req.output_schema().is_some() => false,
            ReasoningMode::Auto => return None,
        };
        let switch = self
            .reasoning_switch
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(model)
            .copied();
        let send = match self.flavor {
            Flavor::Superfluid => switch.unwrap_or(configured.is_some()),
            Flavor::Generic => configured.is_some() && mode != ReasoningMode::Auto,
        };
        send.then_some(want)
    }

    fn headers(&self, priority: Option<Priority>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if self.flavor == Flavor::Superfluid
            && let Some(p) = priority
        {
            let class = match p {
                Priority::Urgent => &self.qos.urgent,
                Priority::Interactive => &self.qos.interactive,
                Priority::Background => &self.qos.background,
            };
            if let Ok(v) = HeaderValue::from_str(class) {
                h.insert(HeaderName::from_static("x-superfluid-qos"), v);
            }
        }
        h
    }

    async fn post(
        &self,
        path: &str,
        body: &Value,
        cx: &CallContext,
    ) -> Result<(Value, Option<String>), ProviderError> {
        let (v, id, _) = self.post_full(path, body, cx).await?;
        Ok((v, id))
    }

    async fn post_full(
        &self,
        path: &str,
        body: &Value,
        cx: &CallContext,
    ) -> Result<(Value, Option<String>, bool), ProviderError> {
        let resp = self
            .http
            .send(
                Method::POST,
                path,
                with_idempotency(self.headers(Some(cx.priority)), cx.idempotency_key.as_ref()),
                Some(body),
                cx.timeout,
                &cx.cancel,
            )
            .await?;
        if !ok_status(resp.status) {
            return Err(self.http.status_error(&resp));
        }
        let req_id = header_str(&resp.headers, "x-request-id");
        Ok((json_body(&resp)?, req_id, is_replay(&resp.headers)))
    }

    async fn list_models(&self, cancel: &CancellationToken) -> Result<Vec<Value>, ProviderError> {
        let resp = self
            .http
            .send(
                Method::GET,
                "/v1/models",
                self.headers(None),
                None,
                self.http.timeout.min(std::time::Duration::from_secs(30)),
                cancel,
            )
            .await?;
        if !ok_status(resp.status) {
            return Err(self.http.status_error(&resp));
        }
        let v = json_body(&resp)?;
        match v.get("data").and_then(Value::as_array) {
            Some(a) => Ok(a.clone()),
            None => Err(ProviderError::MalformedResponse(
                "model listing has no `data` array".into(),
            )),
        }
    }
}

/// The chat-completions request body.
pub(crate) fn chat_body(req: &ApprovedGenerate, superfluid: bool) -> Value {
    let mut messages = Vec::new();
    if let Some(s) = req.system_text() {
        messages.push(json!({"role": "system", "content": s}));
    }
    for m in req.messages() {
        match m {
            SentMessage::User(parts) => {
                messages.push(json!({"role": "user", "content": join_parts(parts)}));
            }
            SentMessage::Assistant { parts, tool_calls } => {
                let mut o = Map::new();
                o.insert("role".into(), json!("assistant"));
                o.insert(
                    "content".into(),
                    if parts.is_empty() {
                        Value::Null
                    } else {
                        Value::String(join_parts(parts))
                    },
                );
                if !tool_calls.is_empty() {
                    let calls: Vec<Value> = tool_calls
                        .iter()
                        .map(|c| {
                            json!({
                                "id": c.id(),
                                "type": "function",
                                "function": {"name": c.name(), "arguments": c.arguments().to_string()}
                            })
                        })
                        .collect();
                    o.insert("tool_calls".into(), Value::Array(calls));
                }
                messages.push(Value::Object(o));
            }
            SentMessage::ToolResults(results) => {
                for r in results {
                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": r.call_id(),
                        "content": r.part().text(),
                    }));
                }
            }
        }
    }
    let mut body = Map::new();
    body.insert("model".into(), json!(req.target().model));
    body.insert("messages".into(), Value::Array(messages));
    body.insert("max_tokens".into(), json!(req.max_output_tokens()));
    body.insert("stream".into(), json!(false));
    let s = req.sampling();
    body.insert("temperature".into(), json!(s.temperature));
    if let Some(seed) = s.seed
        && !(superfluid && seed == 0)
    {
        body.insert("seed".into(), json!(seed));
    }
    if !req.tools().is_empty() {
        let tools: Vec<Value> = req
            .tools()
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {"name": t.name(), "description": t.description(), "parameters": t.parameters()}
                })
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
        body.insert("tool_choice".into(), json!("auto"));
    }
    if let Some(schema) = req.output_schema() {
        body.insert(
            "response_format".into(),
            json!({
                "type": "json_schema",
                "json_schema": {"name": schema.name(), "schema": schema.schema(), "strict": true}
            }),
        );
    }
    Value::Object(body)
}

fn usage_of(v: &Value) -> Option<ReportedUsage> {
    let u = v.get("usage")?;
    Some(ReportedUsage {
        input_tokens: as_u64(u.get("prompt_tokens"))?,
        output_tokens: as_u64(u.get("completion_tokens")).unwrap_or(0),
        cached_input_tokens: as_u64(
            u.get("prompt_tokens_details")
                .and_then(|d| d.get("cached_tokens")),
        ),
    })
}

/// Parses a chat-completions response.
pub(crate) fn parse_chat(
    v: &Value,
    req_id: Option<String>,
) -> Result<ProviderGeneration, ProviderError> {
    let bad = |m: &str| ProviderError::MalformedResponse(m.to_owned());
    let choice = v
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .ok_or_else(|| bad("no choices in the response"))?;
    let msg = choice
        .get("message")
        .ok_or_else(|| bad("the choice has no message"))?;
    let text = match msg.get("content") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(""),
        Some(_) => return Err(bad("message content has an unexpected type")),
    };
    let mut tool_calls = Vec::new();
    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
        for (i, c) in calls.iter().enumerate() {
            let f = c
                .get("function")
                .ok_or_else(|| bad("a tool call has no function"))?;
            let name = f
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("a tool call has no name"))?;
            let args = match f.get("arguments") {
                Some(Value::String(s)) if s.trim().is_empty() => Value::Object(Map::new()),
                Some(Value::String(s)) => serde_json::from_str(s).map_err(|_| {
                    ProviderError::InvalidToolCall(format!(
                        "arguments of call {i} to {name:?} are not valid JSON"
                    ))
                })?,
                Some(o @ Value::Object(_)) => o.clone(),
                _ => Value::Object(Map::new()),
            };
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("call_{i}"));
            tool_calls.push(ToolCall::new(id, name, args));
        }
    }
    let reasoning_chars: usize = ["reasoning_content", "reasoning"]
        .iter()
        .filter_map(|k| msg.get(*k).and_then(Value::as_str))
        .map(|r| r.chars().count())
        .sum();
    if text.trim().is_empty() && tool_calls.is_empty() && reasoning_chars > 0 {
        return Err(ProviderError::ReasoningOnly {
            reasoning_chars,
            usage: usage_of(v),
        });
    }
    let finish = match choice.get("finish_reason").and_then(Value::as_str) {
        Some("stop") | None => FinishReason::Stop,
        Some("length") => FinishReason::Length,
        Some("tool_calls") | Some("function_call") => FinishReason::ToolCalls,
        Some("content_filter") => FinishReason::ContentFilter,
        Some(o) => FinishReason::Other(o.chars().take(32).collect()),
    };
    Ok(ProviderGeneration {
        model_reported: v.get("model").and_then(Value::as_str).map(str::to_owned),
        text,
        tool_calls,
        finish,
        usage: usage_of(v),
        provider_request_id: v
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or(req_id),
        replayed: false,
    })
}

fn chat_result(v: &Value, req_id: Option<String>) -> Result<ProviderGeneration, ProviderError> {
    if let Some(e) = v.get("error")
        && v.get("choices").is_none()
    {
        return Err(error_frame(e));
    }
    parse_chat(v, req_id)
}

fn error_frame(e: &Value) -> ProviderError {
    let code = match e.get("code") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    };
    if code.as_deref() == Some("context_length_exceeded") {
        return ProviderError::ContextLengthExceeded;
    }
    ProviderError::Server {
        status: 200,
        code: code
            .or_else(|| e.get("type").and_then(Value::as_str).map(str::to_owned))
            .map(|c| c.chars().take(64).collect()),
    }
}

/// Accumulates a chat-completions stream (see the module docs).
#[derive(Debug, Default)]
pub(crate) struct ChatStream {
    id: Option<String>,
    model: Option<String>,
    text: String,
    tools: BTreeMap<u64, (Option<String>, Option<String>, String)>,
    finish: Option<String>,
    usage: Option<Value>,
    done: bool,
    reasoning_chars: usize,
    max_ws_run: usize,
    ws_run: usize,
}

/// Longest run of whitespace characters in `s`.
pub(crate) fn longest_whitespace_run(s: &str) -> usize {
    let (mut best, mut cur) = (0, 0);
    for c in s.chars() {
        if c.is_whitespace() {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

impl ChatStream {
    /// An accumulator; `structured` enables the whitespace-loop guard at `max_ws_run`.
    pub(crate) fn new(structured: bool, max_ws_run: usize) -> Self {
        Self {
            max_ws_run: if structured { max_ws_run } else { 0 },
            ..Self::default()
        }
    }

    fn guard(&mut self, delta: &str) -> Result<(), ProviderError> {
        if self.max_ws_run == 0 {
            return Ok(());
        }
        for c in delta.chars() {
            if c.is_whitespace() {
                self.ws_run += 1;
                if self.ws_run > self.max_ws_run {
                    return Err(ProviderError::WhitespaceLoop { run: self.ws_run });
                }
            } else {
                self.ws_run = 0;
            }
        }
        Ok(())
    }

    /// Applies one SSE `data` payload.
    pub(crate) fn event(&mut self, data: &str) -> Result<(), ProviderError> {
        if self.done {
            return Ok(());
        }
        if data.trim() == "[DONE]" {
            self.done = true;
            return Ok(());
        }
        let v: Value = serde_json::from_str(data).map_err(|e| {
            ProviderError::MalformedResponse(format!(
                "a stream event is not valid JSON (column {})",
                e.column()
            ))
        })?;
        if let Some(e) = v.get("error") {
            return Err(error_frame(e));
        }
        if self.id.is_none() {
            self.id = v.get("id").and_then(Value::as_str).map(str::to_owned);
        }
        if self.model.is_none() {
            self.model = v.get("model").and_then(Value::as_str).map(str::to_owned);
        }
        if let Some(u) = v.get("usage")
            && !u.is_null()
        {
            self.usage = Some(u.clone());
        }
        let Some(choices) = v.get("choices").and_then(Value::as_array) else {
            return Ok(());
        };
        for choice in choices {
            if as_u64(choice.get("index")).unwrap_or(0) != 0 {
                continue;
            }
            if let Some(delta) = choice.get("delta") {
                for k in ["reasoning_content", "reasoning"] {
                    if let Some(r) = delta.get(k).and_then(Value::as_str) {
                        // Reasoning is counted and checked for loops, never kept.
                        self.reasoning_chars += r.chars().count();
                        self.guard(r)?;
                    }
                }
                if let Some(c) = delta.get("content").and_then(Value::as_str) {
                    self.guard(c)?;
                    self.text.push_str(c);
                }
                if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for (pos, tc) in calls.iter().enumerate() {
                        let idx = as_u64(tc.get("index")).unwrap_or(pos as u64);
                        let entry = self.tools.entry(idx).or_default();
                        if let Some(id) = tc.get("id").and_then(Value::as_str) {
                            entry.0 = Some(id.to_owned());
                        }
                        if let Some(f) = tc.get("function") {
                            if let Some(n) = f.get("name").and_then(Value::as_str)
                                && entry.1.is_none()
                            {
                                entry.1 = Some(n.to_owned());
                            }
                            if let Some(a) = f.get("arguments").and_then(Value::as_str) {
                                entry.2.push_str(a);
                            }
                        }
                    }
                }
            }
            if let Some(f) = choice.get("finish_reason").and_then(Value::as_str) {
                self.finish = Some(f.to_owned());
            }
        }
        Ok(())
    }

    /// The assembled response, through the same parser as a buffered body.
    pub(crate) fn finish(
        self,
        req_id: Option<String>,
    ) -> Result<ProviderGeneration, ProviderError> {
        if !self.done {
            return Err(ProviderError::StreamIncomplete(
                "no `data: [DONE]` before the stream ended".into(),
            ));
        }
        let Some(finish) = self.finish else {
            return Err(ProviderError::StreamIncomplete(
                "the stream carried no finish reason".into(),
            ));
        };
        if self.text.trim().is_empty() && self.tools.is_empty() && self.reasoning_chars > 0 {
            return Err(ProviderError::ReasoningOnly {
                reasoning_chars: self.reasoning_chars,
                usage: self
                    .usage
                    .as_ref()
                    .and_then(|u| usage_of(&json!({"usage": u}))),
            });
        }
        let mut message = Map::new();
        message.insert("role".into(), json!("assistant"));
        message.insert("content".into(), Value::String(self.text));
        if !self.tools.is_empty() {
            let calls: Vec<Value> = self
                .tools
                .into_iter()
                .map(|(i, (id, name, args))| {
                    json!({
                        "id": id.unwrap_or_else(|| format!("call_{i}")),
                        "type": "function",
                        "function": {"name": name, "arguments": args},
                    })
                })
                .collect();
            message.insert("tool_calls".into(), Value::Array(calls));
        }
        let mut v = json!({
            "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        });
        if let Some(id) = self.id {
            v["id"] = json!(id);
        }
        if let Some(m) = self.model {
            v["model"] = json!(m);
        }
        if let Some(u) = self.usage {
            v["usage"] = u;
        }
        parse_chat(&v, req_id)
    }
}

/// Reads SSE events (`data:` lines, blank-line separated, `:` comments) into `acc`.
pub(crate) async fn read_events(
    mut lines: LineReader,
    acc: &mut ChatStream,
) -> Result<(), ProviderError> {
    let mut data: Vec<String> = Vec::new();
    loop {
        let line = match lines.next_line().await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(_) if acc.done => return Ok(()),
            Err(e) => return Err(map_stream(e)),
        };
        let line = String::from_utf8(line).map_err(|_| {
            ProviderError::MalformedResponse("a stream line is not valid UTF-8".into())
        })?;
        if line.is_empty() {
            if !data.is_empty() {
                acc.event(&data.join("\n"))?;
                data.clear();
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };
        if field == "data" {
            data.push(value.to_owned());
        }
    }
    if !data.is_empty() {
        acc.event(&data.join("\n"))?;
    }
    Ok(())
}

/// Capabilities from a Superfluid `/v1/models` entry.
pub(crate) fn superfluid_capabilities(entry: &Value) -> ModelCapabilities {
    let caps_rec = entry.get("capabilities");
    let leaf_true = |path: &[&str]| -> Option<bool> {
        let mut cur = caps_rec?;
        for p in path {
            cur = cur.get(*p)?;
        }
        Some(cur.as_bool() == Some(true))
    };
    let mut caps = vec![
        Capability::StructuredOutput,
        Capability::ToolCalling,
        Capability::Cancellation,
    ];
    let gen_leaf =
        leaf_true(&["workload", "causal_generation"]).or(leaf_true(&["workload", "generation"]));
    if gen_leaf != Some(false) {
        caps.push(Capability::Generation);
    }
    if leaf_true(&["workload", "embedding"]) == Some(true) {
        caps.push(Capability::Embeddings);
        caps.push(Capability::Reranking);
    }
    let runtime = entry.get("runtime");
    let revision = runtime.map(|r| {
        let id = r.get("id").and_then(Value::as_str).unwrap_or("unknown");
        let ver = r
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        format!("{id}:{ver}")
    });
    ModelCapabilities {
        capabilities: caps.into_iter().collect(),
        context_limit: as_u64(entry.get("meta").and_then(|m| m.get("n_ctx"))),
        max_output_tokens: None,
        revision,
        source: CapabilitySource::Discovered,
        reasoning_switch: caps_rec
            .and_then(|c| c.get("dialect"))
            .and_then(|d| d.get("enable_thinking"))
            .and_then(Value::as_bool),
        lanes: caps_rec
            .and_then(|c| c.get("load"))
            .and_then(|l| l.get("max_batch_size"))
            .and_then(Value::as_u64),
    }
}

#[async_trait]
impl InferenceProvider for OpenAiAdapter {
    fn id(&self) -> &ProviderId {
        &self.http.provider
    }

    fn kind(&self) -> ProviderKind {
        match self.flavor {
            Flavor::Generic => ProviderKind::OpenaiCompatible,
            Flavor::Superfluid => ProviderKind::Superfluid,
        }
    }

    async fn capabilities(
        &self,
        model: &str,
        cancel: &CancellationToken,
    ) -> Result<ModelCapabilities, ProviderError> {
        let declared = self.models.get(model).map(|m| ModelCapabilities {
            capabilities: m.capabilities.iter().copied().collect(),
            context_limit: m.context_limit,
            max_output_tokens: m.max_output_tokens,
            revision: m.revision.clone(),
            source: CapabilitySource::Declared,
            reasoning_switch: None,
            lanes: None,
        });
        if !self.discovery {
            return declared.ok_or(ProviderError::NotFound);
        }
        let listing = self.list_models(cancel).await?;
        let entry = listing
            .iter()
            .find(|e| e.get("id").and_then(Value::as_str) == Some(model))
            .ok_or(ProviderError::NotFound)?;
        match self.flavor {
            Flavor::Superfluid => {
                let mut d = superfluid_capabilities(entry);
                if let Some(sw) = d.reasoning_switch {
                    self.reasoning_switch
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(model.to_owned(), sw);
                }
                if let Some(m) = self.models.get(model) {
                    // Declared limits may tighten discovered ones; never add capabilities.
                    if let Some(mo) = m.max_output_tokens {
                        d.max_output_tokens = Some(mo);
                    }
                    if let Some(r) = &m.revision {
                        d.revision = Some(r.clone());
                    }
                }
                Ok(d)
            }
            Flavor::Generic => {
                let mut d = declared.ok_or(ProviderError::NotFound)?;
                if let Some(n) = as_u64(entry.get("max_model_len")) {
                    d.context_limit = Some(d.context_limit.map_or(n, |c| c.min(n)));
                }
                d.source = CapabilitySource::DeclaredAndDiscovered;
                Ok(d)
            }
        }
    }

    fn counts_tokens(&self) -> bool {
        self.flavor == Flavor::Superfluid
    }

    async fn count_tokens(
        &self,
        req: &ApprovedGenerate,
        cx: &CallContext,
    ) -> Result<Option<u64>, ProviderError> {
        if self.flavor != Flavor::Superfluid {
            return Ok(None);
        }
        let cancel = &cx.cancel;
        let body = json!({"model": req.target().model, "content": req.token_count_text()});
        let resp = self
            .http
            .send(
                Method::POST,
                "/v1/tokenize",
                self.headers(None),
                Some(&body),
                std::time::Duration::from_secs(30),
                cancel,
            )
            .await?;
        if !ok_status(resp.status) {
            return Err(self.http.status_error(&resp));
        }
        Ok(as_u64(json_body(&resp)?.get("count")))
    }

    async fn health(&self, cancel: &CancellationToken) -> Result<HealthReport, ProviderError> {
        let path = match self.flavor {
            // `/health` is never authenticated on Superfluid.
            Flavor::Superfluid => "/health",
            Flavor::Generic => "/v1/models",
        };
        let resp = self
            .http
            .send(
                Method::GET,
                path,
                HeaderMap::new(),
                None,
                std::time::Duration::from_secs(10),
                cancel,
            )
            .await?;
        if ok_status(resp.status) {
            Ok(HealthReport {
                healthy: true,
                detail: format!("{path} answered {}", resp.status.as_u16()),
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
        let mut body = chat_body(req, self.flavor == Flavor::Superfluid);
        if let Some(on) = self.reasoning_flag(req) {
            body["chat_template_kwargs"] = json!({"enable_thinking": on});
        }
        let structured = req.output_schema().is_some();
        let max_ws = self.max_whitespace_run;
        if !self.http.stream.enabled {
            let (v, req_id, replayed) = self.post_full("/v1/chat/completions", &body, cx).await?;
            let mut g = chat_result(&v, req_id)?;
            g.replayed = replayed;
            let run = longest_whitespace_run(&g.text);
            if structured && run > max_ws {
                return Err(ProviderError::WhitespaceLoop { run });
            }
            return Ok(g);
        }
        body["stream"] = json!(true);
        body["stream_options"] = json!({"include_usage": true});
        let streamed = self
            .http
            .send_streaming(
                "/v1/chat/completions",
                with_idempotency(self.headers(Some(cx.priority)), cx.idempotency_key.as_ref()),
                &body,
                cx.timeout,
                &cx.cancel,
            )
            .await?;
        match streamed {
            Streamed::Buffered(resp) => {
                let req_id = header_str(&resp.headers, "x-request-id");
                let mut g = chat_result(&json_body(&resp)?, req_id)?;
                g.replayed = is_replay(&resp.headers);
                Ok(g)
            }
            Streamed::Events(lines) => {
                let req_id = header_str(&lines.response().headers, "x-request-id");
                let replayed = is_replay(&lines.response().headers);
                let mut acc = ChatStream::new(structured, max_ws);
                read_events(lines, &mut acc).await?;
                let mut g = acc.finish(req_id)?;
                g.replayed = replayed;
                Ok(g)
            }
        }
    }

    async fn embed(
        &self,
        req: &ApprovedEmbed,
        cx: &CallContext,
    ) -> Result<ProviderEmbeddings, ProviderError> {
        check_target(&self.http.provider, req.target())?;
        let inputs: Vec<&str> = req.inputs().iter().map(|p| p.text()).collect();
        let body = json!({
            "model": req.target().model,
            "input": inputs,
            "encoding_format": "float",
        });
        let (v, _) = self.post("/v1/embeddings", &body, cx).await?;
        let data = v
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| ProviderError::MalformedResponse("no `data` array".into()))?;
        let mut rows: Vec<(usize, Vec<f32>)> = Vec::with_capacity(data.len());
        for (i, d) in data.iter().enumerate() {
            let idx = as_u64(d.get("index")).map_or(i, |n| n as usize);
            let emb = d
                .get("embedding")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ProviderError::MalformedResponse("an entry has no embedding".into())
                })?;
            let vec: Option<Vec<f32>> = emb.iter().map(|x| x.as_f64().map(|f| f as f32)).collect();
            rows.push((
                idx,
                vec.ok_or_else(|| {
                    ProviderError::MalformedResponse("an embedding is not numeric".into())
                })?,
            ));
        }
        rows.sort_by_key(|r| r.0);
        let usage = v.get("usage").map(|u| ReportedUsage {
            input_tokens: as_u64(u.get("prompt_tokens")).unwrap_or(0),
            output_tokens: 0,
            cached_input_tokens: None,
        });
        Ok(ProviderEmbeddings {
            model_reported: v.get("model").and_then(Value::as_str).map(str::to_owned),
            vectors: rows.into_iter().map(|r| r.1).collect(),
            usage,
        })
    }

    async fn rerank(
        &self,
        req: &ApprovedRerank,
        cx: &CallContext,
    ) -> Result<ProviderRerank, ProviderError> {
        if self.flavor != Flavor::Superfluid {
            return Err(ProviderError::Unsupported(Capability::Reranking));
        }
        check_target(&self.http.provider, req.target())?;
        let docs: Vec<&str> = req.documents().iter().map(|p| p.text()).collect();
        let mut body = json!({
            "model": req.target().model,
            "query": req.query().text(),
            "documents": docs,
            "return_documents": false,
        });
        if let Some(n) = req.top_n() {
            body["top_n"] = json!(n);
        }
        let (v, _) = self.post("/v1/rerank", &body, cx).await?;
        let list = v
            .get("results")
            .or_else(|| v.get("data"))
            .and_then(Value::as_array)
            .ok_or_else(|| ProviderError::MalformedResponse("no `results` array".into()))?;
        let mut results = Vec::with_capacity(list.len());
        for r in list {
            let index = as_u64(r.get("index"))
                .ok_or_else(|| ProviderError::MalformedResponse("a result has no index".into()))?
                as usize;
            let score = r
                .get("relevance_score")
                .or_else(|| r.get("score"))
                .and_then(Value::as_f64)
                .ok_or_else(|| ProviderError::MalformedResponse("a result has no score".into()))?;
            results.push(RerankScore { index, score });
        }
        results.sort_by(|a, b| b.score.total_cmp(&a.score));
        Ok(ProviderRerank {
            model_reported: v.get("model").and_then(Value::as_str).map(str::to_owned),
            results,
            usage: usage_of(&v),
        })
    }
}
