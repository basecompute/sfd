use async_trait::async_trait;
use serde_json::Value;
use sfd_contracts::{AttemptId, Classification, ProviderId};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::capability::{Capability, ModelCapabilities};
use crate::content::{PartSource, ToolCall};
use crate::provider::{
    ApprovedEmbed, ApprovedGenerate, ApprovedRerank, CallContext, FinishReason, HealthReport,
    InferenceProvider, ProviderEmbeddings, ProviderError, ProviderGeneration, ProviderKind,
    ProviderRerank, ReportedUsage, RerankScore, RouteTarget, SentPart, check_target,
};
use crate::request::Priority;
use crate::usage::CallKind;

/// A scripted reply.
#[derive(Debug, Clone, PartialEq)]
pub struct MockReply {
    pub text: String,
    pub tool_calls: Vec<(String, String, Value)>,
    pub finish: FinishReason,
    pub usage: Option<ReportedUsage>,
    pub model_reported: Option<String>,
    pub replayed: bool,
}

impl MockReply {
    pub fn text(t: impl Into<String>) -> Self {
        Self {
            text: t.into(),
            tool_calls: Vec::new(),
            finish: FinishReason::Stop,
            usage: Some(ReportedUsage {
                input_tokens: 10,
                output_tokens: 5,
                cached_input_tokens: None,
            }),
            model_reported: None,
            replayed: false,
        }
    }

    pub fn replayed(mut self) -> Self {
        self.replayed = true;
        self
    }

    pub fn json(v: Value) -> Self {
        Self::text(v.to_string())
    }

    pub fn tool_call(id: &str, name: &str, args: Value) -> Self {
        let mut r = Self::text("");
        r.tool_calls.push((id.into(), name.into(), args));
        r.finish = FinishReason::ToolCalls;
        r
    }

    pub fn with_usage(mut self, input: u64, output: u64) -> Self {
        self.usage = Some(ReportedUsage {
            input_tokens: input,
            output_tokens: output,
            cached_input_tokens: None,
        });
        self
    }

    pub fn without_usage(mut self) -> Self {
        self.usage = None;
        self
    }

    pub fn finish(mut self, f: FinishReason) -> Self {
        self.finish = f;
        self
    }
}

/// One scripted step.
#[derive(Debug, Clone)]
pub enum MockStep {
    Reply(MockReply),
    Fail(ProviderError),
    Hang,
    Delay(Duration, Box<MockStep>),
    Embeddings(Vec<Vec<f32>>),
    Rerank(Vec<RerankScore>),
}

/// One part as the mock received it.
#[derive(Debug, Clone, PartialEq)]
pub struct ReceivedPart {
    pub text: String,
    pub classification: Classification,
    pub source: PartSource,
    pub bytes: usize,
}

impl From<&SentPart> for ReceivedPart {
    fn from(p: &SentPart) -> Self {
        Self {
            text: p.text().to_owned(),
            classification: p.classification(),
            source: p.source().clone(),
            bytes: p.text().len(),
        }
    }
}

/// A complete record of one received request.
#[derive(Debug, Clone, PartialEq)]
pub struct ReceivedRequest {
    pub kind: CallKind,
    pub target: RouteTarget,
    pub attempt_id: AttemptId,
    pub priority: Priority,
    pub classification: Classification,
    pub parts: Vec<ReceivedPart>,
    pub tool_names: Vec<String>,
    pub tool_calls_replayed: usize,
    pub has_output_schema: bool,
    pub max_output_tokens: u32,
}

impl ReceivedRequest {
    /// All received text, concatenated (for "this string never left" assertions).
    pub fn all_text(&self) -> String {
        self.parts
            .iter()
            .map(|p| p.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Answers a request by its content (see [`MockProvider::set_responder`]).
pub type MockResponder = Box<dyn Fn(&ReceivedRequest) -> Option<MockStep> + Send + Sync>;

pub struct MockProvider {
    id: ProviderId,
    responder: Mutex<Option<MockResponder>>,
    script: Mutex<VecDeque<MockStep>>,
    received: Mutex<Vec<ReceivedRequest>>,
    models: Mutex<HashMap<String, ModelCapabilities>>,
    healthy: AtomicBool,
    release: Notify,
}

impl std::fmt::Debug for MockProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockProvider")
            .field("id", &self.id)
            .finish()
    }
}

impl MockProvider {
    pub fn new(id: ProviderId) -> Self {
        Self {
            id,
            responder: Mutex::new(None),
            script: Mutex::new(VecDeque::new()),
            received: Mutex::new(Vec::new()),
            models: Mutex::new(HashMap::new()),
            healthy: AtomicBool::new(true),
            release: Notify::new(),
        }
    }

    /// Registers a model with the given capabilities (and optional context limit).
    pub fn with_model(
        self,
        model: &str,
        caps: impl IntoIterator<Item = Capability>,
        context_limit: Option<u64>,
    ) -> Self {
        let mut mc = ModelCapabilities::declared(caps);
        mc.context_limit = context_limit;
        mc.source = crate::capability::CapabilitySource::Discovered;
        self.models
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(model.to_owned(), mc);
        self
    }

    pub fn push(&self, step: MockStep) {
        self.script
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push_back(step);
    }

    pub fn set_responder(&self, f: MockResponder) {
        *self.responder.lock().unwrap_or_else(|p| p.into_inner()) = Some(f);
    }

    pub fn push_reply(&self, r: MockReply) {
        self.push(MockStep::Reply(r));
    }

    pub fn push_error(&self, e: ProviderError) {
        self.push(MockStep::Fail(e));
    }

    /// Wakes one call waiting in a `Hang` step.
    pub fn release(&self) {
        self.release.notify_one();
    }

    pub fn set_healthy(&self, h: bool) {
        self.healthy.store(h, Ordering::SeqCst);
    }

    /// Every request received so far.
    pub fn received(&self) -> Vec<ReceivedRequest> {
        self.received
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn received_count(&self) -> usize {
        self.received
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    fn record(&self, r: ReceivedRequest) {
        self.received
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(r);
    }

    fn next_step(&self) -> Option<MockStep> {
        self.script
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
    }

    async fn resolve(
        &self,
        mut step: MockStep,
        cx: &CallContext,
    ) -> Result<MockStep, ProviderError> {
        loop {
            match step {
                MockStep::Delay(d, inner) => {
                    tokio::select! {
                        _ = tokio::time::sleep(d) => step = *inner,
                        _ = cx.cancel.cancelled() => return Err(ProviderError::Cancelled),
                    }
                }
                MockStep::Hang => {
                    tokio::select! {
                        _ = self.release.notified() => {
                            step = self.next_step().unwrap_or(MockStep::Reply(MockReply::text("ok")));
                        }
                        _ = cx.cancel.cancelled() => return Err(ProviderError::Cancelled),
                        _ = tokio::time::sleep(cx.timeout) => return Err(ProviderError::Timeout(cx.timeout)),
                    }
                }
                other => return Ok(other),
            }
        }
    }
}

#[async_trait]
impl InferenceProvider for MockProvider {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Mock
    }

    async fn capabilities(
        &self,
        model: &str,
        _cancel: &CancellationToken,
    ) -> Result<ModelCapabilities, ProviderError> {
        self.models
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(model)
            .cloned()
            .ok_or(ProviderError::NotFound)
    }

    async fn health(&self, _cancel: &CancellationToken) -> Result<HealthReport, ProviderError> {
        if self.healthy.load(Ordering::SeqCst) {
            Ok(HealthReport {
                healthy: true,
                detail: "mock".into(),
            })
        } else {
            Err(ProviderError::Connect("mock marked unhealthy".into()))
        }
    }

    async fn generate(
        &self,
        req: &ApprovedGenerate,
        cx: &CallContext,
    ) -> Result<ProviderGeneration, ProviderError> {
        check_target(&self.id, req.target())?;
        let tool_calls_replayed = req
            .messages()
            .iter()
            .map(|m| match m {
                crate::provider::SentMessage::Assistant { tool_calls, .. } => tool_calls.len(),
                _ => 0,
            })
            .sum();
        let received = ReceivedRequest {
            kind: CallKind::Generate,
            target: req.target().clone(),
            attempt_id: cx.attempt_id.clone(),
            priority: cx.priority,
            classification: req.classification(),
            parts: req
                .all_parts()
                .into_iter()
                .map(ReceivedPart::from)
                .collect(),
            tool_names: req.tools().iter().map(|t| t.name().to_owned()).collect(),
            tool_calls_replayed,
            has_output_schema: req.output_schema().is_some(),
            max_output_tokens: req.max_output_tokens(),
        };
        let keyed = self
            .responder
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(|f| f(&received));
        self.record(received);
        let step = keyed
            .or_else(|| self.next_step())
            .unwrap_or(MockStep::Reply(MockReply::text("ok")));
        match self.resolve(step, cx).await? {
            MockStep::Reply(r) => Ok(ProviderGeneration {
                model_reported: r
                    .model_reported
                    .or_else(|| Some(req.target().model.clone())),
                text: r.text,
                tool_calls: r
                    .tool_calls
                    .into_iter()
                    .map(|(id, name, args)| ToolCall::new(id, name, args))
                    .collect(),
                finish: r.finish,
                usage: r.usage,
                provider_request_id: Some(format!("mock-{}", cx.attempt_id)),
                replayed: r.replayed,
            }),
            MockStep::Fail(e) => Err(e),
            _ => Err(ProviderError::Other(
                "mock script step does not apply to generate".into(),
            )),
        }
    }

    async fn embed(
        &self,
        req: &ApprovedEmbed,
        cx: &CallContext,
    ) -> Result<ProviderEmbeddings, ProviderError> {
        check_target(&self.id, req.target())?;
        self.record(ReceivedRequest {
            kind: CallKind::Embed,
            target: req.target().clone(),
            attempt_id: cx.attempt_id.clone(),
            priority: cx.priority,
            classification: req.classification(),
            parts: req.inputs().iter().map(ReceivedPart::from).collect(),
            tool_names: Vec::new(),
            tool_calls_replayed: 0,
            has_output_schema: false,
            max_output_tokens: 0,
        });
        let n = req.inputs().len();
        let step = self
            .next_step()
            .unwrap_or_else(|| MockStep::Embeddings(vec![vec![0.0, 1.0]; n]));
        match self.resolve(step, cx).await? {
            MockStep::Embeddings(vectors) => Ok(ProviderEmbeddings {
                model_reported: Some(req.target().model.clone()),
                vectors,
                usage: Some(ReportedUsage {
                    input_tokens: n as u64,
                    output_tokens: 0,
                    cached_input_tokens: None,
                }),
            }),
            MockStep::Fail(e) => Err(e),
            _ => Err(ProviderError::Other(
                "mock script step does not apply to embed".into(),
            )),
        }
    }

    async fn rerank(
        &self,
        req: &ApprovedRerank,
        cx: &CallContext,
    ) -> Result<ProviderRerank, ProviderError> {
        check_target(&self.id, req.target())?;
        let mut parts = vec![ReceivedPart::from(req.query())];
        parts.extend(req.documents().iter().map(ReceivedPart::from));
        self.record(ReceivedRequest {
            kind: CallKind::Rerank,
            target: req.target().clone(),
            attempt_id: cx.attempt_id.clone(),
            priority: cx.priority,
            classification: req.classification(),
            parts,
            tool_names: Vec::new(),
            tool_calls_replayed: 0,
            has_output_schema: false,
            max_output_tokens: 0,
        });
        let n = req.documents().len();
        let step = self.next_step().unwrap_or_else(|| {
            MockStep::Rerank(
                (0..n)
                    .map(|i| RerankScore {
                        index: i,
                        score: 1.0 / (i as f64 + 1.0),
                    })
                    .collect(),
            )
        });
        match self.resolve(step, cx).await? {
            MockStep::Rerank(results) => Ok(ProviderRerank {
                model_reported: Some(req.target().model.clone()),
                results,
                usage: None,
            }),
            MockStep::Fail(e) => Err(e),
            _ => Err(ProviderError::Other(
                "mock script step does not apply to rerank".into(),
            )),
        }
    }
}
