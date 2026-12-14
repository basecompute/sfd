//! Model-in-the-loop evaluations hosted in the replay: contract tests of a pack's investigator
//! wiring with scripted responses and no real model (spec 9.5 "Evaluation", 17.1).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_connectors::egress::{EgressGuard, EgressPolicy, EgressPolicyConfig, StaticResolver};
use sfd_connectors::{AddressClass, EgressRuleConfig, InMemorySecretResolver, NetworkMode};
use sfd_contracts::{
    AnalysisState, ConfidenceLevel, ConfigRevision, EntityRef, Finding, FindingId, FindingStatus,
    FindingType, InvestigationStatus, ProviderId, Severity, TenantId,
};
use sfd_inference::budget::TokioMonotonic;
use sfd_inference::config::InferenceConfig;
use sfd_inference::gateway::{GatewayDeps, InferenceGateway};
use sfd_inference::mock::{MockProvider, MockReply};
use sfd_inference::provider::{
    ApprovedGenerate, CallContext, HealthReport, ProviderGeneration, ProviderKind,
};
use sfd_inference::{Capability, InferenceProvider, ModelCapabilities, ProviderError};
use sfd_investigation::config::{EscalationConfig, InvestigationsConfig, SettleMode};
use sfd_investigation::engine::{Deps, Orchestrator, RuntimeConfig};
use sfd_investigation::query::{QueryRegistry, StateQueryProvider};
use sfd_plugins::query::QueryProvider;
use sfd_replay::{SandboxContext, SandboxWorker, WorkerStep};
use sfd_state::{InvestigationFilter, Investigations, Store};
use tokio_util::sync::CancellationToken;

use crate::set::CompiledSet;

/// Name of the orchestrator worker in replay manifests.
pub const INVESTIGATION_WORKER: &str = "sfd.investigations";
/// Name of the replay crate's recording delivery worker.
pub const DELIVERY_WORKER: &str = "sfd.replay.delivery";

/// Which escalation configuration the run uses (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationSetup {
    #[default]
    AllLocal,
    Disabled,
    SmallOnly,
    AlwaysStrong,
}

/// One scripted model reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ScriptStep {
    /// Free text instead of a structured decision.
    Invalid {
        invalid: String,
    },
    Decision(Value),
}

impl ScriptStep {
    fn reply(&self, usage: (u64, u64)) -> MockReply {
        match self {
            ScriptStep::Invalid { invalid } => MockReply::text(invalid.clone()),
            ScriptStep::Decision(v) => MockReply::json(v.clone()),
        }
        .with_usage(usage.0, usage.1)
    }

    /// The default reply of findings without a script.
    pub fn abstain() -> Self {
        ScriptStep::Decision(json!({
            "decision": "abstain",
            "uncertainty": "unknown",
            "reason_summary": "Scripted default: no decision for this finding."
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Script {
    pub finding_type: String,
    #[serde(default)]
    pub entity: Option<EntityRef>,
    #[serde(default)]
    pub model: Option<String>,
    pub steps: Vec<ScriptStep>,
    #[serde(default)]
    pub repeat_last: bool,
}

impl Script {
    fn matches(&self, compact: &str, model: &str) -> bool {
        compact.contains(&format!("\"type\":\"{}\"", self.finding_type))
            && self
                .entity
                .as_ref()
                .is_none_or(|e| compact.contains(&format!("\"id\":\"{}\"", e.id)))
            && self.model.as_ref().is_none_or(|m| m == model)
    }

    fn specificity(&self) -> u8 {
        u8::from(self.entity.is_some()) + u8::from(self.model.is_some())
    }
}

/// Deterministic responses for one run; requests no script matches get `default`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScriptedResponses {
    pub scripts: Vec<Script>,
    pub default: ScriptStep,
    pub usage: (u64, u64),
}

impl Default for ScriptedResponses {
    fn default() -> Self {
        Self {
            scripts: Vec::new(),
            default: ScriptStep::abstain(),
            usage: (1200, 150),
        }
    }
}

/// One model call the scripted provider served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelCall {
    pub script: Option<usize>,
    pub model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(skip)]
    pub text: String,
}

/// An `InferenceProvider` answering from [`ScriptedResponses`] (module docs).
pub struct ScriptedProvider {
    id: ProviderId,
    default: Arc<MockProvider>,
    scripts: Vec<(Script, Arc<MockProvider>)>,
    calls: Mutex<Vec<ModelCall>>,
}

fn mock() -> MockProvider {
    let mut m = MockProvider::new(ProviderId::new("local").expect("valid"));
    for model in ["small", "reasoning"] {
        m = m.with_model(
            model,
            [
                Capability::Generation,
                Capability::StructuredOutput,
                Capability::ToolCalling,
            ],
            Some(200_000),
        );
    }
    m
}

impl ScriptedProvider {
    pub fn new(r: &ScriptedResponses) -> Self {
        let default = mock();
        for _ in 0..1024 {
            default.push_reply(r.default.reply(r.usage));
        }
        let scripts = r
            .scripts
            .iter()
            .map(|sc| {
                let p = mock();
                for s in &sc.steps {
                    p.push_reply(s.reply(r.usage));
                }
                let tail = match (sc.repeat_last, sc.steps.last()) {
                    (true, Some(last)) => last,
                    _ => &r.default,
                };
                for _ in 0..64 {
                    p.push_reply(tail.reply(r.usage));
                }
                (sc.clone(), Arc::new(p))
            })
            .collect();
        Self {
            id: ProviderId::new("local").expect("valid"),
            default: Arc::new(default),
            scripts,
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn calls(&self) -> Vec<ModelCall> {
        self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Every request text of the scripted calls, in order, then of the unscripted ones.
    pub fn texts(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (_, q) in &self.scripts {
            out.extend(q.received().iter().map(|r| r.all_text()));
        }
        out.extend(self.default.received().iter().map(|r| r.all_text()));
        out
    }
}

#[async_trait]
impl InferenceProvider for ScriptedProvider {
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
        self.default.capabilities(model, cancel).await
    }

    async fn health(&self, cancel: &CancellationToken) -> Result<HealthReport, ProviderError> {
        self.default.health(cancel).await
    }

    async fn generate(
        &self,
        req: &ApprovedGenerate,
        cx: &CallContext,
    ) -> Result<ProviderGeneration, ProviderError> {
        let text: String = req
            .all_parts()
            .iter()
            .map(|p| p.text())
            .collect::<Vec<_>>()
            .join("\n");
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let model = req.target().model.clone();
        let hit = self
            .scripts
            .iter()
            .enumerate()
            .filter(|(_, (sc, _))| sc.matches(&compact, &model))
            .max_by_key(|(i, (sc, _))| (sc.specificity(), std::cmp::Reverse(*i)));
        let (script, provider) = match hit {
            Some((i, (_, p))) => (Some(i), p.clone()),
            None => (None, self.default.clone()),
        };
        let out = provider.generate(req, cx).await;
        let usage = out.as_ref().ok().and_then(|g| g.usage);
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(ModelCall {
                script,
                model,
                text,
                input_tokens: usage.as_ref().map_or(0, |u| u.input_tokens),
                output_tokens: usage.as_ref().map_or(0, |u| u.output_tokens),
            });
        out
    }
}

fn escalation_json(e: EscalationSetup) -> Value {
    let mode = match e {
        EscalationSetup::SmallOnly => "small_only",
        EscalationSetup::AlwaysStrong => "always_strong",
        _ => "adaptive",
    };
    match e {
        EscalationSetup::AllLocal | EscalationSetup::SmallOnly | EscalationSetup::AlwaysStrong => {
            json!({
                "enabled": true,
                "initial_role": "classifier",
                "stages": [{"id": "deep-local", "routes": [{"provider": "local", "model": "reasoning"}]}],
                "accept_model_requests": true,
                "mandatory_triggers": ["mandatory_rule"],
                "max_escalations_per_investigation": 2,
                "max_hosted_cost_usd_per_investigation": 0.0,
                "max_hosted_cost_usd_per_tenant_day": 0.0,
                "hosted_auto_escalation": false,
                "mode": mode
            })
        }
        EscalationSetup::Disabled => json!({"enabled": false}),
    }
}

fn inference_yaml() -> String {
    let model = "small";
    format!(
        r#"
providers:
  local:
    type: superfluid
    endpoint: http://local.test:8453
    trust_zone: local
    enabled: true
roles:
  classifier:
    primary: {{provider: local, model: {model}}}
    requires: [generation, structured-output]
  investigator:
    primary: {{provider: local, model: {model}}}
    requires: [generation, structured-output]
policies:
  default:
    allowed_providers: [local]
    allow_external: false
budgets: {{}}
"#
    )
}

pub fn test_egress_guard() -> Result<Arc<EgressGuard>, String> {
    guard()
}

fn guard() -> Result<Arc<EgressGuard>, String> {
    let resolver = Arc::new(StaticResolver::new());
    resolver.set("local.test", vec![IpAddr::from([127, 0, 0, 1])]);
    resolver.set("prometheus.test", vec![IpAddr::from([127, 0, 0, 1])]);
    let rule = |host: &str, ports: Vec<u16>| EgressRuleConfig {
        host: Some(host.into()),
        cidr: None,
        ports,
        class: AddressClass::Loopback,
        allow_plaintext: true,
    };
    let policy = EgressPolicy::from_config(&EgressPolicyConfig {
        network_mode: NetworkMode::LocalOnly,
        allow: vec![
            rule("local.test", vec![8453]),
            rule("prometheus.test", vec![9090]),
        ],
    })
    .map_err(|e| e.to_string())?;
    Ok(Arc::new(EgressGuard::new(policy, resolver)))
}

/// What the hosted run is given.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InvestigationSetup {
    pub escalation: EscalationSetup,
    pub responses: ScriptedResponses,
    pub settle: Option<SettleMode>,
    pub inference: Option<InferenceOverride>,
}

/// The components built on the sandbox (module docs).
pub struct InvestigationHost {
    pub orchestrator: Orchestrator,
    pub provider: Option<Arc<ScriptedProvider>>,
    pub engine: sfd_findings::FindingEngine,
}

pub struct HostedInference {
    pub gateway: sfd_inference::gateway::InferenceGateway,
    pub inference: InferenceConfig,
    pub escalation: EscalationConfig,
    pub network: NetworkMode,
    pub query_providers: Option<Vec<Arc<dyn QueryProvider>>>,
    pub investigations: Option<InvestigationsConfig>,
}

/// Builds a [`HostedInference`] on the sandbox.
pub type InferenceFactory = Arc<
    dyn Fn(
            SandboxContext,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<HostedInference, String>> + Send>,
        > + Send
        + Sync,
>;

/// A named [`InferenceFactory`] (the name is what setups compare, serialise and pin).
#[derive(Clone)]
pub struct InferenceOverride {
    pub name: String,
    pub factory: InferenceFactory,
}

impl InferenceOverride {
    pub fn new(name: impl Into<String>, factory: InferenceFactory) -> Self {
        Self {
            name: name.into(),
            factory,
        }
    }
}

impl std::fmt::Debug for InferenceOverride {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InferenceOverride")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl PartialEq for InferenceOverride {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Serialize for InferenceOverride {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.name)
    }
}

impl InvestigationHost {
    pub async fn build(
        ctx: &SandboxContext,
        compiled: &CompiledSet,
        setup: &InvestigationSetup,
    ) -> Result<Self, String> {
        let state =
            StateQueryProvider::new(ctx.store.clone(), ctx.tenant.clone(), ctx.clock.clone());
        let default_investigations = || {
            let mut c = InvestigationsConfig::default();
            c.swarm.enabled = false;
            if let Some(s) = setup.settle {
                c.triage.settle = s;
            }
            compiled.grant_evaluation_deployment(&mut c);
            c
        };
        let (gateway, inference, esc, network, providers, investigations, provider) =
            match &setup.inference {
                Some(o) => {
                    let h = (o.factory)(ctx.clone()).await?;
                    let providers: Vec<Arc<dyn QueryProvider>> = match h.query_providers {
                        Some(extra) => extra,
                        None => vec![prometheus(ctx, guard()?)?],
                    };
                    (
                        h.gateway,
                        h.inference,
                        h.escalation,
                        h.network,
                        providers,
                        h.investigations.unwrap_or_else(default_investigations),
                        None,
                    )
                }
                None => {
                    let provider = Arc::new(ScriptedProvider::new(&setup.responses));
                    let mut inference =
                        InferenceConfig::from_yaml(&inference_yaml()).map_err(|e| e.to_string())?;
                    inference.escalation = Some(escalation_json(setup.escalation));
                    let esc =
                        EscalationConfig::from_inference(&inference).map_err(|e| e.to_string())?;
                    esc.prepare_inference(&mut inference).map_err(|es| {
                        es.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join("; ")
                    })?;
                    let egress = guard()?;
                    let deps = GatewayDeps {
                        tenant: ctx.tenant.clone(),
                        store: ctx.store.clone(),
                        clock: ctx.clock.clone(),
                        egress: egress.clone(),
                        secrets: Arc::new(InMemorySecretResolver::new()),
                        monotonic: Arc::new(TokioMonotonic::new()),
                    };
                    let (gateway, _) = InferenceGateway::builder(deps)
                        .provider_override("local", provider.clone() as Arc<dyn InferenceProvider>)
                        .build(
                            inference.clone(),
                            ConfigRevision::new("eval").expect("valid"),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    gateway.recover().await.map_err(|e| e.to_string())?;
                    (
                        gateway,
                        inference,
                        esc,
                        NetworkMode::LocalOnly,
                        vec![prometheus(ctx, egress)?],
                        default_investigations(),
                        Some(provider),
                    )
                }
            };
        let orchestrator = Orchestrator::new(Deps {
            tenant: ctx.tenant.clone(),
            store: ctx.store.clone(),
            clock: ctx.clock.clone(),
            gateway,
            network,
            routing: compiled.routing.clone(),
            queries: QueryRegistry::with_builtin(state, providers),
            investigators: compiled.investigators(),
            config: RuntimeConfig {
                investigations,
                escalation: esc,
                inference,
                revision: ConfigRevision::new("eval").expect("valid"),
            },
        });
        let engine = compiled.finding_engine().with_hook(orchestrator.hook());
        Ok(Self {
            orchestrator,
            provider,
            engine,
        })
    }
}

fn prometheus(
    ctx: &SandboxContext,
    egress: Arc<EgressGuard>,
) -> Result<Arc<dyn QueryProvider>, String> {
    let prom = sfd_connectors::query::prometheus::PrometheusQueryProvider::from_value(
        json!({
            "id": "prometheus",
            "type": "prometheus",
            "endpoint": "http://prometheus.test:9090",
            "mode": "federated",
            "classification": "internal",
            "entity_labels": {"inference_node": "instance"},
            "metrics": ["inference_throughput", "gpu_temperature_celsius"],
        }),
        sfd_connectors::query::QueryDeps {
            egress,
            secrets: Arc::new(InMemorySecretResolver::new()),
            clock: ctx.clock.clone(),
        },
    )
    .map_err(|e| e.to_string())?;
    Ok(Arc::new(prom))
}

pub struct InvestigationWorker {
    pub orch: Orchestrator,
    pub store: Store,
    pub tenant: TenantId,
    pub clock: sfd_contracts::SharedClock,
    token: CancellationToken,
}

impl InvestigationWorker {
    pub fn new(ctx: &SandboxContext, orch: Orchestrator) -> Self {
        Self {
            orch,
            store: ctx.store.clone(),
            tenant: ctx.tenant.clone(),
            clock: ctx.clock.clone(),
            token: CancellationToken::new(),
        }
    }

    /// Every investigation with its full step records and notes (diagnostics).
    pub async fn trace(&self) -> Result<Vec<Value>, String> {
        let page = {
            let mut c = self.store.read().await.map_err(|e| e.to_string())?;
            Investigations::list(
                &mut c,
                &self.tenant,
                &InvestigationFilter::default(),
                None,
                500,
            )
            .await
            .map_err(|e| e.to_string())?
        };
        let mut out = Vec::new();
        for i in &page.items {
            let id = &i.investigation.investigation_id;
            if let Some(v) = self.orch.get(id).await.map_err(|e| e.to_string())? {
                out.push(json!({
                    "investigation_id": id,
                    "finding_id": v.finding_id,
                    "trigger": v.investigation.trigger,
                    "priority": v.priority,
                    "mandatory": v.mandatory,
                    "created_at": v.investigation.created_at,
                    "status": v.investigation.status,
                    "outcome": v.outcome,
                    "notes": v.notes,
                    "steps": v.investigation.step_records,
                    "stages": v.stages.iter().map(|s| json!({
                        "origin": s.origin, "requested_at": s.requested_at,
                        "decision": s.decision, "reasons": s.request_reason_codes,
                    })).collect::<Vec<_>>(),
                }));
            }
        }
        Ok(out)
    }

    pub async fn due(&self) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
        let now = self.clock.now();
        let filter = InvestigationFilter {
            statuses: vec![
                InvestigationStatus::Queued,
                InvestigationStatus::Running,
                InvestigationStatus::Waiting,
            ],
            ..InvestigationFilter::default()
        };
        let mut c = self.store.read().await.map_err(|e| e.to_string())?;
        let mut after = None;
        let mut best: Option<chrono::DateTime<chrono::Utc>> = None;
        loop {
            let page = Investigations::list(&mut c, &self.tenant, &filter, after.as_ref(), 500)
                .await
                .map_err(|e| e.to_string())?;
            for i in &page.items {
                for t in [i.queue.not_before, i.queue.wake_at].into_iter().flatten() {
                    if t > now && best.is_none_or(|b| t < b) {
                        best = Some(t);
                    }
                }
            }
            match page.next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        Ok(best)
    }

    pub async fn investigations(&self) -> Result<Vec<Value>, String> {
        let page = {
            let mut c = self.store.read().await.map_err(|e| e.to_string())?;
            Investigations::list(
                &mut c,
                &self.tenant,
                &InvestigationFilter::default(),
                None,
                500,
            )
            .await
            .map_err(|e| e.to_string())?
        };
        let mut out = Vec::new();
        let mut ids: Vec<_> = page
            .items
            .iter()
            .map(|i| i.investigation.investigation_id.clone())
            .collect();
        ids.sort();
        for id in ids {
            let Some(v) = self.orch.get(&id).await.map_err(|e| e.to_string())? else {
                continue;
            };
            let steps: Vec<Value> = v
                .investigation
                .step_records
                .iter()
                .map(|s| {
                    json!({
                        "kind": s.kind,
                        "outcome": s.outcome,
                        "model": s.model.as_ref().map(|m| m.model.clone()),
                        "input_tokens": s.usage.map(|u| u.input_tokens),
                        "output_tokens": s.usage.map(|u| u.output_tokens),
                        "finished_at": s.finished_at,
                    })
                })
                .collect();
            out.push(json!({
                "investigation_id": id,
                "finding_id": v.finding_id,
                "investigator": v.investigator,
                "status": v.investigation.status,
                "analysis_state": v.outcome.as_ref().map(|o| o.analysis_state),
                "incomplete_reason": v.investigation.incomplete_reason,
                "model_calls": v.model_calls,
                "mandatory": v.mandatory,
                "priority": v.priority,
                "trigger": v.investigation.trigger,
                "created_at": v.investigation.created_at,
                "completed_at": v.investigation.completed_at,
                "outcome_at": v.outcome.as_ref().map(|o| o.at),
                "steps": steps,
                "stages": v.stages.iter().map(|s| json!({
                    "origin": s.origin,
                    "decision": s.decision,
                    "stage": s.selected_stage,
                    "status": s.status,
                })).collect::<Vec<_>>(),
                "assessments": v.assessments.iter().map(|a| a.kind).collect::<Vec<_>>(),
            }));
        }
        Ok(out)
    }
}

#[async_trait]
impl SandboxWorker for InvestigationWorker {
    fn name(&self) -> &str {
        INVESTIGATION_WORKER
    }

    async fn run_once(&self) -> Result<WorkerStep, String> {
        match self.orch.run_once("replay", &self.token).await {
            Ok(Some(_)) => Ok(WorkerStep::Worked),
            Ok(None) => Ok(WorkerStep::Idle),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn next_due(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.due().await.ok().flatten()
    }

    async fn summary(&self) -> Option<Value> {
        self.investigations().await.ok().map(|v| {
            json!({
                "note": "scripted model responses: this measures the investigation plumbing, not model quality",
                "investigations": v,
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCalls {
    pub small: usize,
    pub stronger: usize,
}

/// Expected escalation: `none`, or the first stage's decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExpectEscalation {
    None(NoneTag),
    Stage {
        decision: String,
        #[serde(default)]
        stage: Option<String>,
        #[serde(default)]
        origin: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoneTag {
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageExpect {
    pub analysis_state: AnalysisState,
    #[serde(default = "d_open")]
    pub status: FindingStatus,
    #[serde(default = "d_unchanged")]
    pub severity: String,
    #[serde(default)]
    pub model_calls: Option<ModelCalls>,
    #[serde(default)]
    pub model_calls_per_investigation: Option<ModelCalls>,
    #[serde(default)]
    pub escalation: Option<ExpectEscalation>,
    #[serde(default)]
    pub assessments: Vec<String>,
    #[serde(default)]
    pub hypotheses_contain: Vec<String>,
    #[serde(default)]
    pub confidence: Option<ConfidenceLevel>,
}

fn d_open() -> FindingStatus {
    FindingStatus::Open
}

fn d_unchanged() -> String {
    "unchanged".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageCase {
    pub finding_type: FindingType,
    #[serde(default)]
    pub entity: Option<EntityRef>,
    #[serde(default)]
    pub escalation: Option<EscalationSetup>,
    #[serde(default)]
    pub script: Vec<ScriptStep>,
    #[serde(default)]
    pub per_model: Option<PerModel>,
    pub expect: TriageExpect,
}

/// `per_model:` replies of a case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerModel {
    pub small: Vec<ScriptStep>,
    pub stronger: Vec<ScriptStep>,
}

/// The `investigation:` block of an evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptedInvestigation {
    pub note: String,
    #[serde(default)]
    pub escalation: EscalationSetup,
    pub cases: Vec<TriageCase>,
}

impl TriageCase {
    /// The run setup of this case.
    pub fn setup(&self, default: EscalationSetup) -> InvestigationSetup {
        let mut responses = ScriptedResponses::default();
        match &self.per_model {
            Some(pm) => {
                for (model, steps) in [("small", &pm.small), ("reasoning", &pm.stronger)] {
                    responses.scripts.push(Script {
                        finding_type: self.finding_type.to_string(),
                        entity: self.entity.clone(),
                        model: Some(model.into()),
                        steps: steps.clone(),
                        repeat_last: true,
                    });
                }
            }
            None => responses.scripts.push(Script {
                finding_type: self.finding_type.to_string(),
                entity: self.entity.clone(),
                model: None,
                steps: self.script.clone(),
                repeat_last: false,
            }),
        }
        InvestigationSetup {
            escalation: self.escalation.unwrap_or(default),
            responses,
            settle: None,
            inference: None,
        }
    }
}

/// What a case produced.
#[derive(Debug, Clone, Serialize)]
pub struct TriageResult {
    pub finding_type: String,
    pub finding_id: Option<FindingId>,
    pub same_finding_id: bool,
    pub investigator: Option<String>,
    pub analysis_state: Option<AnalysisState>,
    pub status: Option<FindingStatus>,
    pub severity_before: Option<Severity>,
    pub severity_after: Option<Severity>,
    pub confidence: Option<ConfidenceLevel>,
    pub hypotheses: Vec<String>,
    pub small_calls: usize,
    pub stronger_calls: usize,
    pub escalations: Vec<(String, Option<String>, Option<String>)>,
    pub assessments: Vec<String>,
    pub deliveries: Vec<(u32, String, String, Option<AnalysisState>)>,
    pub investigations: Vec<InvestigationAccount>,
    pub passed: bool,
    pub failures: Vec<String>,
}

impl TriageResult {
    pub fn empty(finding_type: &FindingType) -> Self {
        Self {
            finding_type: finding_type.to_string(),
            finding_id: None,
            same_finding_id: false,
            investigator: None,
            analysis_state: None,
            status: None,
            severity_before: None,
            severity_after: None,
            confidence: None,
            hypotheses: Vec::new(),
            small_calls: 0,
            stronger_calls: 0,
            escalations: Vec::new(),
            assessments: Vec::new(),
            deliveries: Vec::new(),
            investigations: Vec::new(),
            passed: false,
            failures: Vec::new(),
        }
    }
}

/// Picks a finding of a case.
pub fn select<'a>(case: &TriageCase, findings: &'a [Finding]) -> Option<&'a Finding> {
    findings.iter().find(|f| {
        f.finding_type == case.finding_type
            && case.entity.as_ref().is_none_or(|e| f.entities.contains(e))
    })
}

fn snake<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Checks a case against an investigated run.
pub fn check_case(case: &TriageCase, run: &crate::evaluate::FixtureRun) -> TriageResult {
    let mut r = TriageResult::empty(&case.finding_type);
    let Some(inv) = &run.investigation else {
        r.failures.push("the run had no investigation host".into());
        return r;
    };
    let Some(f) = select(case, &run.finding_documents) else {
        r.failures
            .push("the replay produced no such finding".into());
        return r;
    };
    r.finding_id = Some(f.finding_id.clone());
    r.analysis_state = Some(f.analysis_state);
    r.status = Some(f.status);
    r.severity_after = Some(f.severity);
    r.confidence = Some(f.confidence.level);
    r.hypotheses = f.hypotheses.iter().map(|h| h.claim.clone()).collect();
    let hist = inv
        .revisions
        .get(&f.finding_id)
        .cloned()
        .unwrap_or_default();
    r.severity_before = hist.first().map(|x| x.severity);
    r.same_finding_id = !hist.is_empty();
    let analysis_at = |rev: u32| {
        hist.iter()
            .find(|x| x.revision == rev)
            .map(|x| x.analysis_state)
    };
    r.deliveries = run
        .deliveries
        .iter()
        .filter(|d| d.finding_id == f.finding_id)
        .map(|d| {
            (
                d.revision,
                d.sink.to_string(),
                d.event_type.clone(),
                analysis_at(d.revision),
            )
        })
        .collect();
    let mut mine: Vec<&Value> = inv
        .investigations
        .iter()
        .filter(|v| v["finding_id"] == json!(f.finding_id))
        .collect();
    mine.sort_by_key(|v| {
        (
            v["created_at"].to_string(),
            v["investigation_id"].to_string(),
        )
    });
    r.investigations = mine.iter().map(|v| InvestigationAccount::of(v)).collect();
    investigation_reasons(&hist, &mut r);
    if let Some(v) = mine.first() {
        r.investigator = v["investigator"].as_str().map(str::to_owned);
        r.escalations = v["stages"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|s| {
                        (
                            s["origin"].as_str().unwrap_or("").to_owned(),
                            s["decision"].as_str().map(str::to_owned),
                            s["stage"].as_str().map(str::to_owned),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        r.assessments = v["assessments"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
    } else {
        r.failures
            .push("no investigation was created for the finding".into());
    }
    r.small_calls = inv
        .calls
        .iter()
        .filter(|c| c.script.is_some() && c.model == "small")
        .count();
    r.stronger_calls = inv
        .calls
        .iter()
        .filter(|c| c.script.is_some() && c.model == "reasoning")
        .count();
    expect(case, &mut r);
    r.passed = r.failures.is_empty();
    r
}

/// One investigation of a case's finding.
#[derive(Debug, Clone, Serialize)]
pub struct InvestigationAccount {
    pub investigation_id: String,
    pub trigger_observation: Option<String>,
    pub mandatory: bool,
    pub priority: String,
    pub created_at: Option<chrono::DateTime<chrono::Utc>>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub small_calls: usize,
    pub stronger_calls: usize,
    pub first_escalation: Option<(String, Option<String>, Option<String>)>,
    pub assessments: Vec<String>,
    pub analysis_state: Option<String>,
    pub reason: String,
}

impl InvestigationAccount {
    fn of(v: &Value) -> Self {
        let time = |k: &str| serde_json::from_value(v[k].clone()).ok().flatten();
        let calls = |model: &str| {
            v["steps"].as_array().map_or(0, |st| {
                st.iter()
                    .filter(|s| {
                        (s["kind"] == "triage" || s["kind"] == "model_call") && s["model"] == model
                    })
                    .count()
            })
        };
        Self {
            investigation_id: v["investigation_id"].as_str().unwrap_or("").to_owned(),
            trigger_observation: v["trigger"]["observation_id"].as_str().map(str::to_owned),
            mandatory: v["mandatory"] == true,
            priority: v["priority"].as_str().unwrap_or("").to_owned(),
            created_at: time("created_at"),
            completed_at: time("completed_at"),
            small_calls: calls("small"),
            stronger_calls: calls("reasoning"),
            first_escalation: v["stages"].as_array().and_then(|a| a.first()).map(|s| {
                (
                    s["origin"].as_str().unwrap_or("").to_owned(),
                    s["decision"].as_str().map(str::to_owned),
                    s["stage"].as_str().map(str::to_owned),
                )
            }),
            assessments: v["assessments"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            analysis_state: v["analysis_state"].as_str().map(str::to_owned),
            reason: String::new(),
        }
    }
}

fn investigation_reasons(hist: &[RevisionInfo], r: &mut TriageResult) {
    let mut prev_end: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut prev_rev: u32 = 0;
    let n = r.investigations.len();
    for i in 0..n {
        let created = r.investigations[i].created_at;
        let reason = if i == 0 {
            match hist.first() {
                Some(first) if created.is_some() && first.revised_at <= created => format!(
                    "finding created (revision {}, {})",
                    first.revision,
                    first.revised_at.map(|t| t.to_rfc3339()).unwrap_or_default()
                ),
                _ => "no finding revision precedes it".into(),
            }
        } else {
            let change = hist.iter().find(|h| {
                h.content_changed
                    && h.revision > prev_rev
                    && h.revised_at >= prev_end
                    && h.revised_at <= created
            });
            match change {
                Some(h) => format!(
                    "content changed after the previous investigation ended: revision {} ({}) at {}{}",
                    h.revision,
                    h.change,
                    h.revised_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
                    if r.investigations[i].mandatory {
                        ", by a mandatory observation"
                    } else {
                        ""
                    }
                ),
                None => {
                    r.failures.push(format!(
                        "investigation {} ran again without a content change after investigation {} ended (the same finding state investigated twice)",
                        r.investigations[i].investigation_id,
                        r.investigations[i - 1].investigation_id
                    ));
                    "no content change since the previous investigation".into()
                }
            }
        };
        if reason.starts_with("no finding") {
            r.failures.push(format!(
                "investigation {}: {reason}",
                r.investigations[i].investigation_id
            ));
        }
        r.investigations[i].reason = reason;
        prev_end = r.investigations[i].completed_at;
        prev_rev = hist
            .iter()
            .filter(|h| prev_end.is_some() && h.revised_at <= prev_end)
            .map(|h| h.revision)
            .max()
            .unwrap_or(prev_rev);
    }
}

fn expect(case: &TriageCase, r: &mut TriageResult) {
    let x = &case.expect;
    if let Some(c) = &x.model_calls_per_investigation {
        for a in &r.investigations {
            if a.small_calls != c.small || a.stronger_calls != c.stronger {
                r.failures.push(format!(
                    "investigation {} ({}): model calls small={} stronger={}, expected small={} stronger={} per investigation",
                    a.investigation_id, a.reason, a.small_calls, a.stronger_calls, c.small, c.stronger
                ));
            }
            if let Some(ExpectEscalation::Stage {
                decision, origin, ..
            }) = &x.escalation
                && a.first_escalation.as_ref().is_none_or(|(o, d, _)| {
                    d.as_deref() != Some(decision.as_str())
                        || origin.as_ref().is_some_and(|w| w != o)
                })
            {
                r.failures.push(format!(
                    "investigation {}: first escalation {:?}, expected {decision} from {origin:?}",
                    a.investigation_id, a.first_escalation
                ));
            }
            for want in &x.assessments {
                if !a.assessments.contains(want) {
                    r.failures.push(format!(
                        "investigation {}: assessment {want} missing (got {:?})",
                        a.investigation_id, a.assessments
                    ));
                }
            }
        }
    }
    if r.analysis_state != Some(x.analysis_state) {
        r.failures.push(format!(
            "analysis state {:?}, expected {:?}",
            r.analysis_state, x.analysis_state
        ));
    }
    if r.status != Some(x.status) {
        r.failures
            .push(format!("status {:?}, expected {:?}", r.status, x.status));
    }
    if let (Some(b), Some(a)) = (r.severity_before, r.severity_after) {
        if x.severity == "unchanged" {
            if a != b {
                r.failures.push(format!("severity changed from {b} to {a}"));
            }
        } else if snake(&a) != x.severity {
            r.failures
                .push(format!("severity {a}, expected {}", x.severity));
        }
        if a < b {
            r.failures
                .push(format!("severity was lowered from {b} to {a}"));
        }
    }
    if !r.same_finding_id {
        r.failures
            .push("no revision history for the finding".into());
    }
    let created: Vec<&(u32, String, String, Option<AnalysisState>)> = r
        .deliveries
        .iter()
        .filter(|d| d.2 == "finding.created")
        .collect();
    let enriched: Vec<&(u32, String, String, Option<AnalysisState>)> = r
        .deliveries
        .iter()
        .filter(|d| {
            matches!(
                d.3,
                Some(AnalysisState::Complete | AnalysisState::Incomplete | AnalysisState::Denied)
            )
        })
        .collect();
    if created.is_empty() {
        r.failures.push("no finding.created delivery".into());
    }
    for c in &created {
        if c.3 != Some(AnalysisState::Pending) {
            r.failures.push(format!(
                "finding.created to {} carried analysis {:?}, not the pending preliminary finding",
                c.1, c.3
            ));
        }
    }
    if enriched.is_empty() {
        r.failures
            .push("no model-stage revision was delivered".into());
    }
    for e in &enriched {
        if e.2 != "finding.updated" {
            r.failures
                .push(format!("model-stage revision {} delivered as {}", e.0, e.2));
        }
        if let Some(c) = created.iter().find(|c| c.1 == e.1)
            && c.0 >= e.0
        {
            r.failures.push(format!(
                "sink {} received the model-stage revision {} before or with the preliminary {}",
                e.1, e.0, c.0
            ));
        }
    }
    if let Some(c) = &x.model_calls
        && (c.small != r.small_calls || c.stronger != r.stronger_calls)
    {
        r.failures.push(format!(
            "model calls small={} stronger={}, expected small={} stronger={}",
            r.small_calls, r.stronger_calls, c.small, c.stronger
        ));
    }
    match &x.escalation {
        None => {}
        Some(ExpectEscalation::None(_)) => {
            if !r.escalations.is_empty() {
                r.failures
                    .push(format!("escalation happened: {:?}", r.escalations));
            }
        }
        Some(ExpectEscalation::Stage {
            decision,
            stage,
            origin,
        }) => match r.escalations.first() {
            None => r.failures.push("no escalation stage".into()),
            Some((o, d, s)) => {
                if d.as_deref() != Some(decision.as_str()) {
                    r.failures
                        .push(format!("escalation decision {d:?}, expected {decision}"));
                }
                if stage.is_some() && s != stage {
                    r.failures
                        .push(format!("escalation stage {s:?}, expected {stage:?}"));
                }
                if let Some(origin) = origin
                    && o != origin
                {
                    r.failures
                        .push(format!("escalation origin {o}, expected {origin}"));
                }
            }
        },
    }
    for a in &x.assessments {
        if !r.assessments.contains(a) {
            r.failures
                .push(format!("assessment {a} missing (got {:?})", r.assessments));
        }
    }
    for h in &x.hypotheses_contain {
        if !r.hypotheses.iter().any(|c| c.contains(h.as_str())) {
            r.failures.push(format!(
                "no hypothesis contains {h:?} (got {:?})",
                r.hypotheses
            ));
        }
    }
    if let Some(c) = x.confidence
        && r.confidence != Some(c)
    {
        r.failures
            .push(format!("confidence {:?}, expected {c:?}", r.confidence));
    }
}

/// One stored revision of a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevisionInfo {
    pub revision: u32,
    pub severity: Severity,
    pub analysis_state: AnalysisState,
    pub revised_at: Option<chrono::DateTime<chrono::Utc>>,
    pub change: String,
    pub content_changed: bool,
}

/// What a run with investigation hosted produced, besides the findings.
#[derive(Debug, Clone, Default, Serialize)]
pub struct InvestigationRun {
    pub escalation: EscalationSetup,
    pub calls: Vec<ModelCall>,
    #[serde(skip)]
    pub request_texts: Vec<String>,
    pub investigations: Vec<Value>,
    pub revisions: BTreeMap<FindingId, Vec<RevisionInfo>>,
    pub workers: Vec<sfd_replay::WorkerReport>,
    #[serde(skip)]
    pub trace: Value,
}

impl InvestigationRun {
    #[allow(clippy::too_many_arguments)]
    pub async fn collect(
        worker: Option<&InvestigationWorker>,
        setup: &InvestigationSetup,
        provider: Option<&ScriptedProvider>,
        evaluation: &sfd_replay::EvaluationSection,
        workers: Vec<sfd_replay::WorkerReport>,
        store: &Store,
        tenant: &TenantId,
        documents: &[Finding],
    ) -> Result<Self, String> {
        let investigations = evaluation
            .worker_summaries
            .get(INVESTIGATION_WORKER)
            .and_then(|s| s.get("investigations"))
            .and_then(|v| v.as_array().cloned())
            .ok_or("the investigation worker reported no summary")?;
        let mut revisions = BTreeMap::new();
        let mut trace = json!({"investigations": [], "findings": {}});
        if let Some(w) = worker {
            trace["investigations"] = json!(w.trace().await?);
        }
        let mut c = store.read().await.map_err(|e| e.to_string())?;
        for f in documents {
            let h = sfd_state::Findings::history(&mut c, tenant, &f.finding_id)
                .await
                .map_err(|e| e.to_string())?;
            trace["findings"][f.finding_id.as_str()] = json!({
                "finding_type": f.finding_type,
                "revisions": h,
            });
        }
        for f in documents {
            let history = sfd_state::Findings::history(&mut c, tenant, &f.finding_id)
                .await
                .map_err(|e| e.to_string())?;
            let mut revs: Vec<RevisionInfo> = Vec::new();
            for h in history {
                let snap =
                    sfd_state::Findings::get_revision(&mut c, tenant, &f.finding_id, h.revision)
                        .await
                        .map_err(|e| e.to_string())?;
                let change = serde_json::to_value(&h.change).unwrap_or_default();
                let (severity, analysis_state) = match (&snap, revs.last()) {
                    (Some(x), _) => (x.severity, x.analysis_state),
                    (None, Some(p)) => (p.severity, p.analysis_state),
                    (None, None) => (f.severity, f.analysis_state),
                };
                let analysis_state = match change["kind"].as_str() {
                    Some("analysis_state_changed") => {
                        serde_json::from_value(change["to"].clone()).unwrap_or(analysis_state)
                    }
                    _ => analysis_state,
                };
                revs.push(RevisionInfo {
                    revision: h.revision,
                    severity,
                    analysis_state,
                    revised_at: Some(h.revised_at),
                    change: change["kind"].as_str().unwrap_or("").to_string(),
                    content_changed: content_change(&change),
                });
            }
            revisions.insert(f.finding_id.clone(), revs);
        }
        Ok(Self {
            escalation: setup.escalation,
            calls: provider.map(ScriptedProvider::calls).unwrap_or_default(),
            request_texts: provider.map(ScriptedProvider::texts).unwrap_or_default(),
            investigations,
            revisions,
            workers,
            trace,
        })
    }
}

fn content_change(c: &Value) -> bool {
    match c["kind"].as_str() {
        Some("content_updated" | "recurrence") => true,
        Some("updated") => c["fields"].as_array().is_some_and(|fs| {
            fs.iter().any(|f| {
                matches!(
                    f.as_str(),
                    Some(
                        "facts"
                            | "evidence_refs"
                            | "last_observed_at"
                            | "observation_refs"
                            | "entities"
                            | "severity"
                    )
                )
            })
        }),
        _ => false,
    }
}

/// A stable version string for a setup (pinned as the orchestrator worker's version).
pub fn setup_version(setup: &InvestigationSetup) -> String {
    use sha2::Digest;
    let canonical = serde_json::to_vec(setup).unwrap_or_default();
    format!(
        "scripted+{}",
        &hex::encode(sha2::Sha256::digest(canonical))[..12]
    )
}
