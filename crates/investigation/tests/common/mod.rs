#![allow(dead_code)]
//! Test harness: a real temporary store, a manual clock, the real gateway over instrumented mock
//! providers, the real finding engine, and in-memory query providers.

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Value, json};
use sfd_connectors::egress::{EgressGuard, EgressPolicy, EgressPolicyConfig, StaticResolver};
use sfd_connectors::{AddressClass, EgressRuleConfig, InMemorySecretResolver, NetworkMode};
use sfd_contracts::common::{ContentHash, EntityRef, TimeRange};
use sfd_contracts::evidence::{EvidenceReference, Excerpt};
use sfd_contracts::{
    AnalysisState, CapabilityName, Classification, ConfigRevision, DedupeKey, DetectorId, EntityId,
    EntityType, EventId, Evidence, EvidenceAvailability, EvidenceId, Finding, FindingId,
    InvestigationId, ManualClock, Observation, ObservationId, ProviderId, SchemaVersion, Severity,
    SharedClock, SignalType, SinkId, SourceId, TenantId,
};
use sfd_findings::{FindingEngine, FindingPolicy, PolicySet, RoutingPolicy, SinkRoute};
use sfd_inference::Capability;
use sfd_inference::InferenceProvider;
use sfd_inference::budget::TokioMonotonic;
use sfd_inference::config::InferenceConfig;
use sfd_inference::gateway::{GatewayDeps, InferenceGateway};
use sfd_inference::mock::{MockProvider, MockReply};
use sfd_investigation::config::{EscalationConfig, InvestigationsConfig};
use sfd_investigation::engine::{Deps, Orchestrator, RuntimeConfig};
use sfd_investigation::investigator::{InvestigatorDefinition, Investigators, PackGrant};
use sfd_investigation::planner::InvestigatingConsumer;
use sfd_investigation::query::{QueryRegistry, StateQueryProvider};
use sfd_plugins::query::{QueryCapability, QueryError, QueryProvider, QueryRequest, QueryResult};
use sfd_state::{
    EvidenceStore, Findings, Investigations, Observations, Outbox, OutboxFilter, Store,
};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

pub const KNOWLEDGE_HOST: &str = "provider.test";

pub fn tenant() -> TenantId {
    TenantId::new("acme").unwrap()
}

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

pub fn host(id: &str) -> EntityRef {
    EntityRef::new(EntityType::new("host").unwrap(), EntityId::new(id).unwrap())
}

pub const POLICY: &str = r#"
pack_id: network-security
rules:
  - id: outbound-volume
    match:
      signal_types: [network.outbound.volume]
    finding:
      type: security.suspected_data_exfiltration
      title: "Unusual outbound data transfer from {entity}"
      summary: "Outbound volume {observed} exceeds the expected {expected}."
      severity: {from_observation: {default: medium}}
      confidence: medium
      hypothesis: "Possible unauthorised data transfer from {entity}"
      recommended_actions:
        - Review destination ownership and authorised backup activity.
"#;

pub const INVESTIGATOR: &str = r#"
id: network-incident-investigator
version: 1.0.0
description: Network incident triage.
model_role: investigator
deep_capability: deep_investigation
evidence:
  scopes: [network, sfd]
  capabilities: [flow_summary, entity_history, entity_findings]
  params:
    flow_summary: {host: "{entity_id}"}
  max_rows: 100
instructions:
  prompt: network-triage.txt
  classification: internal
limits:
  max_query_lookback: 6h
"#;

pub const PROMPT: &str = "Triage outbound transfer anomalies. Consider authorised backups.";

#[derive(Clone)]
pub struct Setup {
    pub dc_enabled: bool,
    pub hosted_enabled: bool,
    pub allow_external: bool,
    pub escalation: Value,
    pub investigations: InvestigationsConfig,
    pub budgets: String,
    pub policy_extra: String,
    pub builtin_investigator: bool,
    pub replay: Option<(std::path::PathBuf, sfd_inference::replay::ReplayMode)>,
    pub flow_classification: Classification,
    pub local_context: u64,
    pub investigator_extra: String,
    pub policy: String,
    pub knowledge: Option<(String, Vec<u16>)>,
    pub extra_capabilities: Vec<&'static str>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            dc_enabled: true,
            hosted_enabled: false,
            allow_external: false,
            escalation: local_escalation(),
            investigations: test_investigations_config(),
            budgets: String::new(),
            policy_extra: String::new(),
            builtin_investigator: false,
            replay: None,
            flow_classification: Classification::Internal,
            local_context: 200_000,
            investigator_extra: String::new(),
            policy: POLICY.to_owned(),
            knowledge: None,
            extra_capabilities: Vec::new(),
        }
    }
}

pub fn local_escalation() -> Value {
    json!({
        "enabled": true,
        "initial_role": "classifier",
        "stages": [
            {"id": "deep-local", "routes": [{"provider": "local", "model": "reasoning"}]},
            {"id": "deep-remote", "routes": [
                {"provider": "datacentre", "model": "dc-model"},
                {"provider": "hosted", "model": "frontier"}
            ]}
        ],
        "accept_model_requests": true,
        "mandatory_triggers": ["mandatory_rule"],
        "max_escalations_per_investigation": 2,
        "max_hosted_cost_usd_per_investigation": 0.0,
        "max_hosted_cost_usd_per_tenant_day": 0.0,
        "hosted_auto_escalation": false
    })
}

pub fn inference_yaml(s: &Setup) -> String {
    let allowed = if s.hosted_enabled || s.allow_external {
        "[local, datacentre, hosted]"
    } else {
        "[local, datacentre]"
    };
    format!(
        r#"
providers:
  local:
    type: superfluid
    endpoint: http://local.test:8453
    trust_zone: local
    enabled: true
  datacentre:
    type: openai-compatible
    endpoint: https://dc.test/v1
    trust_zone: private-datacentre
    enabled: {dc}
    models:
      dc-model: {{capabilities: [generation, structured-output]}}
  hosted:
    type: anthropic
    endpoint: https://hosted.test
    trust_zone: external-hosted
    enabled: {h}
    models:
      frontier: {{capabilities: [generation, structured-output]}}
    pricing:
      frontier: {{input_usd_per_mtok: 3.0, output_usd_per_mtok: 15.0}}
roles:
  classifier:
    primary: {{provider: local, model: small}}
    requires: [generation, structured-output]
  investigator:
    primary: {{provider: local, model: small}}
    requires: [generation, structured-output]
policies:
  default:
    allowed_providers: {allowed}
    allow_external: {ext}{extra}
budgets: {{{budgets}}}
"#,
        dc = s.dc_enabled,
        h = s.hosted_enabled,
        ext = s.allow_external,
        extra = s.policy_extra,
        budgets = s.budgets,
    )
}

pub fn mock(id: &str, models: &[&str]) -> Arc<MockProvider> {
    mock_with_context(id, models, 200_000)
}

pub fn mock_with_context(id: &str, models: &[&str], context: u64) -> Arc<MockProvider> {
    let mut m = MockProvider::new(ProviderId::new(id).unwrap());
    for model in models {
        m = m.with_model(
            model,
            [
                Capability::Generation,
                Capability::StructuredOutput,
                Capability::ToolCalling,
            ],
            Some(context),
        );
    }
    Arc::new(m)
}

pub struct FlowProvider {
    pub id: SourceId,
    pub script: Mutex<VecDeque<Result<QueryResult, QueryError>>>,
    pub received: Mutex<Vec<QueryRequest>>,
    pub classification: Classification,
    pub max_lookback: u64,
    pub max_rows: u32,
}

impl FlowProvider {
    pub fn new(classification: Classification) -> Self {
        Self {
            id: SourceId::new("zeek-office").unwrap(),
            script: Mutex::new(VecDeque::new()),
            received: Mutex::new(Vec::new()),
            classification,
            max_lookback: 3600,
            max_rows: 10,
        }
    }

    pub fn push_rows(&self, rows: Vec<Value>, partial: bool, clock: &ManualClock) {
        use sfd_contracts::Clock;
        self.script.lock().unwrap().push_back(Ok(QueryResult {
            source_id: self.id.clone(),
            rows,
            truncated: false,
            partial,
            data_until: None,
            classification: self.classification,
            retrieved_at: clock.now(),
            executed_query: Some("flows{host=$1}".into()),
            notes: if partial {
                vec!["one shard did not answer".into()]
            } else {
                Vec::new()
            },
        }));
    }

    pub fn push_err(&self, e: QueryError) {
        self.script.lock().unwrap().push_back(Err(e));
    }

    pub fn received(&self) -> Vec<QueryRequest> {
        self.received.lock().unwrap().clone()
    }
}

#[async_trait]
impl QueryProvider for FlowProvider {
    fn id(&self) -> &SourceId {
        &self.id
    }

    async fn capabilities(&self) -> Vec<QueryCapability> {
        vec![
            QueryCapability {
                name: CapabilityName::new("flow_summary").unwrap(),
                scope: "network".into(),
                description: "Flow summary for a host.".into(),
                params_schema: json!({
                    "type": "object",
                    "properties": {"host": {"type": "string", "pattern": "^[a-z0-9_]+$"}},
                    "required": ["host"],
                    "additionalProperties": false
                }),
                max_lookback_seconds: self.max_lookback,
                max_rows: self.max_rows,
                classification: self.classification,
            },
            // Registered but never granted to the investigator.
            QueryCapability {
                name: CapabilityName::new("raw_packet_dump").unwrap(),
                scope: "network".into(),
                description: "Raw packets.".into(),
                params_schema: json!({"type": "object"}),
                max_lookback_seconds: 3600,
                max_rows: 10,
                classification: Classification::Restricted,
            },
        ]
    }

    async fn query(&self, request: &QueryRequest) -> Result<QueryResult, QueryError> {
        self.received.lock().unwrap().push(request.clone());
        self.script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(QueryError::Unavailable("no script".into())))
    }
}

pub struct Env {
    pub clock: ManualClock,
    pub store: Store,
    pub gateway: InferenceGateway,
    pub local: Arc<MockProvider>,
    pub dc: Arc<MockProvider>,
    pub hosted: Arc<MockProvider>,
    pub flows: Arc<FlowProvider>,
    pub orch: Orchestrator,
    pub engine: Arc<FindingEngine>,
    pub consumer: InvestigatingConsumer,
    pub routing: RoutingPolicy,
    pub setup: Setup,
    pub inference: InferenceConfig,
    pub knowledge: Option<sfd_knowledge::KnowledgeService>,
}

pub fn guard(mode: NetworkMode, resolver: Arc<StaticResolver>) -> Arc<EgressGuard> {
    let rule = |host: &str, class: AddressClass, ports: Vec<u16>| EgressRuleConfig {
        host: Some(host.into()),
        cidr: None,
        ports,
        class,
        allow_plaintext: false,
    };
    let policy = EgressPolicy::from_config(&EgressPolicyConfig {
        network_mode: mode,
        allow: vec![
            rule("local.test", AddressClass::Loopback, vec![8453]),
            rule("dc.test", AddressClass::Private, vec![]),
            rule("hosted.test", AddressClass::Public, vec![]),
        ],
    })
    .unwrap();
    Arc::new(EgressGuard::new(policy, resolver))
}

pub fn build_inference(s: &Setup) -> (InferenceConfig, EscalationConfig) {
    let mut cfg = InferenceConfig::from_yaml(&inference_yaml(s)).unwrap();
    cfg.escalation = Some(s.escalation.clone());
    let esc = EscalationConfig::from_inference(&cfg).unwrap();
    esc.prepare_inference(&mut cfg).unwrap();
    (cfg, esc)
}

pub fn test_investigations_config() -> InvestigationsConfig {
    let mut c = InvestigationsConfig::default();
    c.pack_scopes.insert(
        "network-security".into(),
        vec!["network".into(), "sfd".into()],
    );
    c.swarm.enabled = false;
    c
}

pub fn investigators(builtin: bool) -> Investigators {
    investigators_with(builtin, "")
}

pub fn investigators_with(builtin: bool, extra: &str) -> Investigators {
    investigators_caps(builtin, extra, &[])
}

pub fn investigators_caps(builtin: bool, extra: &str, caps: &[&str]) -> Investigators {
    let base = if caps.is_empty() {
        INVESTIGATOR.to_owned()
    } else {
        INVESTIGATOR.replace(
            "entity_findings]",
            &format!("entity_findings, {}]", caps.join(", ")),
        )
    };
    let def = InvestigatorDefinition::from_yaml(&format!("{base}{extra}"), &|f: &str| {
        (f == "network-triage.txt").then(|| PROMPT.to_owned())
    })
    .unwrap();
    let _ = builtin;
    Investigators::new(vec![PackGrant {
        pack: Some(sfd_contracts::PackId::new("network-security").unwrap()),
        inference_roles: vec!["investigator".into()],
        evidence_scopes: vec!["network".into(), "sfd".into()],
        investigators: [(def.id.clone(), def)].into_iter().collect(),
        by_finding_type: Default::default(),
        default_investigator: None,
    }])
}

impl Env {
    pub async fn new(setup: Setup) -> Self {
        Self::with_store(setup, None).await
    }

    pub async fn with_store(setup: Setup, existing: Option<(Store, ManualClock)>) -> Self {
        let (store, clock) = match existing {
            Some(x) => x,
            None => {
                let clock = ManualClock::new(t0());
                let shared: SharedClock = Arc::new(clock.clone());
                (Store::open_temporary(shared).await.unwrap(), clock)
            }
        };
        let resolver = Arc::new(StaticResolver::new());
        resolver.set("local.test", vec![IpAddr::from([127, 0, 0, 1])]);
        resolver.set("dc.test", vec![IpAddr::from([10, 0, 0, 5])]);
        resolver.set("hosted.test", vec![IpAddr::from([8, 8, 8, 8])]);
        let local = mock_with_context("local", &["small", "reasoning"], setup.local_context);
        let dc = mock("datacentre", &["dc-model"]);
        let hosted = mock("hosted", &["frontier"]);
        let (inference, esc) = build_inference(&setup);
        let deps = GatewayDeps {
            tenant: tenant(),
            store: store.clone(),
            clock: Arc::new(clock.clone()),
            egress: guard(NetworkMode::External, resolver),
            secrets: Arc::new(InMemorySecretResolver::new()),
            monotonic: Arc::new(TokioMonotonic::new()),
        };
        let mut builder = InferenceGateway::builder(deps);
        if let Some((dir, mode)) = setup.replay.clone() {
            builder = builder.wrap_provider(
                "local",
                Arc::new(move |inner: Arc<dyn InferenceProvider>| {
                    let mut caps = sfd_inference::ModelCapabilities::declared([
                        Capability::Generation,
                        Capability::StructuredOutput,
                    ]);
                    caps.context_limit = Some(200_000);
                    Arc::new(
                        sfd_inference::replay::RecordReplayProvider::new(
                            ProviderId::new("local").unwrap(),
                            dir.clone(),
                            mode,
                        )
                        .with_inner(inner, sfd_contracts::TrustZone::Local)
                        .with_capabilities("small", caps.clone())
                        .with_capabilities("reasoning", caps),
                    ) as Arc<dyn InferenceProvider>
                }),
            );
        }
        let (gateway, _) = builder
            .provider_override("local", local.clone() as Arc<dyn InferenceProvider>)
            .provider_override("datacentre", dc.clone() as Arc<dyn InferenceProvider>)
            .provider_override("hosted", hosted.clone() as Arc<dyn InferenceProvider>)
            .build(inference.clone(), ConfigRevision::new("r1").unwrap())
            .await
            .unwrap();
        gateway.recover().await.unwrap();
        let flows = Arc::new(FlowProvider::new(setup.flow_classification));
        let routing =
            RoutingPolicy::new(vec![SinkRoute::all(SinkId::new("webhook").unwrap())]).unwrap();
        let mut ic = setup.investigations.clone();
        ic.default_investigator.enabled = setup.builtin_investigator;
        let mut queries = QueryRegistry::with_builtin(
            StateQueryProvider::new(store.clone(), tenant(), Arc::new(clock.clone())),
            vec![flows.clone() as Arc<dyn QueryProvider>],
        );
        let knowledge = setup.knowledge.as_ref().map(|(yaml, ports)| {
            let config: sfd_knowledge::KnowledgeConfig = yaml_serde::from_str(yaml).unwrap();
            assert!(config.validate().is_empty(), "{:?}", config.validate());
            let dns = Arc::new(StaticResolver::new());
            dns.set(KNOWLEDGE_HOST, vec![IpAddr::from([127, 0, 0, 1])]);
            let policy = EgressPolicy::from_config(&EgressPolicyConfig {
                network_mode: NetworkMode::LocalOnly,
                allow: if ports.is_empty() {
                    Vec::new()
                } else {
                    vec![EgressRuleConfig {
                        host: Some(KNOWLEDGE_HOST.into()),
                        cidr: None,
                        ports: ports.clone(),
                        class: AddressClass::Loopback,
                        allow_plaintext: false,
                    }]
                },
            })
            .unwrap();
            sfd_knowledge::KnowledgeService::new(sfd_knowledge::KnowledgeDeps {
                tenant: tenant(),
                store: store.clone(),
                clock: Arc::new(clock.clone()),
                egress: Arc::new(EgressGuard::new(policy, dns)),
                secrets: Arc::new(InMemorySecretResolver::new()),
                config,
            })
        });
        if let Some(k) = &knowledge {
            queries = queries.with_knowledge(k.clone(), Arc::new(clock.clone()));
        }
        let orch = Orchestrator::new(Deps {
            tenant: tenant(),
            store: store.clone(),
            clock: Arc::new(clock.clone()),
            gateway: gateway.clone(),
            network: NetworkMode::External,
            routing: routing.clone(),
            queries,
            investigators: investigators_caps(
                setup.builtin_investigator,
                &setup.investigator_extra,
                &setup.extra_capabilities,
            ),
            config: RuntimeConfig {
                investigations: ic,
                escalation: esc,
                inference: inference.clone(),
                revision: ConfigRevision::new("r1").unwrap(),
            },
        });
        let policies =
            PolicySet::new(vec![FindingPolicy::from_yaml(&setup.policy).unwrap()]).unwrap();
        let engine = Arc::new(FindingEngine::new(policies, routing.clone()).with_hook(orch.hook()));
        let consumer = InvestigatingConsumer::new(engine.clone(), orch.clone());
        Self {
            clock,
            store,
            gateway,
            local,
            dc,
            hosted,
            flows,
            orch,
            engine,
            consumer,
            routing,
            setup,
            inference,
            knowledge,
        }
    }

    pub async fn observe(&self, o: &Observation, excerpt: &str) -> FindingId {
        let mut tx = self.store.begin_write().await.unwrap();
        for ev in &o.evidence_refs {
            EvidenceStore::insert(&mut tx, &tenant(), &evidence(ev, o, excerpt))
                .await
                .unwrap();
        }
        Observations::insert(&mut tx, &tenant(), o).await.unwrap();
        let out = self
            .consumer
            .process(&mut tx, &self.clock, std::slice::from_ref(o), None)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        match &out[0].0 {
            sfd_findings::Outcome::Created(f) => f.clone(),
            other => panic!("expected a new finding, got {other:?}"),
        }
    }

    pub async fn only_finding(&self) -> FindingId {
        let mut c = self.store.read().await.unwrap();
        let page = Findings::list(
            &mut c,
            &tenant(),
            &sfd_state::FindingFilter::default(),
            sfd_state::FindingSort::UpdatedDesc,
            None,
            10,
        )
        .await
        .unwrap();
        assert_eq!(page.items.len(), 1);
        page.items[0].finding_id.clone()
    }

    pub async fn finding(&self, id: &FindingId) -> Finding {
        let mut c = self.store.read().await.unwrap();
        Findings::get(&mut c, &tenant(), id).await.unwrap().unwrap()
    }

    pub async fn investigation_of(&self, f: &FindingId) -> InvestigationId {
        let mut c = self.store.read().await.unwrap();
        let p = Investigations::for_finding(&mut c, &tenant(), f, None, 10)
            .await
            .unwrap();
        p.items[0].investigation.investigation_id.clone()
    }

    pub async fn drain(&self) -> usize {
        let token = CancellationToken::new();
        let mut n = 0;
        while let Some(_r) = self.orch.run_once("w1", &token).await.unwrap() {
            n += 1;
            assert!(n < 200, "runaway");
        }
        n
    }

    pub async fn deliveries(&self, f: &FindingId) -> Vec<(u32, String)> {
        let mut c = self.store.read().await.unwrap();
        let page = Outbox::list(
            &mut c,
            &tenant(),
            &OutboxFilter {
                finding_id: Some(f.clone()),
                ..OutboxFilter::default()
            },
            None,
            100,
        )
        .await
        .unwrap();
        page.items
            .iter()
            .map(|d| (d.revision, d.event_type.clone()))
            .collect()
    }

    pub fn received_total(&self) -> usize {
        self.local.received_count() + self.dc.received_count() + self.hosted.received_count()
    }
}

pub fn evidence(id: &EvidenceId, o: &Observation, excerpt: &str) -> Evidence {
    Evidence {
        schema_version: SchemaVersion::CURRENT,
        evidence_id: id.clone(),
        tenant_id: tenant(),
        source_id: SourceId::new("zeek-office").unwrap(),
        reference: EvidenceReference::Event {
            event_id: EventId::new(format!("evt_{}", id.body())).unwrap(),
        },
        time_range: Some(o.window),
        retrieved_at: t0(),
        content_hash: Some(ContentHash::sha256(excerpt.as_bytes())),
        classification: o.classification,
        excerpt: Some(Excerpt {
            content: json!({"log": excerpt, "bytes_sent": 10_485_760}),
            truncated: false,
        }),
        availability: EvidenceAvailability::Available,
        availability_note: None,
        source_expires_at: None,
    }
}

pub fn obs(n: u64, hostname: &str, severity: Severity, mandatory: bool) -> Observation {
    let mut attributes = serde_json::Map::new();
    if mandatory {
        attributes.insert("mandatory".into(), json!(true));
    }
    Observation {
        schema_version: SchemaVersion::CURRENT,
        observation_id: ObservationId::new(format!("obs_{n:08}")).unwrap(),
        tenant_id: tenant(),
        detector_id: DetectorId::new("outbound-volume").unwrap(),
        detector_version: "1.0.0".into(),
        window: TimeRange::new(
            t0() - chrono::Duration::minutes(10),
            t0() - chrono::Duration::minutes(9),
        )
        .unwrap(),
        entities: vec![host(hostname)],
        signal_type: SignalType::new("network.outbound.volume").unwrap(),
        score: 0.9,
        score_calibrated: false,
        evidence_refs: vec![EvidenceId::new(format!("ev_{n:08}")).unwrap()],
        dedupe_key: DedupeKey::new(format!("ns:{hostname}:{n}")).unwrap(),
        created_at: t0(),
        observation_refs: Vec::new(),
        join_confidence: None,
        expected_value: Some(json!(1000)),
        observed_value: Some(json!(10_485_760)),
        threshold: Some(json!(5000)),
        severity: Some(severity),
        pack_id: Some(sfd_contracts::PackId::new("network-security").unwrap()),
        classification: Classification::Internal,
        attributes,
    }
}

pub fn reply(v: Value) -> MockReply {
    MockReply::json(v)
}

pub fn dismiss() -> Value {
    json!({"decision": "dismiss", "uncertainty": "low", "reason_summary": "Matches the nightly backup window."})
}

pub fn abstain() -> Value {
    json!({"decision": "abstain", "uncertainty": "unknown", "reason_summary": "Not enough context."})
}

pub fn emit(sev: &str, refs: &[&str]) -> Value {
    json!({
        "decision": "emit_finding",
        "severity_estimate": sev,
        "uncertainty": "low",
        "reason_summary": "Outbound volume far above baseline.",
        "evidence_refs": refs,
        "finding": {
            "title": "Model title",
            "summary": "Host sent 10 MiB to a new destination, well above its baseline.",
            "facts": [{"claim": "The host sent 10 MiB outbound.", "evidence_refs": refs}],
            "hypotheses": [{"claim": "Possible staging of data for exfiltration", "status": "confirmed", "evidence_refs": refs}],
            "recommended_actions": ["Check the destination's ownership."]
        }
    })
}

pub fn escalate(refs: &[&str]) -> Value {
    json!({
        "decision": "request_escalation",
        "reason_codes": ["cross_source_complexity"],
        "severity_estimate": "high",
        "uncertainty": "high",
        "reason_summary": "Several anomalies may be related.",
        "evidence_refs": refs,
        "requested_capability": "deep_investigation",
        "missing_evidence": ["maintenance calendar"]
    })
}

pub fn gather(cap: &str) -> Value {
    json!({
        "decision": "gather_evidence",
        "uncertainty": "medium",
        "reason_summary": "Need flow history.",
        "evidence_requests": [{"capability": cap, "reason": "check prior flows"}]
    })
}

pub async fn analysis(env: &Env, f: &FindingId) -> AnalysisState {
    env.finding(f).await.analysis_state
}
