//! An in-memory [`AnalysisPlane`] for tests and the UI test server.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sfd_contracts::common::TimeRange;
use sfd_contracts::escalation::{EscalationDecision, EscalationDecisionKind, EscalationRequest};
use sfd_contracts::{
    Classification, EscalationId, Investigation, InvestigationId, InvestigationStatus, ReasonCode,
    TenantId,
};
use sfd_investigation::model::{Assessment, OutcomeRecord};
use sfd_investigation::ops::{
    DecisionOutcome, EscalationRequestOutcome, InvestigationList, InvestigationSummary,
    InvestigationView, MetricsSnapshot, StageView, StartOutcome, StartRequest,
};
use sfd_state::{
    Approval, ApprovalVerdict, CancelOutcome, ConfigRevisions, DecideOutcome, Escalations,
    InvestigationCursor, InvestigationFilter, InvestigationPriority, Investigations, Store,
    StoredEscalation,
};

use crate::analysis::*;
use crate::control::{Activation, ChangeAuthor, ControlError};

fn internal(e: impl std::fmt::Display) -> ControlError {
    ControlError::Internal(e.to_string())
}

#[derive(Clone, Default)]
struct Extra {
    finding_id: Option<String>,
    phase: String,
    stage: String,
    priority: String,
    outcome: Option<Value>,
    assessments: Vec<Value>,
    sampled: bool,
    model_calls: u32,
    notes: Vec<String>,
    mandatory: bool,
    contributions: Vec<sfd_investigation::model::Contribution>,
    swarm: Option<sfd_investigation::swarm::SwarmState>,
    /// Never exposed (the real views never carry packets or completions).
    packet: Value,
    model_output: String,
}

struct Inner {
    extras: BTreeMap<String, Extra>,
    keys: BTreeMap<String, String>,
    next_gate: EscalationDecisionKind,
    inference: Value,
    providers: Vec<Value>,
    seq: u64,
    knowledge_sources: Option<Vec<crate::analysis::KnowledgeSourceSettings>>,
}

/// The fake intelligence plane.
#[derive(Clone)]
pub struct FakeAnalysisPlane {
    store: Store,
    tenant: TenantId,
    inner: Arc<Mutex<Inner>>,
}

fn provider_view(id: &str, zone: &str, enabled: bool) -> Value {
    json!({
        "id": id,
        "kind": if zone == "external_hosted" { "anthropic" } else { "superfluid" },
        "endpoint": match zone { "local" => "http://127.0.0.1:8090", "private_datacentre" => "https://inference.dc.internal", _ => "https://api.example-hosted.ai" },
        "trust_zone": zone,
        "enabled": enabled,
        "revoked": false,
        "credential_ref": if zone == "external_hosted" { Some(format!("secret://vault/inference/{id}")) } else { None },
        "priced_models": match zone { "external_hosted" => vec!["hosted-large"], "private_datacentre" => vec!["large"], _ => vec![] },
        "health": {"consecutive_failures": 0},
        "streaming": zone != "external_hosted",
        "idempotency": if zone == "local" { "honoured" } else { "correlation-only" },
        "models": {"m": {"capabilities": {"capabilities": ["generation", "structured-output"], "source": "declared"}}},
    })
}

impl FakeAnalysisPlane {
    pub fn new(store: Store, tenant: TenantId) -> Self {
        let inference = json!({
            "providers": {
                "local": {"type": "superfluid", "endpoint": "http://127.0.0.1:8090", "trust_zone": "local", "enabled": true},
                "dc": {"type": "superfluid", "endpoint": "https://inference.dc.internal", "trust_zone": "private-datacentre", "enabled": true},
                "hosted": {"type": "anthropic", "endpoint": "https://api.example-hosted.ai", "trust_zone": "external-hosted",
                           "credential_ref": "secret://vault/inference/hosted", "enabled": false}
            },
            "roles": {
                "classifier": {"primary": {"provider": "local", "model": "small"}, "requires": ["structured-output"]},
                "investigator": {"primary": {"provider": "dc", "model": "large"}, "fallback": [{"provider": "local", "model": "medium"}]}
            },
            "policies": {"default": {"allow_external": false, "max_classification": {"local": "restricted", "private_datacentre": "confidential"}}},
            "escalation": {"enabled": true, "hosted_auto_escalation": false,
                           "max_hosted_cost_usd_per_tenant_day": 0.0,
                           "approval": {"required_for_hosted": true}}
        });
        Self {
            store,
            tenant,
            inner: Arc::new(Mutex::new(Inner {
                extras: BTreeMap::new(),
                keys: BTreeMap::new(),
                next_gate: EscalationDecisionKind::ApprovalRequired,
                inference,
                providers: vec![
                    provider_view("local", "local", true),
                    provider_view("dc", "private_datacentre", true),
                    provider_view("hosted", "external_hosted", false),
                ],
                seq: 0,
                knowledge_sources: None,
            })),
        }
    }

    /// The decision the next requested escalation gets.
    pub fn script_gate(&self, decision: EscalationDecisionKind) {
        self.inner.lock().expect("fake").next_gate = decision;
    }

    /// Plants private data (packet contents and model output) that must never surface.
    pub fn plant_private(&self, id: &str, packet: Value, model_output: &str) {
        let mut i = self.inner.lock().expect("fake");
        let e = i.extras.entry(id.to_owned()).or_default();
        e.packet = packet;
        e.model_output = model_output.to_owned();
    }

    /// The configured knowledge sources `GET /v1/knowledge/sources` reports.
    pub fn set_knowledge_sources(&self, sources: Vec<crate::analysis::KnowledgeSourceSettings>) {
        self.inner.lock().expect("fake").knowledge_sources = Some(sources);
    }

    /// The swarm state an investigation's view carries.
    pub fn set_swarm(&self, id: &str, swarm: sfd_investigation::swarm::SwarmState) {
        let mut i = self.inner.lock().expect("fake");
        i.extras.entry(id.to_owned()).or_default().swarm = Some(swarm);
    }

    /// Records what an applied draft contributed to an investigation.
    pub fn add_contribution(&self, id: &str, c: sfd_investigation::model::Contribution) {
        let mut i = self.inner.lock().expect("fake");
        i.extras
            .entry(id.to_owned())
            .or_default()
            .contributions
            .push(c);
    }

    /// Adds a host note to an investigation.
    pub fn add_note(&self, id: &str, note: &str) {
        let mut i = self.inner.lock().expect("fake");
        i.extras
            .entry(id.to_owned())
            .or_default()
            .notes
            .push(note.to_owned());
    }

    /// Adds a model assessment to an investigation (its rationale is model-written text).
    pub fn add_assessment(
        &self,
        id: &str,
        rationale: &str,
        classification: Option<Classification>,
    ) {
        let mut a = json!({"at": self.store.clock().now(), "stage": "triage", "kind": "dismissal",
            "reason_codes": ["benign_pattern"], "rationale": rationale, "evidence_refs": [],
            "applied": "recorded as an unconfirmed assessment; the finding stays open"});
        if let Some(c) = classification {
            a["classification"] = serde_json::to_value(c).unwrap_or_default();
        }
        let mut i = self.inner.lock().expect("fake");
        i.extras
            .entry(id.to_owned())
            .or_default()
            .assessments
            .push(a);
    }

    fn next_id(&self, prefix: &str) -> String {
        let mut i = self.inner.lock().expect("fake");
        i.seq += 1;
        format!(
            "{prefix}{:032x}",
            i.seq + self.store.clock().now().timestamp_micros() as u64
        )
    }

    fn investigation(
        &self,
        id: &str,
        finding: Option<&str>,
        by: &str,
        now: DateTime<Utc>,
    ) -> Result<Investigation, ControlError> {
        serde_json::from_value(json!({
            "schema_version": "1.0", "investigation_id": id, "tenant_id": self.tenant,
            "trigger": {"kind": "manual", "requested_by": by}, "observation_refs": [],
            "scope": {"entities": [{"type": "host", "id": "host_042"}]},
            "policy_id": "default", "config_revision": "1", "status": "queued",
            "step_records": [], "budget": {"limits": {"max_wall_clock_seconds": 600, "max_model_tokens": 20000,
                "max_tool_calls": 10, "max_query_lookback_seconds": 86400, "max_result_bytes": 1048576,
                "max_concurrency": 2, "max_hosted_cost": 0}, "used": {}},
            "evidence_refs": [], "result_refs": finding.map(|f| vec![f]).unwrap_or_default(),
            "classification": "internal", "created_at": now, "updated_at": now
        }))
        .map_err(internal)
    }

    /// Creates an investigation in the store and moves it to `status`.
    pub async fn seed(
        &self,
        finding: Option<&str>,
        status: InvestigationStatus,
        analysis: &str,
        incomplete: Option<&str>,
    ) -> Result<String, ControlError> {
        let now = self.store.clock().now();
        let id = self.next_id("inv_");
        let mut inv = self.investigation(&id, finding, "engine:planner", now)?;
        let mut tx = self
            .store
            .begin_write_as("fake.analysis")
            .await
            .map_err(internal)?;
        let created = Investigations::create(
            &mut tx,
            &self.tenant,
            &inv,
            InvestigationPriority::Routine,
            "engine",
        )
        .await
        .map_err(internal)?;
        let mut version = created.stored().queue.version;
        let mut path = vec![InvestigationStatus::Running];
        match status {
            InvestigationStatus::Queued => path.clear(),
            InvestigationStatus::Running => {}
            other => path.push(other),
        }
        for (i, st) in path.into_iter().enumerate() {
            inv.status = st;
            inv.updated_at = now;
            inv.step_records.push(serde_json::from_value(json!({
                "seq": i as u32 + 1, "kind": if i == 0 { "triage" } else { "model_call" }, "started_at": now,
                "finished_at": now, "outcome": "succeeded",
                "model": {"provider_id": "local", "model": "small", "revision": "2026-11"},
                "usage": {"input_tokens": 1200, "output_tokens": 80},
                "output_refs": ["ev_001"]
            })).map_err(internal)?);
            if st == InvestigationStatus::Waiting {
                inv.waiting_reason = Some(sfd_contracts::WaitingReason::ApprovalRequired);
                inv.waiting_since = Some(now);
                inv.wait_deadline = Some(now + chrono::Duration::hours(4));
            }
            if st.is_terminal() {
                inv.completed_at = Some(now);
                if let Some(r) = incomplete {
                    inv.incomplete_reason = serde_json::from_value(json!(r)).ok();
                }
            }
            let stored = Investigations::update(&mut tx, &self.tenant, version, &inv)
                .await
                .map_err(internal)?;
            version = stored.queue.version;
        }
        tx.commit().await.map_err(internal)?;
        let outcome = status.is_terminal().then(|| json!({
            "status": status, "analysis_state": analysis,
            "incomplete_reason": incomplete,
            "reason": match (analysis, incomplete) { ("denied", _) => "escalation_denied", (_, Some(_)) => "analysis_incomplete", _ => "finding_emitted" },
            "at": now,
        }));
        let mut i = self.inner.lock().expect("fake");
        let e = i.extras.entry(id.clone()).or_default();
        e.finding_id = finding.map(str::to_owned);
        e.phase = if status.is_terminal() {
            "done".into()
        } else if status == InvestigationStatus::Waiting {
            "await_approval".into()
        } else {
            "triage".into()
        };
        e.stage = "triage".into();
        e.priority = "routine".into();
        e.outcome = outcome.map(|mut o| {
            if o["incomplete_reason"].is_null() {
                o.as_object_mut()
                    .expect("object")
                    .remove("incomplete_reason");
            }
            o
        });
        e.model_calls = 2;
        Ok(id)
    }

    /// Creates an escalation of `investigation` with the given decision.
    pub async fn seed_escalation(
        &self,
        investigation: &str,
        origin: &str,
        decision: EscalationDecisionKind,
        summary: &str,
        classification: Classification,
    ) -> Result<String, ControlError> {
        let now = self.store.clock().now();
        let esc = self.next_id("esc_");
        let key = sfd_contracts::IdempotencyKey::new(format!("fake:{esc}")).map_err(internal)?;
        let req: EscalationRequest = serde_json::from_value(json!({
            "schema_version": "1.0", "escalation_id": esc, "tenant_id": self.tenant,
            "investigation_id": investigation, "observation_refs": [], "from_stage": "triage",
            "requested_capability": "deep_investigation", "reason_codes": ["cross_source_complexity"],
            "reason_summary": summary, "uncertainty": "high", "evidence_refs": ["ev_001"],
            "created_at": now, "config_revision": "1", "origin": {"kind": origin},
            "classification": classification
        }))
        .map_err(internal)?;
        let hosted = decision == EscalationDecisionKind::ApprovalRequired;
        let dec: EscalationDecision = serde_json::from_value(json!({
            "schema_version": "1.0", "escalation_id": esc, "tenant_id": self.tenant,
            "decision": decision, "policy_id": "default", "policy_revision": "1",
            "selected_route": if decision == EscalationDecisionKind::Denied { Value::Null } else {
                json!({"provider_id": if hosted { "hosted" } else { "dc" }, "model": if hosted { "hosted-large" } else { "large" },
                       "trust_zone": if hosted { "external_hosted" } else { "private_datacentre" }, "stage": "deep"}) },
            "reason_codes": [match decision { EscalationDecisionKind::Denied => "egress_not_permitted", EscalationDecisionKind::Queued => "budget_window", EscalationDecisionKind::ApprovalRequired => "hosted_requires_approval", _ => "policy_permits" }],
            "reserved_budget": {"max_input_tokens": 8000, "max_output_tokens": 1000, "estimated_cost": 4200},
            "data_policy_result": {"outcome": "allowed", "classification": classification},
            "decided_at": now, "status": "pending", "attempt_refs": [], "idempotency_key": key
        }))
        .map_err(internal)?;
        let ext = json!({"stage": "deep", "hosted_allowed": hosted, "latency_ms": 840, "input_tokens": 6100, "output_tokens": 420, "estimated_cost_usd_micros": 4200});
        let mut tx = self
            .store
            .begin_write_as("fake.analysis")
            .await
            .map_err(internal)?;
        Escalations::request_with(&mut tx, &self.tenant, &req, Some(&key), Some(&ext))
            .await
            .map_err(internal)?;
        let mut dec = dec;
        if decision == EscalationDecisionKind::Denied {
            dec.selected_route = None;
        }
        Escalations::record_decision_with(&mut tx, &self.tenant, &dec, Some(&ext))
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(esc)
    }

    fn stage(s: &StoredEscalation) -> StageView {
        let ext = s.extension.clone().unwrap_or_default();
        let d = s.decision.as_ref();
        let u = |k: &str| ext.get(k).and_then(Value::as_u64).unwrap_or(0);
        StageView {
            escalation_id: s.request.escalation_id.clone(),
            requested_at: s.request.created_at,
            origin: serde_json::to_value(s.request.origin.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            origin_id: s.request.origin.id.clone(),
            from_stage: s.request.from_stage.to_string(),
            requested_capability: s.request.requested_capability.to_string(),
            request_reason_codes: s.request.reason_codes.clone(),
            request_summary: s.request.reason_summary.clone(),
            request_classification: s.request.classification,
            decision: d.map(|d| d.decision),
            decision_reason_codes: d.map(|d| d.reason_codes.clone()).unwrap_or_default(),
            selected_stage: ext.get("stage").and_then(Value::as_str).map(str::to_owned),
            selected_route: d.and_then(|d| d.selected_route.clone()),
            hosted_allowed: ext
                .get("hosted_allowed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            status: d.map(|d| d.status),
            decided_by: s.decided_by.clone(),
            data_policy: d.map(|d| d.data_policy_result.clone()),
            reserved_budget: d.and_then(|d| d.reserved_budget),
            recheck_denied: Vec::new(),
            attempts: Vec::new(),
            provider: d
                .and_then(|d| d.selected_route.as_ref())
                .map(|r| r.provider_id.to_string()),
            model: d
                .and_then(|d| d.selected_route.as_ref())
                .map(|r| r.model.clone()),
            latency_ms: u("latency_ms"),
            input_tokens: u("input_tokens"),
            output_tokens: u("output_tokens"),
            estimated_cost_usd_micros: ext.get("estimated_cost_usd_micros").and_then(Value::as_u64),
            unpriced_calls: u32::try_from(u("unpriced_calls")).unwrap_or(u32::MAX),
        }
    }

    fn summary(&self, s: &sfd_state::StoredInvestigation) -> InvestigationSummary {
        let id = s.investigation.investigation_id.to_string();
        let e = self
            .inner
            .lock()
            .expect("fake")
            .extras
            .get(&id)
            .cloned()
            .unwrap_or_default();
        InvestigationSummary {
            investigation_id: s.investigation.investigation_id.clone(),
            status: s.investigation.status,
            waiting_reason: s.investigation.waiting_reason,
            finding_id: e
                .finding_id
                .as_deref()
                .and_then(|f| sfd_contracts::FindingId::new(f).ok()),
            phase: if e.phase.is_empty() {
                "triage".into()
            } else {
                e.phase.clone()
            },
            stage: if e.stage.is_empty() {
                "triage".into()
            } else {
                e.stage.clone()
            },
            priority: if e.priority.is_empty() {
                "routine".into()
            } else {
                e.priority.clone()
            },
            analysis_state: e
                .outcome
                .as_ref()
                .and_then(|o| serde_json::from_value(o["analysis_state"].clone()).ok()),
            sampled_for_review: e.sampled,
            created_at: s.investigation.created_at,
            updated_at: s.investigation.updated_at,
        }
    }

    fn config_doc(&self) -> Value {
        self.inner.lock().expect("fake").inference.clone()
    }

    async fn current_revision(&self) -> Result<Option<u64>, ControlError> {
        let mut db = self.store.read().await.map_err(internal)?;
        Ok(ConfigRevisions::current(&mut db, &self.tenant)
            .await
            .map_err(internal)?
            .map(|r| r.summary.revision))
    }

    fn fake_test(
        &self,
        id: &str,
        proposed: Option<&Value>,
        confirmed: bool,
    ) -> Result<sfd_inference::gateway::ProviderTestReport, ControlError> {
        let saved = self.config_doc()["providers"].get(id).cloned();
        if proposed.is_none() && saved.is_none() {
            return Err(ControlError::NotFound {
                kind: "provider".into(),
                id: id.into(),
            });
        }
        let def = proposed.cloned().or(saved.clone()).unwrap_or_default();
        let credential = match def.get("credential_ref").and_then(Value::as_str) {
            None => json!({"use": "not_configured"}),
            Some(r) => {
                let bound = saved.as_ref().is_some_and(|s| {
                    s.get("credential_ref").and_then(Value::as_str) == Some(r)
                        && s.get("endpoint") == def.get("endpoint")
                });
                if bound {
                    json!({"use": "active_binding"})
                } else if confirmed {
                    json!({"use": "confirmed"})
                } else {
                    json!({"use": "withheld", "reason": "the endpoint differs from the one the saved configuration binds this credential to; tested without it"})
                }
            }
        };
        let enabled = def.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let generation = if enabled {
            json!({"Ok": "synthetic generation succeeded"})
        } else {
            json!({"Err": "not sent: the provider is disabled (policy gate); health and discovery only"})
        };
        serde_json::from_value(json!({
            "provider": id, "egress": {"Ok": "destination permitted by the egress rules"},
            "health": {"Ok": "healthy"},
            "models": {"m": {"Ok": {"capabilities": ["generation"], "source": "discovered", "context_limit": 32768}}},
            "generation": generation,
            "credential": credential
        }))
        .map_err(internal)
    }

    fn report(next: &Value) -> sfd_inference::admin::ValidationReport {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let providers = next
            .get("providers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (id, p) in &providers {
            for k in ["type", "endpoint", "trust_zone"] {
                if p.get(k).is_none() {
                    errors.push(json!({"path": format!("inference.providers[{id}].{k}"), "message": format!("{k} is required")}));
                }
            }
        }
        if let Some(roles) = next.get("roles").and_then(Value::as_object) {
            for (id, r) in roles {
                if id.starts_with("sfd-esc-") {
                    errors.push(json!({"path": format!("inference.roles[{id}]"), "message": "role names starting with sfd-esc- are reserved for escalation stages"}));
                }
                let prov = r
                    .pointer("/primary/provider")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match providers.get(prov) {
                    None => errors.push(json!({"path": format!("inference.roles[{id}].primary.provider"), "message": format!("unknown provider {prov:?}")})),
                    Some(p) if p.get("trust_zone").and_then(Value::as_str) == Some("external-hosted")
                        && p.get("enabled").and_then(Value::as_bool) != Some(true) =>
                    {
                        warnings.push(json!({"path": format!("inference.roles[{id}]"), "message": "the role's only route is hosted while hosted inference is not enabled"}))
                    }
                    _ => {}
                }
            }
        }
        serde_json::from_value(json!({"valid": errors.is_empty(), "errors": errors, "warnings": warnings, "routes": [], "coverage": []}))
            .expect("report")
    }
}

#[async_trait]
impl AnalysisPlane for FakeAnalysisPlane {
    async fn knowledge_sources(&self) -> Option<Vec<crate::analysis::KnowledgeSourceSettings>> {
        self.inner.lock().expect("fake").knowledge_sources.clone()
    }

    fn investigations_available(&self) -> bool {
        true
    }

    async fn list_investigations(
        &self,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        sampled_only: bool,
    ) -> Result<InvestigationList, ControlError> {
        let mut db = self.store.read().await.map_err(internal)?;
        let mut f = filter.clone();
        let finding = f.finding_id.take();
        let page = Investigations::list(&mut db, &self.tenant, &f, after, limit)
            .await
            .map_err(internal)?;
        let items = page
            .items
            .iter()
            .map(|s| self.summary(s))
            .filter(|s| !sampled_only || s.sampled_for_review)
            .filter(|s| finding.is_none() || s.finding_id == finding)
            .collect();
        Ok(InvestigationList {
            items,
            next: page.next,
        })
    }

    async fn list_investigations_cleared(
        &self,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        sampled_only: bool,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<InvestigationList, ControlError> {
        let mut db = self.store.read().await.map_err(internal)?;
        let page = Investigations::list_cleared(&mut db, &self.tenant, filter, after, limit, max)
            .await
            .map_err(internal)?;
        let items = page
            .items
            .iter()
            .map(|s| self.summary(s))
            .filter(|s| !sampled_only || s.sampled_for_review)
            .collect();
        Ok(InvestigationList {
            items,
            next: page.next,
        })
    }

    async fn get_investigation(
        &self,
        id: &InvestigationId,
    ) -> Result<Option<InvestigationView>, ControlError> {
        let mut db = self.store.read().await.map_err(internal)?;
        let Some(s) = Investigations::get(&mut db, &self.tenant, id)
            .await
            .map_err(internal)?
        else {
            return Ok(None);
        };
        let escalations = Escalations::list_for_investigation(&mut db, &self.tenant, id)
            .await
            .map_err(internal)?;
        let sum = self.summary(&s);
        let e = self
            .inner
            .lock()
            .expect("fake")
            .extras
            .get(id.as_str())
            .cloned()
            .unwrap_or_default();
        let assessments: Vec<Assessment> = e
            .assessments
            .iter()
            .filter_map(|a| serde_json::from_value(a.clone()).ok())
            .collect();
        let outcome: Option<OutcomeRecord> = e
            .outcome
            .as_ref()
            .and_then(|o| serde_json::from_value(o.clone()).ok());
        Ok(Some(InvestigationView {
            investigation: s.investigation.clone(),
            queue: s.queue.clone(),
            finding_id: sum.finding_id,
            investigator: Some("network-security/default".into()),
            phase: sum.phase,
            stage: sum.stage,
            priority: sum.priority,
            group: "network-security/security.suspected_data_exfiltration".into(),
            mandatory: e.mandatory,
            outcome,
            assessments,
            sampled_for_review: e.sampled,
            model_calls: e.model_calls,
            notes: e.notes.clone(),
            stages: escalations.iter().map(Self::stage).collect(),
            contributions: e.contributions.clone(),
            dispositions: Vec::new(),
            swarm: e.swarm.clone(),
        }))
    }

    async fn start_investigation(
        &self,
        request: StartRequest,
        by: &str,
    ) -> Result<StartOutcome, ControlError> {
        if let Some(existing) = self
            .inner
            .lock()
            .expect("fake")
            .keys
            .get(&request.idempotency_key)
            .cloned()
        {
            return Ok(StartOutcome::Existing {
                investigation_id: InvestigationId::new(existing).map_err(internal)?,
            });
        }
        let finding = request.finding_id.as_ref().map(|f| f.to_string());
        let id = self
            .seed(
                finding.as_deref(),
                InvestigationStatus::Queued,
                "pending",
                None,
            )
            .await?;
        let _ = by;
        self.inner
            .lock()
            .expect("fake")
            .keys
            .insert(request.idempotency_key, id.clone());
        Ok(StartOutcome::Started {
            investigation_id: InvestigationId::new(id).map_err(internal)?,
        })
    }

    async fn cancel_investigation(
        &self,
        id: &InvestigationId,
        actor: &str,
    ) -> Result<CancelOutcome, ControlError> {
        let mut tx = self
            .store
            .begin_write_as("fake.analysis")
            .await
            .map_err(internal)?;
        let r = Investigations::request_cancel(&mut tx, &self.tenant, id, actor)
            .await
            .map_err(|e| match e {
                sfd_state::StateError::NotFound { .. } => ControlError::NotFound {
                    kind: "investigation".into(),
                    id: id.to_string(),
                },
                e => internal(e),
            })?;
        tx.commit().await.map_err(internal)?;
        Ok(r)
    }

    async fn request_escalation(
        &self,
        id: &InvestigationId,
        by: &str,
    ) -> Result<EscalationRequestOutcome, ControlError> {
        let s = {
            let mut db = self.store.read().await.map_err(internal)?;
            Investigations::get(&mut db, &self.tenant, id)
                .await
                .map_err(internal)?
        };
        let Some(s) = s else {
            return Err(ControlError::NotFound {
                kind: "investigation".into(),
                id: id.to_string(),
            });
        };
        if s.investigation.status.is_terminal() {
            return Ok(EscalationRequestOutcome::Refused {
                reason: "the investigation has finished; start a new one".into(),
            });
        }
        let gate = self.inner.lock().expect("fake").next_gate;
        let _ = by;
        self.seed_escalation(
            id.as_str(),
            "operator",
            gate,
            "operator requested deeper analysis",
            Classification::Internal,
        )
        .await?;
        Ok(EscalationRequestOutcome::Recorded {
            investigation_id: id.clone(),
        })
    }

    async fn decide_escalation(
        &self,
        escalation_id: &EscalationId,
        approve: bool,
        actor: &str,
        reason_codes: Vec<ReasonCode>,
        comment: Option<String>,
    ) -> Result<DecisionOutcome, ControlError> {
        let mut codes = reason_codes;
        if !approve && codes.is_empty() {
            codes.push(ReasonCode::new("operator_rejected").map_err(internal)?);
        }
        let mut tx = self
            .store
            .begin_write_as("fake.analysis")
            .await
            .map_err(internal)?;
        let out = Escalations::decide(
            &mut tx,
            &self.tenant,
            escalation_id,
            &Approval {
                verdict: if approve {
                    ApprovalVerdict::Approve
                } else {
                    ApprovalVerdict::Reject
                },
                actor: actor.to_owned(),
                reason_codes: codes,
                comment,
            },
        )
        .await
        .map_err(|e| match e {
            sfd_state::StateError::NotFound { .. } => ControlError::NotFound {
                kind: "escalation".into(),
                id: escalation_id.to_string(),
            },
            e => internal(e),
        })?;
        tx.commit().await.map_err(internal)?;
        Ok(match out {
            DecideOutcome::Decided(s) => DecisionOutcome::Decided {
                decision: s
                    .decision
                    .as_ref()
                    .map_or(EscalationDecisionKind::Denied, |d| d.decision),
            },
            DecideOutcome::NotPending { current } => DecisionOutcome::NotPending { current },
        })
    }

    async fn investigation_metrics(
        &self,
        range: TimeRange,
    ) -> Result<MetricsSnapshot, ControlError> {
        let _ = range;
        let mut db = self.store.read().await.map_err(internal)?;
        let mut m = MetricsSnapshot {
            at: self.store.clock().now(),
            ..MetricsSnapshot::default()
        };
        for (s, n) in Investigations::counts_by_status(&mut db, &self.tenant)
            .await
            .map_err(internal)?
        {
            m.by_status.insert(s.as_str().to_owned(), n);
        }
        let pending =
            Escalations::pending_approvals(&mut db, &self.tenant, &Default::default(), None, 1000)
                .await
                .map_err(internal)?;
        m.escalation_store.pending_approvals = pending.items.len() as u64;
        m.waiting_by_reason
            .insert("approval_required".into(), pending.items.len() as u64);
        m.queue.insert(
            "routine".into(),
            sfd_investigation::ops::QueueStat {
                depth: *m.by_status.get("queued").unwrap_or(&0),
                oldest_age_seconds: None,
            },
        );
        m.hosted_spend_today_usd_micros = 120_000;
        m.hosted_limit_today_usd_micros = 5_000_000;
        m.hosted_budget_utilisation = 0.024;
        Ok(m)
    }

    async fn investigation_metrics_cleared(
        &self,
        range: TimeRange,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<sfd_investigation::ops::ClearedInvestigationMetrics, ControlError> {
        let _ = range;
        let mut db = self.store.read().await.map_err(internal)?;
        let mut m = sfd_investigation::ops::ClearedInvestigationMetrics {
            at: self.store.clock().now(),
            max_classification: format!("{max:?}").to_lowercase(),
            ..Default::default()
        };
        let mut after = None;
        loop {
            let page = Investigations::list_cleared(
                &mut db,
                &self.tenant,
                &InvestigationFilter::default(),
                after.as_ref(),
                200,
                max,
            )
            .await
            .map_err(internal)?;
            for s in &page.items {
                let status = s.investigation.status.as_str().to_owned();
                if status == "running" {
                    m.running += 1;
                }
                if let Some(w) = s.investigation.waiting_reason {
                    let key = serde_json::to_value(w)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    *m.waiting_by_reason.entry(key).or_default() += 1;
                }
                *m.by_status.entry(status).or_default() += 1;
            }
            match page.next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        m.queue.insert(
            "routine".into(),
            sfd_investigation::ops::QueueStat {
                depth: *m.by_status.get("queued").unwrap_or(&0),
                oldest_age_seconds: None,
            },
        );
        Ok(m)
    }

    fn inference_available(&self) -> bool {
        true
    }

    async fn providers(&self) -> Result<Vec<sfd_inference::gateway::ProviderView>, ControlError> {
        let v = self.inner.lock().expect("fake").providers.clone();
        v.into_iter()
            .map(|p| serde_json::from_value(p).map_err(internal))
            .collect()
    }

    async fn roles(&self) -> Result<Vec<sfd_inference::admin::RoleView>, ControlError> {
        let doc = self.config_doc();
        let roles = doc
            .get("roles")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        roles
            .iter()
            .map(|(name, r)| {
                let p = &r["primary"];
                serde_json::from_value(json!({
                    "name": name, "primary": p, "fallback": r.get("fallback").cloned().unwrap_or(json!([])),
                    "requires": r.get("requires").cloned().unwrap_or(json!([])), "retries_per_route": 1,
                    "routes": [{"role": name, "index": 0, "provider": p["provider"], "model": p["model"], "enabled": true}],
                    "coverage": {"role": name, "eligible": {"internal": [format!("{}/{}", p["provider"].as_str().unwrap_or(""), p["model"].as_str().unwrap_or(""))]}}
                }))
                .map_err(internal)
            })
            .collect()
    }

    async fn inference_config(&self) -> Result<InferenceConfigState, ControlError> {
        Ok(InferenceConfigState {
            revision: self.current_revision().await?.unwrap_or(0).to_string(),
            document: self.config_doc(),
            limits: json!({"max_request": 200_000, "hosted_per_tenant_day": 5_000_000,
                           "hosted_per_tenant_day_from_config": 5_000_000, "hosted_per_tenant_day_external": null}),
            network_mode: "local-only".into(),
        })
    }

    async fn test_provider(
        &self,
        id: &str,
        proposed: Option<&Value>,
    ) -> Result<sfd_inference::gateway::ProviderTestReport, ControlError> {
        self.fake_test(id, proposed, false)
    }

    async fn test_provider_with_credential(
        &self,
        id: &str,
        proposed: &Value,
    ) -> Result<sfd_inference::gateway::ProviderTestReport, ControlError> {
        self.fake_test(id, Some(proposed), true)
    }

    async fn validate_inference(
        &self,
        proposal: &InferenceProposal,
    ) -> Result<sfd_inference::admin::ValidationReport, ControlError> {
        let current = self.current_revision().await?;
        if current != proposal.base_revision {
            return Err(ControlError::Conflict { current });
        }
        Ok(Self::report(&simulate(
            &self.config_doc(),
            &proposal.change,
        )))
    }

    async fn apply_inference(
        &self,
        proposal: &InferenceProposal,
        author: &ChangeAuthor,
    ) -> Result<InferenceApplyOutcome, ControlError> {
        let report = self.validate_inference(proposal).await?;
        if !report.valid {
            return Err(ControlError::Invalid(Box::new(
                crate::control::ValidationReport {
                    valid: false,
                    base_revision: proposal.base_revision,
                    issues: Vec::new(),
                    changes: Vec::new(),
                    coverage_impact: Default::default(),
                    restart_required: false,
                },
            )));
        }
        let next = simulate(&self.config_doc(), &proposal.change);
        let mut doc = {
            let mut db = self.store.read().await.map_err(internal)?;
            ConfigRevisions::current(&mut db, &self.tenant)
                .await
                .map_err(internal)?
                .map(|r| r.document)
                .unwrap_or_else(|| json!({}))
        };
        doc["inference"] = next.clone();
        let mut tx = self
            .store
            .begin_write_as("fake.analysis")
            .await
            .map_err(internal)?;
        let rev = ConfigRevisions::commit(
            &mut tx,
            &self.tenant,
            sfd_state::NewConfigRevision {
                base_revision: proposal.base_revision,
                document: doc,
                author: author.actor.clone(),
                comment: author.comment.clone(),
            },
            &sfd_state::AcceptAll,
        )
        .await
        .map_err(|e| match e {
            sfd_state::StateError::RevisionConflict { actual, .. } => {
                ControlError::Conflict { current: actual }
            }
            e => internal(e),
        })?;
        tx.commit().await.map_err(internal)?;
        let mut i = self.inner.lock().expect("fake");
        i.inference = next.clone();
        if let Some(provs) = next.get("providers").and_then(Value::as_object) {
            i.providers = provs
                .iter()
                .map(|(id, p)| {
                    let zone = p
                        .get("trust_zone")
                        .and_then(Value::as_str)
                        .unwrap_or("local")
                        .replace('-', "_");
                    provider_view(
                        id,
                        &zone,
                        p.get("enabled").and_then(Value::as_bool).unwrap_or(false),
                    )
                })
                .collect();
        }
        Ok(InferenceApplyOutcome {
            revision: rev.summary.revision,
            activation: Activation::Live,
            message: None,
            warnings: Vec::new(),
        })
    }

    async fn inference_runtime(&self) -> Result<InferenceRuntime, ControlError> {
        Ok(InferenceRuntime {
            providers: json!({"local": {"consecutive_failures": 0}, "dc": {"consecutive_failures": 1, "last_error": "timeout after 30 s"}, "hosted": {"consecutive_failures": 0}}),
            scheduler: json!({"in_flight": 1, "max_in_flight": 8, "queued": [0, 2, 0]}),
        })
    }
}
