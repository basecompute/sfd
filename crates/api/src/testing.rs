//! An in-memory [`ControlPlane`] for tests (this crate's and the dashboard's end-to-end tests), so
//! the API runs without a daemon.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Value, json};
use sfd_contracts::TenantId;
use sfd_state::{AcceptAll, ConfigRevisions, ConfigRollback, NewConfigRevision, Store};
use tokio::sync::broadcast;

use crate::control::*;

pub use crate::testing_analysis::FakeAnalysisPlane;

struct Inner {
    document: Value,
    health: HealthReport,
    coverage: Option<CoverageView>,
    packs: Vec<PackView>,
    metrics: Vec<MetricFamily>,
    extra_sources: Vec<SourceView>,
    links: Vec<ExternalLink>,
    assertions: std::collections::BTreeMap<String, Vec<ExternalAssertion>>,
    widening: Option<Vec<crate::analysis::EgressWidening>>,
    daemon_widening: bool,
    commit_during_next_apply: Option<Value>,
    applies: u64,
}

#[derive(Clone)]
pub struct FakeControlPlane {
    store: Store,
    tenant: TenantId,
    inner: Arc<Mutex<Inner>>,
    health_tx: broadcast::Sender<HealthChange>,
    pub tail: Arc<crate::testing_tail::TailGenerator>,
}

impl FakeControlPlane {
    pub fn new(store: Store, tenant: TenantId) -> Self {
        let t = store.clock().now();
        let (health_tx, _) = broadcast::channel(64);
        Self {
            inner: Arc::new(Mutex::new(Inner {
                document: json!({"sources": [], "outputs": [], "monitors": [], "packs": {
                    "network-security": {"enabled": true, "config": {}}
                }}),
                health: HealthReport {
                    status: OverallStatus::Healthy,
                    problems: Vec::new(),
                    problem_details: Vec::new(),
                    config_revision: None,
                    started_at: t,
                    taken_at: t,
                    components: vec![ComponentHealth {
                        name: "pipeline".into(),
                        kind: "pipeline".into(),
                        state: ComponentState::Running,
                        message: None,
                        last_error: None,
                        restarts: 0,
                    }],
                    pipeline: PipelineStatus::default(),
                    waiting_for_sources: Vec::new(),
                    inference: None,
                    detail: Some(
                        json!({"internal": "detail", "webhook_secret": "plaintext-should-be-redacted"}),
                    ),
                },
                coverage: Some(CoverageView {
                    as_of: t,
                    stale_after_seconds: 900,
                    kinds: Vec::new(),
                    plugins: vec![PluginCoverageView {
                        id: "outbound-volume".into(),
                        kind: "detector".into(),
                        pack_id: Some("network-security".into()),
                        status: CoverageStatus::Blind,
                        missing_required: vec!["network.flow".into()],
                        stale_required: Vec::new(),
                        missing_optional: Vec::new(),
                        required_kinds: vec!["network.flow".into()],
                        optional_kinds: Vec::new(),
                    }],
                    install_gaps: Vec::new(),
                }),
                packs: vec![PackView {
                    id: "network-security".into(),
                    version: "1.0.0".into(),
                    content_hash: "sha256:0".into(),
                    enabled: true,
                    description: Some("Network security pack".into()),
                    required_kinds: vec!["network.flow".into()],
                    optional_kinds: Vec::new(),
                    coverage: CoverageStatus::Blind,
                    monitors: vec!["outbound-volume".into()],
                    config: Some(json!({})),
                    display: Some(
                        json!({"label": "Network security", "summary": "Exfiltration and scanning",
                        "entity_types": {"host": "Host", "destination": "Destination"},
                        "filterable_fields": ["attributes.proto", "attributes[\"service.name\"]"],
                        "summary_metrics": [{"id": "exfil", "label": "Suspected exfiltration",
                            "finding_type": "security.suspected_data_exfiltration"}],
                        "charts": [{"type": "time_series", "title": "Outbound bytes",
                            "signal": "network-security.outbound-volume"},
                            {"type": "entity_graph", "title": "Who talks to whom", "entity_type": "host"}]}),
                    ),
                }],
                extra_sources: Vec::new(),
                links: Vec::new(),
                assertions: Default::default(),
                widening: None,
                daemon_widening: false,
                commit_during_next_apply: None,
                applies: 0,
                metrics: vec![MetricFamily::single(
                    "sfd_pipeline_events_processed_total",
                    "Events processed.",
                    MetricKind::Counter,
                    0.0,
                )],
            })),
            store,
            tenant,
            health_tx,
            tail: Arc::new(crate::testing_tail::TailGenerator::default()),
        }
    }

    /// Broadcasts a health change (and records the status).
    pub fn push_health(&self, change: HealthChange) {
        {
            let mut i = self.inner.lock().expect("fake");
            i.health.status = change.status;
            i.health.problems = change.problems.clone();
        }
        let _ = self.health_tx.send(change);
    }

    fn reflect_egress_in_health(&self, blocked: &[BlockedDestination]) {
        let now = self.store.clock().now();
        let change = {
            let mut i = self.inner.lock().expect("fake");
            let h = &mut i.health;
            h.problem_details
                .retain(|p| p.kind != "output.not_approved");
            h.problems
                .retain(|p| !p.contains("not allowed by the egress policy"));
            for b in blocked.iter().filter(|b| b.component == "output") {
                let message = format!(
                    "output {} ({}) is not allowed by the egress policy: {}",
                    b.id, b.destination, b.reason
                );
                h.problems.push(message.clone());
                h.problem_details.push(HealthProblem {
                    kind: "output.not_approved".into(),
                    severity: ProblemSeverity::Warning,
                    subject: Some(b.id.clone()),
                    message,
                    since: Some(now),
                    detail_restricted: false,
                });
            }
            h.status = if h.problems.is_empty() {
                OverallStatus::Healthy
            } else {
                OverallStatus::Degraded
            };
            h.taken_at = now;
            HealthChange {
                at: now,
                status: h.status,
                problems: h.problems.clone(),
                problem_details: h.problem_details.clone(),
                changed_components: blocked.iter().map(|b| format!("output:{}", b.id)).collect(),
            }
        };
        let _ = self.health_tx.send(change);
    }

    /// The health report the fake currently returns.
    pub fn health_report(&self) -> HealthReport {
        self.inner.lock().expect("fake").health.clone()
    }

    /// Sets what the runtime's widening detector answers (`None`: no runtime detector).
    pub fn set_daemon_widening(&self, on: bool) {
        self.inner.lock().expect("fake").daemon_widening = on;
    }

    /// Another writer commits `document` while the next `apply` waits for the apply lock.
    pub fn commit_during_next_apply(&self, document: Value) {
        self.inner.lock().expect("fake").commit_during_next_apply = Some(document);
    }

    /// `apply` calls so far.
    pub fn applies(&self) -> u64 {
        self.inner.lock().expect("fake").applies
    }

    pub fn set_widening(&self, items: Option<Vec<crate::analysis::EgressWidening>>) {
        self.inner.lock().expect("fake").widening = items;
    }

    pub fn set_health(&self, report: HealthReport) {
        self.inner.lock().expect("fake").health = report;
    }

    pub fn add_external_assertion(&self, finding_id: &str, a: ExternalAssertion) {
        self.inner
            .lock()
            .expect("fake")
            .assertions
            .entry(finding_id.to_owned())
            .or_default()
            .push(a);
    }

    pub fn add_source_view(&self, view: SourceView) {
        self.inner.lock().expect("fake").extra_sources.push(view);
    }

    /// Commits `document` as a configuration revision (fixtures).
    pub async fn seed_document(&self, document: Value, author: &str) -> Result<u64, ControlError> {
        let internal = |e: sfd_state::StateError| ControlError::Internal(e.to_string());
        let base = self.current_revision().await?;
        let mut tx = self
            .store
            .begin_write_as("fake.control")
            .await
            .map_err(internal)?;
        let rev = ConfigRevisions::commit(
            &mut tx,
            &self.tenant,
            NewConfigRevision {
                base_revision: base,
                document: document.clone(),
                author: author.into(),
                comment: "fixture".into(),
            },
            &AcceptAll,
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        self.inner.lock().expect("fake").document = document;
        Ok(rev.summary.revision)
    }

    /// Sets the generator's offered rate in events per second (0 stops it).
    pub fn set_external_links(&self, links: Vec<ExternalLink>) {
        self.inner.lock().expect("fake").links = links;
    }

    pub fn set_tail_rate(&self, per_second: u64) {
        self.tail
            .rate
            .store(per_second, std::sync::atomic::Ordering::Relaxed);
    }

    /// The current configuration document.
    pub fn document(&self) -> Value {
        self.inner.lock().expect("fake").document.clone()
    }

    fn egress_of(doc: &Value) -> Value {
        doc.get("egress")
            .cloned()
            .unwrap_or_else(|| json!({"network_mode": "local-only", "allow": []}))
    }

    fn entries(doc: &Value, section: &str) -> Vec<Value> {
        doc.get(section)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    }

    fn apply_changes(doc: &mut Value, changes: &[ConfigChange]) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        for (i, change) in changes.iter().enumerate() {
            let at = format!("changes[{i}]");
            let (section, id, def, enabled) = match change {
                ConfigChange::CreateSource { definition } => {
                    ("sources", None, Some(definition), None)
                }
                ConfigChange::ReplaceSource { id, definition } => {
                    ("sources", Some(id), Some(definition), None)
                }
                ConfigChange::SetSourceEnabled { id, enabled } => {
                    ("sources", Some(id), None, Some(*enabled))
                }
                ConfigChange::CreateOutput { definition } => {
                    ("outputs", None, Some(definition), None)
                }
                ConfigChange::ReplaceOutput { id, definition } => {
                    ("outputs", Some(id), Some(definition), None)
                }
                ConfigChange::SetOutputEnabled { id, enabled } => {
                    ("outputs", Some(id), None, Some(*enabled))
                }
                ConfigChange::CreateMonitor { definition } => {
                    ("monitors", None, Some(definition), None)
                }
                ConfigChange::ReplaceMonitor { id, definition } => {
                    ("monitors", Some(id), Some(definition), None)
                }
                ConfigChange::SetMonitorEnabled { id, enabled } => {
                    ("monitors", Some(id), None, Some(*enabled))
                }
                ConfigChange::SetPack {
                    id,
                    enabled,
                    config,
                } => {
                    let packs = doc["packs"].as_object_mut().expect("packs");
                    match packs.get_mut(id) {
                        None => issues.push(issue(&format!("{at}.id"), "unknown pack")),
                        Some(p) => {
                            if let Some(e) = enabled {
                                p["enabled"] = json!(e);
                            }
                            if let Some(c) = config {
                                p["config"] = c.clone();
                            }
                        }
                    }
                    continue;
                }
            };
            if let Some(d) = def {
                if d.get("invalid") == Some(&json!(true)) {
                    issues.push(issue(
                        &format!("{at}.definition.invalid"),
                        "rejected by the fake",
                    ));
                    continue;
                }
                if d.get("id").and_then(Value::as_str).is_none() {
                    issues.push(issue(&format!("{at}.definition.id"), "id is required"));
                    continue;
                }
            }
            let list = doc[section].as_array_mut().expect("section");
            match (id, def) {
                (None, Some(d)) => {
                    if list.iter().any(|e| e["id"] == d["id"]) {
                        issues.push(issue(&format!("{at}.definition.id"), "already exists"));
                    } else {
                        let mut d = d.clone();
                        if d.get("enabled").is_none() {
                            d["enabled"] = json!(true);
                        }
                        list.push(d);
                    }
                }
                (Some(id), d) => match list.iter_mut().find(|e| e["id"] == json!(id)) {
                    None => issues.push(issue(&format!("{at}.id"), "unknown id")),
                    Some(entry) => {
                        if let Some(d) = d {
                            let en = entry.get("enabled").cloned().unwrap_or(json!(true));
                            *entry = d.clone();
                            entry["id"] = json!(id);
                            if entry.get("enabled").is_none() {
                                entry["enabled"] = en;
                            }
                        }
                        if let Some(e) = enabled {
                            entry["enabled"] = json!(e);
                        }
                    }
                },
                (None, None) => {}
            }
        }
        issues
    }

    async fn current_revision(&self) -> Result<Option<u64>, ControlError> {
        let mut db = self
            .store
            .read()
            .await
            .map_err(|e| ControlError::Internal(e.to_string()))?;
        Ok(ConfigRevisions::current(&mut db, &self.tenant)
            .await
            .map_err(|e| ControlError::Internal(e.to_string()))?
            .map(|r| r.summary.revision))
    }

    fn report(
        base: Option<u64>,
        before: &Value,
        after: &Value,
        issues: Vec<ValidationIssue>,
        changes: &[ConfigChange],
    ) -> ValidationReport {
        let restart = changes.iter().any(|c| {
            serde_json::to_value(c)
                .ok()
                .and_then(|v| v.get("definition").and_then(|d| d.get("restart")).cloned())
                == Some(json!(true))
        });
        ValidationReport {
            valid: issues.is_empty(),
            base_revision: base,
            issues,
            changes: crate::redact::diff(
                &crate::redact::redact(before),
                &crate::redact::redact(after),
                200,
            ),
            coverage_impact: CoverageImpact::default(),
            restart_required: restart,
        }
    }
}

fn issue(path: &str, message: &str) -> ValidationIssue {
    ValidationIssue {
        level: IssueLevel::Error,
        path: path.into(),
        message: message.into(),
    }
}

fn state_of(entry: &Value) -> ComponentState {
    if entry.get("enabled") == Some(&json!(false)) {
        ComponentState::Disabled
    } else {
        ComponentState::Running
    }
}

#[async_trait]
impl ControlPlane for FakeControlPlane {
    async fn widening(
        &self,
        current: &Value,
        proposed: &Value,
    ) -> Result<Option<Vec<crate::analysis::EgressWidening>>, ControlError> {
        let (fixed, daemon) = {
            let i = self.inner.lock().expect("fake");
            (i.widening.clone(), i.daemon_widening)
        };
        if !daemon {
            return Ok(fixed);
        }
        let mode = |d: &Value| {
            d.pointer("/runtime/network_mode")
                .and_then(Value::as_str)
                .unwrap_or("local-only")
                .to_owned()
        };
        let mut out = Vec::new();
        if mode(proposed) == "external" && mode(current) != "external" {
            out.push(crate::analysis::EgressWidening {
                kind: "network_mode_external".into(),
                id: "runtime.network_mode".into(),
                description: "The deployment may reach external destinations.".into(),
            });
        }
        let ids = |d: &Value| -> Vec<String> {
            d.get("outputs")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|o| o.get("id").and_then(Value::as_str).map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let before = ids(current);
        for id in ids(proposed) {
            if !before.contains(&id) {
                out.push(crate::analysis::EgressWidening {
                    kind: "output_added".into(),
                    id: format!("outputs[{id}]"),
                    description: format!("Findings are delivered to a new output {id}."),
                });
            }
        }
        Ok(Some(out))
    }

    async fn health(&self) -> HealthReport {
        let rev = self.current_revision().await.ok().flatten();
        let mut h = self.inner.lock().expect("fake").health.clone();
        h.config_revision = rev;
        h.taken_at = self.store.clock().now();
        h
    }

    async fn coverage(&self) -> Result<Option<CoverageView>, ControlError> {
        Ok(self.inner.lock().expect("fake").coverage.clone())
    }

    async fn packs(&self) -> Result<Vec<PackView>, ControlError> {
        let i = self.inner.lock().expect("fake");
        Ok(i.packs
            .iter()
            .cloned()
            .map(|mut p| {
                if let Some(c) = i.document["packs"].get(&p.id) {
                    p.enabled = c["enabled"] != json!(false);
                    p.config = Some(c["config"].clone());
                }
                p
            })
            .collect())
    }

    async fn monitors(&self) -> Result<Vec<MonitorView>, ControlError> {
        let doc = self.document();
        let mut out = vec![MonitorView {
            id: "outbound-volume".into(),
            name: "Outbound volume".into(),
            description: None,
            pack_id: Some("network-security".into()),
            origin: MonitorOrigin::Pack,
            version: "1".into(),
            state: MonitorState::Active,
            coverage: CoverageStatus::Blind,
            plan: json!({"detectors": ["baseline_deviation"]}),
            definition: json!({"id": "outbound-volume"}),
            last_evaluated_at: None,
            last_error: None,
        }];
        for m in Self::entries(&doc, "monitors") {
            out.push(MonitorView {
                id: m["id"].as_str().unwrap_or_default().into(),
                name: m
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("manual")
                    .into(),
                description: None,
                pack_id: None,
                origin: MonitorOrigin::Manual,
                version: "1".into(),
                state: if m.get("enabled") == Some(&json!(false)) {
                    MonitorState::Paused
                } else {
                    MonitorState::Active
                },
                coverage: CoverageStatus::Unknown,
                plan: json!({"compiled_from": m["id"]}),
                definition: m.clone(),
                last_evaluated_at: None,
                last_error: None,
            });
        }
        Ok(out)
    }

    async fn sources(&self) -> Result<Vec<SourceView>, ControlError> {
        let doc = self.document();
        let extra = self.inner.lock().expect("fake").extra_sources.clone();
        Ok(Self::entries(&doc, "sources")
            .into_iter()
            .map(|s| SourceView {
                id: s["id"].as_str().unwrap_or_default().into(),
                source_type: s
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("http")
                    .into(),
                mode: SourceMode::Live,
                enabled: s.get("enabled") != Some(&json!(false)),
                state: state_of(&s),
                last_event_at: None,
                events_per_second: None,
                lag_seconds: None,
                events_accepted: 0,
                records_rejected: 0,
                restarts: 0,
                failing: false,
                last_error: None,
                kinds: vec!["network.flow".into()],
                classification: "internal".into(),
                idle: false,
                idle_since: None,
                config: s,
            })
            .chain(extra)
            .collect())
    }

    async fn outputs(&self) -> Result<Vec<OutputView>, ControlError> {
        let doc = self.document();
        Ok(Self::entries(&doc, "outputs")
            .into_iter()
            .map(|o| OutputView {
                id: o["id"].as_str().unwrap_or_default().into(),
                enabled: o.get("enabled") != Some(&json!(false)),
                description: describe_output(&o),
                state: state_of(&o),
                breaker: BreakerState::Closed,
                pending: 0,
                dead: 0,
                delivered: 0,
                oldest_pending_age_seconds: None,
                last_success_at: None,
                last_error: None,
                routing: None,
                config: o,
            })
            .collect())
    }

    async fn egress_policy(&self) -> Result<EgressPolicyView, ControlError> {
        let doc = self.document();
        let e = Self::egress_of(&doc);
        Ok(EgressPolicyView {
            revision: self.current_revision().await?,
            network_mode: e["network_mode"].as_str().unwrap_or("local-only").into(),
            allow: e["allow"].as_array().cloned().unwrap_or_default(),
        })
    }

    async fn validate_egress(
        &self,
        proposal: &EgressProposal,
    ) -> Result<EgressValidation, ControlError> {
        let current = self.current_revision().await?;
        if current != proposal.base_revision {
            return Err(ControlError::Conflict { current });
        }
        let before = self.document();
        let mut after = before.clone();
        after["egress"] = json!({"network_mode": proposal.network_mode, "allow": proposal.allow});
        let mut issues = Vec::new();
        for (i, r) in proposal.allow.iter().enumerate() {
            let at = format!("egress.allow[{i}]");
            if r.get("host").is_some() == r.get("cidr").is_some() {
                issues.push(issue(&at, "give either host or cidr"));
            }
            let non_http = r
                .get("transports")
                .and_then(Value::as_array)
                .is_some_and(|t| t.iter().any(|t| t != "http"));
            let no_ports = r
                .get("ports")
                .and_then(Value::as_array)
                .is_none_or(|p| p.is_empty());
            if non_http && no_ports {
                issues.push(issue(
                    &format!("{at}.ports"),
                    "a rule naming a non-HTTP transport must list its ports",
                ));
            }
        }
        let report = Self::report(current, &before, &after, issues, &[]);
        let no_longer_allowed = Self::entries(&before, "outputs")
            .iter()
            .filter_map(|o| {
                let d = describe_output(o);
                if d.address_class == "loopback" {
                    return None;
                }
                let (host, port) = d
                    .destination
                    .split_once("://")
                    .and_then(|(_, a)| a.rsplit_once(':'))
                    .map(|(h, p)| (h.to_owned(), p.parse::<u64>().unwrap_or(443)))?;
                let allowed = proposal.allow.iter().any(|r| {
                    r.get("host").and_then(Value::as_str) == Some(host.as_str())
                        && r.get("ports")
                            .and_then(Value::as_array)
                            .filter(|p| !p.is_empty())
                            .map_or(port == 443 || port == 80, |p| p.contains(&json!(port)))
                        && r.get("transports")
                            .and_then(Value::as_array)
                            .is_none_or(|t| t.is_empty() || t.contains(&json!("http")))
                });
                (!allowed).then(|| BlockedDestination {
                    component: "output".into(),
                    id: o["id"].as_str().unwrap_or_default().into(),
                    destination: d.destination.clone(),
                    transport: "http".into(),
                    reason: format!("no rule allows {host} on port {port}"),
                })
            })
            .collect();
        Ok(EgressValidation {
            report,
            no_longer_allowed,
        })
    }

    async fn apply_egress(
        &self,
        proposal: &EgressProposal,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let v = self.validate_egress(proposal).await?;
        if !v.report.valid {
            return Err(ControlError::Invalid(Box::new(v.report)));
        }
        let mut after = self.document();
        after["egress"] = json!({"network_mode": proposal.network_mode, "allow": proposal.allow});
        if !after.get("runtime").is_some_and(Value::is_object) {
            after["runtime"] = json!({});
        }
        after["runtime"]["network_mode"] = json!(proposal.network_mode);
        let internal = |e: sfd_state::StateError| ControlError::Internal(e.to_string());
        let mut tx = self
            .store
            .begin_write_as("fake.control")
            .await
            .map_err(internal)?;
        let rev = ConfigRevisions::commit(
            &mut tx,
            &self.tenant,
            NewConfigRevision {
                base_revision: proposal.base_revision,
                document: after.clone(),
                author: author.actor.clone(),
                comment: author.comment.clone(),
            },
            &AcceptAll,
        )
        .await
        .map_err(|e| match e {
            sfd_state::StateError::RevisionConflict { actual, .. } => {
                ControlError::Conflict { current: actual }
            }
            e => internal(e),
        })?;
        tx.commit().await.map_err(internal)?;
        self.inner.lock().expect("fake").document = after;
        self.reflect_egress_in_health(&v.no_longer_allowed);
        Ok(ApplyOutcome {
            revision: rev.summary.revision,
            activation: Activation::Live,
            message: None,
            report: v.report,
        })
    }

    async fn external_assertions(
        &self,
        finding_id: &str,
    ) -> Result<Vec<ExternalAssertion>, ControlError> {
        Ok(self
            .inner
            .lock()
            .expect("fake")
            .assertions
            .get(finding_id)
            .cloned()
            .unwrap_or_default())
    }

    async fn pending_external_assertions(
        &self,
        finding_ids: &[String],
    ) -> Result<std::collections::BTreeMap<String, u32>, ControlError> {
        let i = self.inner.lock().expect("fake");
        Ok(finding_ids
            .iter()
            .filter_map(|id| {
                let n = i.assertions.get(id)?.iter().filter(|a| !a.applied).count() as u32;
                (n > 0).then(|| (id.clone(), n))
            })
            .collect())
    }

    async fn external_links(&self) -> Result<Vec<ExternalLink>, ControlError> {
        Ok(self.inner.lock().expect("fake").links.clone())
    }

    async fn describe_proposed_outputs(
        &self,
        proposal: &ConfigProposal,
    ) -> Result<Vec<ProposedOutput>, ControlError> {
        let mut after = self.document();
        Self::apply_changes(&mut after, &proposal.changes);
        let mut ids: Vec<String> = Vec::new();
        for c in &proposal.changes {
            let id = match c {
                ConfigChange::CreateOutput { definition } => {
                    definition["id"].as_str().unwrap_or_default().to_owned()
                }
                ConfigChange::ReplaceOutput { id, .. }
                | ConfigChange::SetOutputEnabled { id, .. } => id.clone(),
                _ => continue,
            };
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        Ok(ids
            .into_iter()
            .filter_map(|id| {
                Self::entries(&after, "outputs")
                    .into_iter()
                    .find(|o| o["id"] == json!(id))
                    .map(|o| ProposedOutput {
                        id,
                        description: describe_output(&o),
                    })
            })
            .collect())
    }

    async fn validate(&self, proposal: &ConfigProposal) -> Result<ValidationReport, ControlError> {
        let current = self.current_revision().await?;
        if current != proposal.base_revision {
            return Err(ControlError::Conflict { current });
        }
        let before = self.document();
        let mut after = before.clone();
        let issues = Self::apply_changes(&mut after, &proposal.changes);
        Ok(Self::report(
            current,
            &before,
            &after,
            issues,
            &proposal.changes,
        ))
    }

    async fn apply(
        &self,
        proposal: &ConfigProposal,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let pending = {
            let mut i = self.inner.lock().expect("fake");
            i.applies += 1;
            i.commit_during_next_apply.take()
        };
        if let Some(doc) = pending {
            self.seed_document(doc, "user:concurrent").await?;
        }
        let report = self.validate(proposal).await?;
        if !report.valid {
            return Err(ControlError::Invalid(Box::new(report)));
        }
        let mut after = self.document();
        Self::apply_changes(&mut after, &proposal.changes);
        let internal = |e: sfd_state::StateError| ControlError::Internal(e.to_string());
        let mut tx = self
            .store
            .begin_write_as("fake.control")
            .await
            .map_err(internal)?;
        let rev = ConfigRevisions::commit(
            &mut tx,
            &self.tenant,
            NewConfigRevision {
                base_revision: proposal.base_revision,
                document: after.clone(),
                author: author.actor.clone(),
                comment: author.comment.clone(),
            },
            &AcceptAll,
        )
        .await
        .map_err(|e| match e {
            sfd_state::StateError::RevisionConflict { actual, .. } => {
                ControlError::Conflict { current: actual }
            }
            e => internal(e),
        })?;
        tx.commit().await.map_err(internal)?;
        self.inner.lock().expect("fake").document = after;
        Ok(ApplyOutcome {
            revision: rev.summary.revision,
            activation: if report.restart_required {
                Activation::RestartRequired
            } else {
                Activation::Live
            },
            message: None,
            report,
        })
    }

    async fn rollback(
        &self,
        target_revision: u64,
        base_revision: u64,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let internal = |e: sfd_state::StateError| ControlError::Internal(e.to_string());
        let before = self.document();
        let mut tx = self
            .store
            .begin_write_as("fake.control")
            .await
            .map_err(internal)?;
        let rev = ConfigRevisions::rollback(
            &mut tx,
            &self.tenant,
            ConfigRollback {
                base_revision,
                target_revision,
                author: author.actor.clone(),
                comment: author.comment.clone(),
            },
            &AcceptAll,
        )
        .await
        .map_err(|e| match e {
            sfd_state::StateError::RevisionConflict { actual, .. } => {
                ControlError::Conflict { current: actual }
            }
            sfd_state::StateError::RevisionNotFound(n) => ControlError::NotFound {
                kind: "revision".into(),
                id: n.to_string(),
            },
            e => internal(e),
        })?;
        tx.commit().await.map_err(internal)?;
        self.inner.lock().expect("fake").document = rev.document.clone();
        Ok(ApplyOutcome {
            revision: rev.summary.revision,
            activation: Activation::Live,
            message: None,
            report: Self::report(Some(base_revision), &before, &rev.document, Vec::new(), &[]),
        })
    }

    async fn test_source(
        &self,
        source_id: &str,
        request: &SourceTestRequest,
        _actor: &str,
    ) -> Result<SourceTestResult, ControlError> {
        if !Self::entries(&self.document(), "sources")
            .iter()
            .any(|s| s["id"] == json!(source_id))
        {
            return Err(ControlError::NotFound {
                kind: "source".into(),
                id: source_id.into(),
            });
        }
        let sample: Vec<Value> = (0..request.max_events.min(3))
            .map(|i| json!({"kind": "network.flow", "attributes": {"bytes": i, "user": "<redacted>"}}))
            .collect();
        Ok(SourceTestResult {
            ok: true,
            connected: true,
            message: "sampled".into(),
            duration_ms: 1,
            sample,
            redacted_fields: vec!["attributes.user".into()],
            schema: [("attributes.bytes".to_owned(), "number".to_owned())]
                .into_iter()
                .collect(),
        })
    }

    async fn test_output(
        &self,
        output_id: &str,
        _actor: &str,
    ) -> Result<OutputTestResult, ControlError> {
        if !Self::entries(&self.document(), "outputs")
            .iter()
            .any(|s| s["id"] == json!(output_id))
        {
            return Err(ControlError::NotFound {
                kind: "output".into(),
                id: output_id.into(),
            });
        }
        Ok(OutputTestResult {
            outcome: OutputTestOutcome::Delivered,
            retryable: None,
            message: Some("delivered".into()),
            external_id: Some("ext-1".into()),
            external_url: None,
        })
    }

    async fn validate_monitor(
        &self,
        monitor_id: &str,
        definition: Option<&Value>,
    ) -> Result<MonitorValidation, ControlError> {
        let known = self.monitors().await?.iter().any(|m| m.id == monitor_id);
        if !known && definition.is_none() {
            return Err(ControlError::NotFound {
                kind: "monitor".into(),
                id: monitor_id.into(),
            });
        }
        let invalid = definition.is_some_and(|d| d.get("invalid") == Some(&json!(true)));
        Ok(MonitorValidation {
            valid: !invalid,
            issues: if invalid {
                vec![issue("definition.invalid", "rejected by the fake")]
            } else {
                Vec::new()
            },
            plan: (!invalid).then(|| json!({"detectors": ["baseline_deviation"]})),
            dependencies: vec![MonitorDependency {
                kind: "event_kind".into(),
                id: "network.flow".into(),
                satisfied: false,
            }],
        })
    }

    async fn config_types(
        &self,
        kind: ConfigTypeKind,
    ) -> Result<Vec<ConfigTypeView>, ControlError> {
        Ok(match kind {
            ConfigTypeKind::Source => vec![ConfigTypeView {
                type_name: "jsonl".into(),
                title: "JSONL file".into(),
                description: Some("Reads newline-delimited JSON from a file.".into()),
                schema: json!({"type": "object", "required": ["id", "type", "path"],
                    "properties": {"id": {"type": "string"}, "type": {"const": "jsonl"},
                                   "path": {"type": "string"}}}),
                secret_fields: Vec::new(),
            }],
            ConfigTypeKind::Output => vec![ConfigTypeView {
                type_name: "webhook".into(),
                title: "Signed webhook".into(),
                description: None,
                schema: json!({"type": "object", "required": ["id", "type", "url"],
                    "properties": {"id": {"type": "string"}, "type": {"const": "webhook"},
                                   "url": {"type": "string"},
                                   "signing_key": {"type": "string", "pattern": "^secret://",
                                                   "x-sfd-secret-ref": true}}}),
                secret_fields: vec!["/signing_key".into()],
            }],
            ConfigTypeKind::EgressRule => vec![ConfigTypeView {
                type_name: "allow_rule".into(),
                title: "Egress allow rule".into(),
                description: Some("A destination SFD may connect to.".into()),
                schema: json!({"type": "object", "required": ["host"],
                    "properties": {
                        "host": {"type": "string", "description": "Host name, IP address or CIDR."},
                        "transports": {"type": "array", "items": {"enum": ["http", "tcp", "udp", "tls"]},
                                       "uniqueItems": true, "default": ["http"]},
                        "ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}}},
                    "if": {"properties": {"transports": {"contains": {"enum": ["tcp", "udp", "tls"]}}},
                           "required": ["transports"]},
                    "then": {"required": ["host", "ports"]},
                    "additionalProperties": false}),
                secret_fields: Vec::new(),
            }],
        })
    }

    async fn validate_rollback(
        &self,
        target_revision: u64,
        base_revision: u64,
    ) -> Result<ValidationReport, ControlError> {
        let current = self.current_revision().await?;
        if current != Some(base_revision) {
            return Err(ControlError::Conflict { current });
        }
        let mut db = self
            .store
            .read()
            .await
            .map_err(|e| ControlError::Internal(e.to_string()))?;
        let target = ConfigRevisions::get(&mut db, &self.tenant, target_revision)
            .await
            .map_err(|e| ControlError::Internal(e.to_string()))?
            .ok_or(ControlError::NotFound {
                kind: "revision".into(),
                id: target_revision.to_string(),
            })?;
        Ok(Self::report(
            current,
            &self.document(),
            &target.document,
            Vec::new(),
            &[],
        ))
    }

    async fn run_synthetic_check(
        &self,
        request: &SyntheticCheckRequest,
        actor: &str,
    ) -> Result<SyntheticCheckResult, ControlError> {
        let internal = |e: &dyn std::fmt::Display| ControlError::Internal(e.to_string());
        let now = self.store.clock().now();
        let run_id = format!("run_{}", now.timestamp_nanos_opt().unwrap_or_default());
        let dedupe = format!("sfd:synthetic-check:{run_id}");
        let id = sfd_contracts::FindingId::derive(
            &self.tenant,
            &sfd_contracts::DedupeKey::new(dedupe.clone()).map_err(|e| internal(&e))?,
            &run_id,
        )
        .map_err(|e| internal(&e))?;
        let finding: sfd_contracts::Finding = serde_json::from_value(json!({
            "schema_version": "1.0", "finding_id": id, "revision": 1, "tenant_id": self.tenant,
            "pack_id": "sfd-test", "type": "sfd.synthetic_test",
            "title": "[SYNTHETIC TEST] End-to-end check", "summary": "Synthetic finding from the first-run check.",
            "severity": "info", "confidence": {"level": "high", "calibrated": false}, "status": "open",
            "entities": [], "first_observed_at": now, "last_observed_at": now,
            "evidence_refs": [], "analysis_state": "not_requested", "dedupe_key": dedupe,
            "classification": "public", "created_at": now
        }))
        .map_err(|e| internal(&e))?;
        let mut tx = self
            .store
            .begin_write_as("fake.control")
            .await
            .map_err(|e| internal(&e))?;
        sfd_state::Findings::create_by(
            &mut tx,
            &self.tenant,
            &finding,
            Some(sfd_contracts::finding::RevisionActor::Engine {
                component: Some("synthetic-check".into()),
            }),
        )
        .await
        .map_err(|e| internal(&e))?;
        sfd_state::AuditLog::append(
            &mut tx,
            &self.tenant,
            sfd_state::NewAuditRecord::new(
                actor,
                "diagnostics.synthetic_check",
                format!("finding/{id}"),
                json!({"run_id": run_id}),
            ),
        )
        .await
        .map_err(|e| internal(&e))?;
        tx.commit().await.map_err(|e| internal(&e))?;
        Ok(SyntheticCheckResult {
            run_id,
            source_id: request
                .source_id
                .clone()
                .unwrap_or_else(|| "synthetic".into()),
            event_id: None,
            finding_id: Some(id.to_string()),
            dedupe_key: dedupe,
            outputs: Self::entries(&self.document(), "outputs")
                .iter()
                .filter_map(|o| o["id"].as_str().map(str::to_owned))
                .collect(),
            message: Some("synthetic finding created".into()),
        })
    }

    fn event_tail_available(&self) -> bool {
        true
    }

    async fn subscribe_event_tail(
        &self,
        filter: &EventTailFilter,
        limits: &EventTailLimits,
    ) -> Result<EventTailSubscription, ControlError> {
        Ok(self
            .tail
            .subscribe(self.store.clock().clone(), filter.clone(), *limits))
    }

    async fn event_tail_snapshot(
        &self,
        filter: &EventTailFilter,
        limit: u32,
        limits: &EventTailLimits,
    ) -> Result<Vec<TailEvent>, ControlError> {
        Ok(self
            .tail
            .snapshot(self.store.clock(), filter, limit.min(200), limits))
    }

    fn routing(&self) -> sfd_findings::RoutingPolicy {
        sfd_findings::RoutingPolicy::default()
    }

    fn metrics(&self) -> Vec<MetricFamily> {
        self.inner.lock().expect("fake").metrics.clone()
    }

    fn subscribe_health(&self) -> broadcast::Receiver<HealthChange> {
        self.health_tx.subscribe()
    }
}

pub(crate) fn describe_output(o: &Value) -> OutputDescription {
    let url = o
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("https://hooks.example.internal");
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let default_port = if scheme == "http" { "80" } else { "443" };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            (h, p)
        }
        _ => (authority, default_port),
    };
    let address_class = if host == "localhost" || host.starts_with("127.") || host == "[::1]" {
        "loopback"
    } else if host.ends_with(".internal")
        || host.ends_with(".local")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || (host.starts_with("172.")
            && host
                .split('.')
                .nth(1)
                .and_then(|x| x.parse::<u8>().ok())
                .is_some_and(|x| (16..32).contains(&x)))
    {
        "private"
    } else {
        "public"
    };
    let text = |k: &str, d: &str| o.get(k).and_then(Value::as_str).unwrap_or(d).to_owned();
    OutputDescription {
        kind: text("type", "webhook"),
        destination: format!("{scheme}://{host}:{port}"),
        address_class: address_class.into(),
        leaves_trust_boundary: address_class == "public",
        max_classification: text("max_classification", "internal"),
        on_exceed: text("on_exceed", "redact"),
        signed: o.get("signing_key").is_some_and(|k| !k.is_null()),
    }
}
