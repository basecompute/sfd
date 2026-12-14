//! The intelligence plane: the `inference` section (inference gateway), `inference.escalation` and
//! `investigations` (investigation orchestrator), wired into the runtime.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{Value, json};
use sfd_contracts::{ConfigRevision, TenantId};
use sfd_inference::{InferenceConfig, InferenceGateway, InferenceProvider};
use sfd_investigation::{EscalationConfig, InvestigationsConfig, Orchestrator};

use crate::config::DaemonConfig;

/// The parsed, prepared intelligence-plane configuration.
#[derive(Debug, Clone)]
pub struct AnalysisConfig {
    pub inference: InferenceConfig,
    pub escalation: EscalationConfig,
    pub investigations: InvestigationsConfig,
}

fn issue(e: &sfd_connectors::ConfigError) -> String {
    let field = if e.field.is_empty() {
        String::new()
    } else {
        format!(".{}", e.field)
    };
    let section = if e.section.starts_with("inference") || e.section.starts_with("investigations") {
        e.section.clone()
    } else {
        format!("inference.{}", e.section)
    };
    format!("{section}{field}: {}", e.message)
}

/// Parses and statically validates the sections.
pub fn analysis_config(c: &DaemonConfig) -> Result<Option<AnalysisConfig>, Vec<String>> {
    let Some(raw) = &c.inference else {
        return Ok(None);
    };
    let mut inference = InferenceConfig::from_value(raw.clone()).map_err(|e| vec![issue(&e)])?;
    let mut errs: Vec<String> = Vec::new();
    if let Err(es) = inference.reject_reserved_roles() {
        errs.extend(es.iter().map(issue));
    }
    if let Err(es) = inference.validate() {
        errs.extend(es.iter().map(issue));
    }
    let escalation = match &inference.escalation {
        Some(v) => match EscalationConfig::from_value(v.clone()) {
            Ok(e) => e,
            Err(e) => {
                errs.push(format!("inference.escalation: {}", issue(&e)));
                EscalationConfig::default()
            }
        },
        None => EscalationConfig::default(),
    };
    if let Err(es) = escalation.validate(&inference) {
        errs.extend(es.iter().map(issue));
    }
    let investigations = match &c.investigations {
        Some(v) => match InvestigationsConfig::from_value(v.clone()) {
            Ok(i) => i,
            Err(e) => {
                errs.push(issue(&e));
                InvestigationsConfig::default()
            }
        },
        None => InvestigationsConfig::default(),
    };
    let mut investigations = investigations;
    if let Some(p) = &c.packs {
        investigations.cross_pack_reads = sfd_investigation::config::PackReadGrants {
            reads: p.cross_pack_grants().reads,
        };
    }
    investigations.benign_disposition.context_sources =
        crate::wiring::context_sources(c).into_iter().collect();
    if let Err(es) = investigations.validate() {
        errs.extend(es.iter().map(issue));
    }
    if escalation.is_evaluation_mode() && !c.runtime.acknowledge_evaluation_escalation_mode {
        errs.push(format!(
            "inference.escalation.mode: {:?} is an evaluation mode (replay and evaluation only); \
             running it needs `runtime.acknowledge_evaluation_escalation_mode: true`",
            escalation.mode
        ));
    }
    if errs.is_empty()
        && let Err(es) = escalation.prepare_inference(&mut inference)
    {
        errs.extend(es.iter().map(issue));
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(Some(AnalysisConfig {
        inference,
        escalation,
        investigations,
    }))
}

/// The escalation's hosted tenant-day limit in USD micros, if any is configured.
pub fn hosted_tenant_day_limit(a: &AnalysisConfig) -> Option<sfd_contracts::UsdMicros> {
    let usd = a.escalation.max_hosted_cost_usd_per_tenant_day;
    (usd.is_finite() && usd >= 0.0).then(|| sfd_inference::budget::usd_to_micros(usd))
}

/// The gateway's dependencies for `config`.
pub fn gateway_deps(
    c: &DaemonConfig,
    tenant: &TenantId,
    store: &sfd_state::Store,
    clock: &sfd_contracts::SharedClock,
) -> Result<sfd_inference::GatewayDeps, String> {
    gateway_deps_with(c, tenant, store, clock, None)
}

pub fn gateway_deps_with(
    c: &DaemonConfig,
    tenant: &TenantId,
    store: &sfd_state::Store,
    clock: &sfd_contracts::SharedClock,
    resolver: Option<Arc<dyn sfd_connectors::egress::DnsResolver>>,
) -> Result<sfd_inference::GatewayDeps, String> {
    Ok(sfd_inference::GatewayDeps {
        tenant: tenant.clone(),
        store: store.clone(),
        clock: clock.clone(),
        egress: crate::wiring::egress_guard_with(c, resolver)?,
        secrets: crate::wiring::secret_resolver(c),
        monotonic: Arc::new(sfd_inference::budget::TokioMonotonic::new()),
    })
}

pub async fn validate_online(
    c: &DaemonConfig,
    a: &AnalysisConfig,
    tenant: &TenantId,
    store: &sfd_state::Store,
    clock: &sfd_contracts::SharedClock,
) -> (Vec<String>, Vec<String>) {
    let deps = match gateway_deps(c, tenant, store, clock) {
        Ok(d) => d,
        Err(e) => return (vec![format!("inference: {e}")], Vec::new()),
    };
    let r = sfd_inference::admin::validate_config_with(&deps, &a.inference).await;
    let line = |i: &sfd_inference::admin::ConfigIssue| format!("{}: {}", i.path, i.message);
    (
        r.errors.iter().map(line).collect(),
        r.warnings.iter().map(line).collect(),
    )
}

/// Process-wide state: the gateway and the provider overrides it is built with.
#[derive(Default)]
pub struct AnalysisHost {
    gateway: tokio::sync::Mutex<Option<InferenceGateway>>,
    orchestrator: std::sync::Mutex<Option<Orchestrator>>,
    built_limit: std::sync::Mutex<Option<Option<sfd_contracts::UsdMicros>>>,
    pub overrides: Vec<(String, Arc<dyn InferenceProvider>)>,
    pub resolver: Option<Arc<dyn sfd_connectors::egress::DnsResolver>>,
}

impl AnalysisHost {
    pub fn new(
        overrides: Vec<(String, Arc<dyn InferenceProvider>)>,
        resolver: Option<Arc<dyn sfd_connectors::egress::DnsResolver>>,
    ) -> Self {
        Self {
            gateway: tokio::sync::Mutex::new(None),
            orchestrator: std::sync::Mutex::new(None),
            built_limit: std::sync::Mutex::new(None),
            overrides,
            resolver,
        }
    }

    pub fn orchestrator_for(&self, d: sfd_investigation::Deps) -> Orchestrator {
        let mut prev = self.orchestrator.lock().unwrap_or_else(|p| p.into_inner());
        let o = match prev.as_ref() {
            Some(p) => p.rebuild(d),
            None => Orchestrator::new(d),
        };
        *prev = Some(o.clone());
        o
    }

    pub async fn gateway_for(
        &self,
        c: &DaemonConfig,
        a: Option<&AnalysisConfig>,
        revision: u64,
        tenant: &TenantId,
        store: &sfd_state::Store,
        clock: &sfd_contracts::SharedClock,
    ) -> Result<
        (
            Option<InferenceGateway>,
            Vec<sfd_inference::gateway::ActivationIssue>,
        ),
        String,
    > {
        let mut g = self.gateway.lock().await;
        let Some(a) = a else {
            *g = None;
            *self.orchestrator.lock().unwrap_or_else(|p| p.into_inner()) = None;
            *self.built_limit.lock().unwrap_or_else(|p| p.into_inner()) = None;
            return Ok((None, Vec::new()));
        };
        let rev = ConfigRevision::new(revision.to_string()).map_err(|e| e.to_string())?;
        let limit = hosted_tenant_day_limit(a);
        if let Some(gw) = g.as_ref() {
            let egress = crate::wiring::egress_guard_with(c, self.resolver.clone())?;
            let mut report = gw
                .activate_with_egress(a.inference.clone(), rev, egress)
                .await
                .map_err(|e| format!("inference: {e}"))?;
            let built = *self.built_limit.lock().unwrap_or_else(|p| p.into_inner());
            if built.is_some_and(|b| b != limit) {
                report.issues.push(sfd_inference::gateway::ActivationIssue {
                    provider: None,
                    kind: sfd_inference::gateway::ActivationIssueKind::RestartRequired,
                    detail: "inference.escalation.max_hosted_cost_usd_per_tenant_day changes \
                             take effect on restart"
                        .into(),
                });
            }
            tracing::info!(
                revision,
                "inference gateway activated with the new revision"
            );
            return Ok((Some(gw.clone()), report.issues));
        }
        let mut b = InferenceGateway::builder(gateway_deps_with(
            c,
            tenant,
            store,
            clock,
            self.resolver.clone(),
        )?)
        .hosted_tenant_day_limit(limit);
        for (id, p) in &self.overrides {
            b = b.provider_override(id, p.clone());
        }
        b = b.egress_fail_closed(true);
        let (gw, report) = b
            .build(a.inference.clone(), rev)
            .await
            .map_err(|e| format!("inference: {e}"))?;
        let rec = gw
            .recover()
            .await
            .map_err(|e| format!("inference budget recovery: {e}"))?;
        tracing::info!(recovery = ?rec, "inference gateway ready");
        *g = Some(gw.clone());
        *self.built_limit.lock().unwrap_or_else(|p| p.into_inner()) = Some(limit);
        Ok((Some(gw), report.issues))
    }

    pub async fn apply_egress_now(
        &self,
        c: &DaemonConfig,
        revision: u64,
        tenant: &TenantId,
        store: &sfd_state::Store,
        clock: &sfd_contracts::SharedClock,
    ) -> Result<Vec<sfd_inference::gateway::ActivationIssue>, String> {
        let g = self.gateway.lock().await;
        let Some(gw) = g.as_ref() else {
            return Ok(Vec::new());
        };
        let rev = ConfigRevision::new(revision.to_string()).map_err(|e| e.to_string())?;
        let deps = gateway_deps_with(c, tenant, store, clock, self.resolver.clone())?;
        let in_flight = gw.scheduler_snapshot().in_flight;
        let report = gw
            .set_egress(deps.egress, rev)
            .await
            .map_err(|e| format!("inference: {e}"))?;
        if in_flight > 0
            && report
                .issues
                .iter()
                .any(|i| i.kind == sfd_inference::gateway::ActivationIssueKind::EgressFailClosed)
        {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while gw.scheduler_snapshot().in_flight >= in_flight
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        Ok(report.issues)
    }

    pub async fn current(&self) -> Option<InferenceGateway> {
        self.gateway.lock().await.clone()
    }
}

/// What the runtime's query sources and inference configuration offer investigators.
pub async fn offer(
    a: &AnalysisConfig,
    query_sources: &[Arc<sfd_connectors::query::prometheus::PrometheusQueryProvider>],
) -> sfd_packs::investigators::InvestigationOffer {
    use sfd_plugins::QueryProvider;
    let mut scopes: BTreeMap<String, BTreeSet<sfd_contracts::CapabilityName>> = BTreeMap::new();
    if a.investigations.query.builtin {
        scopes
            .entry("sfd".into())
            .or_default()
            .extend(sfd_investigation::query::builtin_capability_names());
    }
    for q in query_sources {
        for c in q.capabilities().await {
            scopes
                .entry(c.scope.clone())
                .or_default()
                .insert(c.name.clone());
        }
    }
    sfd_packs::investigators::InvestigationOffer {
        roles: a.inference.roles.keys().cloned().collect(),
        initial_role: Some(a.escalation.initial_role.clone()),
        scopes,
    }
}

/// The orchestrator for one runtime (see [`AnalysisHost::orchestrator_for`]).
#[allow(clippy::too_many_arguments)]
pub fn orchestrator(
    host: &AnalysisHost,
    a: &AnalysisConfig,
    c: &DaemonConfig,
    revision: u64,
    tenant: &TenantId,
    store: &sfd_state::Store,
    clock: &sfd_contracts::SharedClock,
    gateway: InferenceGateway,
    routing: sfd_findings::RoutingPolicy,
    query_sources: &[Arc<sfd_connectors::query::prometheus::PrometheusQueryProvider>],
    investigators: sfd_investigation::Investigators,
    knowledge: Option<sfd_knowledge::KnowledgeService>,
) -> Result<Orchestrator, String> {
    let others: Vec<Arc<dyn sfd_plugins::QueryProvider>> = query_sources
        .iter()
        .map(|q| q.clone() as Arc<dyn sfd_plugins::QueryProvider>)
        .collect();
    let queries = if a.investigations.query.builtin {
        sfd_investigation::query::QueryRegistry::with_builtin(
            sfd_investigation::query::StateQueryProvider::new(
                store.clone(),
                tenant.clone(),
                clock.clone(),
            ),
            others,
        )
    } else {
        sfd_investigation::query::QueryRegistry::new(others)
    };
    let queries = match knowledge {
        Some(k) if a.investigations.query.builtin => queries.with_knowledge(k, clock.clone()),
        _ => queries,
    };
    let network = match c.runtime.network_mode {
        crate::config::NetworkMode::LocalOnly => sfd_connectors::NetworkMode::LocalOnly,
        crate::config::NetworkMode::External => sfd_connectors::NetworkMode::External,
    };
    Ok(host.orchestrator_for(sfd_investigation::Deps {
        tenant: tenant.clone(),
        store: store.clone(),
        clock: clock.clone(),
        gateway,
        network,
        routing,
        queries,
        investigators,
        config: sfd_investigation::RuntimeConfig {
            investigations: a.investigations.clone(),
            escalation: a.escalation.clone(),
            inference: a.inference.clone(),
            revision: ConfigRevision::new(revision.to_string()).map_err(|e| e.to_string())?,
        },
    }))
}

/// Health detail of the gateway (provider health, scheduler queues, limits).
pub fn gateway_health(gw: &InferenceGateway) -> Value {
    json!({
        "revision": gw.revision().to_string(),
        "providers": serde_json::to_value(gw.health_snapshot()).unwrap_or_default(),
        "scheduler": serde_json::to_value(gw.scheduler_snapshot()).unwrap_or_default(),
        "limits": serde_json::to_value(gw.effective_limits()).unwrap_or_default(),
    })
}

pub fn served_query_scopes(c: &DaemonConfig) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for s in c.sources.iter().filter(|s| s.enabled) {
        let crate::config::SourceTransport::Prometheus(v) = &s.transport else {
            continue;
        };
        if v.get("builtins").and_then(Value::as_bool) != Some(false) {
            out.insert(
                v.get("builtin_scope")
                    .and_then(Value::as_str)
                    .unwrap_or("metrics")
                    .to_owned(),
            );
        }
        for q in v
            .get("queries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            out.insert(
                q.get("scope")
                    .and_then(Value::as_str)
                    .unwrap_or("metrics")
                    .to_owned(),
            );
        }
    }
    out
}

pub fn deployment_grant_report(
    c: &DaemonConfig,
    requested: &BTreeMap<String, crate::packs::RequestedGrants>,
) -> (Vec<String>, Vec<String>) {
    let mut lines = Vec::new();
    let mut missing = Vec::new();
    let a = match analysis_config(c) {
        Ok(a) => a,
        Err(_) => return (lines, missing),
    };
    let served = served_query_scopes(c);
    for (pack, g) in requested {
        if g.roles.is_empty() && g.scopes.is_empty() {
            continue;
        }
        let mut parts = Vec::new();
        let Some(a) = &a else {
            lines.push(format!(
                "pack {pack}: requests inference roles [{}] and evidence scopes [{}]; no \
                 `inference` section, so its investigators do not run",
                g.roles.join(", "),
                g.scopes.join(", ")
            ));
            continue;
        };
        let granted = a
            .investigations
            .pack_roles
            .get(pack)
            .or_else(|| a.investigations.pack_roles.get("*"));
        for role in &g.roles {
            let mapped = a.inference.roles.contains_key(role);
            let is_initial = a.escalation.initial_role == *role;
            let grant = is_initial || granted.is_some_and(|r| r.iter().any(|x| x == role));
            let gate_only = a.inference.gate_only_roles.contains(role);
            let mut why = Vec::new();
            if !mapped {
                why.push(format!(
                    "not mapped in `inference.roles` (add `{role}: {{primary: {{provider: ..., \
                     model: ...}}}}`)"
                ));
            }
            if !grant {
                why.push(format!(
                    "not granted to the pack by `investigations.pack_roles` (add `{pack}: \
                     [{role}]`, or list it under `\"*\"`)"
                ));
            }
            if gate_only {
                why.push(
                    "listed in `inference.gate_only_roles`: only escalation stages may call it"
                        .to_owned(),
                );
            }
            if why.is_empty() {
                parts.push(format!("role {role}: granted"));
            } else {
                parts.push(format!("role {role}: MISSING"));
                for w in why {
                    missing.push(format!("pack {pack}: inference role `{role}` {w}"));
                }
            }
        }
        let scopes_granted = a
            .investigations
            .pack_scopes
            .get(pack)
            .or_else(|| a.investigations.pack_scopes.get("*"));
        for scope in &g.scopes {
            if !scopes_granted.is_some_and(|s| s.iter().any(|x| x == scope)) {
                parts.push(format!("evidence {scope}: MISSING"));
                missing.push(format!(
                    "pack {pack}: evidence scope `{scope}` not granted to the pack by \
                     `investigations.pack_scopes` (add `{pack}: [{}]`)",
                    g.scopes.join(", ")
                ));
                continue;
            }
            let (ok, why) = if scope == "sfd" {
                (
                    a.investigations.query.builtin,
                    "the built-in `sfd` query scope is off (`investigations.query.builtin: \
                     false`)"
                        .to_owned(),
                )
            } else {
                (
                    served.contains(scope),
                    format!(
                        "no enabled Prometheus query source serves it (add a `type: \
                         prometheus` source with `builtin_scope: {scope}` or a query template \
                         with `scope: {scope}`)"
                    ),
                )
            };
            if ok {
                parts.push(format!("evidence {scope}: served"));
            } else {
                parts.push(format!("evidence {scope}: MISSING"));
                missing.push(format!("pack {pack}: evidence scope `{scope}`: {why}"));
            }
        }
        if !a.investigations.enabled {
            parts.push("investigations are off (`investigations.enabled: false`)".into());
        }
        lines.push(format!("pack {pack}: {}", parts.join("; ")));
    }
    (lines, missing)
}

pub fn unresolved_investigators(
    a: &AnalysisConfig,
    investigators: &sfd_investigation::Investigators,
) -> Vec<(String, String)> {
    use sfd_investigation::investigator::ResolvedInvestigator;
    let mut out = Vec::new();
    if !a.investigations.enabled {
        return out;
    }
    let initial = a.escalation.initial_role.clone();
    for g in investigators.grants() {
        let Some(pack) = &g.pack else { continue };
        for (id, def) in &g.investigators {
            let mut overrides: Vec<Option<&str>> = vec![None];
            overrides.extend(
                g.by_finding_type
                    .values()
                    .filter(|r| &r.workflow == id)
                    .filter_map(|r| r.model_role.as_deref())
                    .map(Some),
            );
            for ov in overrides {
                let subject = format!("{pack}/{id}");
                let role = ov
                    .map(str::to_owned)
                    .or_else(|| def.model_role.clone())
                    .unwrap_or_else(|| initial.clone());
                match ResolvedInvestigator::resolve(def, Some(g), &a.investigations, &initial, ov) {
                    Err(e) => out.push((
                        subject,
                        format!(
                            "pack {pack} investigator {id} does not resolve, so the pack's \
                             findings go UNINVESTIGATED (and its approval-gated escalations \
                             never happen): {}{}. Grant it in the configuration, e.g. \
                             `investigations.pack_roles: {{{pack}: [{role}]}}` and \
                             `investigations.pack_scopes: {{{pack}: [{}]}}`",
                            e.field
                                .is_empty()
                                .then(String::new)
                                .unwrap_or_else(|| format!("{}: ", e.field)),
                            e.message,
                            g.evidence_scopes.join(", ")
                        ),
                    )),
                    Ok(_) if !a.inference.roles.contains_key(&role) => out.push((
                        subject,
                        format!(
                            "pack {pack} investigator {id} needs model role `{role}`, which is \
                             not mapped in `inference.roles`, so the pack's findings go \
                             UNINVESTIGATED; add `inference.roles.{role}: {{primary: \
                             {{provider: ..., model: ...}}}}`"
                        ),
                    )),
                    Ok(_) => {}
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}
