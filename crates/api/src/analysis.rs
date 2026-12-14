//! The intelligence-plane seam (spec 9.3-9.5, 15 investigations / escalations / inference).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{EscalationId, InvestigationId, ReasonCode};
use sfd_investigation::ops::{
    DecisionOutcome, EscalationRequestOutcome, InvestigationList, InvestigationView,
    MetricsSnapshot, StartOutcome, StartRequest,
};
use sfd_state::{CancelOutcome, InvestigationCursor, InvestigationFilter};
use utoipa::ToSchema;

use crate::control::{Activation, ChangeAuthor, ControlError};

/// The daemon's investigations and inference, for the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeSourceSettings {
    pub id: String,
    pub kind: String,
    pub enabled: bool,
    pub mode: String,
    pub max_classification: String,
    pub stale: bool,
    #[serde(default)]
    pub breaker: Option<String>,
    #[serde(default)]
    pub reachable: Option<bool>,
    #[serde(default)]
    pub refreshable: bool,
}

/// What a manual refresh did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct KnowledgeRefresh {
    pub source_id: String,
    /// `false`: the source has no file or URL to refresh from.
    pub refreshed: bool,
    /// `loaded`, `unchanged`, ... as the loader reports it.
    pub outcome: Option<String>,
    pub records: Option<u64>,
}

#[async_trait]
pub trait AnalysisPlane: Send + Sync + 'static {
    /// The configured knowledge sources (mode, classification ceiling, staleness).
    async fn knowledge_sources(&self) -> Option<Vec<KnowledgeSourceSettings>> {
        None
    }

    async fn refresh_knowledge_source(
        &self,
        source_id: &str,
    ) -> Result<KnowledgeRefresh, ControlError> {
        let _ = source_id;
        Err(ControlError::NotSupported(
            "no knowledge sources are configured (no `knowledge` section)".into(),
        ))
    }

    /// Whether investigations run in this deployment (the orchestrator exists).
    fn investigations_available(&self) -> bool;

    /// `GET /v1/investigations`: `Orchestrator::list(filter, after, limit, sampled_only)`.
    async fn list_investigations(
        &self,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        sampled_only: bool,
    ) -> Result<InvestigationList, ControlError>;

    async fn list_investigations_cleared(
        &self,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        sampled_only: bool,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<InvestigationList, ControlError> {
        let _ = (filter, after, limit, sampled_only, max);
        Err(ControlError::NotSupported(
            "list_investigations_cleared".into(),
        ))
    }

    /// `GET /v1/investigations/{id}`: `Orchestrator::get(id)`; `Ok(None)` when unknown.
    async fn get_investigation(
        &self,
        id: &InvestigationId,
    ) -> Result<Option<InvestigationView>, ControlError>;

    /// `POST /v1/investigations`: `Orchestrator::start(request, by)`.
    async fn start_investigation(
        &self,
        request: StartRequest,
        by: &str,
    ) -> Result<StartOutcome, ControlError>;

    /// `POST /v1/investigations/{id}/cancel`: `Orchestrator::cancel(id, actor)`.
    async fn cancel_investigation(
        &self,
        id: &InvestigationId,
        actor: &str,
    ) -> Result<CancelOutcome, ControlError>;

    async fn request_escalation(
        &self,
        id: &InvestigationId,
        by: &str,
    ) -> Result<EscalationRequestOutcome, ControlError>;

    async fn decide_escalation(
        &self,
        escalation_id: &EscalationId,
        approve: bool,
        actor: &str,
        reason_codes: Vec<ReasonCode>,
        comment: Option<String>,
    ) -> Result<DecisionOutcome, ControlError>;

    async fn investigation_metrics(
        &self,
        range: TimeRange,
    ) -> Result<MetricsSnapshot, ControlError>;

    async fn investigation_metrics_cleared(
        &self,
        range: TimeRange,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<sfd_investigation::ops::ClearedInvestigationMetrics, ControlError> {
        let _ = (range, max);
        Err(ControlError::NotSupported(
            "investigation_metrics_cleared".into(),
        ))
    }

    /// Whether the inference gateway exists.
    fn inference_available(&self) -> bool;

    /// `InferenceGateway::providers_view()` (secret-free: credential reference names only).
    async fn providers(&self) -> Result<Vec<sfd_inference::gateway::ProviderView>, ControlError>;

    /// `InferenceGateway::roles_view()`.
    async fn roles(&self) -> Result<Vec<sfd_inference::admin::RoleView>, ControlError>;

    async fn inference_config(&self) -> Result<InferenceConfigState, ControlError>;

    async fn test_provider(
        &self,
        id: &str,
        proposed: Option<&Value>,
    ) -> Result<sfd_inference::gateway::ProviderTestReport, ControlError>;

    async fn test_provider_with_credential(
        &self,
        id: &str,
        proposed: &Value,
    ) -> Result<sfd_inference::gateway::ProviderTestReport, ControlError> {
        let _ = (id, proposed);
        Err(ControlError::NotSupported(
            "testing a proposed provider with its stored credential".into(),
        ))
    }

    async fn validate_inference(
        &self,
        proposal: &InferenceProposal,
    ) -> Result<sfd_inference::admin::ValidationReport, ControlError>;

    async fn apply_inference(
        &self,
        proposal: &InferenceProposal,
        author: &ChangeAuthor,
    ) -> Result<InferenceApplyOutcome, ControlError>;

    async fn inference_runtime(&self) -> Result<InferenceRuntime, ControlError>;
}

/// The active inference configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct InferenceConfigState {
    /// The configuration revision the gateway runs (`ConfigView.revision`).
    pub revision: String,
    /// The `inference` block (credentials as references).
    #[schema(value_type = Object)]
    pub document: Value,
    /// `EffectiveLimits`: per-request and hosted tenant-day limits in USD micros.
    #[schema(value_type = Object)]
    pub limits: Value,
    /// `runtime.network_mode`, e.g. `local-only`.
    pub network_mode: String,
}

/// Provider health and scheduler state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct InferenceRuntime {
    /// Provider id -> `{consecutive_failures, unhealthy_until?, backoff_until?, last_error?}`.
    #[schema(value_type = Object)]
    pub providers: Value,
    /// `{in_flight, max_in_flight, queued: [urgent, normal, background]}`.
    #[schema(value_type = Object)]
    pub scheduler: Value,
}

/// One proposed inference change. `definition` / `patch` objects use the configuration's own
/// spelling (`inference.providers.<id>`, `inference.roles.<id>`, `inference.policies.<id>`,
/// `inference.escalation`), with credentials as `secret://` references only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum InferenceChange {
    /// Add or replace a provider (`InferenceConfig::with_provider`).
    PutProvider {
        id: String,
        #[schema(value_type = Object)]
        definition: Value,
    },
    /// Change some fields of a provider (`InferenceConfig::patch_provider`, `ProviderPatch`).
    PatchProvider {
        id: String,
        #[schema(value_type = Object)]
        patch: Value,
    },
    /// Replace a role mapping (`InferenceConfig::with_role`).
    PutRole {
        id: String,
        #[schema(value_type = Object)]
        definition: Value,
    },
    /// Replace an egress policy (`InferenceConfig::with_policy`).
    PutPolicy {
        id: String,
        #[schema(value_type = Object)]
        definition: Value,
    },
    /// Replace an escalation policy (`inference.escalation`; the runtime has one, `default`).
    PutEscalationPolicy {
        id: String,
        #[schema(value_type = Object)]
        definition: Value,
    },
}

/// A proposed inference change against a configuration revision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InferenceProposal {
    pub base_revision: Option<u64>,
    pub change: InferenceChange,
}

/// Result of an applied inference change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct InferenceApplyOutcome {
    pub revision: u64,
    pub activation: Activation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Warnings from activation (untrusted text).
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// A change that lets data leave the deployment's trust boundary (or makes it more likely).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EgressWidening {
    /// `hosted_provider_enabled`, `policy_allows_external`, `policy_allows_hosted_provider`,
    /// `hosted_auto_escalation_enabled`.
    pub kind: String,
    /// The provider, policy or escalation policy concerned.
    pub id: String,
    /// Plain-text explanation for the confirmation dialog.
    pub description: String,
}

fn obj<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}

fn is_hosted(provider: Option<&Value>) -> bool {
    provider.is_some_and(|p| {
        p.get("trust_zone").and_then(Value::as_str) == Some("external-hosted")
            && p.get("enabled").and_then(Value::as_bool).unwrap_or(false)
    })
}

/// RFC 7386 merge patch.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    match patch {
        Value::Object(p) => {
            if !target.is_object() {
                *target = Value::Object(Default::default());
            }
            let t = target.as_object_mut().expect("object");
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        other => *target = other.clone(),
    }
}

pub fn simulate(current: &Value, change: &InferenceChange) -> Value {
    let mut next = if current.is_object() {
        current.clone()
    } else {
        Value::Object(Default::default())
    };
    let set = |next: &mut Value, section: &str, id: &str, v: Value| {
        let sec = next
            .as_object_mut()
            .expect("object")
            .entry(section.to_owned())
            .or_insert_with(|| Value::Object(Default::default()));
        if !sec.is_object() {
            *sec = Value::Object(Default::default());
        }
        sec.as_object_mut()
            .expect("object")
            .insert(id.to_owned(), v);
    };
    match change {
        InferenceChange::PutProvider { id, definition } => {
            set(&mut next, "providers", id, definition.clone())
        }
        InferenceChange::PatchProvider { id, patch } => {
            let mut p = next
                .get("providers")
                .and_then(|s| s.get(id))
                .cloned()
                .unwrap_or(Value::Object(Default::default()));
            merge_patch(&mut p, patch);
            set(&mut next, "providers", id, p);
        }
        InferenceChange::PutRole { id, definition } => {
            set(&mut next, "roles", id, definition.clone())
        }
        InferenceChange::PutPolicy { id, definition } => {
            set(&mut next, "policies", id, definition.clone())
        }
        InferenceChange::PutEscalationPolicy { definition, .. } => {
            next.as_object_mut()
                .expect("object")
                .insert("escalation".into(), definition.clone());
        }
    }
    next
}

pub fn egress_widening(current: &Value, next: &Value) -> Vec<EgressWidening> {
    let mut out = Vec::new();
    let providers = |v: &Value| {
        obj(v, "providers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    let (cur_p, next_p) = (providers(current), providers(next));
    for (id, p) in &next_p {
        if is_hosted(Some(p)) && !is_hosted(cur_p.get(id)) {
            out.push(EgressWidening {
                kind: "hosted_provider_enabled".into(),
                id: id.clone(),
                description: format!(
                    "provider {id} becomes an enabled external-hosted provider: data permitted \
                     by policy may be sent outside the deployment"
                ),
            });
        }
    }
    let policies = |v: &Value| {
        obj(v, "policies")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    let (cur_pol, next_pol) = (policies(current), policies(next));
    for (id, p) in &next_pol {
        let before = cur_pol.get(id);
        let allows = |p: Option<&Value>| {
            p.and_then(|p| p.get("allow_external"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        };
        if allows(Some(p)) && !allows(before) {
            out.push(EgressWidening {
                kind: "policy_allows_external".into(),
                id: id.clone(),
                description: format!("policy {id} starts allowing external (hosted) inference"),
            });
        }
        let list = |p: Option<&Value>| -> Vec<String> {
            p.and_then(|p| p.get("allowed_providers"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let had = list(before);
        for added in list(Some(p)).into_iter().filter(|x| !had.contains(x)) {
            if is_hosted(next_p.get(&added)) {
                out.push(EgressWidening {
                    kind: "policy_allows_hosted_provider".into(),
                    id: id.clone(),
                    description: format!(
                        "policy {id} starts allowing the external-hosted provider {added}"
                    ),
                });
            }
        }
    }
    for (id, p) in &next_pol {
        let before = cur_pol.get(id);
        for (zone, key) in [
            ("external-hosted", "external-hosted"),
            ("private-datacentre", "private-datacentre"),
        ] {
            let ceiling = |p: Option<&Value>| {
                p.and_then(|p| p.get("max_classification"))
                    .and_then(|m| m.get(key).or_else(|| m.get(key.replace('-', "_"))))
                    .and_then(Value::as_str)
                    .map(class_rank)
            };
            let (b, a) = (ceiling(before), ceiling(Some(p)));
            if a.unwrap_or(0) > b.unwrap_or(0) {
                out.push(w(
                    "ceiling_raised",
                    id,
                    format!("policy {id} raises the {zone} classification ceiling: more sensitive data may be sent there"),
                ));
            }
        }
        let unknown = |p: Option<&Value>| {
            p.and_then(|p| p.get("unknown_classification"))
                .and_then(Value::as_str)
                .map_or(0, |u| match u {
                    "deny" => 2,
                    "deny-external" | "deny_external" => 1,
                    _ => 0,
                })
        };
        if unknown(Some(p)) < unknown(before) {
            out.push(w(
                "unknown_handling_relaxed",
                id,
                format!("policy {id} relaxes how unknown-classified data is handled"),
            ));
        }
        let projections = |p: Option<&Value>| -> Vec<Value> {
            p.and_then(|p| p.get("projections"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        let had = projections(before);
        for proj in projections(Some(p)) {
            if !had.contains(&proj) {
                let pid = proj.get("id").and_then(Value::as_str).unwrap_or("?");
                out.push(w(
                    "projection_added",
                    id,
                    format!("policy {id} adds or changes projection {pid}: projected fields are sent at a lower classification"),
                ));
            }
        }
        for scope in ["tenants", "packs"] {
            let list = |p: Option<&Value>| -> Vec<Value> {
                p.and_then(|p| p.get(scope))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            };
            let now = list(Some(p));
            for gone in list(before).into_iter().filter(|x| !now.contains(x)) {
                out.push(w(
                    "policy_scope_narrowed",
                    id,
                    format!("policy {id} no longer applies to {scope} {gone}: another (possibly less strict) policy decides for it"),
                ));
            }
        }
    }
    for (id, p) in &cur_pol {
        if !next_pol.contains_key(id)
            && p.get("allow_external").and_then(Value::as_bool) != Some(true)
        {
            out.push(w(
                "policy_removed",
                id,
                format!("policy {id} is removed: what it restricted falls to another policy"),
            ));
        }
    }
    let approval = |v: &Value| {
        obj(v, "escalation")
            .and_then(|e| e.get("approval"))
            .cloned()
    };
    let (ab, aa) = (approval(current), approval(next));
    if let Some(ab) = &ab {
        let aa = aa.clone().unwrap_or_else(|| serde_json::json!({}));
        let flag = |v: &Value, k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        for k in ["hosted", "required_for_hosted"] {
            if flag(ab, k) && !flag(&aa, k) {
                out.push(w(
                    "approval_relaxed",
                    "escalation",
                    format!("approval.{k} is turned off"),
                ));
            }
        }
        let list = |v: &Value, k: &str| -> Vec<Value> {
            v.get(k)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        for k in ["packs", "destinations"] {
            let now = list(&aa, k);
            for gone in list(ab, k).into_iter().filter(|x| !now.contains(x)) {
                out.push(w(
                    "approval_relaxed",
                    "escalation",
                    format!("approval.{k} no longer lists {gone}"),
                ));
            }
        }
        let min_class = |v: &Value| {
            list(v, "data_classes")
                .iter()
                .filter_map(Value::as_str)
                .map(class_rank)
                .min()
        };
        match (min_class(ab), min_class(&aa)) {
            (Some(b), Some(a)) if a > b => out.push(w(
                "approval_relaxed",
                "escalation",
                "approval.data_classes starts at a more sensitive class".into(),
            )),
            (Some(_), None) => out.push(w(
                "approval_relaxed",
                "escalation",
                "approval.data_classes is emptied".into(),
            )),
            _ => {}
        }
        let cost = |v: &Value| v.get("cost_above_usd").and_then(Value::as_f64);
        match (cost(ab), cost(&aa)) {
            (Some(b), Some(a)) if a > b => out.push(w(
                "approval_relaxed",
                "escalation",
                format!("approval.cost_above_usd rises from {b} to {a}"),
            )),
            (Some(_), None) => out.push(w(
                "approval_relaxed",
                "escalation",
                "approval.cost_above_usd is removed".into(),
            )),
            _ => {}
        }
    }
    let auto = |v: &Value| {
        obj(v, "escalation")
            .and_then(|e| e.get("hosted_auto_escalation"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    if auto(next) && !auto(current) {
        out.push(EgressWidening {
            kind: "hosted_auto_escalation_enabled".into(),
            id: "default".into(),
            description: "escalation to external-hosted models becomes automatic (without \
                          approval)"
                .into(),
        });
    }
    out
}

fn w(kind: &str, id: &str, description: String) -> EgressWidening {
    EgressWidening {
        kind: kind.into(),
        id: id.into(),
        description,
    }
}

fn class_rank(c: &str) -> u8 {
    match c {
        "public" => 1,
        "internal" => 2,
        "confidential" => 3,
        "restricted" | "unknown" => 4,
        _ => 0,
    }
}

/// When an analysis read was taken.
pub fn now_range(now: DateTime<Utc>, hours: i64) -> TimeRange {
    TimeRange::new(now - chrono::Duration::hours(hours), now).expect("valid range")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn relaxations_are_widening() {
        let base = json!({
            "policies": {"default": {"allow_external": true,
                "max_classification": {"external-hosted": "internal", "private-datacentre": "confidential"},
                "unknown_classification": "deny-external", "projections": [], "packs": ["network-security"]},
                         "strict": {"allow_external": false}},
            "escalation": {"hosted_auto_escalation": false,
                "approval": {"hosted": true, "data_classes": ["internal"], "packs": ["p1"],
                             "destinations": ["external-hosted"], "cost_above_usd": 1.0}}});
        let kinds = |f: &dyn Fn(&mut Value)| -> Vec<String> {
            let mut next = base.clone();
            f(&mut next);
            egress_widening(&base, &next)
                .into_iter()
                .map(|w| w.kind)
                .collect()
        };
        assert!(kinds(&|_| {}).is_empty());
        assert_eq!(
            kinds(
                &|n| n["policies"]["default"]["max_classification"]["external-hosted"] =
                    json!("restricted")
            ),
            ["ceiling_raised"]
        );
        assert_eq!(
            kinds(&|n| n["policies"]["default"]["unknown_classification"] =
                json!("treat-as-restricted")),
            ["unknown_handling_relaxed"]
        );
        assert_eq!(
            kinds(
                &|n| n["policies"]["default"]["projections"] = json!([{"id": "p", "sources": ["evidence"], "keep_fields": ["x"], "result_class": "public"}])
            ),
            ["projection_added"]
        );
        assert_eq!(
            kinds(&|n| n["policies"]["default"]["packs"] = json!([])),
            ["policy_scope_narrowed"]
        );
        assert_eq!(
            kinds(&|n| {
                n["policies"].as_object_mut().unwrap().remove("strict");
            }),
            ["policy_removed"]
        );
        for f in [
            &(|n: &mut Value| n["escalation"]["approval"]["hosted"] = json!(false))
                as &dyn Fn(&mut Value),
            &|n: &mut Value| n["escalation"]["approval"]["data_classes"] = json!(["restricted"]),
            &|n: &mut Value| n["escalation"]["approval"]["packs"] = json!([]),
            &|n: &mut Value| n["escalation"]["approval"]["destinations"] = json!([]),
            &|n: &mut Value| n["escalation"]["approval"]["cost_above_usd"] = json!(100.0),
            &|n: &mut Value| {
                n["escalation"].as_object_mut().unwrap().remove("approval");
            },
        ] {
            let k = kinds(f);
            assert!(
                !k.is_empty() && k.iter().all(|k| k == "approval_relaxed"),
                "{k:?}"
            );
        }
        assert!(
            kinds(
                &|n| n["policies"]["default"]["max_classification"]["external-hosted"] =
                    json!("public")
            )
            .is_empty()
        );
        assert!(
            kinds(&|n| n["policies"]["default"]["unknown_classification"] = json!("deny"))
                .is_empty()
        );
    }

    #[test]
    fn widening_rules() {
        let cur = json!({"providers": {"local": {"trust_zone": "local", "enabled": true},
                                        "cloud": {"trust_zone": "external-hosted", "enabled": false}},
                         "policies": {"default": {"allow_external": false}},
                         "escalation": {"hosted_auto_escalation": false}});
        let enable = InferenceChange::PatchProvider {
            id: "cloud".into(),
            patch: json!({"enabled": true}),
        };
        let w = egress_widening(&cur, &simulate(&cur, &enable));
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].kind, "hosted_provider_enabled");
        let pol = InferenceChange::PutPolicy {
            id: "default".into(),
            definition: json!({"allow_external": true}),
        };
        assert_eq!(
            egress_widening(&cur, &simulate(&cur, &pol))[0].kind,
            "policy_allows_external"
        );
        let esc = InferenceChange::PutEscalationPolicy {
            id: "default".into(),
            definition: json!({"hosted_auto_escalation": true}),
        };
        assert_eq!(
            egress_widening(&cur, &simulate(&cur, &esc))[0].kind,
            "hosted_auto_escalation_enabled"
        );
        let local = InferenceChange::PatchProvider {
            id: "local".into(),
            patch: json!({"endpoint": "http://x"}),
        };
        assert!(egress_widening(&cur, &simulate(&cur, &local)).is_empty());
        let rezone = InferenceChange::PatchProvider {
            id: "local".into(),
            patch: json!({"trust_zone": "external-hosted"}),
        };
        assert_eq!(egress_widening(&cur, &simulate(&cur, &rezone)).len(), 1);
    }
}
