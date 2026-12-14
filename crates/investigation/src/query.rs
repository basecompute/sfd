//! Bounded, read-only evidence gathering (spec 9.3 steps 4-5, 9.5 `gather_evidence`).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::common::{ContentHash, TimeRange};
use sfd_contracts::evidence::{EvidenceReference, Excerpt};
use sfd_contracts::{
    CapabilityName, Classification, EntityRef, Evidence, EvidenceAvailability, PackId,
    SchemaVersion, SharedClock, SourceId, TenantId,
};
use sfd_plugins::query::{QueryCapability, QueryError, QueryProvider, QueryRequest, QueryResult};
use sfd_state::{Entities, ObservationQuery, Observations, Store};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use crate::config::QueryAccess;
use crate::investigator::ResolvedInvestigator;
use crate::packet::{bound_str, bound_value};

/// Scope of the built-in capabilities over SFD's own state.
pub const BUILTIN_SCOPE: &str = "sfd";

pub fn builtin_capability_names() -> Vec<CapabilityName> {
    [
        "changes_for_entity",
        "entity_findings",
        "entity_history",
        "entity_profile",
    ]
    .iter()
    .chain(crate::knowledge::CAPABILITIES.iter())
    .map(|n| CapabilityName::new(*n).expect("valid"))
    .collect()
}

/// A registered capability and its provider.
#[derive(Clone)]
pub struct Offered {
    pub provider: Arc<dyn QueryProvider>,
    pub capability: QueryCapability,
}

impl std::fmt::Debug for Offered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Offered")
            .field("capability", &self.capability.name)
            .finish()
    }
}

/// The query providers known to the runtime.
#[derive(Clone, Default)]
pub struct QueryRegistry {
    providers: Vec<Arc<dyn QueryProvider>>,
    builtin: Option<Arc<dyn QueryProvider>>,
    knowledge: Option<(Arc<dyn QueryProvider>, sfd_knowledge::KnowledgeService)>,
}

impl std::fmt::Debug for QueryRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryRegistry")
            .field("providers", &self.providers.len())
            .finish()
    }
}

/// Why a requested query did not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NotAllowed,
    InvalidParameters(String),
    NoScope,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAllowed => "capability_not_allowed",
            Self::InvalidParameters(_) => "invalid_parameters",
            Self::NoScope => "no_scope",
        }
    }
}

/// A planned, bounded query.
#[derive(Debug, Clone)]
pub struct QueryPlan {
    pub offered: Offered,
    pub request: QueryRequest,
    pub requested_range: TimeRange,
    pub entities: Vec<EntityRef>,
}

/// What a run produced.
#[derive(Debug, Clone)]
pub struct QueryRun {
    pub evidence: Evidence,
    pub excerpt_bytes: u64,
    pub rows: usize,
}

impl QueryRegistry {
    pub fn new(providers: Vec<Arc<dyn QueryProvider>>) -> Self {
        Self {
            providers,
            builtin: None,
            knowledge: None,
        }
    }

    pub fn with_builtin(state: StateQueryProvider, others: Vec<Arc<dyn QueryProvider>>) -> Self {
        let b: Arc<dyn QueryProvider> = Arc::new(state);
        let mut providers = vec![b.clone()];
        providers.extend(others);
        Self {
            providers,
            builtin: Some(b),
            knowledge: None,
        }
    }

    /// Adds the knowledge capabilities (built-in scope `sfd`, served only by this provider).
    pub fn with_knowledge(
        mut self,
        service: sfd_knowledge::KnowledgeService,
        clock: SharedClock,
    ) -> Self {
        let p: Arc<dyn QueryProvider> = Arc::new(crate::knowledge::KnowledgeProvider::new(
            service.clone(),
            clock,
        ));
        self.providers
            .insert(usize::from(self.builtin.is_some()), p.clone());
        self.knowledge = Some((p, service));
        self
    }

    pub fn knowledge(&self) -> Option<&sfd_knowledge::KnowledgeService> {
        self.knowledge.as_ref().map(|(_, s)| s)
    }

    pub fn push(&mut self, p: Arc<dyn QueryProvider>) {
        self.providers.push(p);
    }

    /// Every capability, sorted by name (first provider wins on a duplicate name).
    pub async fn catalogue(&self) -> Vec<Offered> {
        let mut out: Vec<Offered> = Vec::new();
        let builtin_names = builtin_capability_names();
        for p in &self.providers {
            let is_knowledge = self
                .knowledge
                .as_ref()
                .is_some_and(|(k, _)| Arc::ptr_eq(k, p));
            let is_builtin =
                self.builtin.as_ref().is_some_and(|b| Arc::ptr_eq(b, p)) || is_knowledge;
            let knowledge_names = crate::knowledge::CAPABILITIES;
            for c in p.capabilities().await {
                if is_builtin && is_knowledge != knowledge_names.contains(&c.name.as_str()) {
                    continue;
                }
                if self.builtin.is_some()
                    && !is_builtin
                    && (c.scope == BUILTIN_SCOPE || builtin_names.contains(&c.name))
                {
                    tracing::warn!(
                        provider = %p.id(),
                        capability = %c.name,
                        "a non-built-in query provider declared the `sfd` scope or a built-in capability name; not offered"
                    );
                    continue;
                }
                if self.builtin.is_none() && c.scope == BUILTIN_SCOPE {
                    tracing::debug!(provider = %p.id(), "legacy registry: `sfd` scope accepted without provenance");
                }
                if !out.iter().any(|o| o.capability.name == c.name) {
                    out.push(Offered {
                        provider: p.clone(),
                        capability: c,
                    });
                }
            }
        }
        out.sort_by(|a, b| a.capability.name.cmp(&b.capability.name));
        out
    }

    /// The capabilities an investigation may use (see the module docs, step 1).
    pub async fn allowed(&self, inv: &ResolvedInvestigator, admin: &QueryAccess) -> Vec<Offered> {
        self.catalogue()
            .await
            .into_iter()
            .filter(|o| {
                let c = &o.capability;
                let builtin_ok = c.scope != BUILTIN_SCOPE || admin.builtin;
                builtin_ok
                    && inv.scopes.iter().any(|s| s == &c.scope)
                    && inv.capabilities.contains(&c.name)
                    && admin
                        .allowed_capabilities
                        .as_ref()
                        .is_none_or(|l| l.contains(&c.name))
            })
            .collect()
    }
}

/// Bounds for planning one query.
#[derive(Debug, Clone, Copy)]
pub struct QueryBounds {
    pub now: DateTime<Utc>,
    pub max_lookback: chrono::Duration,
    pub max_rows: u32,
}

fn bind(template: &Value, entity: &EntityRef, pack: Option<&PackId>, ftype: &str) -> Value {
    match template {
        Value::String(s) => match s.as_str() {
            "{entity_id}" => Value::String(entity.id.to_string()),
            "{entity_type}" => Value::String(entity.entity_type.to_string()),
            "{pack_id}" => Value::String(pack.map(|p| p.to_string()).unwrap_or_default()),
            "{finding_type}" => Value::String(ftype.to_owned()),
            _ => template.clone(),
        },
        Value::Array(a) => Value::Array(a.iter().map(|x| bind(x, entity, pack, ftype)).collect()),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (k.clone(), bind(v, entity, pack, ftype)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Plans a query of `name` for an investigation (steps 1-3 of the module docs).
#[allow(clippy::too_many_arguments)]
pub fn plan(
    allowed: &[Offered],
    name: &CapabilityName,
    inv: &ResolvedInvestigator,
    entities: &[EntityRef],
    pack: Option<&PackId>,
    finding_type: &str,
    bounds: QueryBounds,
) -> Result<QueryPlan, Refusal> {
    let Some(offered) = allowed.iter().find(|o| &o.capability.name == name) else {
        return Err(Refusal::NotAllowed);
    };
    let Some(entity) = entities.first() else {
        return Err(Refusal::NoScope);
    };
    let template = inv
        .params
        .get(name.as_str())
        .cloned()
        .unwrap_or_else(|| json!({"entity_type": "{entity_type}", "entity_id": "{entity_id}"}));
    let params = bind(&template, entity, pack, finding_type);
    let validator = jsonschema::validator_for(&offered.capability.params_schema).map_err(|_| {
        Refusal::InvalidParameters("the capability's schema does not compile".into())
    })?;
    if let Some(e) = validator.iter_errors(&params).next() {
        return Err(Refusal::InvalidParameters(format!(
            "violates `{}` at schema location {}",
            e.kind().keyword(),
            e.schema_path().as_str()
        )));
    }
    let cap_lookback = chrono::Duration::seconds(
        i64::try_from(offered.capability.max_lookback_seconds).unwrap_or(i64::MAX / 2),
    );
    let requested_range = TimeRange {
        start: bounds.now - bounds.max_lookback,
        end: bounds.now,
    };
    let lookback = bounds.max_lookback.min(cap_lookback);
    let range = TimeRange {
        start: bounds.now - lookback,
        end: bounds.now,
    };
    let limit = bounds
        .max_rows
        .min(offered.capability.max_rows)
        .min(inv.max_rows)
        .max(1);
    Ok(QueryPlan {
        offered: offered.clone(),
        request: QueryRequest {
            capability: name.clone(),
            params,
            time_range: range,
            limit,
        },
        requested_range,
        entities: vec![entity.clone()],
    })
}

/// Runs a planned query and turns the result into an evidence record (step 4).
pub async fn execute(
    plan: &QueryPlan,
    tenant: &TenantId,
    now: DateTime<Utc>,
    timeout: Duration,
    max_excerpt_bytes: u64,
) -> QueryRun {
    let cap = &plan.offered.capability;
    let req = &plan.request;
    let reference = EvidenceReference::Query {
        capability: cap.name.clone(),
        query: canonical_json(&json!({
            "params": req.params,
            "range": {"start": req.time_range.start.to_rfc3339(), "end": req.time_range.end.to_rfc3339()},
            "limit": req.limit,
        })),
    };
    let source = plan.offered.provider.id().clone();
    let outcome = tokio::time::timeout(timeout, plan.offered.provider.query(req)).await;
    let mut ev = Evidence {
        schema_version: SchemaVersion::CURRENT,
        evidence_id: sfd_contracts::EvidenceId::new("ev_pending").expect("valid"),
        tenant_id: tenant.clone(),
        source_id: source,
        reference,
        time_range: Some(req.time_range),
        retrieved_at: now,
        content_hash: None,
        classification: cap.classification,
        excerpt: None,
        availability: EvidenceAvailability::Unavailable,
        availability_note: None,
        source_expires_at: None,
    };
    let mut excerpt_bytes = 0;
    let mut nrows = 0;
    match outcome {
        Err(_) => {
            ev.availability_note =
                Some("the query timed out; evidence unavailable, not absent".into());
        }
        Ok(Err(e)) => {
            ev.availability_note = Some(
                match e {
                    QueryError::Unavailable(_) => {
                        "the source was unavailable; evidence unavailable, not absent"
                    }
                    QueryError::Rejected(_) => "the source rejected the query",
                    QueryError::Failed(_) => "the query failed",
                }
                .into(),
            );
        }
        Ok(Ok(r)) => {
            let QueryResult {
                source_id,
                mut rows,
                mut truncated,
                partial,
                data_until,
                classification,
                retrieved_at,
                executed_query,
                notes: source_notes,
            } = r;
            if let Some(q) = executed_query {
                ev.reference = EvidenceReference::Query {
                    capability: cap.name.clone(),
                    query: canonical_json(&json!({
                        "params": req.params,
                        "range": {"start": req.time_range.start.to_rfc3339(), "end": req.time_range.end.to_rfc3339()},
                        "limit": req.limit,
                        "executed": bound_str(&q, 2000),
                    })),
                };
            }
            ev.source_id = source_id;
            ev.retrieved_at = retrieved_at;
            // Never lower the capability's label; a result may raise it.
            ev.classification = cap.classification.join(classification);
            if rows.len() > req.limit as usize {
                rows.truncate(req.limit as usize);
                truncated = true;
            }
            nrows = rows.len();
            ev.content_hash = Some(ContentHash::of_json(&Value::Array(rows.clone())));
            let mut kept = Vec::new();
            let mut used = 2u64;
            let mut cut = false;
            for row in &rows {
                let b = bound_value(row, 512, 0);
                let n = canonical_json(&b).len() as u64 + 1;
                if used + n > max_excerpt_bytes {
                    cut = true;
                    break;
                }
                used += n;
                kept.push(b);
            }
            excerpt_bytes = if kept.is_empty() && cut { 0 } else { used };
            ev.excerpt = Some(Excerpt {
                content: Value::Array(kept),
                truncated: cut || truncated,
            });
            let stale = data_until.is_some_and(|d| d < req.time_range.end);
            ev.availability = if partial || truncated {
                EvidenceAvailability::Partial
            } else if stale {
                EvidenceAvailability::Stale
            } else {
                EvidenceAvailability::Available
            };
            let mut notes = Vec::new();
            if truncated {
                notes.push("more rows matched than were returned");
            }
            if partial {
                notes.push("the source answered for part of the range");
            }
            if stale {
                notes.push("the source's data ends before the requested range");
            }
            if cut {
                notes.push("excerpt cut to the investigation's result budget");
            }
            let mut note = notes.join("; ");
            for n in source_notes.iter().take(4) {
                // The source's own warnings: untrusted text, bounded.
                if !note.is_empty() {
                    note.push_str("; ");
                }
                note.push_str("source: ");
                note.push_str(&bound_str(n, 200));
            }
            if !note.is_empty() {
                ev.availability_note = Some(note);
            }
        }
    }
    ev.evidence_id = ev.derived_id();
    QueryRun {
        evidence: ev,
        excerpt_bytes,
        rows: nrows,
    }
}

pub struct StateQueryProvider {
    id: SourceId,
    store: Store,
    tenant: TenantId,
    clock: SharedClock,
}

impl StateQueryProvider {
    pub fn new(store: Store, tenant: TenantId, clock: SharedClock) -> Self {
        Self {
            id: SourceId::new("sfd-state").expect("valid"),
            store,
            tenant,
            clock,
        }
    }
}

/// Host-reserved request parameter carrying the reader's visibility to the built-in provider.
pub const READER_PARAM: &str = "sfd_reader";

/// Whose data the reader of SFD's own state may see (cross-pack isolation).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReaderVisibility {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackId>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub signals: BTreeSet<sfd_contracts::SignalType>,
    #[serde(default)]
    pub all: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub context_sources: BTreeSet<SourceId>,
}

impl ReaderVisibility {
    pub fn sees_observation(&self, o: &sfd_contracts::Observation) -> bool {
        self.all
            || (self.pack.is_some() && o.pack_id.as_ref() == self.pack.as_ref())
            || self.signals.contains(&o.signal_type)
    }

    pub fn sees_finding(&self, f: &sfd_contracts::Finding) -> bool {
        self.all || self.pack.as_ref() == Some(&f.pack_id)
    }
}

pub(crate) fn entity_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "entity_type": {"type": "string", "minLength": 1, "maxLength": 128},
            "entity_id": {"type": "string", "minLength": 1, "maxLength": 256}
        },
        "required": ["entity_type", "entity_id"],
        "additionalProperties": false
    })
}

pub(crate) fn entity_of(params: &Value) -> Result<EntityRef, QueryError> {
    let t = params.get("entity_type").and_then(Value::as_str);
    let i = params.get("entity_id").and_then(Value::as_str);
    match (t, i) {
        (Some(t), Some(i)) => Ok(EntityRef::new(
            sfd_contracts::EntityType::new(t.to_owned())
                .map_err(|_| QueryError::Rejected("entity_type".into()))?,
            sfd_contracts::EntityId::new(i.to_owned())
                .map_err(|_| QueryError::Rejected("entity_id".into()))?,
        )),
        _ => Err(QueryError::Rejected(
            "entity_type and entity_id are required".into(),
        )),
    }
}

#[async_trait]
impl QueryProvider for StateQueryProvider {
    fn id(&self) -> &SourceId {
        &self.id
    }

    async fn capabilities(&self) -> Vec<QueryCapability> {
        let cap = |name: &str, desc: &str| QueryCapability {
            name: CapabilityName::new(name).expect("valid"),
            scope: BUILTIN_SCOPE.into(),
            description: desc.into(),
            params_schema: entity_schema(),
            max_lookback_seconds: 7 * 24 * 3600,
            max_rows: 50,
            classification: Classification::Internal,
        };
        vec![
            cap(
                "changes_for_entity",
                "Change records (deployments, maintenance windows, scheduled jobs) that name the incident's entity in the time range, from sources the administrator trusts for operational context (id, kind, window, description).",
            ),
            cap(
                "entity_findings",
                "Other findings that reference the incident's entity (type, severity, status, analysis state).",
            ),
            cap(
                "entity_history",
                "Observations recorded for the incident's entity in the time range (detector, signal, window, score).",
            ),
            cap(
                "entity_profile",
                "The entity's stored profile: attributes, first and last seen, baselines.",
            ),
        ]
    }

    async fn query(&self, request: &QueryRequest) -> Result<QueryResult, QueryError> {
        let entity = entity_of(&request.params)?;
        let vis: ReaderVisibility = request
            .params
            .get(READER_PARAM)
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| {
                QueryError::Rejected("no reader visibility (host-supplied) on the request".into())
            })?;
        let mut conn = self
            .store
            .read()
            .await
            .map_err(|e| QueryError::Unavailable(e.to_string()))?;
        let limit = request.limit.clamp(1, 50) as usize;
        let mut classification = Classification::Internal;
        let mut truncated = false;
        let rows: Vec<Value> = match request.capability.as_str() {
            "entity_history" => {
                let found: Vec<sfd_contracts::Observation> = Observations::find(
                    &mut conn,
                    &self.tenant,
                    &ObservationQuery {
                        entity: Some(entity.clone()),
                        entity_type: None,
                        signal_types: Vec::new(),
                        window: request.time_range,
                        limit: (limit + 1) * 8,
                    },
                )
                .await
                .map_err(|e| QueryError::Unavailable(e.to_string()))?
                .into_iter()
                .filter(|o| vis.sees_observation(o))
                .collect();
                truncated = found.len() > limit;
                found
                    .iter()
                    .take(limit)
                    .map(|o| {
                        classification = classification.join(o.classification);
                        json!({
                            "observation_id": o.observation_id.as_str(),
                            "detector": o.detector_id.as_str(),
                            "signal": o.signal_type.as_str(),
                            "window_start": o.window.start.to_rfc3339(),
                            "window_end": o.window.end.to_rfc3339(),
                            "score": o.score,
                            "severity": o.severity.map(|s| s.as_str()),
                            "observed": observed_summary(o),
                        })
                    })
                    .collect()
            }
            "entity_findings" => {
                let filter = sfd_state::FindingFilter {
                    entity: Some(entity.clone()),
                    pack_ids: if vis.all {
                        Vec::new()
                    } else {
                        vis.pack.iter().cloned().collect()
                    },
                    ..sfd_state::FindingFilter::default()
                };
                let page = if !vis.all && vis.pack.is_none() {
                    sfd_state::FindingPage {
                        items: Vec::new(),
                        next: None,
                    }
                } else {
                    sfd_state::Findings::list(
                        &mut conn,
                        &self.tenant,
                        &filter,
                        sfd_state::FindingSort::UpdatedDesc,
                        None,
                        limit as u32,
                    )
                    .await
                    .map_err(|e| QueryError::Unavailable(e.to_string()))?
                };
                truncated = page.next.is_some();
                page.items
                    .iter()
                    .filter(|f| vis.sees_finding(f))
                    .map(|f| {
                        classification = classification.join(f.classification);
                        json!({
                            "finding_id": f.finding_id.as_str(),
                            "type": f.finding_type.as_str(),
                            "severity": f.severity.as_str(),
                            "status": f.status.as_str(),
                            "analysis_state": f.analysis_state,
                            "title": bound_str(&f.title, 200),
                            "last_observed_at": f.last_observed_at.to_rfc3339(),
                        })
                    })
                    .collect()
            }
            "changes_for_entity" => {
                if vis.context_sources.is_empty() {
                    Vec::new()
                } else {
                    let (found, more) = sfd_state::ChangeRecords::for_entity(
                        &mut conn,
                        &self.tenant,
                        &entity,
                        &request.time_range,
                        None,
                        sfd_state::MAX_CHANGE_QUERY_LIMIT,
                    )
                    .await
                    .map_err(|e| QueryError::Unavailable(e.to_string()))?;
                    let trusted: Vec<&sfd_contracts::ChangeRecord> = found
                        .iter()
                        .filter(|c| vis.context_sources.contains(&c.source_id))
                        .collect();
                    truncated = more || trusted.len() > limit;
                    trusted
                        .iter()
                        .take(limit)
                        .map(|c| {
                            classification = classification.join(c.classification);
                            json!({
                                "change_id": c.change_id,
                                "change_kind": c.kind.as_str(),
                                "start": c.starts_at.to_rfc3339(),
                                "end": c.ends_at.to_rfc3339(),
                                "recorded_by_source": c.source_id.as_str(),
                                "names_entity": c.entities.contains(&entity),
                                "description": bound_str(&c.description, 300),
                                "stated_recorder": bound_str(&c.recorded_by, 128),
                            })
                        })
                        .collect()
                }
            }
            "entity_profile" => {
                match Entities::get(&mut conn, &self.tenant, &entity)
                    .await
                    .map_err(|e| QueryError::Unavailable(e.to_string()))?
                {
                    None => Vec::new(),
                    Some(e) => {
                        classification = classification.join(e.classification);
                        vec![json!({
                            "entity": {"type": e.entity_type.as_str(), "id": e.id.as_str()},
                            "first_seen": e.first_seen.to_rfc3339(),
                            "last_seen": e.last_seen.to_rfc3339(),
                            "attributes": bound_value(&Value::Object(e.attributes.clone()), 256, 0),
                            "baselines": e.baselines.len(),
                            "aliases": e.aliases.len(),
                        })]
                    }
                }
            }
            other => return Err(QueryError::Rejected(format!("unknown capability {other}"))),
        };
        Ok(QueryResult {
            source_id: self.id.clone(),
            rows,
            truncated,
            partial: false,
            data_until: None,
            classification,
            retrieved_at: self.clock.now(),
            executed_query: None,
            notes: Vec::new(),
        })
    }
}

pub fn observed_summary(o: &sfd_contracts::Observation) -> serde_json::Value {
    use crate::packet::bound_value;
    let mut v = json!({
        "untrusted": true,
        "value": o.observed_value.as_ref().map(|x| bound_value(x, 128, 2)),
        "expected": o.expected_value.as_ref().map(|x| bound_value(x, 128, 2)),
        "attributes": bound_value(
            &serde_json::Value::Object(o.attributes.iter().take(16).map(|(k, x)| (k.clone(), x.clone())).collect()),
            128,
            3,
        ),
    });
    if v.to_string().len() > 1024 {
        v["attributes"] = json!("…[truncated: attributes over the 1 KiB row budget]");
    }
    if v.to_string().len() > 1024 {
        v["value"] = json!("…[truncated]");
        v["expected"] = json!("…[truncated]");
    }
    v
}
