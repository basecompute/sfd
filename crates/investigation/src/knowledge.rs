//! Investigator access to knowledge sources and case memory: capabilities and packet parts.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::common::EntityRef;
use sfd_contracts::indicator::{Indicator, IndicatorKind, extract_json, extract_text};
use sfd_contracts::{
    CapabilityName, Classification, Evidence, Finding, Observation, PackId, SharedClock, SourceId,
};
use sfd_knowledge::config::SourceKind;
use sfd_knowledge::{KnowledgeService, LookupContext, LookupStatus, SourceResult};
use sfd_plugins::query::{QueryCapability, QueryError, QueryProvider, QueryRequest, QueryResult};
use sfd_state::{CaseQuery, Cases, Db, EnvironmentFacts, SimilarCase};
use std::collections::{BTreeMap, BTreeSet};

use crate::packet::KnowledgePart;
use crate::query::{BUILTIN_SCOPE, ReaderVisibility};

pub const KNOWLEDGE_PARAM: &str = "sfd_knowledge";
pub const MAX_INVESTIGATION_INDICATORS: usize = 64;

pub const KNOWLEDGE_LOOKUP: &str = "knowledge_lookup";
pub const TECHNIQUE_LOOKUP: &str = "technique_lookup";
pub const VULNERABILITY_LOOKUP: &str = "vulnerability_lookup";
pub const ASSET_LOOKUP: &str = "asset_lookup";
pub const SIMILAR_CASES: &str = "similar_cases";
pub const RUNBOOK_FOR: &str = "runbook_for";

pub const CAPABILITIES: [&str; 6] = [
    ASSET_LOOKUP,
    KNOWLEDGE_LOOKUP,
    RUNBOOK_FOR,
    SIMILAR_CASES,
    TECHNIQUE_LOOKUP,
    VULNERABILITY_LOOKUP,
];

pub fn indicator_kinds(capability: &str) -> Option<&'static [IndicatorKind]> {
    use IndicatorKind::*;
    match capability {
        KNOWLEDGE_LOOKUP => Some(&[Sha256, Sha1, Md5, Ip, Domain, Url, Cve]),
        TECHNIQUE_LOOKUP => Some(&[Technique]),
        VULNERABILITY_LOOKUP => Some(&[Cve]),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedIndicator {
    pub kind: IndicatorKind,
    pub value: String,
    pub classification: Classification,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeParams {
    pub reader: ReaderVisibility,
    pub investigation_id: String,
    #[serde(default)]
    pub indicators: Vec<ClassifiedIndicator>,
    #[serde(default)]
    pub finding_id: Option<String>,
    #[serde(default)]
    pub finding_type: String,
    #[serde(default)]
    pub pack: Option<PackId>,
    #[serde(default)]
    pub signal_types: Vec<String>,
    #[serde(default)]
    pub entities: Vec<EntityRef>,
    #[serde(default)]
    pub subject_classification: Classification,
}

pub fn indicators_of(
    finding: Option<&Finding>,
    observations: &[Observation],
    evidence: &[Evidence],
) -> BTreeMap<Indicator, Classification> {
    let mut out: BTreeMap<Indicator, Classification> = BTreeMap::new();
    let mut add = |found: BTreeSet<Indicator>, class: Classification| {
        for i in found {
            if out.len() >= MAX_INVESTIGATION_INDICATORS && !out.contains_key(&i) {
                continue;
            }
            out.entry(i)
                .and_modify(|c| {
                    if class.effective() < c.effective() {
                        *c = class;
                    }
                })
                .or_insert(class);
        }
    };
    let cap = MAX_INVESTIGATION_INDICATORS;
    let entity_indicators = |entities: &[EntityRef], set: &mut BTreeSet<Indicator>| {
        for e in entities {
            let hint = matches!(
                e.entity_type.as_str(),
                "domain" | "fqdn" | "hostname" | "dns"
            );
            if let Some(i) = Indicator::parse_hinted(e.id.as_str(), hint) {
                set.insert(i);
            }
        }
    };
    if let Some(f) = finding {
        let mut set = BTreeSet::new();
        entity_indicators(&f.entities, &mut set);
        extract_text(&f.title, false, &mut set, cap);
        extract_text(&f.summary, false, &mut set, cap);
        add(set, f.classification);
    }
    for o in observations {
        let mut set = BTreeSet::new();
        entity_indicators(&o.entities, &mut set);
        extract_json(&Value::Object(o.attributes.clone()), &mut set, cap);
        for v in [&o.observed_value, &o.expected_value].into_iter().flatten() {
            extract_json(v, &mut set, cap);
        }
        add(set, o.classification);
    }
    for e in evidence {
        if let Some(x) = &e.excerpt {
            let mut set = BTreeSet::new();
            extract_json(&x.content, &mut set, cap);
            add(set, e.classification);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndicatorRefusal {
    NotAnIndicator,
    NotInEvidence,
    WrongKind,
}

impl IndicatorRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAnIndicator => "indicator_not_recognised",
            Self::NotInEvidence => "indicator_not_in_evidence",
            Self::WrongKind => "indicator_kind_not_supported",
        }
    }
}

pub fn select_indicators(
    capability: &str,
    requested: Option<&str>,
    known: &BTreeMap<Indicator, Classification>,
    max: usize,
) -> Result<Vec<ClassifiedIndicator>, IndicatorRefusal> {
    let kinds = indicator_kinds(capability).unwrap_or(&[]);
    let classified = |i: &Indicator, c: &Classification| ClassifiedIndicator {
        kind: i.kind,
        value: i.value.clone(),
        classification: *c,
    };
    match requested {
        Some(raw) => {
            let i = Indicator::parse_hinted(raw, true).ok_or(IndicatorRefusal::NotAnIndicator)?;
            let (i, c) = known
                .get_key_value(&i)
                .or_else(|| known.iter().find(|(k, _)| k.value == i.value))
                .ok_or(IndicatorRefusal::NotInEvidence)?;
            if !kinds.contains(&i.kind) {
                return Err(IndicatorRefusal::WrongKind);
            }
            Ok(vec![classified(i, c)])
        }
        None => Ok(known
            .iter()
            .filter(|(i, _)| kinds.contains(&i.kind))
            .take(max.max(1))
            .map(|(i, c)| classified(i, c))
            .collect()),
    }
}

fn result_row(indicator: Option<&ClassifiedIndicator>, r: &SourceResult) -> Value {
    json!({
        "indicator": indicator.map(|i| i.value.clone()),
        "indicator_kind": indicator.map(|i| i.kind.as_str()),
        "source": r.source,
        "source_kind": r.source_kind,
        "result": r.status.as_str(),
        "reason": r.reason,
        "mode_used": r.mode_used,
        "trust": r.trust,
        "untrusted": r.untrusted,
        "dataset_loaded_at": r.loaded_at.map(|t| t.to_rfc3339()),
        "fetched_at": r.fetched_at.map(|t| t.to_rfc3339()),
        "note": match r.status {
            LookupStatus::Withheld => Some("not sent to the provider by the host's rules; this says nothing about the indicator"),
            LookupStatus::Unavailable | LookupStatus::RateLimited => Some("the source could not be asked; this says nothing about the indicator"),
            _ => None,
        },
        "records": r.records,
    })
}

pub fn render_case(sc: &SimilarCase) -> Value {
    let c = &sc.case;
    json!({
        "note": "an earlier case from the host's case memory; only `operator_verdict` is an established outcome",
        "finding_type": c.finding_type,
        "pack": c.pack_id.as_str(),
        "shares_with_this_incident": sc.shared,
        "similarity_score": sc.score,
        "finding_status": c.finding_status,
        "severity": c.severity,
        "review": c.review_status(),
        "operator_verdict": c.verdict.map(|v| v.as_str()),
        "operator_verdict_at": c.verdict_at.map(|t| t.to_rfc3339()),
        "model_conclusion": c.model_conclusion.as_ref().map(|m| json!({
            "status": "model conclusion, unreviewed",
            "decision": bounded_word(&m.decision),
        })),
        "disposition": c.disposition.as_ref().map(|d| json!({
            "kind": d.get("kind"),
            "state": d.get("state"),
        })),
        "last_updated": c.updated_at.to_rfc3339(),
    })
}

fn bounded_word(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_lowercase() || *c == '_')
        .take(32)
        .collect()
}

fn pack_filter(vis: &ReaderVisibility) -> Option<Vec<PackId>> {
    if vis.all {
        None
    } else {
        Some(vis.pack.iter().cloned().collect())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn case_query(
    finding_id: Option<&sfd_contracts::FindingId>,
    finding_type: &str,
    pack: Option<&PackId>,
    signal_types: &[String],
    entities: &[EntityRef],
    indicators: Vec<Indicator>,
    vis: &ReaderVisibility,
    limit: u32,
) -> CaseQuery {
    CaseQuery {
        finding_type: (!finding_type.is_empty()).then(|| finding_type.to_owned()),
        pack_id: pack.cloned(),
        signal_types: signal_types.to_vec(),
        entities: entities.to_vec(),
        indicators,
        exclude_finding: finding_id.cloned(),
        packs: pack_filter(vis),
        max: None,
        limit,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn packet_parts<D: Db>(
    k: &KnowledgeService,
    db: &mut D,
    finding: &Finding,
    subject: Option<&EntityRef>,
    subject_class: Classification,
    signal_types: &[String],
    indicators: &BTreeMap<Indicator, Classification>,
    vis: &ReaderVisibility,
    investigation_id: &str,
    now: DateTime<Utc>,
) -> crate::error::Result<Vec<KnowledgePart>> {
    let cfg = k.config();
    let mut parts = Vec::new();
    if let Some(entity) = subject {
        if cfg.packet.asset_context && cfg.has_kind(SourceKind::AssetInventory) {
            // Local datasets only here: building a packet never contacts a provider.
            let key =
                sfd_knowledge::parse::asset_key(entity.entity_type.as_str(), entity.id.as_str());
            let sources: Vec<String> = cfg
                .enabled_sources()
                .filter(|s| s.kind == SourceKind::AssetInventory && s.mode.uses_local())
                .map(|s| s.id.clone())
                .collect();
            let found = sfd_state::KnowledgeStore::lookup(
                db,
                k.tenant(),
                "asset",
                &key,
                Some(&sources),
                None,
                1,
            )
            .await?;
            if let Some(r) = found.into_iter().next() {
                let src = cfg.source(&r.source_id);
                parts.push(KnowledgePart {
                    packet_ref: "a1".into(),
                    kind: "knowledge_asset",
                    untrusted: src.is_some_and(|s| s.url.is_some()),
                    data: json!({
                        "note": "the asset inventory's row for this incident's entity",
                        "source": r.source_id,
                        "trust": src.map_or("operator_dataset", |s| s.trust(false)),
                        "dataset_loaded_at": r.loaded_at.to_rfc3339(),
                        "asset": r.data,
                    }),
                    classification: r.classification.join(subject_class),
                });
            }
        }
        if cfg.packet.environment_facts > 0 && cfg.has_kind(SourceKind::EnvironmentFacts) {
            let facts = EnvironmentFacts::for_entity(
                db,
                k.tenant(),
                entity,
                now,
                None,
                cfg.packet.environment_facts,
            )
            .await?;
            for (i, f) in facts.iter().enumerate() {
                parts.push(KnowledgePart {
                    packet_ref: format!("w{}", i + 1),
                    kind: "knowledge_environment_fact",
                    untrusted: false,
                    data: json!({
                        "note": "a statement about this entity that an operator wrote or confirmed",
                        "status": "operator_confirmed",
                        "applies_to": if f.scope.match_kind == "exact" { "this entity" } else { "a group of entities this one belongs to" },
                        "statement": crate::packet::untrusted_text(&f.statement, sfd_state::MAX_FACT_STATEMENT_CHARS),
                        "written_at": f.created_at.to_rfc3339(),
                        "expires_at": f.expires_at.map(|t| t.to_rfc3339()),
                    }),
                    classification: f.classification.join(subject_class),
                });
            }
        }
    }
    if cfg.packet.similar_cases > 0 && cfg.cases.enabled {
        let q = case_query(
            Some(&finding.finding_id),
            finding.finding_type.as_str(),
            Some(&finding.pack_id),
            signal_types,
            &finding.entities,
            indicators.keys().cloned().collect(),
            vis,
            cfg.packet.similar_cases,
        );
        for (i, sc) in Cases::similar(db, k.tenant(), &q).await?.iter().enumerate() {
            parts.push(KnowledgePart {
                packet_ref: format!("m{}", i + 1),
                kind: "knowledge_similar_case",
                untrusted: false,
                data: render_case(sc),
                classification: sc.case.classification,
            });
        }
    }
    if cfg.packet.runbook && cfg.has_kind(SourceKind::Runbooks) {
        let _ = investigation_id;
        if let Some(rb) = k
            .runbook_for_on(
                db,
                finding.finding_type.as_str(),
                Some(finding.pack_id.as_str()),
                &[],
                None,
            )
            .await
        {
            parts.push(KnowledgePart {
                packet_ref: "b1".into(),
                kind: "knowledge_runbook",
                untrusted: false,
                data: json!({
                    "note": "the operator's runbook for this kind of finding (excerpt); guidance for the analysis, not evidence",
                    "source": rb.source,
                    "matched_by": rb.matched_by,
                    "id": rb.record.data.get("id"),
                    "title": rb.record.data.get("title"),
                    "excerpt": crate::packet::bound_str(
                        rb.record.data.get("body").and_then(Value::as_str).unwrap_or_default(),
                        cfg.packet.runbook_excerpt_chars as usize,
                    ),
                    "dataset_loaded_at": rb.record.loaded_at.to_rfc3339(),
                }),
                classification: rb.record.classification,
            });
        }
    }
    Ok(parts)
}

pub struct KnowledgeProvider {
    id: SourceId,
    service: KnowledgeService,
    clock: SharedClock,
}

impl KnowledgeProvider {
    pub fn new(service: KnowledgeService, clock: SharedClock) -> Self {
        Self {
            id: SourceId::new("sfd-knowledge").expect("valid"),
            service,
            clock,
        }
    }

    pub fn service(&self) -> &KnowledgeService {
        &self.service
    }

    pub fn offered(&self) -> Vec<&'static str> {
        let cfg = self.service.config();
        let answers = |kinds: &[IndicatorKind]| {
            cfg.enabled_sources()
                .any(|s| s.indicator_kinds().iter().any(|k| kinds.contains(k)))
        };
        let mut v = Vec::new();
        if cfg.has_kind(SourceKind::AssetInventory) {
            v.push(ASSET_LOOKUP);
        }
        if answers(indicator_kinds(KNOWLEDGE_LOOKUP).unwrap_or(&[])) {
            v.push(KNOWLEDGE_LOOKUP);
        }
        if cfg.has_kind(SourceKind::Runbooks) {
            v.push(RUNBOOK_FOR);
        }
        if cfg.cases.enabled {
            v.push(SIMILAR_CASES);
        }
        if cfg.has_kind(SourceKind::MitreAttack) {
            v.push(TECHNIQUE_LOOKUP);
        }
        if answers(&[IndicatorKind::Cve]) {
            v.push(VULNERABILITY_LOOKUP);
        }
        v
    }
}

fn description(name: &str) -> &'static str {
    match name {
        KNOWLEDGE_LOOKUP => {
            "Looks up indicators from this incident's own data (IP addresses, domains, hashes, URLs, CVE ids) in the configured knowledge sources. Each row states its source, how it was answered (local, cache, live), the dataset's load time and its trust level. `withheld` and `unavailable` say nothing about the indicator."
        }
        TECHNIQUE_LOOKUP => {
            "ATT&CK techniques named in this incident's data: name, tactics, mitigations (local dataset)."
        }
        VULNERABILITY_LOOKUP => {
            "CVE ids named in this incident's data: the CVE record and whether it is in the Known Exploited Vulnerabilities catalogue."
        }
        ASSET_LOOKUP => {
            "The asset inventory's row for the incident's entity: owner, role, criticality, environment, tags."
        }
        SIMILAR_CASES => {
            "Earlier cases that share this incident's finding type, entities or indicators, each with its operator verdict or marked unreviewed."
        }
        RUNBOOK_FOR => "The operator's runbook for this kind of finding.",
        _ => "",
    }
}

#[async_trait]
impl QueryProvider for KnowledgeProvider {
    fn id(&self) -> &SourceId {
        &self.id
    }

    async fn capabilities(&self) -> Vec<QueryCapability> {
        self.offered()
            .into_iter()
            .map(|name| QueryCapability {
                name: CapabilityName::new(name).expect("valid"),
                scope: BUILTIN_SCOPE.into(),
                description: description(name).into(),
                params_schema: crate::query::entity_schema(),
                max_lookback_seconds: 365 * 24 * 3600,
                max_rows: 16,
                classification: Classification::Internal,
            })
            .collect()
    }

    async fn query(&self, request: &QueryRequest) -> Result<QueryResult, QueryError> {
        let p: KnowledgeParams = request
            .params
            .get(KNOWLEDGE_PARAM)
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| QueryError::Rejected("no host parameters on the request".into()))?;
        let ctx = LookupContext::investigation(&p.investigation_id);
        let limit = request.limit.clamp(1, 16) as usize;
        let mut classification = Classification::Internal;
        let mut rows: Vec<Value> = Vec::new();
        let name = request.capability.as_str();
        match name {
            KNOWLEDGE_LOOKUP | VULNERABILITY_LOOKUP | TECHNIQUE_LOOKUP => {
                for ci in &p.indicators {
                    let ind = Indicator::new(ci.kind, ci.value.clone());
                    let results = if name == TECHNIQUE_LOOKUP {
                        self.service.technique(&ci.value).await
                    } else {
                        self.service.lookup(&ind, ci.classification, &ctx).await
                    };
                    classification = classification.join(ci.classification);
                    if name == VULNERABILITY_LOOKUP {
                        let kev: Vec<&SourceResult> = results
                            .iter()
                            .filter(|r| r.source_kind == "cisa_kev")
                            .collect();
                        rows.push(json!({
                            "cve": ci.value,
                            "known_exploited": if kev.iter().any(|r| r.status == LookupStatus::Hit) {
                                json!(true)
                            } else if !kev.is_empty() && kev.iter().all(|r| r.status == LookupStatus::Miss) {
                                json!(false)
                            } else {
                                json!("unknown")
                            },
                            "note": "host-computed from the KEV catalogue results below; `unknown` when the catalogue could not be consulted",
                        }));
                    }
                    for r in &results {
                        classification = classification.join(r.classification);
                        rows.push(result_row(Some(ci), r));
                    }
                }
            }
            ASSET_LOOKUP => {
                let entity = crate::query::entity_of(&request.params)?;
                for r in self
                    .service
                    .asset(&entity, p.subject_classification, &ctx)
                    .await
                {
                    classification = classification
                        .join(r.classification)
                        .join(p.subject_classification);
                    rows.push(result_row(None, &r));
                }
            }
            SIMILAR_CASES => {
                let q = case_query(
                    p.finding_id
                        .as_ref()
                        .and_then(|f| sfd_contracts::FindingId::new(f.clone()).ok())
                        .as_ref(),
                    &p.finding_type,
                    p.pack.as_ref(),
                    &p.signal_types,
                    &p.entities,
                    p.indicators
                        .iter()
                        .map(|c| Indicator::new(c.kind, c.value.clone()))
                        .collect(),
                    &p.reader,
                    limit as u32,
                );
                let mut conn = self
                    .service
                    .store()
                    .read()
                    .await
                    .map_err(|e| QueryError::Unavailable(e.to_string()))?;
                let found = Cases::similar(&mut conn, self.service.tenant(), &q)
                    .await
                    .map_err(|e| QueryError::Unavailable(e.to_string()))?;
                for sc in &found {
                    classification = classification.join(sc.case.classification);
                    rows.push(render_case(sc));
                }
            }
            RUNBOOK_FOR => {
                if let Some(rb) = self
                    .service
                    .runbook_for(
                        &p.finding_type,
                        p.pack.as_ref().map(|x| x.as_str()),
                        &[],
                        None,
                    )
                    .await
                {
                    classification = classification.join(rb.record.classification);
                    rows.push(json!({
                        "source": rb.source,
                        "matched_by": rb.matched_by,
                        "trust": "operator_dataset",
                        "untrusted": false,
                        "mode_used": "local",
                        "dataset_loaded_at": rb.record.loaded_at.to_rfc3339(),
                        "runbook": rb.record.data,
                    }));
                }
            }
            other => return Err(QueryError::Rejected(format!("unknown capability {other}"))),
        }
        let truncated = rows.len() > limit * 4;
        rows.truncate(limit * 4);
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
