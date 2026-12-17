//! Swarm investigations: roles, deterministic role selection, the specialist report and its
//! validation, budget division and the lead's input.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::common::TimeRange;
use sfd_contracts::finding::HypothesisStatus;
use sfd_contracts::triage::EvidenceRequest;
use sfd_contracts::{CitedRef, Classification, EvidenceId, Finding, Observation, PackId, Severity};
use sfd_inference::OutputSchema;
use std::collections::{BTreeMap, BTreeSet};

use crate::config::SwarmConfig;
use crate::packet::{
    EvidenceInput, HostFactPart, KnowledgePart, LeadReport, Packet, PacketTarget, untrusted_text,
};
use crate::validate;

pub const NETWORK: &str = "network";
pub const IDENTITY_ENDPOINT: &str = "identity_endpoint";
pub const CLOUD: &str = "cloud";
pub const AI_OPERATIONS: &str = "ai_operations";
pub const THREAT_INTEL: &str = "threat_intel";
pub const HISTORIAN: &str = "historian";
pub const LEAD: &str = "lead";

pub const BUILTIN_ROLES: [&str; 6] = [
    NETWORK,
    IDENTITY_ENDPOINT,
    CLOUD,
    AI_OPERATIONS,
    THREAT_INTEL,
    HISTORIAN,
];

pub const FACT_CITATION_RULE: &str = "A statement belongs in `findings_of_fact` only when its \
`evidence_refs` name an evidence part (`e1`, `e2`, ...) or the finding (`f1`) or an observation \
(`o1`, `r1`, ...) that evidence backs. Host facts (`k1`, `g1`, ...), knowledge parts, the \
incident listing, capability refs and the header reference no evidence: the host does not keep \
a fact that cites only those. Put what rests only on them in `hypotheses`, and name them in \
`leaning_refs` when your leaning rests on them.";

pub const MAX_PACK_ROLES: usize = 4;
pub const MAX_REPORT_FACTS: usize = 8;
pub const MAX_REPORT_HYPOTHESES: usize = 6;
pub const MAX_REPORT_UNDETERMINED: usize = 6;
pub const MAX_REPORT_REQUESTS: usize = 3;
pub const MAX_REPORT_TEXT: usize = 500;
/// A stored report's size bound (the reports live in the investigation's working state).
pub const MAX_REPORT_BYTES: usize = 6 * 1024;
/// Below this token share a specialist cannot run: roles are dropped until each has it.
pub const MIN_SPECIALIST_TOKENS: u64 = 512;

const INTEL_CAPABILITIES: [&str; 3] = [
    crate::knowledge::KNOWLEDGE_LOOKUP,
    crate::knowledge::TECHNIQUE_LOOKUP,
    crate::knowledge::VULNERABILITY_LOOKUP,
];
const HISTORY_CAPABILITIES: [&str; 6] = [
    crate::knowledge::SIMILAR_CASES,
    crate::knowledge::ASSET_LOOKUP,
    crate::knowledge::RUNBOOK_FOR,
    "entity_history",
    "entity_findings",
    "changes_for_entity",
];
const SHARED_DOMAIN_CAPABILITIES: [&str; 3] = [
    "entity_history",
    "entity_profile",
    crate::knowledge::ASSET_LOOKUP,
];

/// What a role is shown and may ask for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSpec {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackId>,
    pub instruction: String,
    #[serde(default)]
    pub instruction_classification: Classification,
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(default)]
    pub entity_types: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// The built-in role `id`.
pub fn builtin(id: &str) -> Option<RoleSpec> {
    let (instruction, signals, entity_types): (&str, &[&str], &[&str]) = match id {
        NETWORK => (
            "Role: network specialist. Establish what the network evidence shows: who talked to \
             whom, over which protocol, how much, when, and whether the pattern fits known \
             services of the entity. Say what the network data cannot show.",
            &[
                "network",
                "net",
                "dns",
                "flow",
                "netflow",
                "ids",
                "firewall",
                "proxy",
                "vpn",
                "outbound",
                "inbound",
                "destination",
                "connection",
                "tunnelling",
                "tunneling",
                "beacon",
                "exfiltration",
                "traffic",
                "zeek",
                "suricata",
            ],
            &["ip", "domain", "flow", "network", "port", "url"],
        ),
        IDENTITY_ENDPOINT => (
            "Role: identity and endpoint specialist. Establish which accounts, sessions, \
             processes and devices are involved, whether authentication or privilege use is \
             unusual for them, and what ran on the endpoints. Say what the identity and \
             endpoint data cannot show.",
            &[
                "identity",
                "auth",
                "authentication",
                "login",
                "logon",
                "signin",
                "sso",
                "mfa",
                "credential",
                "password",
                "account",
                "privilege",
                "endpoint",
                "edr",
                "process",
                "sigma",
                "sysmon",
                "kerberos",
                "ldap",
                "session",
            ],
            &[
                "user",
                "account",
                "principal",
                "process",
                "device",
                "endpoint",
                "service_account",
                "session",
            ],
        ),
        CLOUD => (
            "Role: cloud specialist. Establish which cloud accounts, roles, keys and resources \
             were used or changed, from where, and whether the control-plane activity fits the \
             workload. Say what the cloud data cannot show.",
            &[
                "cloud",
                "aws",
                "azure",
                "gcp",
                "iam",
                "s3",
                "bucket",
                "k8s",
                "kubernetes",
                "cloudtrail",
                "storage",
                "lambda",
                "ec2",
                "saas",
            ],
            &[
                "cloud_account",
                "bucket",
                "instance",
                "role",
                "cluster",
                "project",
                "subscription",
                "resource",
            ],
        ),
        AI_OPERATIONS => (
            "Role: AI operations specialist. Establish what the models, agents, tools and the \
             infrastructure serving them did: failures, unusual tool use, rollouts and capacity. \
             Say what the operational data cannot show.",
            &[
                "ai",
                "model",
                "llm",
                "agent",
                "tool",
                "inference",
                "gpu",
                "workflow",
                "rollout",
                "prompt",
            ],
            &[
                "agent",
                "model",
                "inference_node",
                "scope",
                "workflow",
                "tool",
            ],
        ),
        THREAT_INTEL => (
            "Role: threat intelligence specialist. Work from the indicators in the incident's \
             own data (addresses, domains, hashes, CVE ids, technique ids): ask the knowledge \
             capabilities about them and report what the sources say and how current it is. A \
             source that does not know an indicator shows nothing about it.",
            &[],
            &[],
        ),
        HISTORIAN => (
            "Role: historian. Establish whether this activity has happened before on the same \
             entity and how it ended: the host's recurrence fact, change records, similar cases \
             with an operator verdict, the asset's recorded role and the other findings linked \
             to this one. Only host parts and operator verdicts establish that something is \
             routine or planned.",
            &[],
            &[],
        ),
        _ => return None,
    };
    let instruction = if id == NETWORK {
        instruction.to_owned()
    } else {
        format!("{instruction} {FACT_CITATION_RULE}")
    };
    Some(RoleSpec {
        id: id.to_owned(),
        pack: None,
        instruction,
        instruction_classification: Classification::Public,
        signals: words(signals),
        entity_types: words(entity_types),
        capabilities: Vec::new(),
    })
}

fn tokens(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_ascii_lowercase)
}

impl RoleSpec {
    pub fn is_domain(&self) -> bool {
        self.pack.is_some() || !matches!(self.id.as_str(), THREAT_INTEL | HISTORIAN)
    }

    /// Whether a signal type (or pack id, or capability scope) belongs to this role.
    pub fn matches_signal(&self, signal: &str) -> bool {
        if self.pack.is_some() {
            return self.signals.iter().any(|p| signal.starts_with(p.as_str()));
        }
        tokens(signal).any(|t| self.signals.contains(&t))
    }

    pub fn matches_entity_type(&self, t: &str) -> bool {
        self.entity_types.iter().any(|x| x == t)
    }

    pub fn matches_observation(&self, o: &Observation) -> bool {
        self.matches_signal(o.signal_type.as_str())
            || o.entities
                .iter()
                .any(|e| self.matches_entity_type(e.entity_type.as_str()))
    }

    /// The capabilities of `offered` (name, scope) this role may request.
    pub fn capability_subset(&self, offered: &[(String, String)]) -> Vec<String> {
        let mut out: Vec<String> = offered
            .iter()
            .filter(|(name, scope)| {
                let n = name.as_str();
                if self.pack.is_some() {
                    return self.capabilities.iter().any(|c| c == n);
                }
                match self.id.as_str() {
                    THREAT_INTEL => INTEL_CAPABILITIES.contains(&n),
                    HISTORIAN => HISTORY_CAPABILITIES.contains(&n),
                    _ => {
                        if INTEL_CAPABILITIES.contains(&n) {
                            return false;
                        }
                        if scope == crate::query::BUILTIN_SCOPE {
                            return SHARED_DOMAIN_CAPABILITIES.contains(&n);
                        }
                        let claimed = |r: &RoleSpec| r.matches_signal(scope) || r.matches_signal(n);
                        claimed(self)
                            || ![NETWORK, IDENTITY_ENDPOINT, CLOUD, AI_OPERATIONS]
                                .iter()
                                .filter_map(|id| builtin(id))
                                .any(|r| claimed(&r))
                    }
                }
            })
            .map(|(n, _)| n.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// What role selection looks at: host-recorded facts about the finding only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionInput {
    pub pack: String,
    pub primary_signals: Vec<String>,
    pub related_signals: Vec<String>,
    pub entity_types: Vec<String>,
    pub has_indicators: bool,
    pub has_host_facts: bool,
    pub has_context: bool,
    pub offered: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    pub spec: RoleSpec,
    pub score: u32,
    pub reason: String,
}

/// Picks the specialists for a finding.
pub fn select(cfg: &SwarmConfig, input: &SelectionInput, pack_roles: &[RoleSpec]) -> Vec<Selected> {
    let mut out: Vec<(u32, usize, Selected)> = Vec::new();
    let domain = |spec: &RoleSpec| -> Option<(u32, String)> {
        let primary = std::iter::once(&input.pack)
            .chain(input.primary_signals.iter())
            .find(|s| spec.matches_signal(s));
        if let Some(s) = primary {
            return Some((3, format!("the finding's own signal {s}")));
        }
        if let Some(s) = input
            .related_signals
            .iter()
            .find(|s| spec.matches_signal(s))
        {
            return Some((2, format!("related signal {s}")));
        }
        input
            .entity_types
            .iter()
            .find(|t| spec.matches_entity_type(t))
            .map(|t| (1, format!("entity type {t}")))
    };
    for (i, id) in BUILTIN_ROLES.iter().enumerate() {
        if !cfg.roles.iter().any(|r| r == id) {
            continue;
        }
        let Some(spec) = builtin(id) else {
            continue;
        };
        let picked = match *id {
            THREAT_INTEL => {
                let can = !spec.capability_subset(&input.offered).is_empty();
                (input.has_indicators && can).then(|| {
                    (
                        2,
                        "indicators in the incident's data and a knowledge capability".to_owned(),
                    )
                })
            }
            HISTORIAN => {
                if input.has_host_facts {
                    Some((3, "a host recurrence fact or change record".to_owned()))
                } else if input.has_context {
                    Some((
                        2,
                        "similar cases, asset context or incident siblings".to_owned(),
                    ))
                } else {
                    (!spec.capability_subset(&input.offered).is_empty())
                        .then(|| (1, "a history capability is offered".to_owned()))
                }
            }
            _ => domain(&spec),
        };
        if let Some((score, reason)) = picked {
            out.push((
                score,
                i,
                Selected {
                    spec,
                    score,
                    reason,
                },
            ));
        }
    }
    if cfg.pack_roles {
        let mut roles: Vec<&RoleSpec> = pack_roles.iter().collect();
        roles.sort_by(|a, b| a.id.cmp(&b.id));
        for (i, spec) in roles.into_iter().take(MAX_PACK_ROLES).enumerate() {
            if let Some((score, reason)) = domain(spec) {
                out.push((
                    score,
                    BUILTIN_ROLES.len() + i,
                    Selected {
                        spec: spec.clone(),
                        score,
                        reason,
                    },
                ));
            }
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    out.truncate(cfg.max_specialists.min(SwarmConfig::MAX_SPECIALISTS) as usize);
    out.into_iter().map(|(_, _, s)| s).collect()
}

/// The parts of the investigation's material a role is shown.
#[derive(Debug, Clone, Default)]
pub struct RoleView {
    pub observations: Vec<Observation>,
    pub related: Vec<Observation>,
    pub evidence: Vec<EvidenceInput>,
    pub host_facts: Vec<HostFactPart>,
    pub knowledge: Vec<KnowledgePart>,
    pub entity_types: Option<Vec<String>>,
    pub capabilities: Vec<String>,
}

/// Filters the material for `spec`.
#[allow(clippy::too_many_arguments)]
pub fn view(
    spec: &RoleSpec,
    observations: &[Observation],
    related: &[Observation],
    evidence: &[EvidenceInput],
    host_facts: &[HostFactPart],
    knowledge: &[KnowledgePart],
    offered: &[(String, String)],
) -> RoleView {
    let capabilities = spec.capability_subset(offered);
    let trigger = observations
        .iter()
        .min_by(|a, b| {
            (a.window.start, a.window.end, &a.observation_id).cmp(&(
                b.window.start,
                b.window.end,
                &b.observation_id,
            ))
        })
        .map(|o| o.observation_id.clone());
    let keep_all = spec.id == THREAT_INTEL && spec.pack.is_none();
    let historian = spec.id == HISTORIAN && spec.pack.is_none();
    let kept: Vec<Observation> = observations
        .iter()
        .filter(|o| {
            Some(&o.observation_id) == trigger.as_ref()
                || keep_all
                || (!historian && spec.matches_observation(o))
        })
        .cloned()
        .collect();
    let kept_related: Vec<Observation> = related
        .iter()
        .filter(|o| keep_all || (!historian && spec.matches_observation(o)))
        .cloned()
        .collect();
    let backing: BTreeSet<&EvidenceId> = kept
        .iter()
        .chain(kept_related.iter())
        .flat_map(|o| o.evidence_refs.iter())
        .collect();
    let ev: Vec<EvidenceInput> = evidence
        .iter()
        .filter(|e| match &e.gathered_by {
            Some(cap) => capabilities.iter().any(|c| c == cap),
            None => !historian && backing.contains(&e.evidence_id),
        })
        .cloned()
        .collect();
    let knowledge: Vec<KnowledgePart> = knowledge
        .iter()
        .filter(|k| match k.kind {
            "knowledge_similar_case" | "knowledge_runbook" => historian,
            "knowledge_asset" | "knowledge_environment_fact" => historian || spec.is_domain(),
            _ => historian,
        })
        .cloned()
        .collect();
    RoleView {
        observations: kept,
        related: kept_related,
        evidence: ev,
        host_facts: if historian {
            host_facts.to_vec()
        } else {
            Vec::new()
        },
        knowledge,
        entity_types: (!historian && !keep_all && !spec.entity_types.is_empty())
            .then(|| spec.entity_types.clone()),
        capabilities,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Leaning {
    Harmful,
    Benign,
    Inconclusive,
}

impl Leaning {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Harmful => "harmful",
            Self::Benign => "benign",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFact {
    pub claim: String,
    pub evidence_refs: Vec<CitedRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawHypothesis {
    pub claim: String,
    pub status: HypothesisStatus,
    #[serde(default)]
    pub evidence_refs: Vec<CitedRef>,
}

/// A specialist's answer as the model wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawReport {
    #[serde(default)]
    pub findings_of_fact: Vec<RawFact>,
    #[serde(default)]
    pub hypotheses: Vec<RawHypothesis>,
    #[serde(default)]
    pub undetermined: Vec<String>,
    pub leaning: Leaning,
    #[serde(default)]
    pub leaning_refs: Vec<CitedRef>,
    #[serde(default)]
    pub severity_estimate: Option<Severity>,
    #[serde(default)]
    pub evidence_requests: Vec<EvidenceRequest>,
}

impl RawReport {
    /// Parses and bounds a report.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let r: RawReport = serde_json::from_str(text).map_err(|_| "schema")?;
        let long = |s: &str| s.trim().is_empty() || s.chars().count() > MAX_REPORT_TEXT;
        if r.findings_of_fact.len() > MAX_REPORT_FACTS
            || r.hypotheses.len() > MAX_REPORT_HYPOTHESES
            || r.undetermined.len() > MAX_REPORT_UNDETERMINED
            || r.leaning_refs.len() > 8
            || r.evidence_requests.len() > MAX_REPORT_REQUESTS
            || r.findings_of_fact
                .iter()
                .any(|f| long(&f.claim) || f.evidence_refs.is_empty() || f.evidence_refs.len() > 8)
            || r.hypotheses
                .iter()
                .any(|h| long(&h.claim) || h.evidence_refs.len() > 8)
            || r.undetermined.iter().any(|u| long(u))
            || r.evidence_requests.iter().any(|q| {
                long(&q.reason)
                    || q.indicator.as_ref().is_some_and(|i| {
                        i.trim().is_empty()
                            || i.chars().count()
                                > sfd_contracts::triage::MAX_REQUEST_INDICATOR_CHARS
                    })
            })
        {
            return Err("bounds");
        }
        Ok(r)
    }

    fn cited(&self) -> impl Iterator<Item = &CitedRef> {
        self.findings_of_fact
            .iter()
            .flat_map(|f| f.evidence_refs.iter())
            .chain(self.hypotheses.iter().flat_map(|h| h.evidence_refs.iter()))
            .chain(self.leaning_refs.iter())
    }
}

/// The response schema of a specialist (public).
pub fn report_schema(requests: bool, indicator: bool) -> OutputSchema {
    let cited = json!({"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"});
    let text = json!({"type": "string", "minLength": 1, "maxLength": MAX_REPORT_TEXT});
    let refs =
        |min: usize| json!({"type": "array", "minItems": min, "maxItems": 8, "items": cited});
    let mut props = json!({
        "findings_of_fact": {"type": "array", "maxItems": MAX_REPORT_FACTS, "items": {
            "type": "object", "additionalProperties": false,
            "required": ["claim", "evidence_refs"],
            "properties": {"claim": text, "evidence_refs": refs(1)}}},
        "hypotheses": {"type": "array", "maxItems": MAX_REPORT_HYPOTHESES, "items": {
            "type": "object", "additionalProperties": false,
            "required": ["claim", "status"],
            "properties": {"claim": text,
                "status": {"enum": ["unconfirmed", "supported", "refuted"]},
                "evidence_refs": refs(0)}}},
        "undetermined": {"type": "array", "maxItems": MAX_REPORT_UNDETERMINED, "items": text},
        "leaning": {"enum": ["harmful", "benign", "inconclusive"]},
        "leaning_refs": refs(0),
        "severity_estimate": {"enum": ["info", "low", "medium", "high", "critical", null]},
    });
    let mut required = vec![
        "findings_of_fact",
        "hypotheses",
        "undetermined",
        "leaning",
        "leaning_refs",
        "severity_estimate",
    ];
    if requests {
        let mut item = json!({"type": "object", "additionalProperties": false,
            "required": ["capability", "reason"],
            "properties": {
                "capability": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$"},
                "reason": text}});
        if indicator {
            item["properties"]["indicator"] = json!({"type": "string", "minLength": 1,
                "maxLength": sfd_contracts::triage::MAX_REQUEST_INDICATOR_CHARS});
        }
        props["evidence_requests"] =
            json!({"type": "array", "maxItems": MAX_REPORT_REQUESTS, "items": item});
        required.push("evidence_requests");
    }
    let name = match (requests, indicator) {
        (false, _) => "specialist_report",
        (true, false) => "specialist_report_requests",
        (true, true) => "specialist_report_requests_indicator",
    };
    OutputSchema::new(
        name,
        json!({"type": "object", "additionalProperties": false, "required": required,
            "properties": props}),
        Classification::Public,
    )
    .expect("the specialist report schema compiles")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportFact {
    pub claim: String,
    pub evidence_refs: Vec<EvidenceId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportHypothesis {
    pub claim: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceId>,
}

/// A specialist report after the host's checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedReport {
    pub facts: Vec<ReportFact>,
    pub hypotheses: Vec<ReportHypothesis>,
    pub undetermined: Vec<String>,
    pub leaning: Leaning,
    pub leaning_applied: Leaning,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaning_host_facts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaning_evidence: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_estimate: Option<Severity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adjustments: Vec<String>,
    #[serde(default)]
    pub classification: Classification,
}

/// Checks a parsed report against the specialist's own packet.
pub fn validate_report(
    raw: &RawReport,
    packet: &Packet,
    sent: &BTreeSet<String>,
    finding: &Finding,
    relevance: Option<&TimeRange>,
    mandatory: bool,
) -> Result<ValidatedReport, &'static str> {
    for c in raw.cited() {
        if !sent.contains(c.as_str()) || packet.expand(c.as_str()).is_none() {
            return Err("unresolved_citation");
        }
    }
    let usable = |refs: &[CitedRef]| -> (Vec<EvidenceId>, Option<&'static str>) {
        let mut ok = Vec::new();
        let mut failed = None;
        for c in refs {
            let e_refs: Vec<String> = packet
                .expand(c.as_str())
                .unwrap_or_default()
                .into_iter()
                .filter(|e| sent.contains(e))
                .collect();
            if e_refs.is_empty() {
                failed = failed.or(Some("the cited item references no evidence"));
            }
            for e in e_refs {
                match validate::evidence_usable(packet, finding, relevance, &e) {
                    Ok(id) => {
                        if !ok.contains(&id) {
                            ok.push(id);
                        }
                    }
                    Err(why) => failed = failed.or(Some(why)),
                }
            }
        }
        (ok, failed)
    };
    let mut out = ValidatedReport {
        facts: Vec::new(),
        hypotheses: Vec::new(),
        undetermined: Vec::new(),
        leaning: raw.leaning,
        leaning_applied: raw.leaning,
        leaning_host_facts: Vec::new(),
        leaning_evidence: Vec::new(),
        severity_estimate: raw.severity_estimate,
        adjustments: Vec::new(),
        classification: packet.classification,
    };
    for f in &raw.findings_of_fact {
        if let Some(why) = validate::not_operator_text(&f.claim) {
            out.adjustments.push(format!("fact dropped ({why})"));
            continue;
        }
        let claim = untrusted_text(&f.claim, MAX_REPORT_TEXT);
        match usable(&f.evidence_refs) {
            (ids, None) if !ids.is_empty() => out.facts.push(ReportFact {
                claim,
                evidence_refs: ids,
            }),
            (ids, failed) => {
                out.adjustments.push(format!(
                    "fact demoted to an unconfirmed hypothesis: {}",
                    failed.unwrap_or("no evidence")
                ));
                out.hypotheses.push(ReportHypothesis {
                    claim,
                    status: "unconfirmed".into(),
                    evidence_refs: ids,
                });
            }
        }
    }
    for h in &raw.hypotheses {
        if let Some(why) = validate::not_operator_text(&h.claim) {
            out.adjustments.push(format!("hypothesis dropped ({why})"));
            continue;
        }
        let (ids, _) = usable(&h.evidence_refs);
        let status = match h.status {
            HypothesisStatus::Refuted if !ids.is_empty() => "refuted",
            HypothesisStatus::Supported | HypothesisStatus::Confirmed if !ids.is_empty() => {
                "supported"
            }
            HypothesisStatus::Unconfirmed => "unconfirmed",
            _ => {
                out.adjustments
                    .push("hypothesis status lowered to unconfirmed (no usable evidence)".into());
                "unconfirmed"
            }
        };
        if out.hypotheses.len() < MAX_REPORT_FACTS + MAX_REPORT_HYPOTHESES {
            out.hypotheses.push(ReportHypothesis {
                claim: untrusted_text(&h.claim, MAX_REPORT_TEXT),
                status: status.into(),
                evidence_refs: ids,
            });
        }
    }
    for u in &raw.undetermined {
        if validate::not_operator_text(u).is_none() {
            out.undetermined.push(untrusted_text(u, MAX_REPORT_TEXT));
        }
    }
    for c in &raw.leaning_refs {
        if matches!(packet.refs.get(c.as_str()), Some(PacketTarget::HostFact(_))) {
            out.leaning_host_facts.push(c.as_str().to_owned());
        }
    }
    out.leaning_evidence = usable(&raw.leaning_refs).0;
    let supported = match raw.leaning {
        Leaning::Inconclusive => true,
        Leaning::Benign => !out.leaning_host_facts.is_empty() || !out.leaning_evidence.is_empty(),
        Leaning::Harmful => !out.leaning_evidence.is_empty(),
    };
    if !supported {
        out.leaning_applied = Leaning::Inconclusive;
        out.adjustments.push(format!(
            "{} leaning counted as inconclusive: no cited part supports it",
            raw.leaning.as_str()
        ));
    } else if mandatory && raw.leaning == Leaning::Benign {
        out.leaning_applied = Leaning::Inconclusive;
        out.adjustments.push(
            "benign leaning counted as inconclusive: a model cannot dismiss a mandatory-rule finding"
                .into(),
        );
    }
    out.adjustments.truncate(16);
    let size = |r: &ValidatedReport| serde_json::to_vec(r).map_or(usize::MAX, |v| v.len());
    let mut trimmed = 0usize;
    while size(&out) > MAX_REPORT_BYTES {
        if out.undetermined.pop().is_none()
            && out.hypotheses.pop().is_none()
            && out.facts.pop().is_none()
        {
            break;
        }
        trimmed += 1;
    }
    if trimmed > 0 {
        out.adjustments.push(format!(
            "{trimmed} entr(ies) dropped to fit the report size bound"
        ));
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Share {
    pub tokens: u64,
    pub model_calls: u32,
    pub tool_calls: u32,
    pub wall_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Division {
    pub lead: Share,
    pub specialist: Share,
    pub specialists: u32,
}

pub fn divide(remaining: Share, selected: u32, cfg: &SwarmConfig) -> Division {
    let pct = u64::from(cfg.lead_reserve_percent.clamp(10, 50));
    let lead = Share {
        tokens: (remaining.tokens * pct / 100).max(1).min(remaining.tokens),
        model_calls: 1,
        tool_calls: 0,
        wall_seconds: remaining.wall_seconds * pct / 100,
    };
    let pool_tokens = remaining.tokens - lead.tokens;
    let pool_wall = remaining.wall_seconds - lead.wall_seconds;
    let rounds = cfg.specialist_rounds.clamp(1, 2);
    let mut n = selected.min(remaining.model_calls);
    while n > 0 && pool_tokens / u64::from(n) < MIN_SPECIALIST_TOKENS {
        n -= 1;
    }
    if n == 0 {
        return Division {
            lead,
            specialist: Share::default(),
            specialists: 0,
        };
    }
    let parallel = u64::from(cfg.max_parallel.clamp(1, n));
    Division {
        lead,
        specialist: Share {
            tokens: pool_tokens / u64::from(n),
            model_calls: (remaining.model_calls / n).clamp(1, rounds),
            tool_calls: remaining.tool_calls / n,
            wall_seconds: (pool_wall * parallel / (u64::from(n) * u64::from(rounds))).max(1),
        },
        specialists: n,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialistStatus {
    Pending,
    NeedsRound,
    Valid,
    InvalidOutput,
    Failed,
    TimedOut,
    Skipped,
}

impl SpecialistStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::NeedsRound => "needs_round",
            Self::Valid => "valid",
            Self::InvalidOutput => "invalid_output",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Skipped => "skipped",
        }
    }

    pub fn settled(self) -> bool {
        !matches!(self, Self::Pending | Self::NeedsRound)
    }
}

/// One specialist's row: who it was, what it used and what came of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Specialist {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackId>,
    pub selected_for: String,
    pub share: Share,
    pub status: SpecialistStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub model_calls: u32,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub tool_calls: u32,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<ValidatedReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<EvidenceRequest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Specialist {
    pub fn tokens(&self) -> u64 {
        self.input_tokens + self.output_tokens
    }
}

/// A dispatched round whose results are not yet checkpointed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRound {
    pub round: u32,
    pub keys: BTreeMap<String, String>,
    pub dispatches: u32,
    pub started_at: DateTime<Utc>,
}

/// The swarm's durable state on an investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmState {
    pub stage: String,
    pub started_at: DateTime<Utc>,
    pub engaged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_engaged_reason: Option<String>,
    pub specialists: Vec<Specialist>,
    pub quorum: u32,
    pub lead_share: Share,
    #[serde(default)]
    pub rounds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingRound>,
    #[serde(default)]
    pub reports_complete: bool,
    #[serde(default)]
    pub disagreement: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disagreements: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lead_disagreements: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

impl SwarmState {
    pub fn valid(&self) -> impl Iterator<Item = &Specialist> {
        self.specialists
            .iter()
            .filter(|s| s.status == SpecialistStatus::Valid && s.report.is_some())
    }

    /// The lead's turn: the swarm is engaged at `stage` and every report is in.
    pub fn lead_due(&self, stage: &str) -> bool {
        self.engaged && self.reports_complete && self.stage == stage && self.outcome.is_none()
    }

    /// The decision at `stage` was (or is being) made by the lead.
    pub fn lead_stage(&self, stage: &str) -> bool {
        self.engaged
            && self.reports_complete
            && self.stage == stage
            && self.outcome.as_deref() != Some("quorum_not_met")
    }

    /// Settles the reports: recomputes the host's view of where they disagree.
    pub fn settle(&mut self) {
        let mut by: BTreeMap<Leaning, Vec<&str>> = BTreeMap::new();
        for s in self.valid() {
            if let Some(r) = &s.report {
                by.entry(r.leaning_applied).or_default().push(&s.role);
            }
        }
        let harmful = by.get(&Leaning::Harmful).cloned().unwrap_or_default();
        let benign = by.get(&Leaning::Benign).cloned().unwrap_or_default();
        let mut out = Vec::new();
        if !harmful.is_empty() && !benign.is_empty() {
            out.push(format!(
                "leaning: {} lean harmful, {} lean benign",
                harmful.join(", "),
                benign.join(", ")
            ));
        }
        let estimates: Vec<(&str, Severity)> = self
            .valid()
            .filter_map(|s| Some((s.role.as_str(), s.report.as_ref()?.severity_estimate?)))
            .collect();
        if let (Some(lo), Some(hi)) = (
            estimates.iter().min_by_key(|(_, s)| *s),
            estimates.iter().max_by_key(|(_, s)| *s),
        ) && (hi.1 as i32 - lo.1 as i32) >= 2
        {
            out.push(format!(
                "severity: {} estimates {}, {} estimates {}",
                lo.0,
                lo.1.as_str(),
                hi.0,
                hi.1.as_str()
            ));
        }
        self.disagreement = !harmful.is_empty() && !benign.is_empty();
        self.disagreements = out;
        self.reports_complete = self.specialists.iter().all(|s| s.status.settled());
    }
}

impl PartialOrd for Leaning {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Leaning {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (*self as u8).cmp(&(*other as u8))
    }
}

/// The report parts and the host's summary the lead packet is built from.
pub fn lead_parts(state: &SwarmState) -> (Value, Vec<LeadReport>) {
    let mut reports = Vec::new();
    let mut team = Vec::new();
    let mut n = 0usize;
    for s in &state.specialists {
        let Some(r) = s
            .report
            .as_ref()
            .filter(|_| s.status == SpecialistStatus::Valid)
        else {
            team.push(json!({"role": s.role, "status": s.status.as_str(), "report": null}));
            continue;
        };
        n += 1;
        let pref = format!("s{n}");
        team.push(json!({"role": s.role, "status": "valid", "report": pref,
            "leaning": r.leaning_applied.as_str()}));
        let mut facts = Vec::new();
        let fact_json: Vec<Value> = r
            .facts
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let sub = format!("{pref}.f{}", i + 1);
                facts.push((sub.clone(), f.evidence_refs.clone()));
                json!({"ref": sub, "claim": f.claim, "evidence_items": f.evidence_refs.len()})
            })
            .collect();
        reports.push(LeadReport {
            packet_ref: pref,
            data: json!({
                "role": s.role,
                "leaning": r.leaning_applied.as_str(),
                "leaning_rests_on_host_facts": r.leaning_host_facts,
                "severity_estimate": r.severity_estimate.map(|x| x.as_str()),
                "facts": fact_json,
                "hypotheses": r.hypotheses.iter().map(|h| json!({
                    "claim": h.claim, "status": h.status})).collect::<Vec<_>>(),
                "undetermined": r.undetermined,
            }),
            classification: r.classification,
            facts,
        });
    }
    let summary = json!({
        "note": "written by the host: which specialists reported and how the host counts their leanings; report text is in the specialist_report parts and is untrusted",
        "team": team,
        "valid_reports": n,
        "quorum": state.quorum,
        "specialists_disagree": state.disagreement,
        "host_found_disagreements": state.disagreements,
        "disposition_note": if state.disagreement {
            "the host refuses a likely_benign recommendation while specialists disagree on harmful versus benign"
        } else {
            "a likely_benign recommendation is checked by the host against its own rules"
        },
    });
    (summary, reports)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> SelectionInput {
        SelectionInput {
            pack: "network-security".into(),
            primary_signals: vec!["network-security.outbound-volume".into()],
            offered: vec![
                ("flow_summary".into(), "network".into()),
                ("entity_history".into(), "sfd".into()),
                ("knowledge_lookup".into(), "sfd".into()),
            ],
            ..SelectionInput::default()
        }
    }

    #[test]
    fn roles_that_work_from_context_parts_are_told_which_refs_carry_evidence() {
        for id in BUILTIN_ROLES {
            let text = builtin(id).unwrap().instruction;
            assert_eq!(text.contains(FACT_CITATION_RULE), id != NETWORK, "{id}");
            assert!(text.starts_with("Role: "), "{id}");
        }
    }

    #[test]
    fn selection_is_a_function_of_the_finding_shape() {
        let cfg = SwarmConfig::default();
        let ids = |i: &SelectionInput| -> Vec<String> {
            select(&cfg, i, &[])
                .into_iter()
                .map(|s| s.spec.id)
                .collect()
        };
        assert_eq!(ids(&input()), ["network", "historian"]);
        let mut i = input();
        i.has_indicators = true;
        i.has_host_facts = true;
        i.related_signals = vec!["identity.impossible-travel".into(), "cloud.iam-key".into()];
        assert_eq!(
            ids(&i),
            ["network", "historian", "identity_endpoint", "cloud"]
        );
        let mut ai = SelectionInput {
            pack: "ai-operations".into(),
            primary_signals: vec!["ai-operations.new-tool-use".into()],
            entity_types: vec!["agent".into()],
            ..SelectionInput::default()
        };
        assert_eq!(ids(&ai), ["ai_operations"]);
        ai.has_context = true;
        assert_eq!(ids(&ai), ["ai_operations", "historian"]);
        let mut only = cfg.clone();
        only.roles = vec!["historian".into()];
        assert_eq!(
            select(&only, &i, &[])
                .into_iter()
                .map(|s| s.spec.id)
                .collect::<Vec<_>>(),
            ["historian"]
        );
    }

    #[test]
    fn a_pack_role_is_selected_by_signal_prefix_and_keeps_its_own_capabilities() {
        let role = RoleSpec {
            id: "backup-jobs".into(),
            pack: Some(PackId::new("network-security").unwrap()),
            instruction: "Role: backup specialist.".into(),
            instruction_classification: Classification::Internal,
            signals: vec!["network-security.outbound".into()],
            entity_types: Vec::new(),
            capabilities: vec!["flow_summary".into(), "not_offered".into()],
        };
        let cfg = SwarmConfig::default();
        let picked = select(&cfg, &input(), std::slice::from_ref(&role));
        assert_eq!(
            picked
                .iter()
                .map(|s| s.spec.id.as_str())
                .collect::<Vec<_>>(),
            ["network", "backup-jobs", "historian"]
        );
        assert_eq!(role.capability_subset(&input().offered), ["flow_summary"]);
        let mut other = input();
        other.primary_signals = vec!["network-security.dns-tunnelling".into()];
        assert!(
            select(&cfg, &other, std::slice::from_ref(&role))
                .iter()
                .all(|s| s.spec.id != "backup-jobs")
        );
        let mut off = cfg.clone();
        off.pack_roles = false;
        assert!(
            select(&off, &input(), &[role])
                .iter()
                .all(|s| s.spec.pack.is_none())
        );
    }

    #[test]
    fn capability_subsets_are_disjoint_where_it_matters() {
        let offered = input().offered;
        let caps = |id: &str| builtin(id).unwrap().capability_subset(&offered);
        assert_eq!(caps(NETWORK), ["entity_history", "flow_summary"]);
        assert_eq!(caps(CLOUD), ["entity_history"]);
        assert_eq!(caps(THREAT_INTEL), ["knowledge_lookup"]);
        assert_eq!(caps(HISTORIAN), ["entity_history"]);
    }

    #[test]
    fn a_stored_report_is_bounded_in_bytes() {
        use crate::packet::{PacketInput, PacketSchema};
        let packet = crate::packet::build(&PacketInput {
            investigation_id: "inv_1",
            stage: "deep",
            finding: None,
            finding_revision: None,
            observations: Vec::new(),
            entities: Vec::new(),
            evidence: Vec::new(),
            capabilities: Vec::new(),
            already_run: Vec::new(),
            allowed_steps: vec!["report"],
            prior: None,
            instructions: "",
            instruction_classification: Classification::Public,
            instruction_name: "t",
            limits: crate::config::PacketLimits::default(),
            include_entity_baselines: false,
            include_related_observations: false,
            related_entity_observations: Vec::new(),
            related_note: None,
            host_context: Vec::new(),
            host_context_classification: Classification::Public,
            host_facts: Vec::new(),
            disposition_offered: false,
            priority_lowering: Vec::new(),
            knowledge: Vec::new(),
            indicator_selection: false,
            proposed_facts_offered: false,
            preamble: None,
            role: Some("network"),
            incident: None,
            schema: PacketSchema::Specialist { requests: false },
        });
        let long = "\u{1F512}".repeat(MAX_REPORT_TEXT - 2) + " x";
        let raw = RawReport::parse(
            &json!({
                "hypotheses": (0..6).map(|_| json!({"claim": long, "status": "unconfirmed"})).collect::<Vec<_>>(),
                "undetermined": (0..6).map(|_| long.clone()).collect::<Vec<_>>(),
                "leaning": "inconclusive",
            })
            .to_string(),
        )
        .unwrap();
        let finding: Finding = serde_json::from_value(json!({
            "schema_version": "1.0", "finding_id": "fnd_1", "revision": 1, "tenant_id": "t",
            "pack_id": "network-security", "type": "a.b", "title": "t", "summary": "s",
            "severity": "high", "confidence": {"level": "medium", "calibrated": false},
            "status": "open", "entities": [{"type": "host", "id": "h"}],
            "first_observed_at": "2026-12-01T00:00:00Z", "last_observed_at": "2026-12-01T00:10:00Z",
            "evidence_refs": [], "analysis_state": "pending", "dedupe_key": "k",
            "classification": "internal", "created_at": "2026-12-01T00:10:00Z"
        }))
        .unwrap();
        let r = validate_report(&raw, &packet, &BTreeSet::new(), &finding, None, false).unwrap();
        assert!(serde_json::to_vec(&r).unwrap().len() <= MAX_REPORT_BYTES);
        assert!(r.hypotheses.len() + r.undetermined.len() < 12);
        assert!(r.adjustments.iter().any(|a| a.contains("size bound")));
    }

    #[test]
    fn budget_is_divided_lead_first() {
        let cfg = SwarmConfig::default();
        let rem = Share {
            tokens: 40_000,
            model_calls: 12,
            tool_calls: 9,
            wall_seconds: 400,
        };
        let d = divide(rem, 4, &cfg);
        assert_eq!(d.lead.tokens, 10_000);
        assert_eq!(d.lead.wall_seconds, 100);
        assert_eq!(d.specialists, 4);
        assert_eq!(d.specialist.tokens, 7_500);
        assert_eq!(d.specialist.model_calls, 2);
        assert_eq!(d.specialist.tool_calls, 2);
        assert_eq!(d.specialist.wall_seconds, 75);
        let tight = divide(
            Share {
                tokens: 2_000,
                model_calls: 3,
                ..rem
            },
            4,
            &cfg,
        );
        assert_eq!(tight.specialists, 2);
        assert_eq!(tight.specialist.model_calls, 1);
        assert_eq!(divide(Share { tokens: 400, ..rem }, 4, &cfg).specialists, 0);
    }
}
