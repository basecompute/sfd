//! The data-egress policy gate (spec 9.4 "Before each request ... evaluate data classification and
//! permitted destinations outside the model", 9.5, 14).

use serde::{Deserialize, Serialize};
use sfd_connectors::NetworkMode;
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sfd_contracts::escalation::{DataPolicyOutcome, DataPolicyResult};
use sfd_contracts::{
    Classification, EffectiveClassification, EvidenceId, PackId, TenantId, TrustZone,
};
use std::collections::{BTreeMap, BTreeSet};

use crate::config::{PolicyConfig, ProjectionConfig, UnknownHandling};
use crate::content::{ContentPart, Message};
use crate::provider::{
    ApprovedEmbed, ApprovedGenerate, ApprovedRerank, RouteTarget, SentMessage, SentPart,
    SentToolResult,
};
use crate::request::{EmbedRequest, GenerateRequest, RerankRequest};

/// Default per-zone ceilings when no policy sets one.
pub const DEFAULT_CEILINGS: Ceilings = Ceilings {
    local: EffectiveClassification::Restricted,
    private_datacentre: EffectiveClassification::Confidential,
    external_hosted: EffectiveClassification::Internal,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ceilings {
    pub local: EffectiveClassification,
    pub private_datacentre: EffectiveClassification,
    pub external_hosted: EffectiveClassification,
}

impl Ceilings {
    pub fn for_zone(&self, z: TrustZone) -> EffectiveClassification {
        match z {
            TrustZone::Local => self.local,
            TrustZone::PrivateDatacentre => self.private_datacentre,
            TrustZone::ExternalHosted => self.external_hosted,
        }
    }

    fn min(a: Self, b: Self) -> Self {
        Self {
            local: a.local.min(b.local),
            private_datacentre: a.private_datacentre.min(b.private_datacentre),
            external_hosted: a.external_hosted.min(b.external_hosted),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectivePolicy {
    pub applied: Vec<String>,
    pub allowed_providers: Option<BTreeSet<String>>,
    pub allow_external: bool,
    pub unknown: UnknownHandling,
    pub ceilings: Ceilings,
    pub projections: Vec<ProjectionConfig>,
}

impl EffectivePolicy {
    pub fn compose(
        policies: &BTreeMap<String, PolicyConfig>,
        tenant: &TenantId,
        pack: Option<&PackId>,
    ) -> Self {
        let applicable: Vec<(&String, &PolicyConfig)> = policies
            .iter()
            .filter(|(id, p)| {
                id.as_str() == "default"
                    || id.as_str() == tenant.as_str()
                    || pack.is_some_and(|pk| id.as_str() == pk.as_str())
                    || p.tenants.contains(tenant)
                    || pack.is_some_and(|pk| p.packs.contains(pk))
            })
            .collect();
        let mut out = Self {
            applied: applicable.iter().map(|(id, _)| (*id).clone()).collect(),
            allowed_providers: None,
            allow_external: false,
            unknown: UnknownHandling::DenyExternal,
            ceilings: DEFAULT_CEILINGS,
            projections: Vec::new(),
        };
        let mut external: Option<bool> = None;
        let mut unknown: Option<UnknownHandling> = None;
        let mut ceilings: Option<Ceilings> = None;
        let mut projections: Option<Vec<ProjectionConfig>> = None;
        for (_, p) in &applicable {
            if let Some(list) = &p.allowed_providers {
                let set: BTreeSet<String> = list.iter().cloned().collect();
                out.allowed_providers = Some(match out.allowed_providers.take() {
                    None => set,
                    Some(prev) => prev.intersection(&set).cloned().collect(),
                });
            }
            if let Some(e) = p.allow_external {
                external = Some(external.unwrap_or(true) && e);
            }
            if let Some(u) = p.unknown_classification {
                unknown = Some(unknown.map_or(u, |prev| prev.max(u)));
            }
            if let Some(c) = &p.max_classification {
                let this = Ceilings {
                    local: c.local.unwrap_or(DEFAULT_CEILINGS.local),
                    private_datacentre: c
                        .private_datacentre
                        .unwrap_or(DEFAULT_CEILINGS.private_datacentre),
                    external_hosted: c
                        .external_hosted
                        .unwrap_or(DEFAULT_CEILINGS.external_hosted),
                };
                ceilings = Some(ceilings.map_or(this, |prev| Ceilings::min(prev, this)));
            }
            if let Some(list) = &p.projections {
                projections = Some(match projections.take() {
                    None => list.clone(),
                    Some(prev) => prev.into_iter().filter(|x| list.contains(x)).collect(),
                });
            }
        }
        out.allow_external = external.unwrap_or(false);
        out.unknown = unknown.unwrap_or(UnknownHandling::DenyExternal);
        out.ceilings = ceilings.unwrap_or(DEFAULT_CEILINGS);
        out.projections = projections.unwrap_or_default();
        out
    }

    pub fn most_restrictive(a: &Self, b: &Self) -> Self {
        let allowed_providers = match (&a.allowed_providers, &b.allowed_providers) {
            (None, None) => None,
            (Some(x), None) | (None, Some(x)) => Some(x.clone()),
            (Some(x), Some(y)) => Some(x.intersection(y).cloned().collect()),
        };
        let mut applied = a.applied.clone();
        for p in &b.applied {
            if !applied.contains(p) {
                applied.push(p.clone());
            }
        }
        Self {
            applied,
            allowed_providers,
            allow_external: a.allow_external && b.allow_external,
            unknown: a.unknown.max(b.unknown),
            ceilings: Ceilings::min(a.ceilings, b.ceilings),
            projections: a
                .projections
                .iter()
                .filter(|p| b.projections.contains(p))
                .cloned()
                .collect(),
        }
    }

    /// Stable hash of the composed policy, for cache keys and records.
    pub fn fingerprint(&self) -> String {
        let v = serde_json::to_value(self).unwrap_or_default();
        sha256_hex(canonical_json(&v).as_bytes())[..32].to_owned()
    }

    fn projection_for(
        &self,
        part: &ContentPart,
        ceiling: EffectiveClassification,
    ) -> Option<&ProjectionConfig> {
        if !matches!(part.body(), crate::content::PartBody::Fields(_)) {
            return None;
        }
        let kind = part.source().kind();
        self.projections
            .iter()
            .find(|p| p.sources.iter().any(|s| s == kind) && p.result_class <= ceiling)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOutcome {
    Allowed,
    AllowedMinimised,
    Denied,
}

/// Why the gate denied a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum DenyReason {
    #[error("the provider is disabled")]
    ProviderDisabled,
    #[error("the provider has been revoked")]
    ProviderRevoked,
    #[error("runtime.network_mode is local-only; external-hosted inference is not permitted")]
    NetworkModeLocalOnly,
    #[error("external inference is not allowed by the applicable policies {policies:?}")]
    ExternalNotAllowed { policies: Vec<String> },
    #[error("provider {provider} is not in allowed_providers of the applicable policies")]
    ProviderNotAllowed { provider: String },
    #[error(
        "part {part} ({source_kind}) is {classification}, above the {ceiling:?} ceiling for this \
         destination, and is essential"
    )]
    EssentialPartAboveCeiling {
        part: usize,
        source_kind: String,
        classification: Classification,
        ceiling: EffectiveClassification,
    },
    #[error("part {part} ({source_kind}) is unclassified and policy forbids sending it here")]
    UnknownClassification { part: usize, source_kind: String },
    #[error("message {message} would be empty after minimisation")]
    MessageEmptied { message: usize },
    #[error("nothing would be sent")]
    NothingToSend,
}

impl DenyReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ProviderDisabled => "provider_disabled",
            Self::ProviderRevoked => "provider_revoked",
            Self::NetworkModeLocalOnly => "network_mode_local_only",
            Self::ExternalNotAllowed { .. } => "external_not_allowed",
            Self::ProviderNotAllowed { .. } => "provider_not_allowed",
            Self::EssentialPartAboveCeiling { .. } => "essential_part_above_ceiling",
            Self::UnknownClassification { .. } => "unknown_classification",
            Self::MessageEmptied { .. } => "message_emptied",
            Self::NothingToSend => "nothing_to_send",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PartAction {
    Sent,
    Projected {
        projection: String,
        result: EffectiveClassification,
    },
    Dropped,
    Blocked,
}

/// What the gate did with one labelled element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartDecision {
    pub index: usize,
    pub source_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<EvidenceId>,
    pub classification: Classification,
    pub bytes: usize,
    #[serde(flatten)]
    pub action: PartAction,
}

/// A recorded gate decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub outcome: PolicyOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<DenyReason>,
    pub policies: Vec<String>,
    pub policy_fingerprint: String,
    pub target: RouteTarget,
    pub network_mode: NetworkMode,
    pub ceiling: EffectiveClassification,
    pub input_classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_classification: Option<Classification>,
    pub parts: Vec<PartDecision>,
    /// Counts replacing `parts` when a record must be shrunk to its storage bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parts_summary: Option<PartsSummary>,
}

/// Per-part decisions reduced to counts (see [`PolicyDecision::summarise_parts`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PartsSummary {
    pub total: usize,
    pub total_bytes: usize,
    pub counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_blocked: Option<usize>,
}

impl PolicyDecision {
    pub fn is_allowed(&self) -> bool {
        self.outcome != PolicyOutcome::Denied
    }

    /// Replaces the per-part list with counts (keeps evidence ids only in the usage record).
    pub fn summarise_parts(&mut self) {
        if self.parts.is_empty() {
            return;
        }
        let mut sum = PartsSummary {
            total: self.parts.len(),
            ..PartsSummary::default()
        };
        for p in &self.parts {
            sum.total_bytes += p.bytes;
            let action = match &p.action {
                PartAction::Sent => "sent",
                PartAction::Projected { .. } => "projected",
                PartAction::Dropped => "dropped",
                PartAction::Blocked => "blocked",
            };
            *sum.counts
                .entry(format!("{}/{action}", p.source_kind))
                .or_default() += 1;
            if p.action == PartAction::Blocked && sum.first_blocked.is_none() {
                sum.first_blocked = Some(p.index);
            }
        }
        self.parts = Vec::new();
        self.parts_summary = Some(sum);
    }

    /// The contract form.
    pub fn data_policy_result(&self) -> DataPolicyResult {
        let projections: Vec<&str> = self
            .parts
            .iter()
            .filter_map(|p| match &p.action {
                PartAction::Projected { projection, .. } => Some(projection.as_str()),
                _ => None,
            })
            .collect();
        DataPolicyResult {
            outcome: match self.outcome {
                PolicyOutcome::Allowed => DataPolicyOutcome::Allowed,
                PolicyOutcome::AllowedMinimised => DataPolicyOutcome::AllowedWithRedaction,
                PolicyOutcome::Denied => DataPolicyOutcome::Blocked,
            },
            classification: self
                .sent_classification
                .unwrap_or(self.input_classification),
            redaction_profile: if projections.is_empty() {
                None
            } else {
                Some(projections.join(","))
            },
        }
    }
}

/// The destination as the registry knows it, for the gate.
#[derive(Debug, Clone)]
pub struct GateDestination {
    pub target: RouteTarget,
    pub enabled: bool,
    pub revoked: bool,
}

struct Ctx<'a> {
    policy: &'a EffectivePolicy,
    zone: TrustZone,
    ceiling: EffectiveClassification,
    parts: Vec<PartDecision>,
    minimised: bool,
    deny: Option<DenyReason>,
    sent: Vec<Classification>,
}

enum Verdict {
    Send(SentPart),
    Dropped,
    Denied,
}

impl Ctx<'_> {
    fn label_ok(&self, c: Classification) -> Result<(), bool> {
        if c.is_unknown() {
            match self.policy.unknown {
                UnknownHandling::Deny => return Err(true),
                UnknownHandling::DenyExternal if self.zone == TrustZone::ExternalHosted => {
                    return Err(true);
                }
                _ => {}
            }
        }
        if c.permits(self.ceiling) {
            Ok(())
        } else {
            Err(false)
        }
    }

    fn part(&mut self, p: &ContentPart, force_essential: bool) -> Verdict {
        let index = self.parts.len();
        let mut rec = PartDecision {
            index,
            source_kind: p.source().kind().to_owned(),
            evidence_id: p.source().evidence_id().cloned(),
            classification: p.classification(),
            bytes: p.byte_len(),
            action: PartAction::Sent,
        };
        let verdict = match self.label_ok(p.classification()) {
            Ok(()) => {
                self.sent.push(p.classification());
                Verdict::Send(SentPart {
                    text: p.render(),
                    classification: p.classification(),
                    source: p.source().clone(),
                })
            }
            Err(unknown_rule) => {
                if let Some(proj) = self.policy.projection_for(p, self.ceiling)
                    && let Some(projected) =
                        p.projected(&proj.keep_fields, proj.result_class.into())
                {
                    rec.action = PartAction::Projected {
                        projection: proj.id.clone(),
                        result: proj.result_class,
                    };
                    self.minimised = true;
                    self.sent.push(projected.classification());
                    Verdict::Send(SentPart {
                        text: projected.render(),
                        classification: projected.classification(),
                        source: p.source().clone(),
                    })
                } else if !force_essential && !p.is_essential() {
                    rec.action = PartAction::Dropped;
                    self.minimised = true;
                    Verdict::Dropped
                } else {
                    rec.action = PartAction::Blocked;
                    if self.deny.is_none() {
                        self.deny = Some(if unknown_rule {
                            DenyReason::UnknownClassification {
                                part: index,
                                source_kind: rec.source_kind.clone(),
                            }
                        } else {
                            DenyReason::EssentialPartAboveCeiling {
                                part: index,
                                source_kind: rec.source_kind.clone(),
                                classification: p.classification(),
                                ceiling: self.ceiling,
                            }
                        });
                    }
                    Verdict::Denied
                }
            }
        };
        self.parts.push(rec);
        verdict
    }

    /// A label on something that can never be dropped or projected.
    fn fixed(&mut self, kind: &str, c: Classification, bytes: usize) {
        let index = self.parts.len();
        let mut rec = PartDecision {
            index,
            source_kind: kind.to_owned(),
            evidence_id: None,
            classification: c,
            bytes,
            action: PartAction::Sent,
        };
        match self.label_ok(c) {
            Ok(()) => self.sent.push(c),
            Err(unknown_rule) => {
                rec.action = PartAction::Blocked;
                if self.deny.is_none() {
                    self.deny = Some(if unknown_rule {
                        DenyReason::UnknownClassification {
                            part: index,
                            source_kind: kind.to_owned(),
                        }
                    } else {
                        DenyReason::EssentialPartAboveCeiling {
                            part: index,
                            source_kind: kind.to_owned(),
                            classification: c,
                            ceiling: self.ceiling,
                        }
                    });
                }
            }
        }
        self.parts.push(rec);
    }
}

/// Steps 1-3 of the procedure.
pub fn destination_check(
    policy: &EffectivePolicy,
    network: NetworkMode,
    dest: &GateDestination,
) -> Result<(), DenyReason> {
    if dest.revoked {
        return Err(DenyReason::ProviderRevoked);
    }
    if !dest.enabled {
        return Err(DenyReason::ProviderDisabled);
    }
    if dest.target.trust_zone == TrustZone::ExternalHosted {
        if network != NetworkMode::External {
            return Err(DenyReason::NetworkModeLocalOnly);
        }
        if !policy.allow_external {
            return Err(DenyReason::ExternalNotAllowed {
                policies: policy.applied.clone(),
            });
        }
    }
    if let Some(list) = &policy.allowed_providers
        && !list.contains(dest.target.provider.as_str())
    {
        return Err(DenyReason::ProviderNotAllowed {
            provider: dest.target.provider.to_string(),
        });
    }
    Ok(())
}

fn decision(
    policy: &EffectivePolicy,
    network: NetworkMode,
    dest: &GateDestination,
    input: Classification,
    ctx: Option<Ctx<'_>>,
    deny: Option<DenyReason>,
) -> PolicyDecision {
    let ceiling = policy.ceilings.for_zone(dest.target.trust_zone);
    let (parts, minimised, sent) = match ctx {
        Some(c) => (c.parts, c.minimised, Some(Classification::join_all(c.sent))),
        None => (Vec::new(), false, None),
    };
    let outcome = if deny.is_some() {
        PolicyOutcome::Denied
    } else if minimised {
        PolicyOutcome::AllowedMinimised
    } else {
        PolicyOutcome::Allowed
    };
    PolicyDecision {
        outcome,
        sent_classification: if deny.is_some() { None } else { sent },
        deny_reason: deny,
        policies: policy.applied.clone(),
        policy_fingerprint: policy.fingerprint(),
        target: dest.target.clone(),
        network_mode: network,
        ceiling,
        input_classification: input,
        parts,
        parts_summary: None,
    }
}

fn new_ctx(policy: &EffectivePolicy, zone: TrustZone) -> Ctx<'_> {
    Ctx {
        policy,
        zone,
        ceiling: policy.ceilings.for_zone(zone),
        parts: Vec::new(),
        minimised: false,
        deny: None,
        sent: Vec::new(),
    }
}

/// Evaluates a generation request for one destination.
pub(crate) fn gate_generate(
    policy: &EffectivePolicy,
    network: NetworkMode,
    dest: &GateDestination,
    req: &GenerateRequest,
) -> (PolicyDecision, Option<ApprovedGenerate>) {
    let input = req.classification();
    if let Err(d) = destination_check(policy, network, dest) {
        return (decision(policy, network, dest, input, None, Some(d)), None);
    }
    let mut cx = new_ctx(policy, dest.target.trust_zone);
    let mut system = Vec::new();
    for p in &req.system {
        if let Verdict::Send(s) = cx.part(p, false) {
            system.push(s);
        }
    }
    let mut messages = Vec::new();
    for (mi, m) in req.messages.iter().enumerate() {
        match m {
            Message::User(parts) => {
                let mut sent = Vec::new();
                for p in parts {
                    if let Verdict::Send(s) = cx.part(p, false) {
                        sent.push(s);
                    }
                }
                if sent.is_empty() && cx.deny.is_none() {
                    cx.deny = Some(DenyReason::MessageEmptied { message: mi });
                }
                messages.push(SentMessage::User(sent));
            }
            Message::Assistant(turn) => {
                let mut sent = Vec::new();
                for p in &turn.parts {
                    if let Verdict::Send(s) = cx.part(p, false) {
                        sent.push(s);
                    }
                }
                if !turn.tool_calls.is_empty() {
                    let bytes = turn
                        .tool_calls
                        .iter()
                        .map(|c| c.name().len() + c.arguments().to_string().len())
                        .sum();
                    cx.fixed("tool_call", turn.tool_call_classification, bytes);
                }
                if sent.is_empty() && turn.tool_calls.is_empty() && cx.deny.is_none() {
                    cx.deny = Some(DenyReason::MessageEmptied { message: mi });
                }
                messages.push(SentMessage::Assistant {
                    parts: sent,
                    tool_calls: turn.tool_calls.clone(),
                });
            }
            Message::ToolResults(results) => {
                let mut sent = Vec::new();
                for r in results {
                    if let Verdict::Send(s) = cx.part(&r.part, true) {
                        sent.push(SentToolResult {
                            call_id: r.call_id.clone(),
                            part: s,
                            is_error: r.is_error,
                        });
                    }
                }
                messages.push(SentMessage::ToolResults(sent));
            }
        }
    }
    for t in &req.tools {
        cx.fixed("tool_definition", t.classification(), t.byte_len());
    }
    if let Some(s) = &req.output_schema {
        cx.fixed("output_schema", s.classification(), s.byte_len());
    }
    if messages.is_empty() && cx.deny.is_none() {
        cx.deny = Some(DenyReason::NothingToSend);
    }
    if let Some(d) = cx.deny.take() {
        return (
            decision(policy, network, dest, input, Some(cx), Some(d)),
            None,
        );
    }
    let classification = Classification::join_all(cx.sent.iter().copied());
    let approved = ApprovedGenerate {
        target: dest.target.clone(),
        system,
        messages,
        tools: req.tools.clone(),
        output_schema: req.output_schema.clone(),
        max_output_tokens: req.max_output_tokens,
        sampling: req.sampling,
        classification,
    };
    (
        decision(policy, network, dest, input, Some(cx), None),
        Some(approved),
    )
}

/// Evaluates an embedding request.
pub(crate) fn gate_embed(
    policy: &EffectivePolicy,
    network: NetworkMode,
    dest: &GateDestination,
    req: &EmbedRequest,
) -> (PolicyDecision, Option<ApprovedEmbed>) {
    let input = req.classification();
    if let Err(d) = destination_check(policy, network, dest) {
        return (decision(policy, network, dest, input, None, Some(d)), None);
    }
    let mut cx = new_ctx(policy, dest.target.trust_zone);
    let mut inputs = Vec::new();
    for p in &req.inputs {
        if let Verdict::Send(s) = cx.part(p, true) {
            inputs.push(s);
        }
    }
    if inputs.is_empty() && cx.deny.is_none() {
        cx.deny = Some(DenyReason::NothingToSend);
    }
    if let Some(d) = cx.deny.take() {
        return (
            decision(policy, network, dest, input, Some(cx), Some(d)),
            None,
        );
    }
    let classification = Classification::join_all(cx.sent.iter().copied());
    let approved = ApprovedEmbed {
        target: dest.target.clone(),
        inputs,
        classification,
    };
    (
        decision(policy, network, dest, input, Some(cx), None),
        Some(approved),
    )
}

/// Evaluates a rerank request.
pub(crate) fn gate_rerank(
    policy: &EffectivePolicy,
    network: NetworkMode,
    dest: &GateDestination,
    req: &RerankRequest,
) -> (PolicyDecision, Option<ApprovedRerank>) {
    let input = req.classification();
    if let Err(d) = destination_check(policy, network, dest) {
        return (decision(policy, network, dest, input, None, Some(d)), None);
    }
    let mut cx = new_ctx(policy, dest.target.trust_zone);
    let query = match cx.part(&req.query, true) {
        Verdict::Send(s) => Some(s),
        _ => None,
    };
    let mut documents = Vec::new();
    for p in &req.documents {
        if let Verdict::Send(s) = cx.part(p, true) {
            documents.push(s);
        }
    }
    if documents.is_empty() && cx.deny.is_none() {
        cx.deny = Some(DenyReason::NothingToSend);
    }
    let (Some(query), None) = (query, cx.deny.clone()) else {
        let d = cx.deny.take().unwrap_or(DenyReason::NothingToSend);
        return (
            decision(policy, network, dest, input, Some(cx), Some(d)),
            None,
        );
    };
    let classification = Classification::join_all(cx.sent.iter().copied());
    let approved = ApprovedRerank {
        target: dest.target.clone(),
        query,
        documents,
        top_n: req.top_n,
        classification,
    };
    (
        decision(policy, network, dest, input, Some(cx), None),
        Some(approved),
    )
}

pub fn preview_generate(
    policy: &EffectivePolicy,
    network: NetworkMode,
    dest: &GateDestination,
    req: &GenerateRequest,
) -> PolicyDecision {
    gate_generate(policy, network, dest, req).0
}
