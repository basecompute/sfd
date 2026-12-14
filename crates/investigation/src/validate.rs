//! Validation of model decisions against the incident packet, and their translation into a
//! [`FindingUpdate`] the host applies (spec 9.3 step 6, 9.5).

use chrono::{DateTime, Utc};
use sfd_contracts::common::TimeRange;
use sfd_contracts::finding::{
    ConfidenceUpdate, Fact, FindingUpdate, Hypothesis, HypothesisStatus, SeverityUpdate,
};
use sfd_contracts::triage::{FindingDraft, TriageDecision};
use sfd_contracts::{
    Classification, Confidence, ConfidenceLevel, EvidenceAvailability, EvidenceId, Finding,
    InvestigationId, Severity, Uncertainty,
};
use std::collections::{BTreeMap, BTreeSet};

use crate::config::SeverityLimits;
use crate::packet::{Packet, PacketTarget, bound_str, finding_text};

/// Why a decision was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    UnresolvedCitation(String),
}

impl Rejection {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnresolvedCitation(_) => "unresolved_citation",
        }
    }
}

/// Resolves every citation of `d` against the packet and the refs that were sent.
pub fn resolve_citations(
    d: &TriageDecision,
    packet: &Packet,
    sent_refs: &BTreeSet<String>,
) -> Result<Vec<(String, EvidenceId)>, Rejection> {
    let mut out: Vec<(String, EvidenceId)> = Vec::new();
    for c in d.cited_refs() {
        let r = c.as_str();
        if !sent_refs.contains(r) {
            return Err(Rejection::UnresolvedCitation(bound_str(r, 64)));
        }
        let Some(e_refs) = packet.expand(r) else {
            return Err(Rejection::UnresolvedCitation(bound_str(r, 64)));
        };
        for e in e_refs.iter().filter(|e| sent_refs.contains(*e)) {
            if let Some(PacketTarget::Evidence { evidence_id, .. }) = packet.evidence(e)
                && !out.iter().any(|(k, id)| k == r && id == evidence_id)
            {
                out.push((r.to_owned(), evidence_id.clone()));
            }
        }
    }
    Ok(out)
}

/// The facts the validator accepted and what it demoted.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DraftResult {
    pub update: FindingUpdate,
    pub validated_facts: usize,
    pub demoted_facts: usize,
    pub notes: Vec<String>,
    pub dropped: Vec<(String, String)>,
    pub demoted: Vec<(String, String)>,
    pub actions_added: Vec<String>,
    pub adjustments: Vec<String>,
}

pub fn decision_vocabulary_or_refs(text: &str) -> bool {
    matches!(
        not_operator_text(text),
        Some("decision vocabulary, not an action or claim" | "only packet references" | "empty")
    )
}

pub fn not_operator_text(text: &str) -> Option<&'static str> {
    let t = text.trim();
    if t.is_empty() {
        return Some("empty");
    }
    let words: Vec<&str> = t.split_whitespace().collect();
    let token = |w: &str| {
        w.trim_matches(|c: char| {
            matches!(
                c,
                ',' | '.' | ';' | '`' | '"' | '\'' | '[' | ']' | '(' | ')'
            )
        })
        .to_owned()
    };
    let is_ident = |w: &str| {
        !w.is_empty()
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
    };
    let is_ref = |w: &str| {
        let mut cs = w.chars();
        matches!(
            cs.next(),
            Some('e' | 'o' | 'f' | 'c' | 'g' | 'h' | 'k' | 'n' | 'p' | 'r' | 'x' | 'z')
        ) && cs.clone().next().is_some()
            && cs.all(|c| c.is_ascii_digit())
    };
    const VOCAB: &[&str] = &[
        "dismiss",
        "emit_finding",
        "gather_evidence",
        "request_escalation",
        "abstain",
    ];
    let lower = t.to_ascii_lowercase();
    if VOCAB.iter().any(|v| {
        lower == *v
            || lower
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .all(|w| w.is_empty() || VOCAB.contains(&w))
    }) {
        return Some("decision vocabulary, not an action or claim");
    }
    if words.len() == 1 && is_ident(&token(words[0])) {
        return Some("a bare identifier or enum value, not an action or claim");
    }
    if words.iter().all(|w| is_ref(&token(w))) {
        return Some("only packet references");
    }
    None
}

/// Context for translating a draft.
pub struct DraftContext<'a> {
    pub finding: &'a Finding,
    pub packet: &'a Packet,
    pub resolved: &'a BTreeMap<String, EvidenceId>,
    pub investigation_id: &'a InvestigationId,
    pub relevance: Option<TimeRange>,
    pub limits: SeverityLimits,
    pub mandatory: bool,
    pub rule_severity: Option<Severity>,
    pub classification: Classification,
}

fn evidence_ok(ctx: &DraftContext<'_>, r: &str) -> Result<EvidenceId, &'static str> {
    evidence_usable(ctx.packet, ctx.finding, ctx.relevance.as_ref(), r)
}

pub fn evidence_usable(
    packet: &Packet,
    finding: &Finding,
    relevance: Option<&TimeRange>,
    r: &str,
) -> Result<EvidenceId, &'static str> {
    let Some(PacketTarget::Evidence {
        evidence_id,
        entities,
        time_range,
        availability,
    }) = packet.evidence(r)
    else {
        return Err("not evidence");
    };
    if !matches!(
        availability,
        EvidenceAvailability::Available
            | EvidenceAvailability::Partial
            | EvidenceAvailability::Stale
    ) {
        return Err("evidence unavailable");
    }
    if !entities.iter().any(|e| finding.entities.contains(e)) {
        return Err("evidence does not concern the finding's entities");
    }
    if let (Some(scope), Some(t)) = (relevance, time_range)
        && !(scope.overlaps(t) || scope.contains(t.start))
    {
        return Err("evidence outside the investigation's time scope");
    }
    Ok(evidence_id.clone())
}

fn level_steps(from: Severity, to: Severity) -> i32 {
    let idx = |s: Severity| Severity::ALL.iter().position(|x| *x == s).unwrap_or(0) as i32;
    idx(to) - idx(from)
}

fn step(from: Severity, delta: i32) -> Severity {
    let i = Severity::ALL.iter().position(|x| *x == from).unwrap_or(0) as i32;
    Severity::ALL[(i + delta).clamp(0, 4) as usize]
}

pub fn severity_change(
    current: Severity,
    estimate: Option<Severity>,
    validated_facts: usize,
    limits: SeverityLimits,
    mandatory: bool,
    rule_severity: Option<Severity>,
) -> (Option<Severity>, Option<String>) {
    let Some(est) = estimate else {
        return (None, None);
    };
    if est == current {
        return (None, None);
    }
    if validated_facts == 0 {
        return (
            None,
            Some(format!(
                "severity estimate {} ignored: no validated fact supports a change",
                est.as_str()
            )),
        );
    }
    let delta = level_steps(current, est);
    let mut allowed = if delta > 0 {
        delta.min(i32::from(limits.max_raise_steps))
    } else {
        delta.max(-i32::from(limits.max_lower_steps))
    };
    if allowed < 0 && mandatory {
        allowed = 0;
    }
    let mut to = step(current, allowed);
    if let Some(floor) = rule_severity {
        let f = floor.min(current);
        if to < f {
            to = f;
        }
    }
    let note = (to != est).then(|| {
        format!(
            "severity estimate {} clamped to {} by policy",
            est.as_str(),
            to.as_str()
        )
    });
    if to == current {
        (None, note)
    } else {
        (Some(to), note)
    }
}

fn confidence_for(u: Uncertainty) -> Option<ConfidenceLevel> {
    match u {
        Uncertainty::Low => Some(ConfidenceLevel::High),
        Uncertainty::Medium => Some(ConfidenceLevel::Medium),
        Uncertainty::High => Some(ConfidenceLevel::Low),
        Uncertainty::Unknown => None,
    }
}

fn one_step(from: ConfidenceLevel, to: ConfidenceLevel) -> ConfidenceLevel {
    use ConfidenceLevel::*;
    let idx = |c: ConfidenceLevel| match c {
        Low => 0,
        Medium => 1,
        High => 2,
    };
    let (a, b) = (idx(from), idx(to));
    let n = if b > a {
        a + 1
    } else if b < a {
        a - 1
    } else {
        a
    };
    [Low, Medium, High][n]
}

/// Translates an `emit_finding` draft into an update of the existing finding.
pub fn draft_update(
    ctx: &DraftContext<'_>,
    d: &TriageDecision,
    draft: &FindingDraft,
    stage: &str,
) -> DraftResult {
    let mut res = DraftResult::default();
    let resolve_all = |refs: &[sfd_contracts::CitedRef]| -> Vec<EvidenceId> {
        let mut v: Vec<EvidenceId> = Vec::new();
        for c in refs {
            for e in ctx.packet.expand(c.as_str()).unwrap_or_default() {
                if let Some(PacketTarget::Evidence { evidence_id, .. }) = ctx.packet.evidence(&e)
                    && ctx.resolved.values().any(|x| x == evidence_id)
                    && !v.contains(evidence_id)
                {
                    v.push(evidence_id.clone());
                }
            }
        }
        v
    };
    let mut cited: Vec<EvidenceId> = Vec::new();

    for f in &draft.facts {
        if let Some(why) = not_operator_text(&f.claim) {
            res.dropped.push(("facts".into(), why.into()));
            continue;
        }
        let mut ok_refs = Vec::new();
        let mut failed: Option<&'static str> = None;
        for c in &f.evidence_refs {
            let e_refs = ctx.packet.expand(c.as_str()).unwrap_or_default();
            if e_refs.is_empty() {
                failed = failed.or(Some("the cited item references no evidence"));
            }
            for e in e_refs {
                match evidence_ok(ctx, &e) {
                    Ok(id) => {
                        if !ok_refs.contains(&id) {
                            ok_refs.push(id);
                        }
                    }
                    Err(why) => failed = failed.or(Some(why)),
                }
            }
        }
        let claim = finding_text(&f.claim, sfd_findings::MAX_CLAIM_CHARS);
        match failed {
            None if !ok_refs.is_empty() => {
                cited.extend(ok_refs.iter().cloned());
                res.update.add_facts.push(Fact {
                    claim,
                    evidence_refs: ok_refs,
                });
                res.validated_facts += 1;
            }
            _ => {
                res.demoted_facts += 1;
                res.notes.push(format!(
                    "fact demoted to an unconfirmed hypothesis: {}",
                    failed.unwrap_or("no evidence")
                ));
                res.demoted
                    .push((claim.clone(), failed.unwrap_or("no evidence").to_owned()));
                cited.extend(ok_refs.iter().cloned());
                res.update.add_hypotheses.push(Hypothesis {
                    claim,
                    status: HypothesisStatus::Unconfirmed,
                    evidence_refs: ok_refs,
                });
            }
        }
    }
    let existing: BTreeSet<&str> = ctx
        .finding
        .hypotheses
        .iter()
        .map(|h| h.claim.as_str())
        .collect();
    for h in &draft.hypotheses {
        if let Some(why) = not_operator_text(&h.claim) {
            res.dropped.push(("hypotheses".into(), why.into()));
            continue;
        }
        let claim = finding_text(&h.claim, sfd_findings::MAX_CLAIM_CHARS);
        if existing.contains(claim.as_str()) {
            res.notes
                .push("hypothesis matching an existing claim not re-labelled".into());
            continue;
        }
        let refs: Vec<EvidenceId> = resolve_all(&h.evidence_refs);
        let status = match h.status {
            HypothesisStatus::Confirmed => {
                let to = if refs.is_empty() {
                    HypothesisStatus::Unconfirmed
                } else {
                    HypothesisStatus::Supported
                };
                let msg = format!(
                    "hypothesis status `confirmed` capped at `{}` (model output is unverified)",
                    if refs.is_empty() {
                        "unconfirmed"
                    } else {
                        "supported"
                    }
                );
                res.notes.push(msg.clone());
                res.adjustments.push(msg);
                to
            }
            HypothesisStatus::Refuted | HypothesisStatus::Supported if refs.is_empty() => {
                res.adjustments.push(format!(
                    "hypothesis status `{}` lowered to `unconfirmed` (no resolvable cited evidence)",
                    if h.status == HypothesisStatus::Refuted { "refuted" } else { "supported" }
                ));
                HypothesisStatus::Unconfirmed
            }
            other => other,
        };
        cited.extend(refs.iter().cloned());
        res.update.add_hypotheses.push(Hypothesis {
            claim,
            status,
            evidence_refs: refs,
        });
    }
    match not_operator_text(&draft.summary) {
        Some(why) => res.dropped.push(("summary".into(), why.into())),
        None => {
            res.update.summary = Some(finding_text(
                &draft.summary,
                sfd_findings::MAX_SUMMARY_CHARS,
            ))
        }
    }
    let kept_actions: Vec<&String> = draft
        .recommended_actions
        .iter()
        .filter(|a| {
            match not_operator_text(a).or_else(|| {
                (a.split_whitespace().count() < 3).then_some("too short to be an operator action")
            }) {
                Some(why) => {
                    res.dropped.push(("recommended_actions".into(), why.into()));
                    false
                }
                None => true,
            }
        })
        .collect();
    if !kept_actions.is_empty() {
        let mut actions = ctx.finding.recommended_actions.clone();
        for a in kept_actions {
            let a = finding_text(a, sfd_findings::MAX_CLAIM_CHARS);
            if !actions.contains(&a) {
                res.actions_added.push(a.clone());
                actions.push(a);
            }
        }
        actions.truncate(16);
        res.update.recommended_actions = Some(actions);
    }
    let (sev, note) = severity_change(
        ctx.finding.severity,
        d.severity_estimate,
        res.validated_facts,
        ctx.limits,
        ctx.mandatory,
        ctx.rule_severity,
    );
    if let Some(n) = note {
        res.notes.push(n);
    }
    let fact_refs: Vec<EvidenceId> = res
        .update
        .add_facts
        .iter()
        .flat_map(|f| f.evidence_refs.clone())
        .collect();
    if let Some(to) = sev {
        res.update.severity = Some(SeverityUpdate {
            to,
            reason: bound_str(
                &format!(
                    "Model stage {stage} estimated {} with {} validated fact(s); applied within policy.",
                    d.severity_estimate.map_or("-", |s| s.as_str()),
                    res.validated_facts
                ),
                500,
            ),
            evidence_refs: fact_refs.clone(),
        });
    }
    if res.validated_facts > 0
        && let Some(target) = confidence_for(d.uncertainty)
    {
        let to = one_step(ctx.finding.confidence.level, target);
        if to != ctx.finding.confidence.level {
            res.update.confidence = Some(ConfidenceUpdate {
                to: Confidence::uncalibrated(to),
                reason: format!(
                    "Model stage {stage} reported {} uncertainty with validated evidence (uncalibrated).",
                    serde_json::to_value(d.uncertainty)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default()
                ),
                evidence_refs: fact_refs,
            });
        }
    }
    cited.sort();
    cited.dedup();
    res.update.add_evidence_refs = cited;
    res.update.investigation_id = Some(ctx.investigation_id.clone());
    res.update.classification = Some(ctx.classification);
    res
}

pub fn assessment_hypothesis(
    stage: &str,
    label: &str,
    rationale: &str,
    refs: Vec<EvidenceId>,
) -> Hypothesis {
    Hypothesis {
        claim: finding_text(
            &format!("Model stage {stage} assessment ({label}, unconfirmed): {rationale}"),
            sfd_findings::MAX_CLAIM_CHARS,
        ),
        status: HypothesisStatus::Unconfirmed,
        evidence_refs: refs,
    }
}

/// Deterministic sampling of a dismissal for offline false-negative review.
pub fn sampled(id: &InvestigationId, rate: f64) -> bool {
    if rate <= 0.0 {
        return false;
    }
    if rate >= 1.0 {
        return true;
    }
    let h = sfd_contracts::canonical::sha256_hex(id.as_str().as_bytes());
    let n = u64::from_str_radix(&h[..12], 16).unwrap_or(0);
    (n as f64) / ((1u64 << 48) as f64) < rate
}

/// The relevance window: the scope widened by the lookback on both sides.
pub fn relevance_window(
    scope: Option<&TimeRange>,
    lookback: chrono::Duration,
) -> Option<TimeRange> {
    let s = scope?;
    let start: DateTime<Utc> = s.start - lookback;
    let end: DateTime<Utc> = s.end + lookback;
    TimeRange::new(start, end).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Severity::*;

    #[test]
    fn severity_policy() {
        let l = SeverityLimits {
            max_raise_steps: 1,
            max_lower_steps: 1,
        };
        assert_eq!(
            severity_change(Medium, Some(Critical), 1, l, false, None).0,
            Some(High)
        );
        assert_eq!(
            severity_change(Medium, Some(Critical), 0, l, false, None).0,
            None
        );
        assert_eq!(
            severity_change(High, Some(Low), 1, l, false, None).0,
            Some(Medium)
        );
        assert_eq!(
            severity_change(High, Some(Low), 1, l, true, None).0,
            None,
            "mandatory"
        );
        assert_eq!(
            severity_change(High, Some(Low), 1, l, false, Some(High)).0,
            None,
            "rule floor"
        );
        let strict = SeverityLimits::default();
        assert_eq!(
            severity_change(High, Some(Low), 1, strict, false, None).0,
            None,
            "default: never lower"
        );
    }

    #[test]
    fn sampling_is_deterministic() {
        let id = InvestigationId::new("inv_abc").unwrap();
        assert_eq!(sampled(&id, 0.5), sampled(&id, 0.5));
        assert!(sampled(&id, 1.0));
        assert!(!sampled(&id, 0.0));
        let n = (0..1000)
            .filter(|i| sampled(&InvestigationId::new(format!("inv_{i}")).unwrap(), 0.1))
            .count();
        assert!((50..150).contains(&n), "{n}");
    }
}
