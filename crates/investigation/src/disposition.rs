//! The host's rules for a model stage's `likely_benign` and `low_priority` recommendations.

use chrono::{DateTime, Utc};
use sfd_contracts::finding::{Disposition, DispositionKind, DispositionSource, DispositionState};
use sfd_contracts::triage::DispositionRecommendation;
use sfd_contracts::{Finding, InvestigationId, Observation, ObservationId, StageId, TenantId};
use sfd_state::{ChangeRecords, Findings, ObservationQuery, Observations, WriteTx};

use crate::config::BenignDispositionConfig;
use crate::error::Result;
use crate::facts::{self, Thresholds};
use crate::model::DispositionOutcome;
use crate::packet::HostFactKind;
use crate::query::ReaderVisibility;

/// Observations on the subject entity the contradiction check reads at most.
pub const CONTRADICTION_CHECK_LIMIT: usize = 64;

/// What the engine passes in.
pub struct Context<'a> {
    pub tenant: &'a TenantId,
    pub cfg: &'a BenignDispositionConfig,
    pub vis: &'a ReaderVisibility,
    pub mandatory: bool,
    pub observation_refs: &'a [ObservationId],
    pub investigation_id: &'a InvestigationId,
    pub stage: StageId,
    pub stage_label: &'a str,
    pub call: u32,
    pub model: Option<String>,
    pub host_facts: &'a [(String, HostFactKind)],
    pub final_decision: bool,
    pub now: DateTime<Utc>,
    pub swarm_refusal: Option<&'static str>,
    pub lowering: &'a crate::config::PriorityLoweringConfig,
    /// The decision's own citations that resolved to stored evidence.
    pub resolved: &'a [(String, sfd_contracts::EvidenceId)],
    pub sent_evidence: &'a [sfd_contracts::EvidenceId],
    pub severity_estimate: Option<sfd_contracts::Severity>,
    pub uncertainty: sfd_contracts::Uncertainty,
}

/// Keys whose values the host, a detector or a ruleset wrote.
const HOST_AUTHORED_KEYS: &[&str] = &[
    "attributes.signature",
    "attributes.category",
    "attributes.note",
    "attributes.action",
    "kind",
    "event_time",
    "rule_id",
    "rule_origin",
    "rule_version",
    "sigma_id",
    "detection_tier",
    "value_type",
    "mode",
    "field",
    "aggregate",
    "direction",
    "coverage",
];

async fn instruction_like_text(
    tx: &mut WriteTx,
    ctx: &Context<'_>,
    observations: &[Observation],
) -> Result<Option<String>> {
    for o in observations {
        let mut v = serde_json::Value::Object(o.attributes.clone());
        v["observed_value"] = o.observed_value.clone().unwrap_or_default();
        v["entities"] = o.entities.iter().map(|e| e.id.as_str()).collect();
        if let Some(p) = crate::untrusted::scan(&v, HOST_AUTHORED_KEYS) {
            return Ok(Some(format!("observation {} ({p})", o.observation_id)));
        }
    }
    let set = sfd_state::EvidenceStore::get_many(tx, ctx.tenant, ctx.sent_evidence).await?;
    for rec in set.records {
        let Some(x) = &rec.excerpt else { continue };
        let v = serde_json::to_value(x).unwrap_or_default();
        if let Some(p) = crate::untrusted::scan(&v, HOST_AUTHORED_KEYS) {
            return Ok(Some(format!("evidence {} ({p})", rec.evidence_id)));
        }
    }
    Ok(None)
}

/// Another open finding of medium severity or higher, at normal priority, on the same entity.
async fn other_open_finding(
    tx: &mut WriteTx,
    tenant: &TenantId,
    finding: &Finding,
    occurrence: &Observation,
) -> Result<Option<sfd_contracts::FindingId>> {
    use sfd_contracts::{FindingStatus, Severity};
    let Some(entity) = facts::subject_of(finding, occurrence) else {
        return Ok(None);
    };
    let filter = sfd_state::FindingFilter {
        statuses: vec![
            FindingStatus::Open,
            FindingStatus::Acknowledged,
            FindingStatus::Investigating,
        ],
        severities: vec![Severity::Medium, Severity::High, Severity::Critical],
        entity: Some(entity),
        ..Default::default()
    };
    let page = Findings::list(tx, tenant, &filter, Default::default(), None, 16).await?;
    Ok(page
        .items
        .into_iter()
        .find(|o| o.finding_id != finding.finding_id && o.priority.is_normal())
        .map(|o| o.finding_id))
}

/// The `low_priority` rules: every bound is checked and every failure recorded.
async fn evaluate_low_priority(
    tx: &mut WriteTx,
    ctx: &Context<'_>,
    finding: Option<&Finding>,
    rec: &DispositionRecommendation,
    mut outcome: DispositionOutcome,
    observations: &[Observation],
) -> Result<Evaluation> {
    let cfg = ctx.lowering;
    let mut failed: Vec<String> = Vec::new();
    let mut detail: Option<String> = None;
    outcome.kind = Some(DispositionKind::LowPriority.as_str().to_owned());
    outcome.activity_class = rec.activity_class.map(|c| c.as_str().to_owned());
    outcome.fact_refs = rec
        .evidence_refs
        .iter()
        .take(sfd_contracts::triage::MAX_DISPOSITION_FACT_REFS)
        .map(|c| crate::packet::bound_str(c.as_str(), 64))
        .collect();
    if !cfg.enabled {
        failed.push("disabled".into());
    }
    if !ctx.final_decision {
        failed.push("not_a_final_decision".into());
    }
    if ctx.mandatory {
        failed.push("mandatory_rule".into());
    }
    if let Some(why) = ctx.swarm_refusal {
        failed.push(why.into());
    }
    let mut evidence = Vec::new();
    match rec.activity_class {
        None => failed.push("incomplete_recommendation".into()),
        Some(c) if !cfg.classes.contains(&c) => failed.push("class_not_allowed".into()),
        Some(_) => {}
    }
    if rec.evidence_refs.is_empty() {
        failed.push("incomplete_recommendation".into());
    }
    for r in &rec.evidence_refs {
        let found: Vec<_> = ctx
            .resolved
            .iter()
            .filter(|(k, _)| k == r.as_str())
            .map(|(_, e)| e.clone())
            .collect();
        if found.is_empty() {
            failed.push("evidence_not_cited".into());
            detail = Some(format!(
                "{} is not a citation of this decision that holds stored evidence",
                crate::packet::bound_str(r.as_str(), 64)
            ));
        }
        evidence.extend(found);
    }
    evidence.sort();
    evidence.dedup();
    if ctx
        .severity_estimate
        .zip(finding)
        .is_some_and(|(s, f)| s > f.severity)
    {
        failed.push("severity_raise_proposed".into());
    }
    if matches!(
        ctx.uncertainty,
        sfd_contracts::Uncertainty::High | sfd_contracts::Uncertainty::Unknown
    ) {
        failed.push("uncertain".into());
    }
    match finding {
        None => failed.push("no_finding".into()),
        Some(f) => {
            if f.severity > cfg.max_severity {
                failed.push("severity_above_limit".into());
            }
            if let Some(why) =
                sfd_findings::disposition::guard_low_priority(tx, ctx.tenant, f).await?
            {
                failed.push(why.into());
            }
            if cfg.require_no_concurrent_finding
                && let Some(occ) = facts::occurrence_of(observations)
            {
                if let Some(why) = concurrent_finding(tx, ctx.tenant, f, occ).await? {
                    failed.push(why.into());
                }
                if let Some(other) = other_open_finding(tx, ctx.tenant, f, occ).await? {
                    failed.push("other_open_finding_on_entity".into());
                    detail.get_or_insert(format!("finding {other}"));
                }
            }
        }
    }
    if cfg.refuse_instruction_like_text
        && let Some(where_) = instruction_like_text(tx, ctx, observations).await?
    {
        failed.push("instruction_like_text".into());
        detail.get_or_insert(where_);
    }
    failed.dedup();
    let (Some(f), Some(class), true) = (finding, rec.activity_class, failed.is_empty()) else {
        outcome.reason = failed.first().cloned().unwrap_or_else(|| "refused".into());
        outcome.checks_failed = failed;
        outcome.detail = detail;
        return Ok(Evaluation {
            outcome,
            disposition: None,
        });
    };
    outcome.honoured = true;
    outcome.reason = "honoured".into();
    outcome.basis = Some(format!("model_assessment ({})", class.as_str()));
    Ok(Evaluation {
        outcome,
        disposition: Some(Disposition {
            kind: DispositionKind::LowPriority,
            state: DispositionState::Active,
            basis: sfd_contracts::finding::DispositionBasis::ModelAssessment {
                activity_class: class,
                evidence_refs: evidence,
                severity: f.severity,
            },
            recommended_by: DispositionSource {
                stage: ctx.stage.clone(),
                model: ctx.model.clone(),
                investigation_id: Some(ctx.investigation_id.clone()),
            },
            fact_ref: rec.evidence_refs[0].as_str().to_owned(),
            set_at: ctx.now,
            confirmed: None,
            cleared: None,
        }),
    })
}

/// The host's answer: the outcome to record, and the disposition to write if honoured.
#[derive(Debug, Clone, PartialEq)]
pub struct Evaluation {
    pub outcome: DispositionOutcome,
    pub disposition: Option<Disposition>,
}

type FactVerdict = (
    String,
    std::result::Result<sfd_contracts::finding::DispositionBasis, &'static str>,
    Option<Option<String>>,
);

fn fact_order(r: &str) -> (u8, u32) {
    let n = r.get(1..).and_then(|x| x.parse().ok()).unwrap_or(0);
    (u8::from(!r.starts_with('k')), n)
}

async fn concurrent_finding(
    tx: &mut WriteTx,
    tenant: &TenantId,
    finding: &Finding,
    occurrence: &Observation,
) -> Result<Option<&'static str>> {
    let Some(entity) = facts::subject_of(finding, occurrence) else {
        return Ok(None);
    };
    let found = Observations::find(
        tx,
        tenant,
        &ObservationQuery {
            entity: Some(entity),
            entity_type: None,
            signal_types: Vec::new(),
            window: facts::episode_of(finding, occurrence),
            limit: CONTRADICTION_CHECK_LIMIT + 1,
        },
    )
    .await?;
    if found.len() > CONTRADICTION_CHECK_LIMIT {
        return Ok(Some("contradiction_check_incomplete"));
    }
    let mut checked: Vec<sfd_contracts::FindingId> = vec![finding.finding_id.clone()];
    for o in &found {
        let Some(other) = sfd_findings::attached_finding(tx, tenant, &o.observation_id).await?
        else {
            continue;
        };
        if checked.contains(&other) {
            continue;
        }
        checked.push(other.clone());
        if Findings::get(tx, tenant, &other)
            .await?
            .is_some_and(|f| !f.status.is_closed())
        {
            return Ok(Some("concurrent_finding_on_entity"));
        }
    }
    Ok(None)
}

/// Applies the rules (module docs) to `rec` for `finding`.
pub async fn evaluate(
    tx: &mut WriteTx,
    ctx: &Context<'_>,
    finding: Option<&Finding>,
    rec: Option<&DispositionRecommendation>,
) -> Result<Evaluation> {
    let th = Thresholds::from(ctx.cfg);
    let mut outcome = DispositionOutcome {
        at: ctx.now,
        stage: ctx.stage_label.to_owned(),
        call: ctx.call,
        model: ctx.model.clone(),
        recommended: rec.is_some(),
        fact_refs: rec
            .map(|r| {
                r.fact_refs
                    .iter()
                    .take(sfd_contracts::triage::MAX_DISPOSITION_FACT_REFS)
                    .map(|c| crate::packet::bound_str(c.as_str(), 64))
                    .collect()
            })
            .unwrap_or_default(),
        kind: None,
        activity_class: None,
        checks_failed: Vec::new(),
        honoured: false,
        reason: "not_recommended".into(),
        basis: None,
        detail: None,
        host_facts: Vec::new(),
    };
    let mut observations = Vec::new();
    for id in ctx.observation_refs {
        if let Some(o) = Observations::get(tx, ctx.tenant, id).await? {
            observations.push(o);
        }
    }
    let occurrence = facts::occurrence_of(&observations).cloned();
    let mut ordered: Vec<&(String, HostFactKind)> = ctx.host_facts.iter().collect();
    ordered.sort_by_key(|(r, _)| fact_order(r));
    let mut verdicts: Vec<FactVerdict> = Vec::new();
    if let (Some(f), Some(occ)) = (finding, occurrence.as_ref()) {
        for (r, kind) in ordered {
            let (verdict, peer) = match kind {
                HostFactKind::Recurrence => {
                    match facts::recurrence(
                        tx,
                        ctx.tenant,
                        f,
                        occ,
                        ctx.observation_refs,
                        ctx.vis,
                        &th,
                    )
                    .await?
                    {
                        None => (Err("no_history"), None),
                        Some(fact) => (
                            fact.supports(&th).map(|()| fact.basis(&th)),
                            Some(fact.peer.clone()),
                        ),
                    }
                }
                HostFactKind::ChangeRecord { change_id } => {
                    let v = if !ctx.cfg.change_records {
                        Err("change_records_disabled")
                    } else {
                        match ChangeRecords::get(tx, ctx.tenant, change_id).await? {
                            None => Err("change_record_missing"),
                            Some(record) => match facts::subject_of(f, occ) {
                                None => Err("change_does_not_cover_entity"),
                                Some(entity) => facts::change_supports(
                                    &record,
                                    &entity,
                                    &facts::episode_of(f, occ),
                                    &ctx.cfg.context_sources,
                                    crate::config::chrono_of(ctx.cfg.max_change_window),
                                )
                                .map(|()| {
                                    facts::ChangeFact {
                                        packet_ref: r.clone(),
                                        contains_episode: false,
                                        record,
                                    }
                                    .basis()
                                }),
                            },
                        }
                    };
                    (v, None)
                }
            };
            outcome.host_facts.push((
                r.clone(),
                match &verdict {
                    Ok(_) => "supports".to_owned(),
                    Err(why) => (*why).to_owned(),
                },
            ));
            verdicts.push((r.clone(), verdict, peer));
        }
    }
    let Some(rec) = rec else {
        return Ok(Evaluation {
            outcome,
            disposition: None,
        });
    };
    if rec.kind == DispositionKind::LowPriority {
        return evaluate_low_priority(tx, ctx, finding, rec, outcome, &observations).await;
    }
    let refuse = |mut o: DispositionOutcome, reason: &str, detail: Option<String>| Evaluation {
        outcome: {
            o.reason = reason.to_owned();
            o.detail = detail;
            o
        },
        disposition: None,
    };
    if !ctx.cfg.enabled {
        return Ok(refuse(outcome, "disabled", None));
    }
    if !ctx.final_decision {
        return Ok(refuse(outcome, "not_a_final_decision", None));
    }
    let Some(f) = finding else {
        return Ok(refuse(outcome, "no_finding", None));
    };
    if ctx.mandatory {
        return Ok(refuse(outcome, "mandatory_rule", None));
    }
    if let Some(why) = sfd_findings::disposition::guard(tx, ctx.tenant, f).await? {
        return Ok(refuse(outcome, why, None));
    }
    if let Some(why) = ctx.swarm_refusal {
        return Ok(refuse(outcome, why, None));
    }
    let named: Vec<&FactVerdict> = verdicts
        .iter()
        .filter(|(r, _, _)| rec.fact_refs.iter().any(|c| c.as_str() == r))
        .collect();
    if named.is_empty() {
        let detail = format!(
            "named {}; host facts sent with the packet: {}",
            if outcome.fact_refs.is_empty() {
                "nothing".to_owned()
            } else {
                outcome.fact_refs.join(",")
            },
            if ctx.host_facts.is_empty() {
                "none".to_owned()
            } else {
                ctx.host_facts
                    .iter()
                    .map(|(r, _)| r.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            }
        );
        return Ok(refuse(outcome, "no_host_fact_cited", Some(detail)));
    }
    let Some((fact_ref, Ok(basis), peer)) = named.iter().find(|(_, v, _)| v.is_ok()).copied()
    else {
        let (r, v, _) = named[0];
        let why = v.as_ref().err().copied().unwrap_or("unsupported");
        return Ok(refuse(outcome, why, Some(format!("host fact {r}"))));
    };
    if let Some(recurring) = peer {
        let ledger = sfd_findings::read_ledger(tx, ctx.tenant, &f.finding_id).await?;
        let other = ledger.as_ref().is_some_and(|l| {
            l.peers_overflow || l.peers.iter().any(|p| Some(p) != recurring.as_ref())
        });
        if other {
            return Ok(refuse(
                outcome,
                "contradicting_destination_on_finding",
                Some(format!("host fact {fact_ref}")),
            ));
        }
    }
    if let Some(occ) = occurrence.as_ref()
        && let Some(why) = concurrent_finding(tx, ctx.tenant, f, occ).await?
    {
        return Ok(refuse(outcome, why, Some(format!("host fact {fact_ref}"))));
    }
    outcome.honoured = true;
    outcome.reason = "honoured".into();
    outcome.basis = Some(format!("{} ({fact_ref})", basis.kind_str()));
    Ok(Evaluation {
        outcome,
        disposition: Some(Disposition {
            kind: DispositionKind::LikelyBenign,
            state: DispositionState::Active,
            basis: basis.clone(),
            recommended_by: DispositionSource {
                stage: ctx.stage.clone(),
                model: ctx.model.clone(),
                investigation_id: Some(ctx.investigation_id.clone()),
            },
            fact_ref: fact_ref.clone(),
            set_at: ctx.now,
            confirmed: None,
            cleared: None,
        }),
    })
}
