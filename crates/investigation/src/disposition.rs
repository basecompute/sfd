//! The host's rules for a model stage's `likely_benign` recommendation.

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
