use futures::StreamExt;
use std::collections::BTreeSet;
use std::time::Duration;

use super::*;
use crate::swarm::{
    self, PendingRound, RawReport, RoleSpec, Share, Specialist, SpecialistStatus, SwarmState,
};

/// Crash points of the swarm step.
pub mod points {
    pub const SWARM_INTENT: &str = "swarm.after_intent";
    pub const SWARM_RESULT: &str = "swarm.before_result_commit";
}

struct Dispatch {
    idx: usize,
    role: String,
    packet: Packet,
    key: IdempotencyKey,
    max_out: u32,
    timeout: Duration,
}

type CallResult = std::result::Result<
    std::result::Result<
        sfd_inference::gateway::Completion<sfd_inference::Generation>,
        InferenceFailure,
    >,
    tokio::time::error::Elapsed,
>;

fn pairs(offered: &[Offered]) -> Vec<(String, String)> {
    offered
        .iter()
        .map(|o| (o.capability.name.to_string(), o.capability.scope.clone()))
        .collect()
}

fn subject_key(sel: &Option<Vec<crate::knowledge::ClassifiedIndicator>>) -> Option<String> {
    sel.as_ref().map(|v| {
        v.iter()
            .map(|i| format!("{}:{}", i.kind.as_str(), i.value))
            .collect::<Vec<_>>()
            .join(",")
    })
}

impl Orchestrator {
    pub(super) fn swarm_due(&self, job: &Job) -> bool {
        if job.run.stage.is_none() || job.run.pending_call.is_some() {
            return false;
        }
        let stage = job.stage_label();
        match &job.run.swarm {
            Some(s) => s.engaged && s.stage == stage && !s.reports_complete,
            None => {
                job.cfg.investigations.swarm.enabled
                    && job.run.prior.as_ref().is_none_or(|p| p.stage != stage)
            }
        }
    }

    fn role_spec(&self, job: &Job, s: &Specialist) -> Option<RoleSpec> {
        match &s.pack {
            None => swarm::builtin(&s.role),
            Some(_) => job
                .resolved
                .as_ref()?
                .swarm_roles
                .iter()
                .find(|r| r.id == s.role)
                .cloned(),
        }
    }

    fn role_packet(
        &self,
        job: &Job,
        m: &Material,
        spec: &RoleSpec,
        stage: &str,
        requests: bool,
        max_bytes: usize,
    ) -> Packet {
        let r = job.resolved.as_ref().expect("resolved");
        let v = swarm::view(
            spec,
            &m.observations,
            &m.related,
            &m.evidence,
            &m.host_facts,
            &m.knowledge,
            &pairs(&m.offered),
        );
        let text = if r.instructions.trim().is_empty() {
            spec.instruction.clone()
        } else {
            format!(
                "{}\n\nGuidance the finding's pack wrote for a single investigator follows; use what concerns your role and answer in the report format only.\n\n{}",
                spec.instruction, r.instructions
            )
        };
        let mut input = self.packet_input(job, m, stage);
        let requests = requests && !v.capabilities.is_empty();
        input.capabilities = if requests {
            m.offered
                .iter()
                .filter(|o| {
                    v.capabilities
                        .iter()
                        .any(|c| c == o.capability.name.as_str())
                })
                .map(|o| o.capability.clone())
                .collect()
        } else {
            Vec::new()
        };
        input.indicator_selection = requests
            && input
                .capabilities
                .iter()
                .any(|c| crate::knowledge::indicator_kinds(c.name.as_str()).is_some());
        input.observations = v.observations;
        input.related_entity_observations = v.related;
        input.evidence = v.evidence;
        input.host_facts = v.host_facts;
        input.knowledge = v.knowledge;
        if let Some(types) = &v.entity_types {
            input
                .entities
                .retain(|e| types.iter().any(|t| t == e.entity_type.as_str()));
        }
        input.allowed_steps = if requests {
            vec!["report", "request_evidence"]
        } else {
            vec!["report"]
        };
        input.instructions = &text;
        input.instruction_classification = spec
            .instruction_classification
            .join(r.instruction_classification);
        input.instruction_name = "sfd-swarm-role";
        input.disposition_offered = false;
        input.proposed_facts_offered = false;
        input.preamble = Some((packet::SPECIALIST_PREAMBLE, "sfd-swarm-specialist-preamble"));
        input.role = Some(&spec.id);
        input.schema = packet::PacketSchema::Specialist { requests };
        input.limits.max_packet_bytes = input.limits.max_packet_bytes.min(max_bytes.max(2048));
        packet::build(&input)
    }

    /// The lead's packet: the validated reports and host parts, rebuilt from durable state.
    pub(super) fn lead_packet(
        &self,
        job: &Job,
        m: &Material,
        state: &SwarmState,
        stage: &str,
    ) -> Packet {
        let r = job.resolved.as_ref().expect("resolved");
        let (summary, reports) = swarm::lead_parts(state);
        packet::build_lead(&packet::LeadInput {
            investigation_id: job.id().as_str(),
            stage,
            finding: m.finding.as_ref(),
            finding_revision: m.finding.as_ref().map(|f| f.revision),
            summary,
            reports,
            evidence: m.evidence.clone(),
            host_facts: m.host_facts.clone(),
            // Not offered where the host would refuse it outright: its own thresholds do not
            // support one, or the specialists disagree on harmful versus benign.
            disposition_offered: m.disposition_offered && !state.disagreement,
            incident: m.incident.clone(),
            limits: r.packet.limits,
        })
    }

    pub(super) async fn incident_part(
        &self,
        conn: &mut sfd_state::ReadConn,
        job: &Job,
        finding: &Finding,
    ) -> Result<(Option<packet::IncidentPart>, Vec<String>)> {
        const MAX_SIBLINGS: usize = 8;
        let t = &self.inner.tenant;
        let Some(incident_id) =
            sfd_state::Incidents::of_finding(conn, t, &finding.finding_id, None).await?
        else {
            return Ok((None, Vec::new()));
        };
        let vis = self.visibility(job);
        let mut members = sfd_state::Incidents::members(conn, t, &incident_id).await?;
        members.retain(|m| m.finding_id != finding.finding_id);
        members.sort_by(|a, b| {
            (b.severity, b.last_activity, &a.finding_id).cmp(&(
                a.severity,
                a.last_activity,
                &b.finding_id,
            ))
        });
        let mut rows = Vec::new();
        let mut signals = Vec::new();
        let mut classification = sfd_contracts::Classification::Internal;
        for m in members {
            if rows.len() >= MAX_SIBLINGS {
                break;
            }
            let Some(f) = Findings::get(conn, t, &m.finding_id).await? else {
                continue;
            };
            let granted = vis
                .signals
                .iter()
                .any(|s| s.as_str().starts_with(&format!("{}.", f.pack_id.as_str())));
            if !(vis.sees_finding(&f) || granted) {
                continue;
            }
            let common: Vec<serde_json::Value> = f
                .entities
                .iter()
                .filter(|e| finding.entities.contains(e))
                .take(8)
                .map(|e| serde_json::json!({"type": e.entity_type.as_str(), "id": e.id.as_str()}))
                .collect();
            signals.push(format!("{}.{}", f.pack_id, f.finding_type));
            classification = classification.join(f.classification);
            rows.push(serde_json::json!({
                "finding_type": f.finding_type.as_str(),
                "pack": f.pack_id.as_str(),
                "severity": f.severity.as_str(),
                "status": f.status.as_str(),
                "likely_benign": f.likely_benign_in_force(),
                "entities_in_common": common,
                "linked_by": m.reason.kind.as_str(),
                "first_observed_at": f.first_observed_at.to_rfc3339(),
                "last_observed_at": f.last_observed_at.to_rfc3339(),
            }));
        }
        if rows.is_empty() {
            return Ok((None, Vec::new()));
        }
        signals.sort();
        signals.dedup();
        Ok((
            Some(packet::IncidentPart {
                incident_id: incident_id.clone(),
                data: serde_json::json!({"incident": incident_id, "siblings": rows}),
                classification,
            }),
            signals,
        ))
    }

    fn selection_input(&self, m: &Material) -> swarm::SelectionInput {
        let uniq = |mut v: Vec<String>| {
            v.sort();
            v.dedup();
            v
        };
        swarm::SelectionInput {
            pack: m
                .finding
                .as_ref()
                .map(|f| f.pack_id.to_string())
                .unwrap_or_default(),
            primary_signals: uniq(
                m.observations
                    .iter()
                    .map(|o| o.signal_type.to_string())
                    .collect(),
            ),
            related_signals: uniq(
                m.related
                    .iter()
                    .map(|o| o.signal_type.to_string())
                    .chain(m.sibling_signals.iter().cloned())
                    .collect(),
            ),
            entity_types: uniq(
                m.finding
                    .iter()
                    .flat_map(|f| f.entities.iter())
                    .map(|e| e.entity_type.to_string())
                    .collect(),
            ),
            has_indicators: m.has_indicators,
            has_host_facts: !m.host_facts.is_empty(),
            has_context: !m.knowledge.is_empty() || m.incident.is_some(),
            offered: pairs(&m.offered),
        }
    }

    fn plan(&self, job: &Job, m: &Material, now: DateTime<Utc>) -> SwarmState {
        let cfg = &job.cfg.investigations.swarm;
        let r = job.resolved.as_ref().expect("resolved");
        let stage = job.stage_label();
        let selected = swarm::select(cfg, &self.selection_input(m), &r.swarm_roles);
        let b = &job.inv.budget;
        let remaining = Share {
            tokens: b
                .limits
                .max_model_tokens
                .saturating_sub(b.used.model_tokens),
            model_calls: cfg.max_model_calls,
            tool_calls: b.limits.max_tool_calls.saturating_sub(b.used.tool_calls),
            wall_seconds: b
                .limits
                .max_wall_clock_seconds
                .saturating_sub(b.used.wall_clock_seconds),
        };
        let division = swarm::divide(remaining, selected.len() as u32, cfg);
        let lead_call_left = job.run.model_calls < job.cfg.investigations.triage.max_rounds;
        let not_engaged = if m.finding.is_none() {
            Some("no finding in scope".to_owned())
        } else if (selected.len() as u32) < cfg.min_specialists {
            Some(format!(
                "{} role(s) selected, fewer than min_specialists {}",
                selected.len(),
                cfg.min_specialists
            ))
        } else if !lead_call_left {
            Some("no model call left for a lead (triage.max_rounds)".to_owned())
        } else if division.specialists < cfg.min_specialists {
            Some(format!(
                "the remaining budget carries {} specialist(s), fewer than min_specialists {}",
                division.specialists, cfg.min_specialists
            ))
        } else {
            None
        };
        let engaged = not_engaged.is_none();
        let specialists: Vec<Specialist> = selected
            .into_iter()
            .enumerate()
            .map(|(i, s)| {
                let run = engaged && (i as u32) < division.specialists;
                Specialist {
                    role: s.spec.id.clone(),
                    pack: s.spec.pack.clone(),
                    selected_for: s.reason,
                    share: if run {
                        division.specialist
                    } else {
                        Share::default()
                    },
                    status: if run {
                        SpecialistStatus::Pending
                    } else {
                        SpecialistStatus::Skipped
                    },
                    reason: (!run).then(|| {
                        if engaged {
                            "budget".to_owned()
                        } else {
                            "swarm_not_engaged".to_owned()
                        }
                    }),
                    model: None,
                    model_calls: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    tool_calls: 0,
                    duration_ms: 0,
                    report: None,
                    requests: Vec::new(),
                    notes: Vec::new(),
                }
            })
            .collect();
        SwarmState {
            stage,
            started_at: now,
            engaged,
            not_engaged_reason: not_engaged,
            quorum: cfg.quorum.min(division.specialists.max(1)),
            specialists,
            lead_share: division.lead,
            rounds: 0,
            pending: None,
            reports_complete: false,
            disagreement: false,
            disagreements: Vec::new(),
            lead_disagreements: Vec::new(),
            outcome: None,
        }
    }

    pub(super) async fn swarm(&self, job: &mut Job, shutdown: &CancellationToken) -> Result<Flow> {
        let now = self.now();
        let cfg = job.cfg.clone();
        let sc = cfg.investigations.swarm.clone();
        if self.budget_spent(job, now).await? {
            return Ok(Flow::Yield);
        }
        let Some(prepared) = self.prepare_dispatch(job, now).await? else {
            return Ok(Flow::Yield);
        };
        let m = Box::pin(self.material(job)).await?;
        let stage_label = job.stage_label();
        let repo = self.inner.repo.clone();
        let mut planned_now = false;
        if job.run.swarm.is_none() {
            let state = self.plan(job, &m, now);
            let mut st = step(StepKind::Validation, now, StepOutcome::Succeeded);
            st.escalation_id = job.run.active_escalation.clone();
            st.detail = Some(match &state.not_engaged_reason {
                Some(why) => format!(
                    "swarm not engaged at stage {stage_label}: {why}; the single investigator runs"
                ),
                None => format!(
                    "swarm planned at stage {stage_label}: {}; quorum {}; lead reserve {} tokens, {}s; each specialist {} tokens, {} call(s), {} lookup(s), {}s",
                    state
                        .specialists
                        .iter()
                        .map(|s| format!("{} ({}; {})", s.role, s.selected_for, s.status.as_str()))
                        .collect::<Vec<_>>()
                        .join(", "),
                    state.quorum,
                    state.lead_share.tokens,
                    state.lead_share.wall_seconds,
                    state.specialists.first().map_or(0, |s| s.share.tokens),
                    state.specialists.first().map_or(0, |s| s.share.model_calls),
                    state.specialists.first().map_or(0, |s| s.share.tool_calls),
                    state
                        .specialists
                        .first()
                        .map_or(0, |s| s.share.wall_seconds),
                ),
            });
            job.inv.push_step(st);
            let engaged = state.engaged;
            job.run.swarm = Some(state);
            if !engaged {
                let mut tx = self.inner.store.begin_write().await?;
                repo.bump(&mut tx, "swarm/not_engaged", 1).await?;
                self.commit(job, tx, points::SWARM_INTENT).await?;
                return Ok(Flow::Continue);
            }
            planned_now = true;
        }
        let mut state = job.run.swarm.clone().expect("planned");
        let resuming = state.pending.clone();
        let round = resuming.as_ref().map_or(state.rounds + 1, |p| p.round);
        let want = if round == 1 {
            SpecialistStatus::Pending
        } else {
            SpecialistStatus::NeedsRound
        };

        if let Some(p) = &resuming
            && p.dispatches >= 2
        {
            for s in state.specialists.iter_mut().filter(|s| s.status == want) {
                if round == 2 && s.report.is_some() {
                    s.status = SpecialistStatus::Valid;
                    s.notes
                        .push("second round not dispatched again after a worker loss".into());
                } else {
                    s.status = SpecialistStatus::Failed;
                    s.reason = Some("ambiguous_after_worker_loss".into());
                }
            }
            for last in job
                .inv
                .step_records
                .iter_mut()
                .filter(|s| s.outcome == StepOutcome::InProgress)
            {
                last.outcome = StepOutcome::Ambiguous;
                last.finished_at = Some(now);
                last.detail = Some(format!(
                    "{}; outcome unknown after a worker loss; not dispatched again",
                    last.detail.clone().unwrap_or_default()
                ));
            }
            state.pending = None;
            state.rounds = round;
            state.settle();
            let mut tx = self.inner.store.begin_write().await?;
            repo.bump(&mut tx, "model/ambiguous", 1).await?;
            return self.settle_round(job, tx, state, now).await;
        }

        let base_timeout = job
            .stage_index()
            .and_then(|i| cfg.escalation.stages.get(i))
            .and_then(|s| s.timeout.map(|t| t.0))
            .unwrap_or(cfg.investigations.triage.call_timeout.0);
        let stage_out = job
            .stage_index()
            .map_or(cfg.investigations.triage.max_output_tokens, |i| {
                cfg.escalation.stages[i].max_output_tokens
            });
        let participants = state
            .specialists
            .iter()
            .filter(|s| s.status == want)
            .count();
        let parallel = (sc.max_parallel.max(1) as usize).min(participants.max(1));
        let mut dispatches: Vec<Dispatch> = Vec::new();
        for (idx, s) in state.specialists.iter_mut().enumerate() {
            if s.status != want {
                continue;
            }
            let keep_interim = |s: &mut Specialist, why: &str| {
                if s.report.is_some() {
                    s.status = SpecialistStatus::Valid;
                    s.notes.push(format!("second round not run: {why}"));
                } else {
                    s.status = SpecialistStatus::Skipped;
                    s.reason = Some(why.to_owned());
                }
            };
            let Some(spec) = self.role_spec(job, s) else {
                keep_interim(s, "role_unavailable");
                continue;
            };
            let left = s.share.tokens.saturating_sub(s.tokens());
            if s.model_calls >= s.share.model_calls || left < swarm::MIN_SPECIALIST_TOKENS / 2 {
                keep_interim(s, "budget");
                continue;
            }
            let requests = round == 1 && sc.specialist_rounds >= 2 && s.share.model_calls >= 2;
            let p = self.role_packet(
                job,
                &m,
                &spec,
                &stage_label,
                requests,
                usize::try_from(left.saturating_mul(2)).unwrap_or(usize::MAX),
            );
            let estimate = (p.bytes / 4) as u64;
            let max_out = left
                .saturating_sub(estimate)
                .min(u64::from(stage_out))
                .min(u64::from(self.max_output(job)));
            if max_out < 64 {
                keep_interim(s, "budget_tokens");
                continue;
            }
            let key = match resuming.as_ref().and_then(|p| p.keys.get(&s.role)) {
                Some(k) => IdempotencyKey::new(k.clone())?,
                None => IdempotencyKey::new(format!(
                    "investigation:{}:{}:{}:swarm{}:{}:{}",
                    self.inner.tenant,
                    job.id(),
                    stage_label,
                    round,
                    s.role,
                    sfd_contracts::AttemptId::generate(self.inner.clock.as_ref()).body()
                ))?,
            };
            let per_call = base_timeout
                .min(Duration::from_secs(s.share.wall_seconds.max(1)))
                .max(Duration::from_secs(1));
            dispatches.push(Dispatch {
                idx,
                role: s.role.clone(),
                packet: p,
                key,
                max_out: u32::try_from(max_out).unwrap_or(stage_out),
                timeout: per_call * (parallel as u32),
            });
        }
        if dispatches.is_empty() {
            state.pending = None;
            state.rounds = round;
            state.settle();
            let tx = self.inner.store.begin_write().await?;
            return self.settle_round(job, tx, state, now).await;
        }

        {
            let mut tx = self.inner.store.begin_write().await?;
            if resuming.is_some() {
                for last in job
                    .inv
                    .step_records
                    .iter_mut()
                    .filter(|s| s.outcome == StepOutcome::InProgress)
                {
                    last.outcome = StepOutcome::Ambiguous;
                    last.finished_at = Some(now);
                    last.detail = Some(format!(
                        "{}; outcome unknown after a worker loss; dispatched again with the same idempotency keys",
                        last.detail.clone().unwrap_or_default()
                    ));
                }
                repo.bump(&mut tx, "model/ambiguous", 1).await?;
            }
            state.pending = Some(PendingRound {
                round,
                keys: dispatches
                    .iter()
                    .map(|d| (d.role.clone(), d.key.to_string()))
                    .collect(),
                dispatches: resuming.as_ref().map_or(1, |p| p.dispatches + 1),
                started_at: now,
            });
            job.run.packet_classification = prepared.packet.classification;
            let mut s = step(StepKind::ModelCall, now, StepOutcome::InProgress);
            s.escalation_id = job.run.active_escalation.clone();
            s.input_refs = dispatches.iter().map(|d| d.packet.hash.clone()).collect();
            s.detail = Some(format!(
                "swarm round {round} at stage {stage_label} via role {}: specialists {}; at most {parallel} at once",
                prepared.role,
                dispatches
                    .iter()
                    .map(|d| format!("{} ({} bytes)", d.role, d.packet.bytes))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            job.inv.push_step(s);
            if let Some(e) = &job.run.active_escalation
                && let Some(se) = Escalations::get(&mut tx, &self.inner.tenant, e).await?
                && se
                    .decision
                    .as_ref()
                    .is_some_and(|d| d.status.can_transition_to(EscalationStatus::Dispatched))
            {
                Escalations::set_status(
                    &mut tx,
                    &self.inner.tenant,
                    e,
                    EscalationStatus::Dispatched,
                )
                .await?;
            }
            repo.bump(&mut tx, "model/calls", dispatches.len() as u64)
                .await?;
            repo.bump(&mut tx, "swarm/rounds", 1).await?;
            if planned_now {
                repo.bump(&mut tx, "swarm/engaged", 1).await?;
                sfd_state::AuditLog::append(
                    &mut tx,
                    &self.inner.tenant,
                    sfd_state::NewAuditRecord::new(
                        "investigation",
                        "investigation.swarm.plan",
                        format!("investigation/{}", job.id()),
                        serde_json::json!({
                            "stage": stage_label,
                            "roles": state.specialists.iter().map(|s| serde_json::json!({
                                "role": s.role, "pack": s.pack, "selected_for": s.selected_for,
                                "status": s.status.as_str()})).collect::<Vec<_>>(),
                            "quorum": state.quorum,
                            "lead_share": state.lead_share,
                        }),
                    ),
                )
                .await?;
            }
            job.run.swarm = Some(state.clone());
            self.commit(job, tx, points::SWARM_INTENT).await?;
        }

        let call_cancel = shutdown.child_token();
        let mut calls = Vec::with_capacity(dispatches.len());
        for d in &dispatches {
            let mut opts = CallOptions::new(
                self.inner.tenant.clone(),
                prepared.role.clone(),
                job.run.priority,
            );
            opts.pack = job.inv.scope.pack_id.clone();
            opts.pinned = Some(job.pinned.clone());
            opts.scope_budgets = self.scope_budgets(job);
            opts.idempotency_key = Some(d.key.clone());
            opts.cancel = call_cancel.clone();
            if prepared.gate_only
                && let Some(a) = &prepared.approved
            {
                let until =
                    now + chrono_of(sfd_connectors::ConfigDuration(
                        d.timeout * (dispatches.len() as u32),
                    )) + chrono::Duration::seconds(60);
                opts.grant = self
                    .inner
                    .grants
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .map(|m| m.mint(a, &self.inner.tenant, job.id(), until));
            }
            calls.push((opts, d.packet.request(d.max_out), d.timeout));
        }
        let gw = self.inner.gateway.clone();
        let started = std::time::Instant::now();
        let handle = AbortOnDrop(tokio::spawn(async move {
            futures::stream::iter(calls)
                .map(|(opts, req, timeout)| {
                    let gw = gw.clone();
                    async move {
                        let t0 = std::time::Instant::now();
                        let r = tokio::time::timeout(timeout, gw.generate(opts, req)).await;
                        (r, t0.elapsed())
                    }
                })
                .buffered(parallel)
                .collect::<Vec<(CallResult, Duration)>>()
                .await
        }));
        let fut = async move {
            let mut handle = handle;
            (&mut handle.0).await.ok()
        };
        tokio::pin!(fut);
        let mut operator_cancelled = false;
        let results = loop {
            tokio::select! {
                r = &mut fut => break r,
                _ = tokio::time::sleep(self.inner.poll.cancel_poll) => {
                    let now = self.now();
                    let id = job.id().clone();
                    if !operator_cancelled {
                        let mut conn = self.inner.store.read().await?;
                        if Investigations::is_cancel_requested(&mut conn, &self.inner.tenant, &id).await? {
                            operator_cancelled = true;
                            call_cancel.cancel();
                        }
                    }
                    let mut tx = self.inner.store.begin_write().await?;
                    self.extend_lease(&mut tx, job, now).await?;
                    tx.commit().await?;
                }
            }
        };
        let elapsed = started.elapsed();
        if operator_cancelled {
            let now = self.now();
            for st in job
                .inv
                .step_records
                .iter_mut()
                .filter(|x| x.outcome == StepOutcome::InProgress)
            {
                st.outcome = StepOutcome::Cancelled;
                st.finished_at = Some(now);
                st.detail = Some(format!(
                    "swarm round cancelled by an operator after {} ms",
                    elapsed.as_millis()
                ));
            }
            if let Some(s) = job.run.swarm.as_mut() {
                s.pending = None;
            }
            self.finish_cancelled(job).await?;
            return Ok(Flow::Yield);
        }
        let Some(results) = results else {
            return Err(InvestigationError::Shutdown);
        };
        if shutdown.is_cancelled() && results.iter().any(|(r, _)| !matches!(r, Ok(Ok(_)))) {
            return Err(InvestigationError::Shutdown);
        }

        let now = self.now();
        let finding = m.finding.clone().expect("a swarm has a finding");
        let lookback = chrono::Duration::seconds(
            i64::try_from(
                job.resolved
                    .as_ref()
                    .expect("resolved")
                    .limits
                    .max_query_lookback_seconds,
            )
            .unwrap_or(0),
        );
        let scope = sfd_contracts::common::TimeRange::new(
            finding.first_observed_at,
            finding.last_observed_at,
        )
        .ok();
        let relevance = validate::relevance_window(scope.as_ref(), lookback);
        let mut usage: Vec<(usize, Vec<UsageRecord>)> = Vec::new();
        let mut step_rows: Vec<StepRecord> = Vec::new();
        let mut queue_ms = 0u64;
        for (d, (result, took)) in dispatches.iter().zip(results) {
            let s = &mut state.specialists[d.idx];
            let attempts: Vec<UsageRecord> = match &result {
                Ok(Ok(c)) => c.attempts.clone(),
                Ok(Err(f)) => f.attempts().to_vec(),
                Err(_) => Vec::new(),
            };
            let (ti, to, _, cost) = usage_of(&attempts);
            s.model_calls += 1;
            s.input_tokens += ti;
            s.output_tokens += to;
            s.duration_ms += took.as_millis() as u64;
            let mut row = step(StepKind::ModelCall, now, StepOutcome::Succeeded);
            row.finished_at = Some(now);
            row.escalation_id = job.run.active_escalation.clone();
            row.input_refs = vec![d.packet.hash.clone()];
            row.usage = Some(TokenUsage {
                input_tokens: ti,
                output_tokens: to,
                estimated_cost: Some(cost),
            });
            row.attempt_id = attempts.last().map(|a| a.attempt_id.clone());
            let (status, reason): (SpecialistStatus, Option<String>) = match result {
                Ok(Ok(c)) => {
                    queue_ms = queue_ms.saturating_add(c.queue_time.as_millis() as u64);
                    let g = &c.output;
                    row.model = Some(ModelRef {
                        provider_id: g.target.provider.clone(),
                        model: g.model_reported.clone(),
                        revision: g.model_revision.clone(),
                    });
                    s.model = Some(format!("{}/{}", g.target.provider, g.model_reported));
                    let sent: BTreeSet<String> = d
                        .packet
                        .sent_refs(&sent_indices(&c.attempts, &d.packet))
                        .into_iter()
                        .collect();
                    match RawReport::parse(g.text.trim()).and_then(|raw| {
                        swarm::validate_report(
                            &raw,
                            &d.packet,
                            &sent,
                            &finding,
                            relevance.as_ref(),
                            job.run.mandatory,
                        )
                        .map(|v| (raw, v))
                    }) {
                        Ok((raw, report)) => {
                            let asks = matches!(
                                d.packet.schema,
                                packet::PacketSchema::Specialist { requests: true }
                            ) && !raw.evidence_requests.is_empty();
                            s.report = Some(report);
                            if asks {
                                s.requests = raw.evidence_requests.clone();
                                (SpecialistStatus::NeedsRound, None)
                            } else {
                                if !raw.evidence_requests.is_empty() {
                                    s.notes.push(
                                        "evidence requests ignored: none were offered".into(),
                                    );
                                }
                                (SpecialistStatus::Valid, None)
                            }
                        }
                        Err(code) => (SpecialistStatus::InvalidOutput, Some(code.to_owned())),
                    }
                }
                Ok(Err(f)) => {
                    let (kind, _) = classify(&f);
                    let status = match kind {
                        FailureKind::InvalidOutput => SpecialistStatus::InvalidOutput,
                        FailureKind::Timeout => SpecialistStatus::TimedOut,
                        _ => SpecialistStatus::Failed,
                    };
                    (
                        status,
                        Some(failure_cause(&f).unwrap_or(kind.as_str()).to_owned()),
                    )
                }
                Err(_) => (SpecialistStatus::TimedOut, Some("call_timeout".to_owned())),
            };
            if round == 2 && !matches!(status, SpecialistStatus::Valid) && s.report.is_some() {
                s.status = SpecialistStatus::Valid;
                s.notes.push(format!(
                    "second round {}: {}; the first report stands",
                    status.as_str(),
                    reason.clone().unwrap_or_default()
                ));
            } else {
                s.status = status;
                s.reason = reason.clone();
            }
            row.outcome = match status {
                SpecialistStatus::Valid | SpecialistStatus::NeedsRound => StepOutcome::Succeeded,
                SpecialistStatus::InvalidOutput => StepOutcome::InvalidOutput,
                SpecialistStatus::TimedOut => StepOutcome::TimedOut,
                _ => StepOutcome::Failed,
            };
            row.detail = Some(format!(
                "swarm specialist {} round {round}: {}{}; packet {} bytes, classification {}; call wall {} ms",
                d.role,
                status.as_str(),
                reason.map_or(String::new(), |r| format!(" ({r})")),
                d.packet.bytes,
                d.packet.classification.as_str(),
                took.as_millis()
            ));
            step_rows.push(row);
            usage.push((d.idx, attempts));
        }

        let allowed_all = m.offered.clone();
        let mut batches: Vec<(usize, GatherBatch)> = Vec::new();
        let mut planned: Vec<(String, Option<String>)> = Vec::new();
        let mut global_left = job
            .inv
            .budget
            .limits
            .max_tool_calls
            .saturating_sub(job.inv.budget.used.tool_calls);
        for idx in 0..state.specialists.len() {
            if state.specialists[idx].status != SpecialistStatus::NeedsRound || round != 1 {
                continue;
            }
            let s = state.specialists[idx].clone();
            let caps = self
                .role_spec(job, &s)
                .map(|spec| spec.capability_subset(&pairs(&allowed_all)))
                .unwrap_or_default();
            let allowed: Vec<Offered> = allowed_all
                .iter()
                .filter(|o| caps.iter().any(|c| c == o.capability.name.as_str()))
                .cloned()
                .collect();
            let left = s
                .share
                .tool_calls
                .saturating_sub(s.tool_calls)
                .min(global_left);
            let batch = self
                .run_requests(job, &allowed, &s.requests, left, &planned, now)
                .await?;
            let ran = batch.plans.len() as u32;
            global_left = global_left.saturating_sub(ran);
            for (p, sel) in batch.plans.iter().zip(batch.plan_indicators.iter()) {
                planned.push((p.request.capability.to_string(), subject_key(sel)));
            }
            let sp = &mut state.specialists[idx];
            sp.tool_calls += ran;
            sp.requests.clear();
            if !batch.indicator_refusals.is_empty() || batch.unauthorised > 0 {
                sp.notes.push(format!(
                    "{} evidence request(s) refused by the host",
                    batch.indicator_refusals.len() as u64 + batch.unauthorised
                ));
            }
            if ran == 0 && batch.duplicates == 0 {
                sp.status = SpecialistStatus::Valid;
                sp.notes.push(
                    "no requested evidence could be gathered; the first report stands".into(),
                );
            }
            batches.push((idx, batch));
        }

        let mut tx = self.inner.store.begin_write().await?;
        for (idx, attempts) in &usage {
            self.account(&mut tx, job, &stage_label, attempts).await?;
            let s = &state.specialists[*idx];
            let (ti, to, _, _) = usage_of(attempts);
            repo.bump(&mut tx, &format!("swarm/tokens/{}/input", s.role), ti)
                .await?;
            repo.bump(&mut tx, &format!("swarm/tokens/{}/output", s.role), to)
                .await?;
        }
        job.run.queue_wait_ms = job.run.queue_wait_ms.saturating_add(queue_ms);
        if let Some(seq) = job
            .inv
            .step_records
            .iter()
            .rev()
            .find(|s| s.outcome == StepOutcome::InProgress)
            .map(|s| s.seq)
            && let Some(s) = job.inv.step_records.iter_mut().find(|s| s.seq == seq)
        {
            s.outcome = StepOutcome::Succeeded;
            s.finished_at = Some(now);
            s.detail = Some(format!(
                "{}; round wall {} ms",
                s.detail.clone().unwrap_or_default(),
                elapsed.as_millis()
            ));
        }
        for row in step_rows {
            job.inv.push_step(row);
        }
        for (_, batch) in &batches {
            self.apply_batch(&mut tx, job, batch, now).await?;
        }
        state.pending = None;
        state.rounds = round;
        state.settle();
        self.settle_round(job, tx, state, now).await
    }

    async fn settle_round(
        &self,
        job: &mut Job,
        mut tx: WriteTx,
        state: SwarmState,
        now: DateTime<Utc>,
    ) -> Result<Flow> {
        let repo = self.inner.repo.clone();
        if !state.reports_complete {
            job.run.swarm = Some(state);
            self.commit(job, tx, points::SWARM_RESULT).await?;
            return Ok(Flow::Continue);
        }
        let valid = state.valid().count() as u32;
        for s in &state.specialists {
            repo.bump(
                &mut tx,
                &format!("swarm/specialist/{}/{}", s.role, s.status.as_str()),
                1,
            )
            .await?;
            repo.bump(
                &mut tx,
                &format!("swarm/duration_ms/{}", s.role),
                s.duration_ms,
            )
            .await?;
            sfd_state::AuditLog::append(
                &mut tx,
                &self.inner.tenant,
                sfd_state::NewAuditRecord::new(
                    "investigation",
                    "investigation.swarm.specialist",
                    format!("investigation/{}", job.id()),
                    serde_json::json!({
                        "role": s.role,
                        "pack": s.pack,
                        "status": s.status.as_str(),
                        "reason": s.reason,
                        "model": s.model,
                        "model_calls": s.model_calls,
                        "input_tokens": s.input_tokens,
                        "output_tokens": s.output_tokens,
                        "tool_calls": s.tool_calls,
                        "duration_ms": s.duration_ms,
                        "leaning": s.report.as_ref().map(|r| r.leaning_applied.as_str()),
                        "facts": s.report.as_ref().map(|r| r.facts.len()),
                    }),
                ),
            )
            .await?;
        }
        if state.disagreement {
            repo.bump(&mut tx, "swarm/disagreement", 1).await?;
        }
        let mut st = step(
            StepKind::Validation,
            now,
            if valid >= state.quorum {
                StepOutcome::Succeeded
            } else {
                StepOutcome::Denied
            },
        );
        st.detail = Some(format!(
            "swarm reports settled: {valid} valid of {} (quorum {}); {}{}",
            state.specialists.len(),
            state.quorum,
            state
                .specialists
                .iter()
                .map(|s| format!(
                    "{} {}{}",
                    s.role,
                    s.status.as_str(),
                    s.report
                        .as_ref()
                        .filter(|_| s.status == SpecialistStatus::Valid)
                        .map_or(String::new(), |r| format!(
                            " leaning {}",
                            r.leaning_applied.as_str()
                        ))
                ))
                .collect::<Vec<_>>()
                .join(", "),
            if state.disagreement {
                "; specialists disagree on harmful versus benign"
            } else {
                ""
            }
        ));
        job.inv.push_step(st);
        if valid < state.quorum {
            let mut state = state;
            state.outcome = Some("quorum_not_met".into());
            job.run.swarm = Some(state);
            repo.bump(&mut tx, "swarm/quorum_not_met", 1).await?;
            job.run.note(
                "swarm quorum not met: no lead decision; the finding is left as the deterministic stages wrote it",
            );
            self.finish_in(
                &mut tx,
                job,
                InvestigationStatus::Completed,
                AnalysisState::Incomplete,
                Some(IncompleteReason::SwarmQuorumNotMet),
                "swarm_quorum_not_met",
                None,
            )
            .await?;
            self.commit(job, tx, super::points::FINISH).await?;
            return Ok(Flow::Yield);
        }
        job.run.swarm = Some(state);
        self.commit(job, tx, points::SWARM_RESULT).await?;
        Ok(Flow::Continue)
    }

    pub(super) async fn lead_decided(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        d: &TriageDecision,
        model: Option<&str>,
    ) -> Result<()> {
        let repo = self.inner.repo.clone();
        let Some(state) = job.run.swarm.as_mut() else {
            return Ok(());
        };
        state.outcome = Some("decided".into());
        state.lead_disagreements = d
            .disagreements
            .iter()
            .take(sfd_contracts::triage::MAX_DISAGREEMENTS)
            .map(|x| untrusted_text(x, 500))
            .collect();
        let omitted = state.disagreement && d.disagreements.is_empty();
        let kind = serde_json::to_value(d.decision)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let detail = serde_json::json!({
            "decision": kind,
            "model": model,
            "valid_reports": state.valid().count(),
            "specialists_disagree": state.disagreement,
            "lead_listed_disagreements": d.disagreements.len(),
            "disposition_recommended": d.disposition.is_some(),
        });
        if omitted {
            job.run.note(
                "the swarm lead listed no disagreement although the host found the specialists disagree",
            );
            repo.bump(tx, "swarm/lead_omitted_disagreement", 1).await?;
        }
        repo.bump(tx, &format!("swarm/lead/{kind}"), 1).await?;
        sfd_state::AuditLog::append(
            tx,
            &self.inner.tenant,
            sfd_state::NewAuditRecord::new(
                "investigation",
                "investigation.swarm.lead",
                format!("investigation/{}", job.id()),
                detail,
            ),
        )
        .await?;
        Ok(())
    }
}
