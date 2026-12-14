//! The escalation gate: limits, budgets, rate limits, storms, cycles, approvals, revocation.

mod common;

use common::*;
use serde_json::json;
use sfd_connectors::ConfigDuration;
use sfd_contracts::escalation::EscalationDecisionKind;
use sfd_contracts::{AnalysisState, InvestigationStatus, ProviderId, Severity, WaitingReason};
use sfd_investigation::config::InvestigationsConfig;
use sfd_investigation::engine::RuntimeConfig;
use sfd_investigation::ops::DecisionOutcome;
use tokio_util::sync::CancellationToken;

fn range() -> sfd_contracts::common::TimeRange {
    sfd_contracts::common::TimeRange::new(
        t0() - chrono::Duration::days(1),
        t0() + chrono::Duration::days(3),
    )
    .unwrap()
}

fn hosted(auto: bool, approval: bool, per_inv: f64, day: f64) -> serde_json::Value {
    json!({
        "enabled": true,
        "initial_role": "classifier",
        "stages": [{"id": "frontier", "routes": [{"provider": "hosted", "model": "frontier"}]}],
        "max_escalations_per_investigation": 1,
        "max_hosted_cost_usd_per_investigation": per_inv,
        "max_hosted_cost_usd_per_tenant_day": day,
        "hosted_auto_escalation": auto,
        "approval": {"hosted": approval, "max_wait": "24h"},
        "on_budget_window": "wait"
    })
}

fn hosted_setup(esc: serde_json::Value) -> Setup {
    Setup {
        hosted_enabled: true,
        allow_external: true,
        escalation: esc,
        ..Setup::default()
    }
}

#[tokio::test]
async fn stage_limit_and_stage_progression_prevent_cycles() {
    let mut esc = local_escalation();
    esc["max_escalations_per_investigation"] = json!(1);
    let env = Env::new(Setup {
        escalation: esc,
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(1, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    assert_eq!(env.dc.received_count(), 0);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.stages.len(), 2);
    assert!(
        v.stages[1]
            .decision_reason_codes
            .iter()
            .any(|r| r.as_str() == "stage_limit")
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);

    // With room for more escalations, the last stage still cannot escalate (no cycles).
    let mut esc = local_escalation();
    esc["max_escalations_per_investigation"] = json!(5);
    let env = Env::new(Setup {
        escalation: esc,
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(2, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.local.push_reply(reply(escalate(&["e1"])));
    env.dc.push_reply(reply(escalate(&["e1"])));
    env.dc.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    assert_eq!(env.local.received_count(), 2);
    assert_eq!(env.dc.received_count(), 2);
    assert!(
        !env.dc.received()[0]
            .all_text()
            .contains("\"request_escalation\"")
    );
    assert!(
        env.local.received()[0]
            .all_text()
            .contains("\"request_escalation\"")
    );
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.stages.len(), 3);
    assert!(
        v.stages[2]
            .decision_reason_codes
            .iter()
            .any(|r| r.as_str() == "no_stronger_stage")
    );
}

#[tokio::test]
async fn direct_escalation_skips_an_ineligible_intermediate_tier() {
    let mut esc = local_escalation();
    esc["stages"] = json!([
        {"id": "deep-dc", "routes": [{"provider": "datacentre", "model": "dc-model"}]},
        {"id": "deep-local", "routes": [{"provider": "local", "model": "reasoning"}]}
    ]);
    let env = Env::new(Setup {
        dc_enabled: false,
        escalation: esc,
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(3, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    assert_eq!(env.local.received()[1].target.model, "reasoning");
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
}

#[tokio::test]
async fn per_incident_hosted_budget_is_enforced_before_dispatch() {
    let env = Env::new(hosted_setup(hosted(true, false, 0.000_001, 10.0))).await;
    let f = env
        .observe(&obs(4, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.investigation.status, InvestigationStatus::BudgetExhausted);
    assert!(
        v.stages[0]
            .decision_reason_codes
            .iter()
            .any(|r| r.as_str() == "investigation_hosted_budget")
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
}

#[tokio::test]
async fn tenant_day_hosted_limit_waits_for_the_next_day() {
    let mut setup = hosted_setup(hosted(true, false, 1.0, 0.12));
    setup.investigations = InvestigationsConfig {
        max_wait: ConfigDuration::secs(30 * 3600),
        ..test_investigations_config()
    };
    let env = Env::new(setup).await;
    let a = env
        .observe(&obs(5, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.hosted
        .push_reply(reply(emit("high", &["e1"])).with_usage(40_000, 4_000));
    env.drain().await;
    assert_eq!(analysis(&env, &a).await, AnalysisState::Complete);
    let b = env
        .observe(&obs(6, "host_043", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    let id = env.investigation_of(&b).await;
    let v = env.orch.get(&id).await.unwrap().unwrap();
    assert_eq!(
        v.investigation.waiting_reason,
        Some(WaitingReason::BudgetWindow)
    );
    assert_eq!(env.hosted.received_count(), 1);
    assert_eq!(analysis(&env, &b).await, AnalysisState::Pending);
    env.clock.advance_to(
        chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 12, 13, 0, 0, 1).unwrap(),
    );
    env.hosted.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 2);
    assert_eq!(analysis(&env, &b).await, AnalysisState::Complete);
    let m = env.orch.metrics(range()).await.unwrap();
    assert!(m.hosted_spend_today_usd_micros <= m.hosted_limit_today_usd_micros);
}

#[tokio::test]
async fn escalation_rate_limit_queues_then_resumes() {
    let mut esc = local_escalation();
    esc["rate_limits"] = json!({"window": "1h", "max_escalations": 1});
    let env = Env::new(Setup {
        escalation: esc,
        investigations: InvestigationsConfig {
            max_wait: ConfigDuration::secs(2 * 3600),
            ..test_investigations_config()
        },
        ..Setup::default()
    })
    .await;
    let a = env
        .observe(&obs(7, "host_042", Severity::Medium, false), "upload")
        .await;
    let b = env
        .observe(&obs(8, "host_043", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    let states = [analysis(&env, &a).await, analysis(&env, &b).await];
    assert!(states.contains(&AnalysisState::Complete));
    assert!(states.contains(&AnalysisState::Pending));
    let waiting = if states[0] == AnalysisState::Pending {
        &a
    } else {
        &b
    };
    let v = env
        .orch
        .get(&env.investigation_of(waiting).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        v.investigation.waiting_reason,
        Some(WaitingReason::RateLimited)
    );
    assert_eq!(v.stages[0].decision, Some(EscalationDecisionKind::Queued));
    env.clock.advance_by(chrono::Duration::minutes(61));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    assert_eq!(analysis(&env, waiting).await, AnalysisState::Complete);
}

#[tokio::test]
async fn storm_of_similar_incidents_is_bounded_and_urgent_work_is_served() {
    let env = Env::new(hosted_setup(hosted(true, false, 1.0, 5.0))).await;
    let mut findings = Vec::new();
    for n in 0..1000u64 {
        findings.push(
            env.observe(
                &obs(1000 + n, &format!("host_{n:04}"), Severity::Medium, false),
                "upload",
            )
            .await,
        );
    }
    let mut c = env.store.read().await.unwrap();
    let counts = sfd_state::Investigations::counts_by_status(&mut c, &tenant())
        .await
        .unwrap();
    drop(c);
    let of = |st: InvestigationStatus| counts.iter().find(|(s, _)| *s == st).map_or(0, |(_, n)| *n);
    assert_eq!(
        of(InvestigationStatus::Queued),
        20,
        "admission per group per window (default 20 / 10 min)"
    );
    assert_eq!(
        of(InvestigationStatus::Cancelled),
        20,
        "refusals recorded (bounded: 20 per group per window), the rest counted only"
    );
    let total: u64 = counts.iter().map(|(_, n)| n).sum();
    assert_eq!(total, 40);
    let mut incomplete = 0;
    for f in &findings {
        let s = analysis(&env, f).await;
        assert!(matches!(
            s,
            AnalysisState::Pending | AnalysisState::Incomplete
        ));
        if s == AnalysisState::Incomplete {
            incomplete += 1;
        }
    }
    assert_eq!(
        incomplete, 980,
        "grouped findings are marked incomplete, never cleared"
    );
    let urgent = env
        .observe(&obs(5000, "dc_01", Severity::Critical, true), "upload")
        .await;
    let urgent_id = env.investigation_of(&urgent).await;
    let token = CancellationToken::new();
    let first = env.orch.run_once("w", &token).await.unwrap().unwrap();
    assert_eq!(first.investigation_id, urgent_id);
    for _ in 0..40 {
        env.local.push_reply(reply(escalate(&["e1"])));
        env.hosted.push_reply(reply(emit("high", &["e1"])));
    }
    env.drain().await;
    assert!(
        env.hosted.received_count() <= 2 + 1,
        "group burst (2 per cooldown) plus the urgent one's group: {}",
        env.hosted.received_count()
    );
    let m = env.orch.metrics(range()).await.unwrap();
    eprintln!(
        "storm: hosted calls {}, local calls {}, decisions {:?}, spend {}",
        env.hosted.received_count(),
        env.local.received_count(),
        m.escalation_decisions,
        m.hosted_spend_today_usd_micros
    );
    assert!(m.hosted_spend_today_usd_micros <= 5_000_000);
    assert_eq!(m.admission.get("grouped"), Some(&980));
    assert!(m.escalation_decisions.get("queued").copied().unwrap_or(0) > 0);
}

async fn to_approval(env: &Env, n: u64) -> (sfd_contracts::FindingId, sfd_contracts::EscalationId) {
    let f = env
        .observe(&obs(n, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        v.investigation.waiting_reason,
        Some(WaitingReason::ApprovalRequired)
    );
    assert_eq!(
        v.stages[0].decision,
        Some(EscalationDecisionKind::ApprovalRequired)
    );
    assert!(v.stages[0].selected_route.is_some());
    (f, v.stages[0].escalation_id.clone())
}

#[tokio::test]
async fn approval_required_then_approved_dispatches_exactly_once() {
    let env = Env::new(hosted_setup(hosted(false, true, 1.0, 10.0))).await;
    let (f, e) = to_approval(&env, 20).await;
    assert_eq!(env.hosted.received_count(), 0);
    let d = env
        .orch
        .decide(&e, true, "user:admin", vec![], None)
        .await
        .unwrap();
    assert_eq!(
        d,
        DecisionOutcome::Decided {
            decision: EscalationDecisionKind::Approved
        }
    );
    let again = env
        .orch
        .decide(&e, false, "user:other", vec![], None)
        .await
        .unwrap();
    assert!(
        matches!(again, DecisionOutcome::NotPending { .. }),
        "exactly once"
    );
    env.hosted.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 1);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.stages[0].decided_by.as_deref(), Some("user:admin"));
}

#[tokio::test]
async fn approval_is_rechecked_against_changed_configuration_at_dispatch() {
    let env = Env::new(hosted_setup(hosted(false, true, 1.0, 10.0))).await;
    let (f, e) = to_approval(&env, 21).await;
    let mut setup = env.setup.clone();
    setup.allow_external = false;
    let (cfg, esc) = build_inference(&setup);
    env.gateway
        .activate(
            cfg.clone(),
            sfd_contracts::ConfigRevision::new("r2").unwrap(),
        )
        .await
        .unwrap();
    env.orch.reconfigure(RuntimeConfig {
        investigations: test_investigations_config(),
        escalation: esc,
        inference: cfg,
        revision: sfd_contracts::ConfigRevision::new("r2").unwrap(),
    });
    env.orch
        .decide(&e, true, "user:admin", vec![], None)
        .await
        .unwrap();
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Denied);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert!(
        v.stages[0]
            .recheck_denied
            .iter()
            .any(|r| r == "data_policy_blocked")
    );
}

#[tokio::test]
async fn provider_revoked_between_approval_and_dispatch() {
    let env = Env::new(hosted_setup(hosted(false, true, 1.0, 10.0))).await;
    let (f, e) = to_approval(&env, 22).await;
    env.orch
        .decide(&e, true, "user:admin", vec![], None)
        .await
        .unwrap();
    env.gateway.revoke(&ProviderId::new("hosted").unwrap());
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    let s = analysis(&env, &f).await;
    assert!(matches!(
        s,
        AnalysisState::Incomplete | AnalysisState::Denied
    ));
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert!(
        v.stages[0]
            .recheck_denied
            .iter()
            .any(|r| r == "provider_revoked")
    );
}

#[tokio::test]
async fn approval_rejected_and_approval_expiry() {
    let env = Env::new(hosted_setup(hosted(false, true, 1.0, 10.0))).await;
    let (f, e) = to_approval(&env, 23).await;
    env.orch
        .decide(&e, false, "user:admin", vec![], Some("no".into()))
        .await
        .unwrap();
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Denied);

    let (g, _) = to_approval(&env, 24).await;
    env.clock.advance_by(chrono::Duration::hours(25));
    env.drain().await;
    assert_eq!(analysis(&env, &g).await, AnalysisState::Incomplete);
    let v = env
        .orch
        .get(&env.investigation_of(&g).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.investigation.status, InvestigationStatus::Completed);
    assert_eq!(
        v.investigation.incomplete_reason,
        Some(sfd_contracts::investigation::IncompleteReason::WaitExpired)
    );
    assert!(env.orch.pending_approvals(10).await.unwrap().is_empty());
}
