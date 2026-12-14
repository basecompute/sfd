//! The cascade paths, triggers, the finding's analysis state and severity limits.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::escalation::EscalationDecisionKind;
use sfd_contracts::finding::HypothesisStatus;
use sfd_contracts::{AnalysisState, FindingStatus, InvestigationStatus, Severity, TrustZone};

#[tokio::test]
async fn benign_incident_completes_on_the_small_model_without_a_stronger_call() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(
            &obs(1, "host_042", Severity::Medium, false),
            "nightly backup",
        )
        .await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::Pending);
    assert_eq!(env.deliveries(&f).await.len(), 1);
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    let fin = env.finding(&f).await;
    assert_eq!(fin.analysis_state, AnalysisState::Complete);
    assert_eq!(
        fin.status,
        FindingStatus::Open,
        "a dismissal never closes the finding"
    );
    assert_eq!(fin.severity, Severity::Medium);
    assert!(
        fin.hypotheses
            .iter()
            .any(|h| h.claim.contains("assessment (dismissal, unconfirmed)")
                && h.status == HypothesisStatus::Unconfirmed)
    );
    assert_eq!(env.local.received_count(), 1);
    assert_eq!(env.local.received()[0].target.model, "small");
    assert_eq!(env.dc.received_count() + env.hosted.received_count(), 0);
    let d = env.deliveries(&f).await;
    assert!(d.iter().any(|(_, e)| e == "finding.updated"));
    let inv = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inv.investigation.status, InvestigationStatus::Completed);
    assert!(
        inv.investigation
            .step_records
            .iter()
            .any(|s| s.model.is_some())
    );
}

#[tokio::test]
async fn emit_finding_refines_the_same_finding_within_severity_policy() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(2, "host_042", Severity::Low, false), "upload")
        .await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::NotRequested);

    let f = env
        .observe(&obs(3, "host_043", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(emit("critical", &["e1"])));
    env.drain().await;
    let fin = env.finding(&f).await;
    assert_eq!(fin.analysis_state, AnalysisState::Complete);
    assert_eq!(fin.severity, Severity::High, "clamped to one step");
    assert_eq!(
        fin.title, "Unusual outbound data transfer from host:host_043",
        "title is not the model's"
    );
    assert!(
        fin.facts
            .iter()
            .any(|x| x.claim == "The host sent 10 MiB outbound.")
    );
    let h = fin
        .hypotheses
        .iter()
        .find(|h| h.claim.starts_with("Possible staging"))
        .unwrap();
    assert_eq!(
        h.status,
        HypothesisStatus::Supported,
        "confirmed is capped at supported"
    );
    assert_eq!(fin.investigation_id, Some(env.investigation_of(&f).await));
    assert!(fin.recommended_actions.len() >= 2);
}

#[tokio::test]
async fn severity_estimate_without_validated_evidence_changes_nothing() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(4, "host_042", Severity::Medium, false), "upload")
        .await;
    let mut v = emit("critical", &["e1"]);
    v["finding"]["facts"] = json!([]);
    v["evidence_refs"] = json!([]);
    v["finding"]["hypotheses"] = json!([]);
    env.local.push_reply(reply(v));
    env.drain().await;
    let fin = env.finding(&f).await;
    assert_eq!(fin.severity, Severity::Medium);
    assert_eq!(fin.analysis_state, AnalysisState::Complete);
}

#[tokio::test]
async fn structured_escalation_request_dispatches_to_the_stronger_local_stage() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(5, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    let got = env.local.received();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].target.model, "small");
    assert_eq!(got[1].target.model, "reasoning");
    assert_eq!(env.dc.received_count() + env.hosted.received_count(), 0);
    let fin = env.finding(&f).await;
    assert_eq!(fin.analysis_state, AnalysisState::Complete);
    assert_eq!(fin.severity, Severity::High);
    let view = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(view.stages.len(), 1);
    let s = &view.stages[0];
    assert_eq!(s.decision, Some(EscalationDecisionKind::Approved));
    assert_eq!(s.origin, "model");
    assert_eq!(
        s.request_reason_codes[0].as_str(),
        "cross_source_complexity"
    );
    assert_eq!(s.selected_stage.as_deref(), Some("deep-local"));
    assert_eq!(s.attempts.len(), 1);
    assert!(s.input_tokens > 0);
    assert!(got[1].all_text().contains("previous_stage_summary"));
}

fn datacentre_only() -> serde_json::Value {
    json!({
        "enabled": true,
        "initial_role": "classifier",
        "stages": [{"id": "deep-remote", "routes": [{"provider": "datacentre", "model": "dc-model"}]}],
        "accept_model_requests": true,
        "max_escalations_per_investigation": 1
    })
}

fn hosted_stage(auto: bool, approval: bool) -> serde_json::Value {
    json!({
        "enabled": true,
        "initial_role": "classifier",
        "stages": [{"id": "frontier", "routes": [{"provider": "hosted", "model": "frontier"}]}],
        "accept_model_requests": true,
        "max_escalations_per_investigation": 1,
        "max_hosted_cost_usd_per_investigation": 1.0,
        "max_hosted_cost_usd_per_tenant_day": 10.0,
        "hosted_auto_escalation": auto,
        "approval": {"hosted": approval}
    })
}

#[tokio::test]
async fn datacentre_route() {
    let env = Env::new(Setup {
        escalation: datacentre_only(),
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(6, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.dc.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    assert_eq!(env.dc.received_count(), 1);
    assert_eq!(
        env.dc.received()[0].target.trust_zone,
        TrustZone::PrivateDatacentre
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
}

#[tokio::test]
async fn explicitly_enabled_hosted_route_with_budgets_and_auto_dispatch() {
    let env = Env::new(Setup {
        hosted_enabled: true,
        allow_external: true,
        escalation: hosted_stage(true, false),
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(7, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.hosted.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 1);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    let view = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert!(
        view.stages[0]
            .estimated_cost_usd_micros
            .is_some_and(|c| c > 0)
    );
    assert_eq!(view.stages[0].unpriced_calls, 0);
    assert!(view.stages[0].reserved_budget.is_some());
    let m = env
        .orch
        .metrics(
            sfd_contracts::common::TimeRange::new(
                t0() - chrono::Duration::days(1),
                t0() + chrono::Duration::days(1),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(m.hosted_spend_today_usd_micros > 0);
    assert!(m.hosted_budget_utilisation > 0.0);
}

#[tokio::test]
async fn hosted_not_enabled_is_denied_and_nothing_reaches_it() {
    let env = Env::new(Setup {
        hosted_enabled: false,
        escalation: hosted_stage(true, false),
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(8, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
    let fin = env.finding(&f).await;
    assert!(!fin.analysis_state.may_present_as_cleared());

    let env = Env::new(Setup {
        hosted_enabled: true,
        allow_external: true,
        escalation: hosted_stage(false, false),
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(9, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Denied);
    let view = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        view.stages[0].decision,
        Some(EscalationDecisionKind::Denied)
    );
    assert!(
        view.stages[0]
            .decision_reason_codes
            .iter()
            .any(|r| r.as_str() == "hosted_auto_escalation_disabled")
    );

    let env = Env::new(Setup {
        hosted_enabled: true,
        allow_external: false,
        escalation: hosted_stage(true, false),
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(10, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Denied);

    // Approval configured instead of auto dispatch: approval_required, still nothing sent.
    let env = Env::new(Setup {
        hosted_enabled: true,
        allow_external: true,
        escalation: hosted_stage(false, true),
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(11, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Pending);
    let inv = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inv.investigation.status, InvestigationStatus::Waiting);
    assert_eq!(env.orch.pending_approvals(10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_same_investigator_definition_runs_unchanged_across_configurations() {
    let mut targets = Vec::new();
    for setup in [
        Setup::default(),
        Setup {
            escalation: datacentre_only(),
            ..Setup::default()
        },
        Setup {
            hosted_enabled: true,
            allow_external: true,
            escalation: hosted_stage(true, false),
            ..Setup::default()
        },
    ] {
        let env = Env::new(setup).await;
        let f = env
            .observe(&obs(12, "host_042", Severity::Medium, false), "upload")
            .await;
        env.local.push_reply(reply(escalate(&["e1"])));
        env.local.push_reply(reply(emit("high", &["e1"])));
        env.dc.push_reply(reply(emit("high", &["e1"])));
        env.hosted.push_reply(reply(emit("high", &["e1"])));
        env.drain().await;
        assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
        let view = env
            .orch
            .get(&env.investigation_of(&f).await)
            .await
            .unwrap()
            .unwrap();
        targets.push(view.stages[0].provider.clone().unwrap());
    }
    assert_eq!(targets, vec!["local", "datacentre", "hosted"]);
}

#[tokio::test]
async fn mandatory_rule_overrides_a_small_model_dismissal() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(13, "host_042", Severity::High, true), "upload")
        .await;
    let before = env.finding(&f).await;
    env.local.push_reply(reply(dismiss()));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    let fin = env.finding(&f).await;
    assert_eq!(fin.status, FindingStatus::Open);
    assert_eq!(fin.severity, before.severity, "never lowered");
    assert_eq!(
        env.local.received().len(),
        2,
        "the mandatory trigger forced the stronger stage"
    );
    let view = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert!(
        view.assessments.iter().any(
            |a| a.kind == sfd_investigation::model::AssessmentKind::DismissalOfMandatoryIgnored
        )
    );
    assert!(
        view.assessments
            .iter()
            .any(|a| a.kind == sfd_investigation::model::AssessmentKind::Refutation)
    );
    assert!(
        fin.hypotheses
            .iter()
            .any(|h| h.claim.contains("refutation"))
    );
    assert_eq!(fin.analysis_state, AnalysisState::Complete);
}

#[tokio::test]
async fn mandatory_dismissal_without_any_stage_leaves_the_finding_incomplete() {
    let env = Env::new(Setup {
        escalation: json!({"enabled": false}),
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(14, "host_042", Severity::High, true), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    let fin = env.finding(&f).await;
    assert_eq!(fin.analysis_state, AnalysisState::Incomplete);
    assert_eq!(fin.status, FindingStatus::Open);
}

#[tokio::test]
async fn deterministic_severity_trigger_forces_escalation_even_when_triage_is_confident() {
    let mut esc = local_escalation();
    esc["mandatory_triggers"] = json!(["high_severity_rule"]);
    let env = Env::new(Setup {
        escalation: esc,
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(15, "host_042", Severity::High, false), "upload")
        .await;
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    let got = env.local.received();
    assert_eq!(got.len(), 2);
    assert_eq!(got[1].target.model, "reasoning");
    let view = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(view.stages[0].origin, "detector");
    assert!(
        view.stages[0]
            .request_reason_codes
            .iter()
            .any(|r| r.as_str() == "high_severity_rule")
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
}

#[tokio::test]
async fn operator_requested_escalation_after_completion() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(16, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    let first = env.investigation_of(&f).await;
    let out = env
        .orch
        .request_escalation(&first, "user:alice")
        .await
        .unwrap();
    let sfd_investigation::ops::EscalationRequestOutcome::Started { investigation_id } = out else {
        panic!("{out:?}");
    };
    assert_eq!(analysis(&env, &f).await, AnalysisState::Pending);
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    let got = env.local.received();
    assert_eq!(
        got.last().unwrap().target.model,
        "reasoning",
        "operator requests skip triage"
    );
    let view = env.orch.get(&investigation_id).await.unwrap().unwrap();
    assert_eq!(view.stages[0].origin, "operator");
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    assert_eq!(env.finding(&f).await.finding_id, f, "same finding id");
}

#[tokio::test]
async fn operator_starts_a_bounded_investigation_and_is_deduplicated() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(17, "host_042", Severity::Low, false), "upload")
        .await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::NotRequested);
    let req = sfd_investigation::ops::StartRequest {
        finding_id: Some(f.clone()),
        entities: vec![],
        time_range: None,
        pack_id: None,
        deeper: false,
        idempotency_key: "k1".into(),
    };
    let a = env.orch.start(req.clone(), "user:bob").await.unwrap();
    let b = env.orch.start(req, "user:bob").await.unwrap();
    let sfd_investigation::ops::StartOutcome::Started { investigation_id } = a else {
        panic!()
    };
    assert_eq!(
        b,
        sfd_investigation::ops::StartOutcome::Existing {
            investigation_id: investigation_id.clone()
        }
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Pending);
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
}

#[tokio::test]
async fn citing_an_observation_or_the_finding_stands_for_their_evidence() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(40, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(emit("high", &["o1", "f1"])));
    env.drain().await;
    let fin = env.finding(&f).await;
    assert_eq!(fin.analysis_state, AnalysisState::Complete);
    let fact = fin
        .facts
        .iter()
        .find(|x| x.claim == "The host sent 10 MiB outbound.")
        .expect("kept as a fact: o1 and f1 resolve to the observation's evidence");
    assert_eq!(fact.evidence_refs[0].as_str(), "ev_00000040");
    let env = Env::new(Setup::default()).await;
    let g = env
        .observe(&obs(41, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(emit("high", &["o9"])));
    env.local.push_reply(reply(emit("high", &["o9"])));
    env.local.push_reply(reply(abstain()));
    env.drain().await;
    assert!(
        env.finding(&g)
            .await
            .facts
            .iter()
            .all(|x| !x.claim.contains("10 MiB"))
    );
}

#[tokio::test]
async fn host_written_parts_and_capability_refs_resolve_to_no_evidence() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(42, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local
        .push_reply(reply(emit("high", &["c0", "c1", "h1"])));
    env.drain().await;
    assert_eq!(
        env.local.received_count(),
        1,
        "accepted at the first answer"
    );
    let fin = env.finding(&f).await;
    assert_eq!(fin.analysis_state, AnalysisState::Complete);
    assert!(
        fin.facts
            .iter()
            .all(|x| x.claim != "The host sent 10 MiB outbound."),
        "a claim backed only by host-written parts is not a fact"
    );
}

#[tokio::test]
async fn decision_semantics_are_given_to_escalated_stages_only() {
    let env = Env::new(Setup::default()).await;
    let _f = env
        .observe(&obs(43, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    let got = env.local.received();
    assert_eq!(got.len(), 2);
    assert!(!got[0].all_text().contains("What the decisions record"));
    assert!(got[1].all_text().contains("What the decisions record"));
}

#[tokio::test]
async fn an_unpriced_stage_reports_no_cost_rather_than_zero() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(44, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    let view = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(view.stages[0].estimated_cost_usd_micros, None);
    assert_eq!(view.stages[0].unpriced_calls, 1);
    let json = serde_json::to_value(&view.stages[0]).unwrap();
    assert!(json["estimated_cost_usd_micros"].is_null());
}

#[tokio::test]
async fn decision_vocabulary_and_identifiers_never_reach_the_finding_text() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(45, "host_042", Severity::Medium, false), "upload")
        .await;
    let mut d = emit("high", &["e1"]);
    d["finding"]["recommended_actions"] = json!([
        "gather_evidence",
        "request_escalation",
        "e1, e2",
        "isolate",
        "Isolate the host and rotate the credentials it used."
    ]);
    d["finding"]["hypotheses"] = json!([
        {"claim": "emit_finding", "status": "unconfirmed"},
        {"claim": "The transfer may be a misconfigured sync job.", "status": "unconfirmed"}
    ]);
    d["finding"]["facts"] = json!([
        {"claim": "abstain", "evidence_refs": ["e1"]},
        {"claim": "The host sent 10 MiB outbound.", "evidence_refs": ["e1"]}
    ]);
    env.local.push_reply(reply(d));
    env.drain().await;
    let fin = env.finding(&f).await;
    let actions = &fin.recommended_actions;
    assert!(actions.iter().any(|a| a.starts_with("Isolate the host")));
    for bad in ["gather_evidence", "request_escalation", "e1, e2", "isolate"] {
        assert!(
            !actions.iter().any(|a| a == bad),
            "{bad} leaked: {actions:?}"
        );
    }
    assert!(!fin.hypotheses.iter().any(|h| h.claim == "emit_finding"));
    assert!(!fin.facts.iter().any(|x| x.claim == "abstain"));
    assert!(
        fin.facts
            .iter()
            .any(|x| x.claim == "The host sent 10 MiB outbound.")
    );
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    let detail = v
        .investigation
        .step_records
        .iter()
        .filter_map(|s| s.detail.as_deref())
        .find(|d| d.starts_with("draft validated"))
        .unwrap()
        .to_owned();
    assert!(
        detail.contains("dropped as not operator-facing text"),
        "{detail}"
    );
    assert!(
        detail.contains("recommended_actions (decision vocabulary"),
        "{detail}"
    );
}

#[tokio::test]
async fn the_view_shows_what_each_stage_contributed() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(46, "host_042", Severity::Medium, false), "upload")
        .await;
    let mut d = emit("high", &["e1"]);
    d["finding"]["facts"] = json!([
        {"claim": "The host sent 10 MiB outbound.", "evidence_refs": ["e1"]},
        {"claim": "The destination is a known file-sharing service.", "evidence_refs": ["c0"]}
    ]);
    d["finding"]["recommended_actions"] = json!([
        "gather_evidence",
        "Confirm the transfer with the host's owner."
    ]);
    env.local.push_reply(reply(d));
    env.drain().await;
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.contributions.len(), 1, "{:#?}", v.contributions);
    let c = &v.contributions[0];
    assert!(c.model_written);
    assert_eq!(c.call, 1);
    assert_eq!(c.facts_kept.len(), 1);
    assert_eq!(c.facts_kept[0].evidence_refs[0].as_str(), "ev_00000046");
    assert_eq!(c.facts_demoted.len(), 1);
    assert!(c.facts_demoted[0].reason.is_some());
    assert_eq!(c.hypotheses_added.len(), 1);
    assert_eq!(c.hypotheses_added[0].status.as_deref(), Some("supported"));
    assert_eq!(c.severity_proposed, Some(Severity::High));
    assert_eq!(
        c.recommended_actions_kept,
        vec!["Confirm the transfer with the host's owner.".to_owned()]
    );
    assert_eq!(c.dropped.len(), 1);
    assert!(c.summary_applied);
    let json = serde_json::to_value(&v).unwrap();
    assert!(json["contributions"][0]["classification"].is_string());
}
