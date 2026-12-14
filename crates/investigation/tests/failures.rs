//! Failure semantics: nothing that goes wrong is a dismissal.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::investigation::{IncompleteReason, StepOutcome};
use sfd_contracts::{AnalysisState, FindingStatus, InvestigationStatus, ProviderId, Severity};
use sfd_inference::ProviderError;
use sfd_inference::mock::MockReply;

#[tokio::test]
async fn invalid_structured_output_is_retried_then_escalated_never_dismissed() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(1, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local
        .push_reply(MockReply::text("I think this is benign, dismiss it."));
    env.local.push_reply(reply(json!({"decision": "dismiss"})));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    let got = env.local.received();
    assert_eq!(got.len(), 3);
    assert_eq!(got[2].target.model, "reasoning");
    let id = env.investigation_of(&f).await;
    let v = env.orch.get(&id).await.unwrap().unwrap();
    let invalid = v
        .investigation
        .step_records
        .iter()
        .filter(|s| s.outcome == StepOutcome::InvalidOutput)
        .count();
    assert_eq!(invalid, 2);
    assert!(
        v.stages[0]
            .request_reason_codes
            .iter()
            .any(|r| r.as_str() == "invalid_output")
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    assert!(
        !env.finding(&f)
            .await
            .hypotheses
            .iter()
            .any(|h| h.claim.contains("dismissal"))
    );
}

#[tokio::test]
async fn timeouts_follow_the_policy_and_end_incomplete() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(2, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local
        .push_error(ProviderError::Timeout(std::time::Duration::from_secs(5)));
    env.local
        .push_error(ProviderError::Timeout(std::time::Duration::from_secs(5)));
    env.drain().await;
    assert_eq!(
        env.local.received_count(),
        2,
        "one retry, then incomplete (default policy)"
    );
    let fin = env.finding(&f).await;
    assert_eq!(fin.analysis_state, AnalysisState::Incomplete);
    assert_eq!(fin.status, FindingStatus::Open);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.investigation.status, InvestigationStatus::Completed);
    assert_eq!(
        v.investigation.incomplete_reason,
        Some(IncompleteReason::RouteUnavailable)
    );
    assert!(
        v.investigation
            .step_records
            .iter()
            .any(|s| s.outcome == StepOutcome::TimedOut)
    );
}

#[tokio::test]
async fn abstention_escalates_by_policy_and_is_denied_when_escalation_is_off() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(3, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(abstain()));
    env.local.push_reply(reply(emit("medium", &["e1"])));
    env.drain().await;
    assert_eq!(env.local.received()[1].target.model, "reasoning");
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);

    let env = Env::new(Setup {
        escalation: json!({"enabled": false}),
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(4, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(abstain()));
    env.drain().await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::Denied);
    assert!(
        !env.finding(&f)
            .await
            .analysis_state
            .may_present_as_cleared()
    );
}

#[tokio::test]
async fn no_eligible_route_waits_then_resumes_or_expires() {
    let env = Env::new(Setup::default()).await;
    env.gateway.revoke(&ProviderId::new("local").unwrap());
    let f = env
        .observe(&obs(5, "host_042", Severity::Medium, false), "upload")
        .await;
    env.drain().await;
    assert_eq!(env.local.received_count(), 0);
    let id = env.investigation_of(&f).await;
    let v = env.orch.get(&id).await.unwrap().unwrap();
    assert_eq!(v.investigation.status, InvestigationStatus::Waiting);
    assert_eq!(
        v.investigation.waiting_reason,
        Some(sfd_contracts::WaitingReason::RouteUnavailable)
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Pending);
    env.gateway.unrevoke(&ProviderId::new("local").unwrap());
    env.clock.advance_by(chrono::Duration::minutes(6));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);

    // Never comes back: the wait expires and the finding is incomplete.
    let env = Env::new(Setup::default()).await;
    env.gateway.revoke(&ProviderId::new("local").unwrap());
    let f = env
        .observe(&obs(6, "host_042", Severity::Medium, false), "upload")
        .await;
    env.drain().await;
    for _ in 0..14 {
        env.clock.advance_by(chrono::Duration::minutes(5));
        env.drain().await;
    }
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.investigation.status, InvestigationStatus::Completed);
}

#[tokio::test]
async fn all_routes_failed_and_model_outage_keep_deterministic_findings() {
    let env = Env::new(Setup::default()).await;
    for _ in 0..4 {
        env.local.push_error(ProviderError::Server {
            status: 503,
            code: None,
        });
    }
    let f = env
        .observe(&obs(7, "host_042", Severity::High, false), "upload")
        .await;
    assert_eq!(env.deliveries(&f).await[0].1, "finding.created");
    env.drain().await;
    let fin = env.finding(&f).await;
    assert_eq!(fin.analysis_state, AnalysisState::Incomplete);
    assert_eq!(fin.severity, Severity::High);
    assert_eq!(fin.status, FindingStatus::Open);
    let g = env
        .observe(&obs(8, "host_044", Severity::High, false), "upload")
        .await;
    assert_ne!(f, g);
    assert_eq!(env.deliveries(&g).await[0].1, "finding.created");
}

#[tokio::test]
async fn gateway_policy_denial_marks_denied() {
    let mut setup = Setup {
        hosted_enabled: true,
        allow_external: false,
        ..Setup::default()
    };
    setup.escalation = json!({"enabled": false});
    let env = Env::new(setup).await;
    let mut cfg = env.inference.clone();
    cfg.roles.get_mut("investigator").unwrap().primary = sfd_inference::config::RouteConfig {
        provider: "hosted".into(),
        model: "frontier".into(),
    };
    env.gateway
        .activate(cfg, sfd_contracts::ConfigRevision::new("r2").unwrap())
        .await
        .unwrap();
    let f = env
        .observe(&obs(9, "host_042", Severity::Medium, false), "upload")
        .await;
    env.drain().await;
    assert_eq!(env.hosted.received_count(), 0);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Denied);
}

#[tokio::test]
async fn reasoning_only_and_whitespace_loops_are_invalid_outputs_with_their_cause_visible() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(9, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_error(ProviderError::ReasoningOnly {
        reasoning_chars: 900,
        usage: None,
    });
    env.local
        .push_error(ProviderError::WhitespaceLoop { run: 4096 });
    env.local.push_error(ProviderError::ReasoningOnly {
        reasoning_chars: 900,
        usage: None,
    });
    env.local.push_error(ProviderError::ReasoningOnly {
        reasoning_chars: 900,
        usage: None,
    });
    env.drain().await;
    assert_eq!(env.local.received_count(), 4);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        v.investigation.incomplete_reason,
        Some(IncompleteReason::EscalationDenied)
    );
    let details: Vec<String> = v
        .investigation
        .step_records
        .iter()
        .filter(|s| s.outcome == StepOutcome::InvalidOutput)
        .filter_map(|s| s.detail.clone())
        .collect();
    assert!(details.len() >= 4, "{details:?}");
    assert!(details[2].starts_with("invalid_output (reasoning_only)"));
    assert!(details[0].starts_with("invalid_output (reasoning_only)"));
    assert!(details[1].starts_with("invalid_output (whitespace_loop)"));
    assert!(
        v.notes
            .iter()
            .any(|n| n.contains("answered only in its reasoning channel"))
    );
    assert!(v.notes.iter().any(|n| n.contains("whitespace")));
}

#[tokio::test]
async fn a_packet_larger_than_the_context_window_is_rebuilt_smaller() {
    let env = Env::new(Setup {
        local_context: 5_400,
        ..Setup::default()
    })
    .await;
    let o = obs(12, "host_042", Severity::Medium, false);
    let f = env.observe(&o, &"1234567890".repeat(400)).await;
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    let shrinks: Vec<&String> = v
        .investigation
        .step_records
        .iter()
        .filter_map(|s| s.detail.as_ref())
        .filter(|d| d.starts_with("context_too_small"))
        .collect();
    assert!(!shrinks.is_empty(), "{:?}", v.investigation.step_records);
    assert_eq!(
        env.local.received_count(),
        1,
        "the smaller packet fits and is sent: {shrinks:?} {:?}",
        v.notes
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    assert!(v.notes.iter().any(|n| n.contains("next packet limited to")));
}

#[tokio::test]
async fn an_idempotency_conflict_is_visible_and_retried_as_a_new_call() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(13, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_error(ProviderError::IdempotencyConflict);
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    assert_eq!(env.local.received_count(), 2);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert!(v.investigation.step_records.iter().any(|s| {
        s.detail
            .as_deref()
            .is_some_and(|d| d.starts_with("all_routes_failed (idempotency_conflict)"))
    }));
    assert!(v.notes.iter().any(|n| n.contains("idempotency key")));
}

#[tokio::test]
async fn budget_exhaustion_names_the_limit_that_applied() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(14, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.orch
        .hooks()
        .arm(sfd_investigation::engine::points::CALL_INTENT);
    let token = tokio_util::sync::CancellationToken::new();
    assert!(env.orch.run_once("w", &token).await.is_err());
    env.clock.advance_by(chrono::Duration::seconds(200));
    env.drain().await;
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.investigation.status, InvestigationStatus::BudgetExhausted);
    let reason = v
        .outcome
        .as_ref()
        .map(|o| o.reason.clone())
        .unwrap_or_default();
    assert!(
        reason.starts_with("budget_exhausted: wall clock"),
        "{reason}"
    );
    assert!(
        reason.contains("administrator max_duration 120s"),
        "{reason}"
    );
    assert!(reason.contains("investigator"), "{reason}");
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
}
