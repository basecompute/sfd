//! Bounded, read-only evidence gathering.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::investigation::{StepKind, StepOutcome};
use sfd_contracts::{AnalysisState, Classification, EvidenceAvailability, Severity};
use sfd_inference::PartSource;
use sfd_plugins::query::QueryError;
use sfd_state::EvidenceStore;

async fn query_steps(
    env: &Env,
    f: &sfd_contracts::FindingId,
) -> Vec<sfd_contracts::investigation::StepRecord> {
    let v = env
        .orch
        .get(&env.investigation_of(f).await)
        .await
        .unwrap()
        .unwrap();
    v.investigation
        .step_records
        .into_iter()
        .filter(|s| s.kind == StepKind::EvidenceQuery)
        .collect()
}

#[tokio::test]
async fn capability_not_allowed_is_refused_and_recorded() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(1, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(gather("raw_packet_dump")));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    assert!(env.flows.received().is_empty(), "nothing ran");
    let s = query_steps(&env, &f).await;
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].outcome, StepOutcome::Denied);
    assert!(
        s[0].detail
            .as_deref()
            .unwrap()
            .contains("capability_not_allowed")
    );
    let m = env
        .orch
        .metrics(
            sfd_contracts::common::TimeRange::new(t0(), t0() + chrono::Duration::days(1)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m.unauthorised_tool_requests, 1);
    // The refusal counted as invalid output (retried), never as a dismissal.
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
}

#[tokio::test]
async fn parameters_failing_the_schema_are_refused() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(2, "HOST-042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(gather("flow_summary")));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    assert!(env.flows.received().is_empty());
    let s = query_steps(&env, &f).await;
    assert!(
        s[0].detail
            .as_deref()
            .unwrap()
            .contains("invalid_parameters")
    );
}

#[tokio::test]
async fn lookback_and_limit_are_clamped_and_results_classified() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(3, "host_042", Severity::Medium, false), "upload")
        .await;
    env.flows.push_rows(
        (0..25)
            .map(|i| json!({"dst": format!("203.0.113.{i}"), "bytes": i}))
            .collect(),
        false,
        &env.clock,
    );
    env.local.push_reply(reply(gather("flow_summary")));
    env.local.push_reply(reply(emit("high", &["e1", "e2"])));
    env.drain().await;
    let r = env.flows.received();
    assert_eq!(r.len(), 1);
    assert_eq!(
        r[0].time_range.end - r[0].time_range.start,
        chrono::Duration::hours(1)
    );
    assert_eq!(r[0].limit, 10);
    assert_eq!(r[0].params, json!({"host": "host_042"}));
    let s = query_steps(&env, &f).await;
    let ev_id = sfd_contracts::EvidenceId::new(s[0].output_refs[0].clone()).unwrap();
    let mut c = env.store.read().await.unwrap();
    let ev = EvidenceStore::get(&mut c, &tenant(), &ev_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.availability, EvidenceAvailability::Partial);
    assert_eq!(ev.classification, Classification::Internal);
    assert!(ev.content_hash.is_some());
    assert!(
        matches!(&ev.reference, sfd_contracts::evidence::EvidenceReference::Query { query, .. } if query.contains("executed"))
    );
    let second = &env.local.received()[1];
    assert!(second.parts.iter().any(
        |p| matches!(&p.source, PartSource::ToolResult { tool, .. } if tool == "flow_summary")
    ));
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    assert!(env.finding(&f).await.evidence_refs.contains(&ev_id));
}

#[tokio::test]
async fn unavailable_source_is_recorded_as_unavailable_not_absent() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(4, "host_042", Severity::Medium, false), "upload")
        .await;
    env.flows
        .push_err(QueryError::Unavailable("connection refused".into()));
    env.local.push_reply(reply(gather("flow_summary")));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    let s = query_steps(&env, &f).await;
    assert_eq!(s[0].outcome, StepOutcome::Failed);
    assert!(
        s[0].detail
            .as_deref()
            .unwrap()
            .contains("availability unavailable")
    );
    let ev_id = sfd_contracts::EvidenceId::new(s[0].output_refs[0].clone()).unwrap();
    let mut c = env.store.read().await.unwrap();
    let ev = EvidenceStore::get(&mut c, &tenant(), &ev_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.availability, EvidenceAvailability::Unavailable);
    assert!(ev.excerpt.is_none());
    assert!(ev.availability_note.unwrap().contains("not absent"));
    let second = env.local.received()[1].all_text();
    assert!(second.contains("\"availability\":\"unavailable\""));
}

#[tokio::test]
async fn partial_results_are_flagged() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(5, "host_042", Severity::Medium, false), "upload")
        .await;
    env.flows
        .push_rows(vec![json!({"dst": "203.0.113.1"})], true, &env.clock);
    env.local.push_reply(reply(gather("flow_summary")));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    let s = query_steps(&env, &f).await;
    assert!(
        s[0].detail
            .as_deref()
            .unwrap()
            .contains("availability partial")
    );
}

#[tokio::test]
async fn restricted_query_results_never_reach_a_hosted_model() {
    let env = Env::new(Setup {
        hosted_enabled: true,
        allow_external: true,
        flow_classification: Classification::Restricted,
        escalation: json!({
            "enabled": true,
            "initial_role": "classifier",
            "stages": [{"id": "frontier", "routes": [{"provider": "hosted", "model": "frontier"}]}],
            "max_hosted_cost_usd_per_investigation": 1.0,
            "max_hosted_cost_usd_per_tenant_day": 10.0,
            "hosted_auto_escalation": true
        }),
        ..Setup::default()
    })
    .await;
    let _f = env
        .observe(&obs(6, "host_042", Severity::Medium, false), "upload")
        .await;
    env.flows.push_rows(
        vec![json!({"secret": "RESTRICTED-ROW-7781"})],
        false,
        &env.clock,
    );
    env.local.push_reply(reply(gather("flow_summary")));
    env.local.push_reply(reply(escalate(&["e1"])));
    // The hosted model cites the restricted result it was never shown: rejected.
    env.hosted.push_reply(reply(emit("high", &["e2"])));
    env.hosted.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    assert!(
        env.local.received()[1]
            .all_text()
            .contains("RESTRICTED-ROW-7781")
    );
    // ...the hosted one never did.
    assert!(env.hosted.received_count() >= 1);
    for r in env.hosted.received() {
        assert!(!r.all_text().contains("RESTRICTED-ROW-7781"));
        assert!(r.parts.iter().all(|p| {
            p.classification
                .permits(sfd_contracts::EffectiveClassification::Internal)
        }));
    }
}

#[tokio::test]
async fn capabilities_outside_granted_scopes_are_never_offered_and_reported() {
    let env = Env::new(Setup::default()).await;
    let def = sfd_investigation::InvestigatorDefinition::from_yaml(
        &INVESTIGATOR.replace("scopes: [network, sfd]", "scopes: [sfd]"),
        &|f: &str| (f == "network-triage.txt").then(|| PROMPT.to_owned()),
    )
    .unwrap();
    env.orch
        .set_investigators(sfd_investigation::Investigators::new(vec![
            sfd_investigation::PackGrant {
                pack: Some(sfd_contracts::PackId::new("network-security").unwrap()),
                inference_roles: vec!["investigator".into()],
                evidence_scopes: vec!["network".into(), "sfd".into()],
                investigators: [(def.id.clone(), def)].into_iter().collect(),
                ..Default::default()
            },
        ]));
    let problems = env.orch.validate_investigators().await;
    assert!(
        problems
            .iter()
            .any(|p| p.contains("flow_summary") && p.contains("network")),
        "{problems:?}"
    );
    let f = env
        .observe(&obs(20, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(gather("flow_summary")));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    assert!(env.flows.received().is_empty(), "refused");
    let first = env.local.received()[0].all_text();
    assert!(!first.contains("flow_summary"), "never offered");
    assert!(first.contains("entity_history"));
    let s = query_steps(&env, &f).await;
    assert!(
        s[0].detail
            .as_deref()
            .unwrap()
            .contains("capability_not_allowed")
    );
    env.orch
        .set_investigators(sfd_investigation::Investigators::new(vec![
            sfd_investigation::PackGrant {
                pack: Some(sfd_contracts::PackId::new("network-security").unwrap()),
                inference_roles: vec!["investigator".into()],
                evidence_scopes: vec!["network".into()],
                investigators: [(
                    "network-incident-investigator".to_owned(),
                    sfd_investigation::InvestigatorDefinition::from_yaml(
                        INVESTIGATOR,
                        &|f: &str| (f == "network-triage.txt").then(|| PROMPT.to_owned()),
                    )
                    .unwrap(),
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        ]));
    assert!(
        env.orch
            .validate_investigators()
            .await
            .iter()
            .any(|p| p.contains("evidence.query: sfd"))
    );
    let g = env
        .observe(&obs(21, "host_043", Severity::Medium, false), "upload")
        .await;
    assert_eq!(analysis(&env, &g).await, AnalysisState::Incomplete);
}
