//! Determinism (packets, record/replay), definitions and configuration, the built-in investigator,
//! and the metrics snapshot.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::{AnalysisState, Classification, PackId, Severity};
use sfd_inference::config::InferenceConfig;
use sfd_inference::replay::ReplayMode;
use sfd_investigation::config::{EscalationConfig, InvestigationsConfig, stage_role};
use sfd_investigation::investigator::{InvestigatorDefinition, PackGrant, ResolvedInvestigator};

#[tokio::test]
async fn the_same_incident_builds_byte_identical_packets() {
    let mut texts = Vec::new();
    let mut hashes = Vec::new();
    for _ in 0..2 {
        let env = Env::new(Setup::default()).await;
        let f = env
            .observe(&obs(1, "host_042", Severity::Medium, false), "upload")
            .await;
        env.local.push_reply(reply(dismiss()));
        env.drain().await;
        let r = &env.local.received()[0];
        texts.push(
            r.parts
                .iter()
                .map(|p| (p.text.clone(), p.classification, p.source.clone()))
                .collect::<Vec<_>>(),
        );
        let v = env
            .orch
            .get(&env.investigation_of(&f).await)
            .await
            .unwrap()
            .unwrap();
        hashes.push(
            v.investigation
                .step_records
                .iter()
                .flat_map(|s| {
                    s.input_refs
                        .iter()
                        .filter(|r| r.starts_with("sha256:"))
                        .cloned()
                })
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(texts[0], texts[1]);
    assert_eq!(hashes[0], hashes[1]);
    assert!(!hashes[0].is_empty());
}

#[tokio::test]
async fn replayed_runs_produce_identical_step_records() {
    let dir = tempfile::tempdir().unwrap();
    let mut records = Vec::new();
    for mode in [ReplayMode::Record, ReplayMode::Replay] {
        let env = Env::new(Setup {
            replay: Some((dir.path().to_path_buf(), mode)),
            ..Setup::default()
        })
        .await;
        let f = env
            .observe(&obs(2, "host_042", Severity::Medium, false), "upload")
            .await;
        if mode == ReplayMode::Record {
            env.local.push_reply(reply(escalate(&["e1"])));
            env.local.push_reply(reply(emit("high", &["e1"])));
        }
        env.drain().await;
        if mode == ReplayMode::Replay {
            assert_eq!(
                env.local.received_count(),
                0,
                "replay never calls the provider"
            );
        }
        assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
        let v = env
            .orch
            .get(&env.investigation_of(&f).await)
            .await
            .unwrap()
            .unwrap();
        let mut steps = v.investigation.step_records.clone();
        for s in &mut steps {
            s.started_at = t0();
            s.finished_at = None;
            s.attempt_id = None;
            if let Some(d) = &mut s.detail
                && let Some(i) = d.find("; latency ")
            {
                d.truncate(i);
            }
        }
        records.push((steps, env.finding(&f).await.severity));
    }
    assert_eq!(records[0], records[1]);
}

#[test]
fn investigator_definitions_are_declarative_and_bounded() {
    let prompts = |f: &str| (f == "network-triage.txt").then(|| PROMPT.to_owned());
    let ok = InvestigatorDefinition::from_yaml(INVESTIGATOR, &prompts).unwrap();
    assert_eq!(ok.instruction_text(), PROMPT);
    for (bad, why) in [
        (
            INVESTIGATOR.replace("max_rows: 100", "max_rows: 100\n  script: \"rm -rf /\""),
            "unknown field",
        ),
        (
            INVESTIGATOR.replace("\"{entity_id}\"", "\"{entity_id}-{x}\""),
            "template logic",
        ),
        (
            INVESTIGATOR.replace("classification: internal", "classification: restricted"),
            "classification",
        ),
        (
            INVESTIGATOR.replace("network-triage.txt", "../etc/passwd"),
            "path",
        ),
        (
            INVESTIGATOR.replace("network-triage.txt", "missing.txt"),
            "missing prompt",
        ),
    ] {
        assert!(
            InvestigatorDefinition::from_yaml(&bad, &prompts).is_err(),
            "{why}"
        );
    }
    let long = format!(
        "id: x\nversion: '1'\ninstructions:\n  text: \"{}\"\n",
        "a".repeat(9000)
    );
    assert!(InvestigatorDefinition::from_yaml(&long, &prompts).is_err());

    let admin = test_investigations_config();
    let grant = PackGrant {
        pack: Some(PackId::new("network-security").unwrap()),
        inference_roles: vec!["investigator".into()],
        evidence_scopes: vec!["network".into(), "sfd".into()],
        ..PackGrant::default()
    };
    let r = ResolvedInvestigator::resolve(&ok, Some(&grant), &admin, "classifier", None).unwrap();
    assert_eq!(r.limits.max_query_lookback_seconds, 6 * 3600);
    // The investigator's own duration (90 s) applies under the administrator's ceiling, and an
    // administrator floor lifts it (never above the ceiling).
    let ninety = InvestigatorDefinition::from_yaml(
        &INVESTIGATOR.replace(
            "max_query_lookback: 6h",
            "max_query_lookback: 6h\n  max_duration: 90s",
        ),
        &prompts,
    )
    .unwrap();
    let r =
        ResolvedInvestigator::resolve(&ninety, Some(&grant), &admin, "classifier", None).unwrap();
    assert_eq!(r.limits.max_duration_seconds, 90);
    assert_eq!(r.limits.declared_max_duration_seconds, Some(90));
    let mut floored = InvestigationsConfig {
        max_duration: sfd_connectors::ConfigDuration::secs(600),
        duration_floor: Some(sfd_connectors::ConfigDuration::secs(300)),
        ..test_investigations_config()
    };
    let r2 =
        ResolvedInvestigator::resolve(&ninety, Some(&grant), &floored, "classifier", None).unwrap();
    assert_eq!(r2.limits.max_duration_seconds, 300);
    floored.duration_floor = Some(sfd_connectors::ConfigDuration::secs(900));
    let r3 =
        ResolvedInvestigator::resolve(&ninety, Some(&grant), &floored, "classifier", None).unwrap();
    assert_eq!(
        r3.limits.max_duration_seconds, 600,
        "the floor never exceeds the ceiling"
    );
    assert_eq!(r.limits.max_tool_calls, admin.max_tool_calls);
    assert_eq!(r.scopes, vec!["network".to_owned(), "sfd".to_owned()]);
    for missing in ["network", "sfd"] {
        let g = PackGrant {
            evidence_scopes: grant
                .evidence_scopes
                .iter()
                .filter(|s| s.as_str() != missing)
                .cloned()
                .collect(),
            ..grant.clone()
        };
        let e =
            ResolvedInvestigator::resolve(&ok, Some(&g), &admin, "classifier", None).unwrap_err();
        assert!(
            e.message.contains(&format!("evidence.query: {missing}")),
            "{e:?}"
        );
        assert!(e.section.contains("network-incident-investigator"));
    }
    let no_role = PackGrant {
        inference_roles: vec![],
        ..grant.clone()
    };
    assert!(
        ResolvedInvestigator::resolve(&ok, Some(&no_role), &admin, "classifier", None).is_err()
    );
    let mut uses_initial = ok.clone();
    uses_initial.model_role = None;
    let e = ResolvedInvestigator::resolve(&uses_initial, Some(&grant), &admin, "classifier", None)
        .unwrap_err();
    assert!(e.message.contains("inference: classifier"), "{e:?}");
    // The built-in default investigator is the deployment's own: exempt, but only when resolved as
    // the built-in (by construction), never by its id.
    assert!(ResolvedInvestigator::resolve_builtin(&admin, "classifier", Some(&no_role)).is_ok());
    let b = InvestigatorDefinition::builtin();
    assert!(ResolvedInvestigator::resolve(&b, Some(&no_role), &admin, "classifier", None).is_err());
    let b = InvestigatorDefinition::builtin();
    b.validate().unwrap();
}

#[test]
fn spec_16_configuration_maps_onto_the_gateway() {
    let yaml = r#"
providers:
  local: {type: superfluid, endpoint: "http://127.0.0.1:8453", trust_zone: local, enabled: true}
  datacentre:
    type: openai-compatible
    endpoint: https://inference.internal/v1
    trust_zone: private-datacentre
    enabled: false
    models: {large-reasoning-model: {capabilities: [generation, structured-output]}}
  hosted:
    type: anthropic
    endpoint: https://api.anthropic.com
    trust_zone: external-hosted
    enabled: false
    models: {frontier-model: {capabilities: [generation, structured-output]}}
    pricing: {frontier-model: {input_usd_per_mtok: 0.0, output_usd_per_mtok: 0.0}}
roles:
  classifier: {primary: {provider: local, model: small-model}, requires: [generation, structured-output]}
escalation:
  enabled: true
  initial_role: classifier
  stages:
    - id: deep-local
      routes: [{provider: local, model: reasoning-model}]
    - id: deep-remote
      routes:
        - {provider: datacentre, model: large-reasoning-model}
        - {provider: hosted, model: frontier-model}
  accept_model_requests: true
  mandatory_triggers: [critical_rule]
  max_escalations_per_investigation: 2
  max_hosted_cost_usd_per_investigation: 0.0
  max_hosted_cost_usd_per_tenant_day: 0.0
  hosted_auto_escalation: false
"#;
    let mut cfg = InferenceConfig::from_yaml(yaml).unwrap();
    let esc = EscalationConfig::from_inference(&cfg).unwrap();
    esc.prepare_inference(&mut cfg).unwrap();
    let full = &cfg.roles[&stage_role(&esc.stages[1].id, true)];
    assert_eq!(full.primary.provider, "datacentre");
    assert_eq!(full.fallback[0].provider, "hosted");
    let np = &cfg.roles[&stage_role(&esc.stages[1].id, false)];
    assert!(np.fallback.is_empty());
    assert_eq!(cfg.budgets.max_hosted_cost_usd_per_tenant_day, Some(0.0));
    cfg.validate().unwrap();
    assert!(
        EscalationConfig::from_value(json!({"enabled": true, "auto_approve_everything": true}))
            .is_err()
    );
    let ic = InvestigationsConfig::from_yaml(
        "max_concurrent: 4\nmax_tool_calls: 12\nmax_duration: 120s\nmax_generated_tokens: 4096\ndefault_tool_access: read-only\n",
    )
    .unwrap();
    ic.validate().unwrap();
    assert!(InvestigationsConfig::from_yaml("default_tool_access: read-write\n").is_err());
}

#[tokio::test]
async fn builtin_investigator_triages_packs_without_one_when_enabled() {
    let env = Env::new(Setup {
        builtin_investigator: true,
        ..Setup::default()
    })
    .await;
    env.orch
        .set_investigators(sfd_investigation::Investigators::new(vec![]));
    let f = env
        .observe(&obs(3, "host_042", Severity::Medium, false), "upload")
        .await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::Pending);
    env.local.push_reply(reply(gather("entity_history")));
    env.local.push_reply(reply(dismiss()));
    env.drain().await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    let second = env.local.received()[1].all_text();
    assert!(second.contains("entity_history"));
    assert!(second.contains("obs_00000003"));

    let env = Env::new(Setup::default()).await;
    env.orch
        .set_investigators(sfd_investigation::Investigators::new(vec![]));
    let f = env
        .observe(&obs(4, "host_042", Severity::Medium, false), "upload")
        .await;
    assert_eq!(analysis(&env, &f).await, AnalysisState::NotRequested);
}

#[tokio::test]
async fn metrics_snapshot_reflects_the_runs() {
    let env = Env::new(Setup::default()).await;
    let a = env
        .observe(&obs(5, "host_042", Severity::Medium, false), "upload")
        .await;
    let b = env
        .observe(&obs(6, "host_043", Severity::Medium, false), "upload")
        .await;
    let c = env
        .observe(&obs(7, "host_044", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.local
        .push_reply(sfd_inference::mock::MockReply::text("not json"));
    env.local.push_reply(reply(abstain()));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.local.push_reply(reply(escalate(&["e1"])));
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    for f in [&a, &b, &c] {
        assert_eq!(analysis(&env, f).await, AnalysisState::Complete);
    }
    let m = env
        .orch
        .metrics(
            sfd_contracts::common::TimeRange::new(t0(), t0() + chrono::Duration::days(1)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m.completions_by_terminal_state.get("completed"), Some(&3));
    assert_eq!(m.model_calls, 6);
    assert_eq!(m.invalid_outputs, 1);
    assert_eq!(m.abstentions, 1);
    assert!(m.invalid_output_rate > 0.0 && m.abstention_rate > 0.0);
    assert_eq!(m.triage_decisions.get("dismiss"), Some(&1));
    assert_eq!(m.escalation_decisions.get("approved"), Some(&2));
    assert_eq!(m.escalation_requests_by_origin.get("model"), Some(&1));
    assert_eq!(m.escalation_requests_by_origin.get("host_policy"), Some(&1));
    assert!(m.per_stage.contains_key("deep-local"));
    assert!(m.per_stage["investigator"].input_tokens > 0);
    assert_eq!(m.escalation_store.requests, 2);
    assert_eq!(m.analysis_outcomes.get("complete"), Some(&3));
    let json = serde_json::to_value(&m).unwrap();
    assert!(json.get("waiting_by_reason").is_some());
    let _ = Classification::Public;
}
