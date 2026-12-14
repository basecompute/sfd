//! Monitor compilation, the inspectable plan, the composition's outcomes, and
//! deterministic ids.

mod support;

use std::sync::Arc;

use serde_json::json;
use sfd_contracts::{Observation, Severity};
use sfd_correlation::testing::{CorrelationHarness, at, observation};
use sfd_packs::monitor_join::ConditionRef;
use sfd_packs::{MonitorJoin, MonitorJoinConfig};
use support::*;

#[test]
fn spec_monitor_compiles_to_an_inspectable_plan() {
    let p = mem_pack(monitor_pack_files(&[])).unwrap();
    let plan = p.plan();
    assert_eq!(plan.monitors.len(), 1);
    let m = &plan.monitors[0];
    assert_eq!(m.id, "inference-throughput-degradation");
    assert_eq!(m.version, "1");
    assert_eq!(m.window, "15m");
    assert_eq!(m.hop, "15m");
    assert_eq!(m.condition_wait, "30m");
    assert_eq!(
        m.trigger.as_str(),
        "test-pack--inference-throughput-degradation--trigger"
    );
    assert_eq!(
        m.composition.as_str(),
        "test-pack--inference-throughput-degradation"
    );
    assert_eq!(m.conditions.len(), 1);
    assert_eq!(m.conditions[0].name, "request-load-stable");
    assert_eq!(m.conditions[0].written_as, "request-load-stable");
    assert_eq!(
        m.conditions[0].detector,
        sfd_packs::ids::monitor_condition_id(
            &"test-pack".parse().unwrap(),
            &m.id,
            "request-load-stable"
        )
    );
    assert!(
        m.conditions[0]
            .detector
            .as_str()
            .starts_with("test-pack--inference-throughput-degradation--cond-")
    );
    assert_eq!(m.conditions[0].detector.as_str().len(), 64);
    assert_eq!(m.route_severity, Severity::Medium);
    assert_eq!(
        m.route_sinks.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        ["slack", "webhook"]
    );
    let inv = m.investigation.as_ref().unwrap();
    assert_eq!(inv.status, "active");
    assert_eq!(inv.workflow, "compute-performance-investigation");
    assert_eq!(inv.model_role.as_deref(), Some("investigator"));
    let outcomes: Vec<(&str, bool, Option<Severity>)> = m
        .outcomes
        .iter()
        .map(|o| (o.outcome.as_str(), o.record_only, o.severity))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("fired", false, Some(Severity::Medium)),
            ("condition_unverified", false, Some(Severity::Medium)),
            ("suppressed", true, None),
        ]
    );

    let t = plan.plugin(m.trigger.as_str()).unwrap();
    assert_eq!(t.type_name, "baseline-deviation");
    assert_eq!(
        t.compiled_config.clone().unwrap(),
        json!({
            "signal": "inference.throughput",
            "window": "15m",
            "relative_drop": 0.30,
            "sustained_for": "10m",
            "key": {"entity": "inference_node"},
            "emit_signal": "test-pack.inference-throughput-degradation.trigger",
            "field": "value",
            "aggregate": "mean",
        })
    );
    assert_eq!(
        t.required_kinds
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>(),
        ["inference.throughput"]
    );
    assert_eq!(t.effective_config["direction"], "drop");
    assert_eq!(t.effective_config["relative_change"], 0.3);
    assert_eq!(t.effective_config["kinds"], json!(["inference.throughput"]));
    assert_eq!(t.effective_config["baseline"]["warmup"]["min_windows"], 12);
    assert_eq!(t.version, format!("2+cfg.{}", t.config_hash));

    let c = plan.plugin(m.conditions[0].detector.as_str()).unwrap();
    assert_eq!(c.type_name, "stability");
    assert_eq!(
        c.compiled_config.clone().unwrap(),
        json!({
            "signal": "inference.request_rate",
            "reference": "baseline",
            "tolerance": 0.10,
            "key": {"entity": "inference_node"},
            "window": "15m",
            "emit": "every_window",
            "emit_signal": "test-pack.inference-throughput-degradation.condition.request-load-stable",
            "field": "value",
            "aggregate": "mean",
        })
    );

    assert_eq!(c.effective_config["window"], "15m");
    assert_eq!(c.effective_config["emit"], "every_window");
    assert!(c.version.ends_with(&c.config_hash));
    let j = plan.plugin(m.composition.as_str()).unwrap();
    assert_eq!(j.type_name, "monitor-join");
    assert!(j.version.starts_with("1+cfg."), "{}", j.version);
    assert_eq!(j.effective_config["condition_wait_ms"], 1_800_000);
    assert_eq!(
        j.output_signals[0].as_str(),
        "test-pack.inference-throughput-degradation"
    );

    let rules = &plan.finding_policy.rules;
    assert_eq!(rules.len(), 3);
    for r in rules {
        assert_eq!(r.matcher.detector_ids, vec![m.composition.clone()]);
        assert_eq!(
            r.matcher
                .packs
                .iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>(),
            ["test-pack"]
        );
        assert!(r.matcher.signal_types.is_empty());
    }
    let f = rules[0].finding.as_ref().unwrap();
    assert_eq!(
        f.finding_type.as_str(),
        "test-pack.inference-throughput-degradation"
    );
    assert!(rules[2].record_only);
    let routes = &plan.recommended_routes;
    assert_eq!(routes.len(), 2);
    for r in routes {
        assert_eq!(r.min_severity, Severity::Medium);
        assert_eq!(r.types.len(), 1);
    }

    let text = plan.to_json();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["monitors"][0]["outcomes"][1]["outcome"],
        "condition_unverified"
    );
    if std::env::var("SFD_PRINT_PLAN").is_ok() {
        println!("{text}");
    }
}

#[test]
fn compiling_twice_gives_the_same_plan_and_ids_survive_config_changes() {
    let a = mem_pack(monitor_pack_files(&[])).unwrap();
    let b = mem_pack(monitor_pack_files(&[])).unwrap();
    assert_eq!(a.plan(), b.plan());
    let changed = SPEC_MONITOR.replace("relative_drop: 0.30", "relative_drop: 0.25");
    let c = mem_pack(monitor_pack_files(&[(
        "monitors/inference-throughput-degradation.yaml",
        &changed,
    )]))
    .unwrap();
    let ids = |p: &sfd_packs::LoadedPack| -> Vec<String> {
        p.plan()
            .detectors
            .iter()
            .chain(&p.plan().correlators)
            .map(|s| s.id.to_string())
            .collect()
    };
    assert_eq!(ids(&a), ids(&c));
    let ta = a
        .plan()
        .plugin("test-pack--inference-throughput-degradation--trigger")
        .unwrap();
    let tc = c
        .plan()
        .plugin("test-pack--inference-throughput-degradation--trigger")
        .unwrap();
    assert_ne!(ta.config_hash, tc.config_hash);
    if ta.version.contains("+cfg.") {
        assert_ne!(
            ta.version, tc.version,
            "detector versions follow the configuration"
        );
    }
    assert_ne!(a.content_hash(), c.content_hash());
}

fn join(conditions: bool) -> MonitorJoin {
    MonitorJoin::new(MonitorJoinConfig {
        id: "p--m".parse().unwrap(),
        pack_id: "p".parse().unwrap(),
        monitor_id: "m".into(),
        monitor_version: "1".into(),
        entity_type: "inference_node".parse().unwrap(),
        trigger: "p--m--trigger".parse().unwrap(),
        trigger_signal: "p.m.trigger".parse().unwrap(),
        conditions: if conditions {
            vec![ConditionRef {
                name: "load".into(),
                detector: "p--m--cond-load".parse().unwrap(),
                signal: "p.m.condition.load".parse().unwrap(),
            }]
        } else {
            Vec::new()
        },
        output_signal: "p.m".parse().unwrap(),
        window_ms: 900_000,
        hop_ms: 900_000,
        condition_wait_ms: 1_800_000,
        severity: Severity::Medium,
        max_pending: 4096,
    })
    .unwrap()
}

fn ms(t: &str) -> i64 {
    at(t).timestamp_millis()
}

fn trigger(id: &str, node: &str, start: &str, end: &str) -> Observation {
    observation(id)
        .detector("p--m--trigger")
        .signal("p.m.trigger")
        .entity("inference_node", node)
        .window(at(start), at(end))
        .attr("key", json!(format!("inference_node:{node}")))
        .attr("window_start_ms", json!(ms(start)))
        .attr("window_end_ms", json!(ms(end)))
        .build()
}

fn condition(id: &str, node: &str, start: &str, end: &str, state: &str) -> Observation {
    observation(id)
        .detector("p--m--cond-load")
        .signal("p.m.condition.load")
        .entity("inference_node", node)
        .window(at(start), at(end))
        .attr("key", json!(format!("inference_node:{node}")))
        .attr("kind", json!("condition"))
        .attr("condition", json!(state))
        .build()
}

fn outcome(o: &Observation) -> &str {
    o.attributes["monitor"]["outcome"].as_str().unwrap()
}

const S: &str = "2026-12-01T05:00:00Z";
const E: &str = "2026-12-01T05:15:00Z";

#[tokio::test]
async fn condition_holds_fires_whatever_the_arrival_order() {
    let mut h = CorrelationHarness::single(join(true)).unwrap();
    let out = h
        .ingest(vec![
            trigger("obs_t1", "n1", S, E),
            condition("obs_c1", "n1", S, E, "holds"),
        ])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(outcome(&out[0]), "fired");
    assert_eq!(out[0].severity, Some(Severity::Medium));
    assert_eq!(out[0].score, 1.0);
    assert_eq!(out[0].dedupe_key.as_str(), "p--m:inference_node:n1");
    assert_eq!(out[0].observation_refs.len(), 2);

    let mut h2 = CorrelationHarness::single(join(true)).unwrap();
    assert!(
        h2.ingest(vec![trigger("obs_t1", "n1", S, E)])
            .await
            .unwrap()
            .is_empty()
    );
    let out2 = h2
        .ingest(vec![condition("obs_c1", "n1", S, E, "holds")])
        .await
        .unwrap();
    assert_eq!(out2.len(), 1);
    assert_eq!(out2[0].observation_id, out[0].observation_id);

    let mut h3 = CorrelationHarness::single(join(true)).unwrap();
    assert!(
        h3.ingest(vec![condition("obs_c1", "n1", S, E, "holds")])
            .await
            .unwrap()
            .is_empty()
    );
    let out3 = h3
        .ingest(vec![trigger("obs_t1", "n1", S, E)])
        .await
        .unwrap();
    assert_eq!(out3[0].observation_id, out[0].observation_id);
}

#[tokio::test]
async fn condition_violated_is_suppressed() {
    let mut h = CorrelationHarness::single(join(true)).unwrap();
    let out = h
        .ingest(vec![
            trigger("obs_t1", "n1", S, E),
            condition("obs_c1", "n1", S, E, "violated"),
        ])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(outcome(&out[0]), "suppressed");
    assert_eq!(out[0].severity, None);
    assert_eq!(out[0].score, 0.0);
    assert_eq!(
        out[0].dedupe_key.as_str(),
        "p--m:inference_node:n1:suppressed"
    );
}

#[tokio::test]
async fn condition_unknown_fires_unverified() {
    let mut h = CorrelationHarness::single(join(true)).unwrap();
    let out = h
        .ingest(vec![
            trigger("obs_t1", "n1", S, E),
            condition("obs_c1", "n1", S, E, "unknown"),
        ])
        .await
        .unwrap();
    assert_eq!(outcome(&out[0]), "condition_unverified");
    assert_eq!(out[0].severity, Some(Severity::Medium));
    assert_eq!(out[0].dedupe_key.as_str(), "p--m:inference_node:n1");
}

#[tokio::test]
async fn missing_condition_resolves_unverified_when_the_condition_moved_past() {
    let mut h = CorrelationHarness::single(join(true)).unwrap();
    assert!(
        h.ingest(vec![trigger("obs_t1", "n1", S, E)])
            .await
            .unwrap()
            .is_empty()
    );
    // The condition detector reports n1's next window: it never saw data for 05:00-05:15.
    let out = h
        .ingest(vec![condition(
            "obs_c2",
            "n1",
            E,
            "2026-12-01T05:30:00Z",
            "holds",
        )])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(outcome(&out[0]), "condition_unverified");
    let conds = &out[0].attributes["monitor"]["conditions"];
    assert_eq!(conds[0]["state"], "unknown");
}

#[tokio::test]
async fn missing_condition_resolves_unverified_on_timeout() {
    let mut h = CorrelationHarness::single(join(true)).unwrap();
    assert!(
        h.ingest(vec![trigger("obs_t1", "n1", S, E)])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        h.ingest(vec![condition(
            "obs_c2",
            "n2",
            "2026-12-01T05:15:00Z",
            "2026-12-01T05:30:00Z",
            "holds"
        )])
        .await
        .unwrap()
        .is_empty()
    );
    let out = h
        .ingest(vec![condition(
            "obs_c3",
            "n2",
            "2026-12-01T05:30:00Z",
            "2026-12-01T05:45:00Z",
            "holds",
        )])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(outcome(&out[0]), "condition_unverified");
}

#[tokio::test]
async fn a_monitor_without_conditions_fires_on_every_trigger() {
    let mut h = CorrelationHarness::single(join(false)).unwrap();
    let out = h.ingest(vec![trigger("obs_t1", "n1", S, E)]).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(outcome(&out[0]), "fired");
}

#[tokio::test]
async fn the_composition_is_a_correlator_the_intel_stage_accepts() {
    let p = mem_pack(monitor_pack_files(&[])).unwrap();
    let mut set = sfd_packs::PackSet::new();
    set.insert(p).unwrap();
    let enabled = set.ids().into_iter().collect();
    let compiled = set
        .compile(
            &enabled,
            &sfd_packs::DeploymentPolicy::permissive([]),
            &Default::default(),
        )
        .unwrap();
    let stage = compiled
        .register(sfd_intel::IntelStage::builder(Default::default()))
        .unwrap()
        .consumer(Arc::new(compiled.finding_engine()))
        .build()
        .unwrap();
    assert_eq!(stage.detector_ids().len(), 2);
    assert_eq!(stage.correlator_order().len(), 1);
}
