//! Engine behaviour shared by all detectors, and the registry.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::DetectorId;
use sfd_detection::Registry;
use sfd_detection::testing::Classifier;
use sfd_detection::testing::{
    Feed, MemoryState, Split, assert_split_invariant, event, run_into, t_ms,
};

const KIND: &str = "metric.load";

fn threshold(extra: serde_json::Value) -> serde_json::Value {
    let mut c = json!({
        "detector": "threshold", "signal": KIND, "key": {"entity": "host"},
        "window": "1m", "field": "value", "aggregate": "sum", "above": 100.0
    });
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

#[tokio::test]
async fn keys_idle_past_ttl_are_evicted_by_event_time() {
    let d = det(threshold(json!({"key_ttl": "10m"})));
    let mut ev = vec![sample(KIND, "old", 0, 1.0, 0)];
    ev.extend(series(KIND, "busy", 0, 60, 1, |_, _| 1.0));
    ev.push(flush(KIND, 100));
    let mut s = MemoryState::new();
    run_into(d.as_ref(), &feed(ev), &Split::Each, &mut s)
        .await
        .unwrap();
    assert_eq!(s.count_prefix("k/"), 2);
    let meta =
        sfd_detection::WindowedDetector::<sfd_detection::detectors::common::NumericLogic>::meta(
            &mut s,
        )
        .await
        .unwrap();
    assert_eq!(meta.key_count, 2);
    assert_eq!(meta.counters.evicted_ttl, 1);
}

#[tokio::test]
async fn corrections_are_ignored_or_included_by_policy() {
    let base = series(KIND, "h1", 0, 5, 2, |_, _| 30.0);
    let orig = base[4].clone();
    let corr = event("corr-1", "src-a", KIND, orig.event_time)
        .entity("host", "h1")
        .attr("value", 90.0)
        .corrects(&orig.event_id)
        .build();
    let mut ev = base.clone();
    ev.push(corr);
    ev.push(flush(KIND, 100));
    ev.push(flush(KIND, 101));
    let out = whole(det(threshold(json!({}))).as_ref(), &feed(ev.clone())).await;
    assert!(out.drafts.is_empty());
    let mut s = MemoryState::new();
    run_into(
        det(threshold(json!({}))).as_ref(),
        &feed(ev.clone()),
        &Split::Whole,
        &mut s,
    )
    .await
    .unwrap();
    let meta =
        sfd_detection::WindowedDetector::<sfd_detection::detectors::common::NumericLogic>::meta(
            &mut s,
        )
        .await
        .unwrap();
    assert_eq!(meta.counters.corrections, 1);
    let out = whole(
        det(threshold(json!({"corrections": "include"}))).as_ref(),
        &feed(ev),
    )
    .await;
    assert_eq!(out.drafts.len(), 1);
    assert_eq!(ms_of(out.drafts[0].window.start), 2 * MIN);
}

#[tokio::test]
async fn sliding_windows_and_multiple_sources() {
    let d = det(threshold(
        json!({"window": "5m", "hop": "1m", "sustained_windows": 1}),
    ));
    let mut ev = Vec::new();
    for m in 0..60i64 {
        let v = if m == 30 { 150.0 } else { 5.0 };
        ev.push(
            event(format!("a{m}"), "src-a", KIND, t_ms(m * MIN + 10))
                .entity("host", "h1")
                .attr("value", v)
                .build(),
        );
        ev.push(
            event(format!("b{m}"), "src-b", KIND, t_ms(m * MIN + 20_000))
                .entity("host", "h1")
                .attr("value", 1.0)
                .build(),
        );
    }
    ev.push(
        event("fa", "src-a", KIND, t_ms(200 * MIN))
            .entity("host", "z")
            .attr("value", 0.0)
            .build(),
    );
    ev.push(
        event("fb", "src-b", KIND, t_ms(200 * MIN))
            .entity("host", "z")
            .attr("value", 0.0)
            .build(),
    );
    ev.push(
        event("fa2", "src-a", KIND, t_ms(201 * MIN))
            .entity("host", "z")
            .attr("value", 0.0)
            .build(),
    );
    ev.push(
        event("fb2", "src-b", KIND, t_ms(201 * MIN))
            .entity("host", "z")
            .attr("value", 0.0)
            .build(),
    );
    let f = feed(ev);
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 13)).await;
    assert_eq!(out.drafts.len(), 5);
    assert_eq!(ms_of(out.drafts[0].window.start), 26 * MIN);
    assert!(
        out.drafts
            .iter()
            .all(|d| d.dedupe_key == out.drafts[0].dedupe_key)
    );
    let ev0 = &out.drafts[0].evidence;
    assert_eq!(ev0.iter().filter(|e| e.event_id.is_none()).count(), 2);
    for e in ev0.iter().filter_map(|e| e.time_range) {
        assert_eq!(ms_of(e.end) - ms_of(e.start), 5 * MIN);
    }
}

#[tokio::test]
async fn stale_source_does_not_stall_other_keys() {
    let d = det(threshold(json!({"source_skew": "10m"})));
    let mut ev = vec![
        event("b0", "src-b", KIND, t_ms(0))
            .entity("host", "hb")
            .attr("value", 1.0)
            .build(),
        event("b1", "src-b", KIND, t_ms(1000))
            .entity("host", "hb")
            .attr("value", 1.0)
            .build(),
    ];
    ev.extend(series(KIND, "ha", 0, 60, 1, |m, _| {
        if m == 40 { 500.0 } else { 1.0 }
    }));
    ev.push(flush(KIND, 100));
    let out = whole(d.as_ref(), &feed(ev)).await;
    assert_eq!(
        out.drafts.len(),
        1,
        "ha's spike is reported although src-b is silent"
    );
    assert_eq!(ms_of(out.drafts[0].window.start), 40 * MIN);
}

#[tokio::test]
async fn idle_only_batches_and_empty_input_are_harmless() {
    let d = det(threshold(json!({})));
    let mut cl = Classifier::new(lateness(), Some(std::time::Duration::from_secs(60)));
    let mut f = Feed::default();
    f.extend(cl.feed(series(KIND, "h1", 0, 10, 1, |_, _| 1.0)));
    f.items.push(cl.idle_check(t_ms(30 * MIN)));
    f.items.push(cl.idle_check(t_ms(40 * MIN)));
    f.extend(cl.feed(series(KIND, "h1", 50, 60, 1, |_, _| 1.0)));
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 2)).await;
    assert!(out.drafts.is_empty());
}

#[test]
fn registry_builds_every_type_and_names_bad_fields() {
    let r = Registry::builtin();
    let names: Vec<&str> = r.types().iter().map(|t| t.name).collect();
    assert_eq!(
        names,
        vec![
            "baseline-deviation",
            "change-point",
            "fan-out",
            "novelty",
            "periodicity",
            "rate",
            "stability",
            "threshold"
        ]
    );
    for t in r.types() {
        assert!(
            t.config_schema.get("properties").is_some(),
            "{} has a schema",
            t.name
        );
        assert!(!t.description.is_empty());
    }
    assert!(
        r.types()
            .iter()
            .any(|t| t.name == "stability" && t.condition)
    );

    let id = DetectorId::new("inference-throughput-degradation").unwrap();
    let d = r
        .create_inline(
            id.clone(),
            &json!({
                "detector": "baseline-deviation",
                "signal": "inference.throughput",
                "key": {"entity": "inference_node"},
                "field": "value",
                "window": "15m",
                "relative_drop": 0.30,
                "sustained_for": "10m"
            }),
        )
        .unwrap();
    assert_eq!(d.descriptor().id, id);
    assert_eq!(
        d.descriptor().required_kinds[0].as_str(),
        "inference.throughput"
    );

    let err = |cfg: serde_json::Value| r.create_inline(id.clone(), &cfg).err().expect("rejected");
    assert_eq!(err(json!({"detector": "nope"})).field, "detector");
    let base = json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m", "above": 1});
    let with = |k: &str, v: serde_json::Value| {
        let mut c = base.clone();
        c[k] = v;
        c
    };
    assert_eq!(err(with("windw", json!("1m"))).field, "windw");
    assert_eq!(err(with("window", json!("1 minute"))).field, "window");
    assert_eq!(err(with("hop", json!("7s"))).field, "hop");
    assert_eq!(err(with("above", json!(null))).field, "above");
    assert_eq!(
        err(with("key", json!({"entity": "host", "dimension": {}}))).field,
        "key.dimension"
    );
    assert_eq!(
        err(with("key", json!({"entity": "Bad Type"}))).field,
        "key.entity"
    );
    assert_eq!(err(with("aggregate", json!("mean"))).field, "field");
    let mut no_window = base.clone();
    no_window.as_object_mut().unwrap().remove("window");
    assert_eq!(err(no_window).field, "window");

    let bd = json!({
        "detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
        "relative_drop": 0.3, "baseline": {"history": 2}
    });
    assert_eq!(err(bd).field, "baseline.history");
    let bd = json!({
        "detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
        "relative_drop": 0.3, "baseline": {"warmup": {"min_windowz": 3}}
    });
    assert_eq!(err(bd).field, "baseline.warmup.min_windowz");
    let bd = json!({
        "detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
        "relative_drop": 0.3, "direction": "rise"
    });
    assert_eq!(err(bd).field, "direction");
    let st =
        json!({"detector": "stability", "signal": KIND, "key": {"entity": "host"}, "window": "1m"});
    assert_eq!(err(st).field, "tolerance");
    let nv = json!({"detector": "novelty", "signal": KIND, "key": {"entity": "host"}, "value": {}});
    assert_eq!(err(nv).field, "value");
    let cp = json!({"detector": "change-point", "signal": KIND, "key": {"entity": "host"}, "window": "1m", "decision_threshold": 2});
    assert_eq!(err(cp).field, "decision_threshold");
    let pd = json!({"detector": "periodicity", "signal": KIND, "key": {"entity": "host"}, "max_period": "1h"});
    assert_eq!(err(pd).field, "max_period");
    let rt = json!({"detector": "rate", "key": {"entity": "host"}, "window": "1m", "above": 3});
    assert_eq!(err(rt).field, "kinds");
}
