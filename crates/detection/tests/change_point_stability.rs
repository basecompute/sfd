//! `change-point` and `stability` contract tests, and condition composition.

mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use sfd_contracts::Classification;
use sfd_detection::condition::{ConditionOutcome, evaluate_conditions};
use sfd_detection::testing::{
    Classifier, MemoryState, Rng, Split, assert_split_invariant, run_into,
};

const LAT: &str = "metric.latency";

fn cp_cfg() -> serde_json::Value {
    json!({
        "detector": "change-point",
        "signal": LAT,
        "key": {"entity": "host"},
        "window": "1m",
        "field": "value",
        "baseline": {"warmup": {"min_windows": 40}}
    })
}

fn latency(
    seed: u64,
    minutes: i64,
    shift_at: Option<i64>,
    spike_at: Option<i64>,
) -> Vec<sfd_contracts::Event> {
    let mut rng = Rng::new(seed);
    series(LAT, "h1", 0, minutes, 4, |m, _| {
        let mut v = 100.0 + 20.0 * rng.normal();
        if shift_at.is_some_and(|s| m >= s) {
            v += 40.0;
        }
        if spike_at == Some(m) {
            v += 5000.0;
        }
        v
    })
}

#[tokio::test]
async fn change_point_fires_once_on_level_shift_not_on_spike() {
    let d = det(cp_cfg());
    let mut ev = latency(1, 200, Some(120), None);
    ev.push(flush(LAT, 400));
    let out = whole(d.as_ref(), &feed(ev)).await;
    check_drafts(&out.drafts);
    assert_eq!(
        out.drafts.len(),
        1,
        "one change, then relearning: {:?}",
        out.drafts.iter().map(|d| d.window).collect::<Vec<_>>()
    );
    let c = &out.drafts[0];
    let detected = ms_of(c.window.end) / MIN;
    assert!((121..=135).contains(&detected), "detected at {detected}");
    assert!(
        ms_of(c.window.start) / MIN >= 110,
        "accumulation starts near the shift: {}",
        ms_of(c.window.start) / MIN
    );
    assert_eq!(c.attributes["direction"], "rise");
    assert!(c.dedupe_key.as_str().ends_with(":change-rise"));

    let mut ev = latency(2, 200, None, Some(120));
    ev.push(flush(LAT, 400));
    assert!(whole(d.as_ref(), &feed(ev)).await.drafts.is_empty());
    for seed in 3..6 {
        let mut ev = latency(seed, 300, None, None);
        ev.push(flush(LAT, 500));
        assert!(
            whole(d.as_ref(), &feed(ev)).await.drafts.is_empty(),
            "seed {seed}"
        );
    }
    let mut ev = latency(6, 60, Some(10), None);
    ev.push(flush(LAT, 400));
    assert!(whole(d.as_ref(), &feed(ev)).await.drafts.is_empty());
}

#[tokio::test]
async fn change_point_split_order_late_gap_class() {
    let d = det(cp_cfg());
    let mut ev = latency(7, 200, Some(120), None);
    let idx = ev
        .iter()
        .position(|e| ms_of(e.event_time) / MIN == 119)
        .unwrap();
    ev[idx] = class_of(ev[idx].clone(), Classification::Confidential);
    let base_events = ev.clone();
    ev.push(flush(LAT, 400));
    let f = feed(ev);
    let base = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 8)).await;
    assert_eq!(base.drafts.len(), 1);
    assert_eq!(base.drafts[0].classification, Classification::Confidential);

    let mut shuffled = shuffle_locally(&base_events, 200_000, 2);
    shuffled.push(flush(LAT, 400));
    let out = whole(d.as_ref(), &feed(shuffled)).await;
    assert_eq!(out.drafts, base.drafts);
    assert_eq!(out.state, base.state);

    let mut ev = latency(9, 150, None, None);
    for i in 0..40 {
        ev.push(sample(
            LAT,
            "h1",
            (60 + i / 4) * MIN + (i % 4) * 1000,
            900.0,
            900 + i as usize,
        ));
    }
    ev.push(flush(LAT, 400));
    let f = feed(ev);
    assert!(f.events().filter(|e| e.is_late()).count() >= 40);
    assert!(whole(d.as_ref(), &f).await.drafts.is_empty());

    let mut ev = latency(10, 200, None, None);
    ev.retain(|e| !(100 * MIN..120 * MIN).contains(&ms_of(e.event_time)));
    ev.push(flush(LAT, 400));
    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(120)));
    assert!(whole(d.as_ref(), &cl.feed(ev)).await.drafts.is_empty());
}

const REQ: &str = "inference.request_rate";
const TPUT: &str = "inference.throughput";

fn stable_cfg() -> serde_json::Value {
    json!({
        "detector": "stability",
        "signal": REQ,
        "key": {"entity": "host"},
        "window": "15m",
        "field": "value",
        "tolerance": 0.10,
        "baseline": {"warmup": {"min_windows": 8}}
    })
}

fn tput_cfg() -> serde_json::Value {
    json!({
        "detector": "baseline-deviation",
        "signal": TPUT,
        "key": {"entity": "host"},
        "window": "15m",
        "field": "value",
        "relative_drop": 0.30,
        "sustained_for": "10m",
        "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 8}}
    })
}

fn inference(
    seed: u64,
    windows: i64,
    drop_w: i64,
    load_w: Option<i64>,
) -> (Vec<sfd_contracts::Event>, Vec<sfd_contracts::Event>) {
    let mut rng = Rng::new(seed);
    let req = series(REQ, "node-1", 0, windows * 15, 1, |m, _| {
        let base = if load_w == Some(m / 15) { 200.0 } else { 100.0 };
        base * (1.0 + 0.03 * rng.normal())
    });
    let tput = series(TPUT, "node-1", 0, windows * 15, 1, |m, _| {
        let base = if m / 15 == drop_w { 50.0 } else { 100.0 };
        base * (1.0 + 0.03 * rng.normal())
    });
    (req, tput)
}

#[tokio::test]
async fn stability_holds_violates_and_is_unknown_when_blind() {
    let d = det(stable_cfg());
    let (mut req, _) = inference(1, 20, -1, Some(15));
    req.push(flush(REQ, 2000));
    req.push(flush(REQ, 2001));
    let out = whole(d.as_ref(), &feed(req)).await;
    let node: Vec<_> = for_host(&out.drafts, "node-1");
    assert_eq!(node.len(), 20, "one condition observation per window");
    check_drafts(&out.drafts);
    let states: Vec<&str> = node
        .iter()
        .map(|d| d.attributes["condition"].as_str().unwrap())
        .collect();
    assert!(
        states[..8].iter().all(|s| *s == "unknown"),
        "warm-up is unknown, never holds: {states:?}"
    );
    assert_eq!(states[15], "violated");
    assert!(states[8..15].iter().all(|s| *s == "holds"));
    assert!(
        states[16..].iter().all(|s| *s == "holds"),
        "the load spike did not poison the reference"
    );
    assert!(node.iter().all(|d| d.dedupe_key == node[0].dedupe_key));
    assert!(node.iter().all(|d| d.attributes["kind"] == "condition"));

    let (mut req, _) = inference(2, 20, -1, None);
    req.retain(|e| !(160 * MIN..175 * MIN).contains(&ms_of(e.event_time)));
    req.push(flush(REQ, 2000));
    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(120)));
    let out = whole(d.as_ref(), &cl.feed(req)).await;
    let unknown: Vec<i64> = out
        .drafts
        .iter()
        .filter(|d| d.attributes["condition"] == "unknown" && ms_of(d.window.start) >= 8 * 15 * MIN)
        .map(|d| ms_of(d.window.start) / (15 * MIN))
        .collect();
    assert!(unknown.contains(&10), "{unknown:?}");
    assert!(
        out.drafts
            .iter()
            .all(|d| d.attributes["condition"] != "violated")
    );

    let mut c = stable_cfg();
    c["emit"] = json!("on_change");
    let d = det(c);
    let (mut req, _) = inference(1, 20, -1, Some(15));
    req.push(flush(REQ, 2000));
    let out = whole(d.as_ref(), &feed(req)).await;
    let states: Vec<&str> = out
        .drafts
        .iter()
        .map(|d| d.attributes["condition"].as_str().unwrap())
        .collect();
    assert_eq!(states, vec!["unknown", "holds", "violated", "holds"]);
}

#[tokio::test]
async fn stability_split_and_order_invariance() {
    let d = det(stable_cfg());
    let (mut req, _) = inference(3, 30, -1, Some(20));
    let shuffled = shuffle_locally(&req, 200_000, 4);
    req.push(flush(REQ, 2000));
    let f = feed(req);
    let base = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 1)).await;
    let mut s2 = shuffled;
    s2.push(flush(REQ, 2000));
    let out = whole(d.as_ref(), &feed(s2)).await;
    assert_eq!(out.drafts, base.drafts);
    assert_eq!(out.state, base.state);

    let mut c = stable_cfg();
    c["max_keys"] = json!(50);
    let d = det(c);
    let mut ev = Vec::new();
    for h in 0..500 {
        ev.push(sample(REQ, &format!("n{h}"), h * 1000, 1.0, 0));
    }
    ev.push(flush(REQ, 2000));
    let mut s = MemoryState::new();
    run_into(d.as_ref(), &feed(ev), &Split::Chunks(33), &mut s)
        .await
        .unwrap();
    assert!(s.count_prefix("k/") <= 50);
}

#[tokio::test]
async fn trigger_with_condition_composes() {
    let trigger = det(tput_cfg());
    let cond = det(stable_cfg());

    let (mut req, mut tput) = inference(5, 20, 14, None);
    req.push(flush(REQ, 2000));
    tput.push(flush(TPUT, 2000));
    let t_out = whole(trigger.as_ref(), &feed(tput)).await;
    let c_out = whole(cond.as_ref(), &feed(req)).await;
    let triggers = for_host(&t_out.drafts, "node-1");
    assert_eq!(triggers.len(), 1);
    let conds: Vec<_> = c_out
        .drafts
        .iter()
        .enumerate()
        .map(|(i, d)| to_observation(d, i))
        .collect();
    assert_eq!(
        evaluate_conditions(&triggers[0].window, &conds),
        ConditionOutcome::Holds
    );

    // Case 2: throughput drops because load doubled... and dropped per request: the condition is
    // violated in the same window, so the monitor suppresses.
    let (mut req, mut tput) = inference(6, 20, 14, Some(14));
    req.push(flush(REQ, 2000));
    tput.push(flush(TPUT, 2000));
    let t_out = whole(trigger.as_ref(), &feed(tput)).await;
    let c_out = whole(cond.as_ref(), &feed(req)).await;
    let triggers = for_host(&t_out.drafts, "node-1");
    let conds: Vec<_> = c_out
        .drafts
        .iter()
        .enumerate()
        .map(|(i, d)| to_observation(d, i))
        .collect();
    assert_eq!(
        evaluate_conditions(&triggers[0].window, &conds),
        ConditionOutcome::Violated
    );

    // Case 3: no request-rate telemetry -> unknown, never assumed stable.
    assert_eq!(
        evaluate_conditions(&triggers[0].window, &[]),
        ConditionOutcome::Unknown
    );
    // Adjacent windows do not count (half-open ranges).
    let adjacent: Vec<_> = conds
        .iter()
        .filter(|o| {
            o.window.end <= triggers[0].window.start || o.window.start >= triggers[0].window.end
        })
        .cloned()
        .collect();
    assert_eq!(
        evaluate_conditions(&triggers[0].window, &adjacent),
        ConditionOutcome::Unknown
    );
}
