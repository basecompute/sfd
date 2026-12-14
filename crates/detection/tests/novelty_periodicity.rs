//! `novelty` and `periodicity` contract tests.

mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use sfd_contracts::{Classification, Event};
use sfd_detection::testing::{
    Classifier, MemoryState, Rng, Split, assert_split_invariant, event, run_into, t_ms,
};

const FLOW: &str = "network.flow";

fn flow(host: &str, dst: &str, ms: i64, seq: usize) -> Event {
    event(format!("{host}-{dst}-{ms}-{seq}"), "zeek", FLOW, t_ms(ms))
        .entity("host", host)
        .entity("destination", dst)
        .attr("bytes", 100)
        .build()
}

fn flow_flush(minute: i64) -> Event {
    flow("flush-host", "flush-dst", minute * MIN, 0)
}

fn novelty_cfg() -> serde_json::Value {
    json!({
        "detector": "novelty",
        "signal": FLOW,
        "key": {"entity": "host"},
        "value": {"entity": "destination"},
        "learning_period": "1h"
    })
}

fn traffic(seed: u64, minutes: i64, extra: &[(&str, i64)]) -> Vec<Event> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::new();
    for m in 0..minutes {
        for i in 0..5 {
            let d = format!("known-{}", rng.below(20));
            out.push(flow("h1", &d, m * MIN + i * 10_000 + 3, i as usize));
        }
    }
    for (k, (d, m)) in extra.iter().enumerate() {
        out.push(flow("h1", d, m * MIN + 30_001, 100 + k));
    }
    out.sort_by_key(|e| e.event_time);
    out
}

#[tokio::test]
async fn novelty_fires_once_after_learning() {
    let d = det(novelty_cfg());
    let mut ev = traffic(
        1,
        180,
        &[
            ("evil.example", 120),
            ("evil.example", 121),
            ("evil.example", 150),
            ("early-new", 30),
        ],
    );
    ev.push(flow_flush(400));
    let out = whole(d.as_ref(), &feed(ev)).await;
    check_drafts(&out.drafts);
    let h1 = for_host(&out.drafts, "h1");
    assert_eq!(
        h1.len(),
        1,
        "{:?}",
        h1.iter().map(|d| &d.observed_value).collect::<Vec<_>>()
    );
    let o = h1[0];
    assert_eq!(o.observed_value, Some(json!("evil.example")));
    assert_eq!(ms_of(o.window.start), 120 * MIN);
    assert!(
        o.entities.iter().any(|e| e.id.as_str() == "evil.example"),
        "value entity attached"
    );
    assert_eq!(o.evidence.len(), 1);
    assert!(o.evidence[0].event_id.is_some());
    assert!(o.dedupe_key.as_str().ends_with(":evil.example"));
    // Normal traffic from the known set never fires, even with high variance.
    let mut ev = traffic(2, 600, &[]);
    ev.push(flow_flush(900));
    assert!(whole(d.as_ref(), &feed(ev)).await.drafts.is_empty());
}

#[tokio::test]
async fn novelty_late_value_is_history_and_never_fires() {
    let d = det(novelty_cfg());
    let mut cl = Classifier::new(lateness(), None);
    let mut feed_all = cl.feed(traffic(3, 180, &[]));
    feed_all.extend(cl.feed(vec![flow("h1", "late-dst", 100 * MIN, 900)]));
    let mut tail: Vec<Event> = traffic(4, 200, &[])
        .into_iter()
        .filter(|e| ms_of(e.event_time) >= 180 * MIN)
        .collect();
    tail.push(flow("h1", "late-dst", 190 * MIN, 901));
    tail.sort_by_key(|e| e.event_time);
    tail.push(flow_flush(400));
    feed_all.extend(cl.feed(tail));
    assert!(feed_all.events().any(|e| e.is_late()));
    let out = whole(d.as_ref(), &feed_all).await;
    assert!(
        out.drafts.is_empty(),
        "late value recorded as history; its later occurrence is not novel"
    );

    let mut cl = Classifier::new(lateness(), None);
    let mut control = cl.feed(traffic(3, 180, &[]));
    let mut tail: Vec<Event> = traffic(4, 200, &[])
        .into_iter()
        .filter(|e| ms_of(e.event_time) >= 180 * MIN)
        .collect();
    tail.push(flow("h1", "late-dst", 190 * MIN, 901));
    tail.sort_by_key(|e| e.event_time);
    tail.push(flow_flush(400));
    control.extend(cl.feed(tail));
    assert_eq!(whole(d.as_ref(), &control).await.drafts.len(), 1);
}

#[tokio::test]
async fn novelty_bounds_split_order_class_gap() {
    let d = det(json!({
        "detector": "novelty", "signal": FLOW, "key": {"entity": "host"},
        "value": {"entity": "destination"}, "learning_period": "0s", "max_values_per_key": 16
    }));
    let mut ev = Vec::new();
    for i in 0..1000i64 {
        ev.push(flow("h1", &format!("d{}", i % 100), i * 10_000, 0));
    }
    ev.push(flow_flush(400));
    let out = whole(d.as_ref(), &feed(ev)).await;
    let rec = out.state.max_value_len("k/");
    assert!(rec < 8192, "record {rec} bytes");
    assert!(
        out.drafts
            .iter()
            .any(|d| d.attributes["forgotten_values"].as_u64().unwrap() > 0)
    );

    let d = det(novelty_cfg());
    let mut ev = traffic(5, 150, &[("x1", 100), ("x2", 100), ("x3", 130)]);
    for e in ev.iter_mut() {
        if e.entities.iter().any(|x| x.id.as_str() == "x3") {
            e.classification = Classification::Restricted;
        }
    }
    let shuffled = shuffle_locally(&ev, 200_000, 6);
    ev.push(flow_flush(400));
    let f = feed(ev);
    let base = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 5)).await;
    assert_eq!(base.drafts.len(), 3);
    let x3 = base
        .drafts
        .iter()
        .find(|d| d.observed_value == Some(json!("x3")))
        .unwrap();
    assert_eq!(x3.classification, Classification::Restricted);
    let x1 = base
        .drafts
        .iter()
        .find(|d| d.observed_value == Some(json!("x1")))
        .unwrap();
    assert_eq!(x1.classification, Classification::Internal);
    let mut s2 = shuffled;
    s2.push(flow_flush(400));
    let out = whole(d.as_ref(), &feed(s2)).await;
    assert_eq!(out.drafts, base.drafts);
    assert_eq!(out.state, base.state);

    let mut ev = traffic(7, 200, &[]);
    ev.retain(|e| !(100 * MIN..140 * MIN).contains(&ms_of(e.event_time)));
    ev.push(flow_flush(400));
    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(120)));
    assert!(whole(d.as_ref(), &cl.feed(ev)).await.drafts.is_empty());

    let d = det(json!({
        "detector": "novelty", "signal": FLOW, "key": {"entity": "host"},
        "value": {"entity": "destination"}, "max_keys": 64
    }));
    let mut ev = Vec::new();
    for h in 0..1000i64 {
        ev.push(flow(&format!("h{h}"), "d", h * 500, 0));
    }
    ev.push(flow_flush(400));
    let mut s = MemoryState::new();
    run_into(d.as_ref(), &feed(ev), &Split::Chunks(50), &mut s)
        .await
        .unwrap();
    assert!(s.count_prefix("k/") <= 64);
}

fn period_cfg() -> serde_json::Value {
    json!({
        "detector": "periodicity",
        "signal": FLOW,
        "key": {"entity": "host", "dimension": {"entity": "destination"}},
        "window": "1h",
        "min_occurrences": 8,
        "sustained_windows": 2
    })
}

struct Shape(f64, f64, f64);

fn beacon(rng: &mut Rng, host: &str, dst: &str, from: i64, to: i64, shape: Shape) -> Vec<Event> {
    let Shape(period_s, jitter, miss) = shape;
    let mut out = Vec::new();
    let mut tt = from as f64 * 60.0;
    let mut i = 0;
    while tt < to as f64 * 60.0 {
        if rng.f64() >= miss {
            out.push(flow(host, dst, (tt * 1000.0) as i64, i));
        }
        tt += period_s * (1.0 + jitter * (2.0 * rng.f64() - 1.0));
        i += 1;
    }
    out
}

fn poisson(rng: &mut Rng, host: &str, dst: &str, from: i64, to: i64, mean_s: f64) -> Vec<Event> {
    let mut out = Vec::new();
    let mut tt = from as f64 * 60.0;
    let mut i = 0;
    while tt < to as f64 * 60.0 {
        out.push(flow(host, dst, (tt * 1000.0) as i64, i));
        tt += rng.exp(mean_s);
        i += 1;
    }
    out
}

#[tokio::test]
async fn periodicity_detects_jittery_beacon_with_missed_beats() {
    let d = det(period_cfg());
    let mut rng = Rng::new(1);
    let mut ev = beacon(
        &mut rng,
        "h1",
        "c2.example",
        0,
        300,
        Shape(60.0, 0.05, 0.15),
    );
    ev.extend(poisson(&mut rng, "h1", "cdn.example", 0, 300, 60.0));
    ev.sort_by_key(|e| e.event_time);
    ev.push(flow_flush(600));
    ev.push(flow_flush(601));
    let out = whole(d.as_ref(), &feed(ev)).await;
    check_drafts(&out.drafts);
    assert_eq!(out.drafts.len(), 4, "windows 2..5 (sustained 2 windows)");
    for o in &out.drafts {
        assert!(o.entities.iter().any(|e| e.id.as_str() == "c2.example"));
        let p = o.expected_value.as_ref().unwrap().as_f64().unwrap();
        assert!((p - 60.0).abs() < 3.0, "period {p}");
        assert_eq!(o.dedupe_key, out.drafts[0].dedupe_key);
    }
    assert_eq!(ms_of(out.drafts[0].window.start), 0);
    assert_eq!(ms_of(out.drafts[0].window.end), 120 * MIN);
}

#[tokio::test]
async fn periodicity_quiet_on_random_traffic() {
    let d = det(period_cfg());
    for seed in 0..6 {
        let mut rng = Rng::new(100 + seed);
        let mut ev = Vec::new();
        for k in 0..10 {
            ev.extend(poisson(
                &mut rng,
                "h1",
                &format!("svc{k}"),
                0,
                360,
                30.0 + 20.0 * k as f64,
            ));
        }
        ev.sort_by_key(|e| e.event_time);
        ev.push(flow_flush(800));
        let out = whole(d.as_ref(), &feed(ev)).await;
        assert!(
            out.drafts.is_empty(),
            "seed {seed}: {:?}",
            out.drafts.first().map(|d| &d.observed_value)
        );
    }
}

#[tokio::test]
async fn periodicity_split_order_late_gap_class_bounds() {
    let d = det(period_cfg());
    let mut rng = Rng::new(2);
    let mut ev = beacon(
        &mut rng,
        "h1",
        "c2.example",
        0,
        240,
        Shape(120.0, 0.05, 0.0),
    );
    ev[3].classification = Classification::Confidential;
    let shuffled = shuffle_locally(&ev, 200_000, 3);
    ev.push(flow_flush(600));
    let f = feed(ev.clone());
    let base = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 4)).await;
    assert!(!base.drafts.is_empty());
    assert_eq!(
        base.drafts[0].classification,
        Classification::Confidential,
        "carried from the first window of the run"
    );
    let mut s2 = shuffled;
    s2.push(flow_flush(600));
    let out = whole(d.as_ref(), &feed(s2)).await;
    assert_eq!(out.drafts, base.drafts);
    assert_eq!(out.state, base.state);

    // Late beats for a closed window never fire it.
    let mut rng = Rng::new(3);
    let mut ev = poisson(&mut rng, "h1", "x", 0, 180, 600.0);
    let mut late = beacon(&mut rng, "h1", "late.example", 0, 60, Shape(60.0, 0.0, 0.0));
    ev.push(flow("h1", "late.example", 170 * MIN, 999));
    ev.append(&mut late);
    ev.push(flow_flush(600));
    let f = feed(ev);
    assert!(f.events().filter(|e| e.is_late()).count() >= 50);
    assert!(whole(d.as_ref(), &f).await.drafts.is_empty());

    let mut rng = Rng::new(4);
    let mut ev = poisson(&mut rng, "h1", "y", 0, 300, 45.0);
    ev.retain(|e| !(100 * MIN..160 * MIN).contains(&ms_of(e.event_time)));
    ev.push(flow_flush(600));
    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(300)));
    assert!(whole(d.as_ref(), &cl.feed(ev)).await.drafts.is_empty());

    let d = det(json!({
        "detector": "periodicity", "signal": FLOW,
        "key": {"entity": "host", "dimension": {"entity": "destination"}},
        "window": "1h", "max_events_per_window": 64
    }));
    let mut ev = Vec::new();
    for i in 0..20_000i64 {
        ev.push(flow("h1", "flood", i * 100, 0));
    }
    let f = feed(ev);
    let mut s = MemoryState::new();
    run_into(d.as_ref(), &f, &Split::Chunks(5000), &mut s)
        .await
        .unwrap();
    assert!(
        s.max_value_len("k/") < 64 * 10 + 4096,
        "{}",
        s.max_value_len("k/")
    );
}
