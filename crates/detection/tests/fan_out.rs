//! `fan-out`, `where` clauses and the novelty alert budget.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::Event;
use sfd_detection::testing::{Split, assert_split_invariant, event, t_ms};
use sfd_plugins::ObservationDraft;

const FLOW: &str = "network.flow";

fn flow(host: &str, dst: &str, port: u16, state: &str, resp: Option<u64>, ms: i64) -> Event {
    let mut e = event(format!("{host}-{dst}-{port}-{ms}"), "zeek", FLOW, t_ms(ms))
        .entity("host", host)
        .entity("destination", dst)
        .attr("id.resp_p", port)
        .attr("proto", "tcp")
        .attr("conn_state", state);
    if let Some(r) = resp {
        e = e.attr("resp_bytes", r);
    }
    e.build()
}

fn failed(host: &str, dst: &str, port: u16, ms: i64) -> Event {
    flow(host, dst, port, "S0", None, ms)
}

fn flush(minute: i64) -> [Event; 2] {
    [0, 1].map(|i| {
        flow(
            "flush-host",
            "flush-dst",
            1,
            "SF",
            Some(1),
            minute * MIN + i,
        )
    })
}

fn unanswered() -> serde_json::Value {
    json!([
        {"field": "resp_bytes", "gt": 0, "not": true},
        {"field": "conn_state", "in": ["SF", "S1"], "not": true}
    ])
}

fn scan_cfg() -> serde_json::Value {
    json!({
        "detector": "fan-out", "signal": FLOW, "key": {"entity": "host"},
        "value": {"entity": "destination"}, "spread_field": "[\"id.resp_p\"]",
        "where": unanswered(), "window": "10m",
        "min_distinct": 100, "min_spread": 100, "min_events": 2000
    })
}

fn attr<'a>(d: &'a ObservationDraft, name: &str) -> &'a serde_json::Value {
    d.attributes.get(name).unwrap_or(&serde_json::Value::Null)
}

fn sorted(mut ev: Vec<Event>) -> Vec<Event> {
    ev.sort_by_key(|e| e.event_time);
    ev
}

#[tokio::test]
async fn a_horizontal_scan_is_one_key_with_growing_totals() {
    let d = det(scan_cfg());
    let mut ev = Vec::new();
    for i in 0..600i64 {
        ev.push(failed(
            "h1",
            &format!("203.0.{}.{}", i / 250, i % 250),
            23,
            i * 3_000,
        ));
    }
    for i in 0..1200i64 {
        let dst = format!("10.1.{}.{}", i / 250, i % 250);
        ev.push(flow("monitor", &dst, 161, "SF", Some(120), i * 1_500 + 7));
    }
    let mut ev = sorted(ev);
    ev.extend(flush(90));
    let out =
        assert_split_invariant(d.as_ref(), &feed(ev.clone()), &Split::standard(ev.len(), 5)).await;
    check_drafts(&out.drafts);
    assert!(for_host(&out.drafts, "monitor").is_empty());
    let h1 = for_host(&out.drafts, "h1");
    assert_eq!(h1.len(), 3, "one observation per breaching window");
    let keys: std::collections::BTreeSet<&str> = h1.iter().map(|o| o.dedupe_key.as_str()).collect();
    assert_eq!(keys.len(), 1);
    assert!(keys.iter().all(|k| k.ends_with(":fan-out")));
    let totals: Vec<f64> = h1.iter().map(|o| o.score).collect();
    assert_eq!(totals, vec![200.0, 400.0, 600.0]);
    assert_eq!(attr(h1[2], "mode"), "distinct");
    assert_eq!(attr(h1[2], "episode_events"), 600);
    assert_eq!(attr(h1[2], "estimated"), false);
    assert_eq!(ms_of(h1[2].window.start), 0);
    assert_eq!(
        h1[2].entities.len(),
        1,
        "targets are not entities of a scan"
    );
}

#[tokio::test]
async fn a_vertical_scan_and_a_flood_are_told_apart() {
    let d = det(scan_cfg());
    let mut ev = Vec::new();
    for p in 0..400u16 {
        ev.push(failed("v1", "198.51.100.9", 1000 + p, i64::from(p) * 1_000));
    }
    for i in 0..3000i64 {
        ev.push(failed("f1", "198.51.100.80", 80, i * 150));
    }
    for p in 0..90u16 {
        ev.push(failed("t1", "198.51.100.7", 33434 + p, i64::from(p) * 500));
    }
    let mut ev = sorted(ev);
    ev.extend(flush(60));
    let out = whole(d.as_ref(), &feed(ev)).await;
    check_drafts(&out.drafts);
    assert!(for_host(&out.drafts, "t1").is_empty());
    let v = for_host(&out.drafts, "v1");
    assert_eq!(v.len(), 1);
    assert_eq!(attr(v[0], "mode"), "spread");
    assert_eq!(v[0].score, 399.0);
    assert!(v[0].dedupe_key.as_str().ends_with(":fan-out"));
    let f = for_host(&out.drafts, "f1");
    assert_eq!(f.len(), 1);
    assert_eq!(attr(f[0], "mode"), "volume");
    assert_eq!(f[0].score, 3000.0);
    assert!(f[0].dedupe_key.as_str().ends_with(":volume"));
    assert!(
        f[0].entities
            .iter()
            .any(|e| e.id.as_str() == "198.51.100.80"),
        "a flood names its few targets"
    );
}

#[tokio::test]
async fn an_episode_survives_quiet_windows_within_the_gap() {
    let d = det(scan_cfg());
    let mut ev = Vec::new();
    for burst in [0i64, 30, 200] {
        for i in 0..150i64 {
            ev.push(failed(
                "h1",
                &format!("203.{burst}.0.{i}"),
                22,
                burst * MIN + i * 1_000,
            ));
        }
    }
    let mut ev = sorted(ev);
    ev.extend(flush(300));
    let out = whole(d.as_ref(), &feed(ev)).await;
    let h1 = for_host(&out.drafts, "h1");
    let starts: Vec<i64> = h1.iter().map(|o| ms_of(o.window.start)).collect();
    assert_eq!(
        starts,
        vec![0, 0, 200 * MIN],
        "a new episode after more than the gap"
    );
    assert_eq!(h1[1].score, 300.0);
    assert_eq!(h1[2].score, 150.0);
}

#[tokio::test]
async fn state_stays_bounded_for_a_key_touching_very_many_values() {
    let d = det(scan_cfg());
    let mut ev = Vec::new();
    for i in 0..60_000i64 {
        let dst = format!("{}.{}.{}.{}", 11 + i / 65_536, (i / 256) % 256, i % 256, 7);
        ev.push(failed("h1", &dst, 23, i * 20));
    }
    ev.extend(flush(60));
    let out = whole(d.as_ref(), &feed(ev)).await;
    let h1 = for_host(&out.drafts, "h1");
    let last = h1.last().unwrap();
    assert_eq!(attr(last, "estimated"), true);
    assert!(
        (last.score - 60_000.0).abs() / 60_000.0 < 0.15,
        "estimate {}",
        last.score
    );
    assert_eq!(
        out.state.count_prefix("k/"),
        1,
        "one record per host, none per value"
    );
    assert!(
        out.state.max_value_len("k/") < 64 * 1024,
        "{} bytes",
        out.state.max_value_len("k/")
    );
}

fn repeat_cfg() -> serde_json::Value {
    json!({
        "detector": "fan-out", "signal": FLOW, "key": {"entity": "host"},
        "value": {"entity": "destination"}, "where": unanswered(), "window": "10m",
        "repeat": {"min_events": 5, "sustained_windows": 3}
    })
}

#[tokio::test]
async fn repeated_failures_to_one_value_fire_once_sustained() {
    let d = det(repeat_cfg());
    let mut ev = Vec::new();
    for i in 0..240i64 {
        ev.push(failed("h1", "192.0.2.50", 443, i * 30_000));
    }
    // A short burst (a browser giving up on a dead site): never sustained.
    for i in 0..12i64 {
        ev.push(failed("h2", "192.0.2.60", 443, i * 10_000));
    }
    for i in 0..240i64 {
        ev.push(flow(
            "h3",
            "192.0.2.70",
            443,
            "SF",
            Some(900),
            i * 30_000 + 11,
        ));
    }
    let mut ev = sorted(ev);
    ev.extend(flush(200));
    let out =
        assert_split_invariant(d.as_ref(), &feed(ev.clone()), &Split::standard(ev.len(), 9)).await;
    check_drafts(&out.drafts);
    assert_eq!(out.drafts.len(), for_host(&out.drafts, "h1").len());
    let h1 = for_host(&out.drafts, "h1");
    assert_eq!(h1.len(), 10, "windows 3 to 12 of the run");
    assert!(
        h1.iter()
            .all(|o| o.dedupe_key.as_str().ends_with(":repeat=192.0.2.50"))
    );
    assert_eq!(h1[0].score, 1800.0);
    assert_eq!(h1[9].score, 7200.0);
    assert_eq!(attr(h1[9], "episode_events"), 240);
    assert!(h1[0].entities.iter().any(|e| e.id.as_str() == "192.0.2.50"));
}

#[tokio::test]
async fn repeat_is_suspended_when_many_values_fail_at_once() {
    let d = det(repeat_cfg());
    let mut ev = Vec::new();
    for i in 0..360i64 {
        for peer in 0..12 {
            ev.push(failed(
                "h1",
                &format!("192.0.2.{peer}"),
                443,
                i * 10_000 + peer,
            ));
        }
    }
    let mut ev = sorted(ev);
    ev.extend(flush(120));
    let out = whole(d.as_ref(), &feed(ev)).await;
    assert!(out.drafts.is_empty(), "{}", out.drafts.len());
}

#[tokio::test]
async fn where_clauses_select_events() {
    let d = det(json!({
        "detector": "threshold", "signal": FLOW, "key": {"entity": "host"}, "window": "1m",
        "above": 2,
        "where": [{"field": "[\"id.resp_p\"]", "in": [22, 23]}, {"field": "resp_bytes", "gte": 10}]
    }));
    let mut ev = Vec::new();
    for i in 0..5i64 {
        ev.push(flow("a", "d", 22, "SF", Some(10), i * 1_000));
        ev.push(flow("b", "d", 80, "SF", Some(10), i * 1_000 + 1));
        ev.push(flow("c", "d", 23, "SF", Some(9), i * 1_000 + 2));
        ev.push(flow("e", "d", 23, "SF", None, i * 1_000 + 3));
    }
    ev.extend(flush(30));
    let out = whole(d.as_ref(), &feed(ev)).await;
    assert_eq!(out.drafts.len(), 1);
    assert_eq!(for_host(&out.drafts, "a").len(), 1);
    let external = det(json!({
        "detector": "threshold", "signal": FLOW, "key": {"entity": "host"}, "window": "1m",
        "above": 2,
        "where": [{"entity": "destination", "in_cidr": ["10.0.0.0/8", "fc00::/7"], "not": true}]
    }));
    let mut ev = Vec::new();
    for i in 0..5i64 {
        ev.push(flow("in4", "10.9.8.7", 22, "SF", Some(1), i * 1_000));
        ev.push(flow("in6", "fd00::1", 22, "SF", Some(1), i * 1_000 + 1));
        ev.push(flow("out", "11.0.0.1", 22, "SF", Some(1), i * 1_000 + 2));
    }
    ev.push(flow("z", "10.0.0.1", 1, "SF", Some(1), 30 * MIN));
    ev.push(flow("z", "10.0.0.1", 1, "SF", Some(1), 30 * MIN + 1));
    let out = whole(external.as_ref(), &feed(ev)).await;
    assert_eq!(out.drafts.len(), 1);
    assert_eq!(for_host(&out.drafts, "out").len(), 1);
    for bad in [
        json!([{"field": "x"}]),
        json!([{"gt": 1}]),
        json!([{"field": "x", "entity": "host", "exists": true}]),
        json!([{"field": "x", "gt": 1, "lt": 2}]),
        json!([{"field": "x", "in": []}]),
    ] {
        let cfg = json!({
            "detector": "threshold", "signal": FLOW, "key": {"entity": "host"},
            "window": "1m", "above": 2, "where": bad
        });
        let err = sfd_detection::Registry::builtin()
            .create_inline(sfd_contracts::DetectorId::new("t").unwrap(), &cfg)
            .err()
            .expect("rejected");
        assert!(err.field.starts_with("where.0"), "{err}");
    }
}

#[tokio::test]
async fn the_alert_budget_bounds_single_value_observations() {
    let d = det(json!({
        "detector": "novelty", "signal": FLOW, "key": {"entity": "host"},
        "value": {"entity": "destination"}, "learning_period": "1h",
        "alert_budget": {"count": 3, "per": "24h"}
    }));
    let mut ev = Vec::new();
    for m in 0..60i64 {
        ev.push(flow("h1", "usual", 443, "SF", Some(1), m * MIN));
    }
    for i in 0..30i64 {
        ev.push(flow(
            "h1",
            &format!("new-{i:02}"),
            443,
            "SF",
            Some(1),
            (70 + i * 10) * MIN,
        ));
    }
    ev.push(flow("h1", "next-day", 443, "SF", Some(1), 26 * 60 * MIN));
    let mut ev = sorted(ev);
    ev.extend(flush(40 * 60));
    let out =
        assert_split_invariant(d.as_ref(), &feed(ev.clone()), &Split::standard(ev.len(), 3)).await;
    let single: Vec<&ObservationDraft> = out
        .drafts
        .iter()
        .filter(|o| attr(o, "summary").is_null())
        .collect();
    let values: Vec<&str> = single
        .iter()
        .filter_map(|o| o.observed_value.as_ref()?.as_str())
        .collect();
    assert_eq!(values, vec!["new-00", "new-01", "new-02", "next-day"]);
    let summaries: Vec<&ObservationDraft> = out
        .drafts
        .iter()
        .filter(|o| attr(o, "summary") == true)
        .collect();
    assert_eq!(summaries.len(), 27);
    assert!(
        summaries
            .iter()
            .all(|o| o.dedupe_key.as_str().ends_with(":novel-burst"))
    );
    assert_eq!(attr(summaries[26], "rolled_up"), 27);
}

#[tokio::test]
async fn a_rise_below_min_value_is_not_reported() {
    let cfg = |floor: Option<f64>| {
        let mut c = json!({
            "detector": "baseline-deviation", "signal": "metric.load", "key": {"entity": "host"},
            "window": "1m", "aggregate": "sum", "field": "value", "direction": "rise",
            "relative_rise": 2.0, "baseline": {"learning": {"enabled": false}}
        });
        if let Some(f) = floor {
            c["min_value"] = f.into();
        }
        c
    };
    let mut ev = series("metric.load", "h1", 0, 120, 1, |m, _| {
        if m == 100 { 500.0 } else { 10.0 }
    });
    ev.push(common::flush("metric.load", 200));
    ev.push(common::flush("metric.load", 201));
    let fired = whole(det(cfg(None)).as_ref(), &feed(ev.clone())).await;
    assert_eq!(for_host(&fired.drafts, "h1").len(), 1);
    let quiet = whole(det(cfg(Some(1000.0))).as_ref(), &feed(ev.clone())).await;
    assert!(for_host(&quiet.drafts, "h1").is_empty());
    let low = whole(det(cfg(Some(400.0))).as_ref(), &feed(ev)).await;
    assert_eq!(for_host(&low.drafts, "h1").len(), 1);
}
