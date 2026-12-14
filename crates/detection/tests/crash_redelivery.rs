mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use sfd_contracts::{Classification, Event};
use sfd_detection::testing::{
    Classifier, Feed, Rng, Split, assert_crash_invariant, assert_split_invariant, event,
    standard_crashes, t_ms,
};

const FLOW: &str = "network.flow";

fn flow(src: &str, host: &str, dst: &str, ms: i64, bytes: f64, seq: usize) -> Event {
    event(
        format!("{src}-{host}-{dst}-{ms}-{seq}"),
        src,
        FLOW,
        t_ms(ms),
    )
    .entity("host", host)
    .entity("destination", dst)
    .attr("value", bytes)
    .attr("dst", dst)
    .build()
}

fn workload() -> Feed {
    let mut rng = Rng::new(2026);
    let mut a = Vec::new();
    let mut b = Vec::new();
    for m in 0..180i64 {
        for i in 0..4i64 {
            let ms = m * MIN + i * 15_000 + 7;
            let burst = (120..124).contains(&m);
            let shift = if m >= 90 { 400.0 } else { 0.0 };
            let v = if burst {
                2_000_000.0
            } else {
                1000.0 + shift + 300.0 * rng.normal()
            };
            let dst = if m == 150 && i == 0 {
                "new.example".to_string()
            } else {
                format!("d{}", rng.below(5))
            };
            let mut e = flow("src-a", "h1", &dst, ms, v.max(0.0), i as usize);
            if m == 121 && i == 1 {
                e.classification = Classification::Restricted;
            }
            a.push(e);
            if !(60..80).contains(&m) {
                b.push(flow(
                    "src-b",
                    "h2",
                    &format!("e{}", rng.below(3)),
                    ms + 3,
                    500.0 + 50.0 * rng.normal(),
                    i as usize,
                ));
            }
        }
        if m == 140 {
            for k in 0..80i64 {
                b.push(flow(
                    "src-b",
                    "h2",
                    "e9",
                    m * MIN + k * 700 + 11,
                    10.0,
                    100 + k as usize,
                ));
            }
        }
        let jitter = (rng.f64() - 0.5) * 4000.0;
        a.push(flow(
            "src-a",
            "h3",
            "c2.example",
            m * MIN + 30_000 + jitter as i64,
            64.0,
            9,
        ));
    }
    a.sort_by_key(|e| e.event_time);
    b.sort_by_key(|e| e.event_time);
    let mut all: Vec<Event> = a.into_iter().chain(b).collect();
    all.sort_by(|x, y| {
        x.event_time
            .cmp(&y.event_time)
            .then(x.event_id.cmp(&y.event_id))
    });
    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(300)));
    let mut f = Feed::default();
    let mut late_done = false;
    for e in all {
        let m = ms_of(e.event_time) / MIN;
        if m == 70 && !late_done {
            late_done = true;
            f.items.push(cl.idle_check(t_ms(70 * MIN)));
            let late = flow("src-a", "h1", "d1", 20 * MIN + 5, 9_000_000.0, 77);
            let corr = event("corr", "src-a", FLOW, t_ms(69 * MIN + 1))
                .entity("host", "h1")
                .entity("destination", "d2")
                .attr("value", 123.0)
                .attr("dst", "d2")
                .corrects(&late.event_id)
                .build();
            f.extend(cl.feed(vec![late, corr]));
        }
        f.extend(cl.feed(vec![e]));
    }
    f.items.push(cl.idle_check(t_ms(200 * MIN)));
    f
}

fn detectors() -> Vec<serde_json::Value> {
    vec![
        json!({"detector": "baseline-deviation", "signal": FLOW, "key": {"entity": "host"}, "window": "15m", "hop": "5m",
               "field": "value", "aggregate": "sum", "direction": "both", "relative_change": 1.0,
               "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 6}, "poisoning": {"drift_alarm": 0.2, "drift_alarm_period": "1h"}},
               "report_insufficient_coverage": true}),
        json!({"detector": "threshold", "signal": FLOW, "key": {"entity": "host"}, "window": "1m",
               "field": "value", "aggregate": "max", "above": 1000000.0, "sustained_windows": 2}),
        json!({"detector": "rate", "signal": FLOW, "key": {"entity": "host"}, "window": "5m", "ratio": 2.0,
               "min_count": 5, "fill_empty_windows": "15m", "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 6}}}),
        json!({"detector": "change-point", "signal": FLOW, "key": {"entity": "host"}, "window": "5m", "field": "value",
               "baseline": {"warmup": {"min_windows": 6}}}),
        json!({"detector": "stability", "signal": FLOW, "key": {"entity": "host"}, "window": "15m", "field": "value",
               "tolerance": 0.2, "baseline": {"warmup": {"min_windows": 3}}}),
        json!({"detector": "novelty", "signal": FLOW, "key": {"entity": "host"}, "value": {"entity": "destination"},
               "learning_period": "30m"}),
        json!({"detector": "periodicity", "signal": FLOW, "key": {"entity": "host", "dimension": {"entity": "destination"}},
               "window": "1h"}),
    ]
}

#[tokio::test]
async fn every_detector_is_split_and_crash_invariant() {
    let f = workload();
    assert!(
        f.events().any(|e| e.is_late()),
        "the workload has late events"
    );
    assert!(
        f.items
            .iter()
            .any(|i| i.event.is_none() && !i.gaps.is_empty()),
        "and idle gaps"
    );
    let splits = [
        Split::Each,
        Split::Chunks(7),
        Split::Whole,
        Split::Chunks(64),
        Split::Chunks(500),
    ];
    let crashes = standard_crashes(f.len());
    for cfg in detectors() {
        let d = det(cfg.clone());
        let out = assert_split_invariant(d.as_ref(), &f, &splits).await;
        assert!(
            !out.drafts.is_empty(),
            "{cfg}: the workload exercises the detector"
        );
        check_drafts(&out.drafts);
        let clean = assert_crash_invariant(d.as_ref(), &f, &crashes).await;
        assert_eq!(clean.drafts, out.drafts, "{cfg}");
    }
}

#[tokio::test]
async fn ingest_delay_longer_than_idle_timeout_changes_nothing() {
    let idle = Duration::from_secs(20);
    let mut rng = Rng::new(7);
    let mut events = Vec::new();
    for m in 0..240i64 {
        for i in 0..4i64 {
            let ms = m * MIN + i * 15_000 + 7;
            let burst = (200..203).contains(&m);
            let v = if burst {
                3_000_000.0
            } else {
                1000.0 + 300.0 * rng.normal()
            };
            events.push(flow(
                "src-a",
                "h1",
                &format!("d{}", rng.below(4)),
                ms,
                v.max(0.0),
                i as usize,
            ));
        }
    }
    // Ingest time follows event time; after the restart everything arrives `delay_ms` later (never
    // earlier than its event time: core bounds future event times).
    let stamp = |e: &Event, delay_ms: i64| {
        let mut e = e.clone();
        e.ingest_time = t_ms(ms_of(e.event_time) + delay_ms);
        e
    };
    let cut = events.len() / 3;
    let mut clean = Classifier::new(lateness(), Some(idle));
    let f_clean = clean.feed(events.iter().map(|e| stamp(e, 0)));
    let mut delayed = Classifier::new(lateness(), Some(idle));
    let f_delayed = delayed.feed(
        events
            .iter()
            .enumerate()
            .map(|(i, e)| stamp(e, if i < cut { 0 } else { 45_000 })),
    );
    assert!(
        f_delayed.items.iter().any(|i| !i.gaps.is_empty()),
        "the delay is reported as a gap"
    );
    for cfg in detectors() {
        let d = det(cfg.clone());
        let a = whole(d.as_ref(), &f_clean).await;
        let b = whole(d.as_ref(), &f_delayed).await;
        assert_eq!(a.drafts, b.drafts, "{cfg}");
    }
}
