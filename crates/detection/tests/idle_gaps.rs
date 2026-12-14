//! Windows close when their sources go idle (gap-open), not only when the next event arrives.

mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use sfd_contracts::Event;
use sfd_detection::WindowedDetector;
use sfd_detection::detectors::common::NumericLogic;
use sfd_detection::testing::{
    Classifier, Feed, MemoryState, Rng, Split, assert_split_invariant, event, run_into, t_ms,
};
use sfd_plugins::ObservationDraft;

const KIND: &str = "network.bytes_out";
const IDLE: Duration = Duration::from_secs(120);

fn ev(src: &str, host: &str, ms: i64, value: f64, seq: usize) -> Event {
    event(format!("{src}-{host}-{ms}-{seq}"), src, KIND, t_ms(ms))
        .entity("host", host)
        .attr("value", value)
        .attr("dst", format!("d{}", seq % 3))
        .build()
}

fn burst_then_silence(burst: i64) -> Vec<Event> {
    let mut rng = Rng::new(burst as u64);
    let mut out = Vec::new();
    for m in 0..burst {
        for i in 0..6 {
            out.push(ev(
                "src-a",
                "h1",
                m * MIN + i * 10_000 + 5,
                1000.0 + 200.0 * rng.f64(),
                i as usize,
            ));
        }
    }
    for i in 0..6 {
        out.push(ev(
            "src-a",
            "h1",
            burst * MIN + i * 5_000 + 5,
            1_000_000.0,
            100 + i as usize,
        ));
    }
    out
}

fn with_idle_check(events: Vec<Event>, idle_at: i64) -> (Feed, Classifier) {
    let mut cl = Classifier::new(lateness(), Some(IDLE));
    let mut f = cl.feed(events);
    let item = cl.idle_check(t_ms(idle_at));
    assert!(!item.gaps.is_empty(), "the source is reported idle");
    f.items.push(item);
    (f, cl)
}

fn window_minute(d: &ObservationDraft) -> i64 {
    ms_of(d.window.end) / MIN - 1
}

fn closed_at_gap_open(d: &ObservationDraft) -> bool {
    d.attributes["coverage"]["status"] == "incomplete_window"
        && d.attributes["coverage"]["reason"]
            .as_str()
            .is_some_and(|r| r.ends_with("closed when the source went idle"))
}

async fn drafts_at_gap_open(
    d: &dyn sfd_plugins::Detector,
    f: &Feed,
) -> (Vec<ObservationDraft>, Vec<ObservationDraft>) {
    let before = Feed {
        items: f.items[..f.items.len() - 1].to_vec(),
    };
    let mut s = MemoryState::new();
    let early = run_into(d, &before, &Split::Whole, &mut s).await.unwrap();
    let last = Feed {
        items: vec![f.items.last().unwrap().clone()],
    };
    let at_gap = run_into(d, &last, &Split::Whole, &mut s).await.unwrap();
    (early, at_gap)
}

fn rising_detectors() -> Vec<(&'static str, serde_json::Value)> {
    vec![
        (
            "threshold",
            json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                   "field": "value", "aggregate": "sum", "above": 100000.0}),
        ),
        (
            "rate",
            json!({"detector": "rate", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                   "filter": {"value": 1000000.0}, "above": 3}),
        ),
        (
            "baseline-deviation",
            json!({"detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                   "field": "value", "aggregate": "sum", "relative_rise": 2.0,
                   "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 20}}}),
        ),
        (
            "threshold-max",
            json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                   "field": "value", "aggregate": "max", "above": 500000.0}),
        ),
    ]
}

#[tokio::test]
async fn burst_then_silence_fires_at_gap_open() {
    for (name, cfg) in rising_detectors() {
        let d = det(cfg);
        let (f, _) = with_idle_check(burst_then_silence(30), 40 * MIN);
        let (early, at_gap) = drafts_at_gap_open(d.as_ref(), &f).await;
        assert!(
            early.is_empty(),
            "{name}: nothing before the gap ({early:?})"
        );
        assert_eq!(
            at_gap.len(),
            1,
            "{name}: the burst window is evaluated at gap-open"
        );
        assert_eq!(window_minute(&at_gap[0]), 30, "{name}");
        assert!(
            closed_at_gap_open(&at_gap[0]),
            "{name}: marked incomplete: {:?}",
            at_gap[0].attributes["coverage"]
        );
        check_drafts(&at_gap);
        let out = whole(d.as_ref(), &f).await;
        assert_eq!(
            out.state.count_prefix("c/"),
            0,
            "{name}: no window left open"
        );
        assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 5)).await;
    }
}

#[tokio::test]
async fn novelty_and_periodicity_at_gap_open() {
    let d = det(
        json!({"detector": "novelty", "signal": KIND, "key": {"entity": "host"},
                       "value": {"field": "dst"}, "learning_period": "10m"}),
    );
    let mut events = burst_then_silence(30);
    events.push(ev("src-a", "h1", 30 * MIN + 40_000, 5.0, 999));
    let last = events.last_mut().unwrap();
    last.attributes.insert("dst".into(), json!("exfil.example"));
    let (f, _) = with_idle_check(events, 40 * MIN);
    let (early, at_gap) = drafts_at_gap_open(d.as_ref(), &f).await;
    assert!(early.is_empty());
    assert_eq!(at_gap.len(), 1);
    assert_eq!(at_gap[0].observed_value, Some(json!("exfil.example")));

    let d = det(json!({"detector": "periodicity", "signal": KIND,
                       "key": {"entity": "host", "dimension": {"field": "dst"}}, "window": "1h"}));
    let mut events = Vec::new();
    for i in 0..150 {
        let mut e = ev("src-a", "h1", i * 60_000 + 3, 10.0, i as usize);
        e.attributes.insert("dst".into(), json!("c2"));
        events.push(e);
    }
    let (f, _) = with_idle_check(events, 160 * MIN);
    let (early, at_gap) = drafts_at_gap_open(d.as_ref(), &f).await;
    assert_eq!(early.len(), 2, "the two full hours close on the watermark");
    assert_eq!(at_gap.len(), 1, "the partial third hour closes at gap-open");
    assert!(closed_at_gap_open(&at_gap[0]));
    assert_eq!(window_minute(&at_gap[0]), 179);
}

#[tokio::test]
async fn drop_style_rules_stay_silent_at_gap_open() {
    let cfgs = [
        json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m", "below": 4.0}),
        json!({"detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
               "relative_drop": 0.3, "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 10}}}),
        json!({"detector": "change-point", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
               "baseline": {"warmup": {"min_windows": 10}}}),
    ];
    let mut events = burst_then_silence(30);
    events.retain(|e| ms_of(e.event_time) < 30 * MIN);
    for i in 0..3 {
        events.push(ev(
            "src-a",
            "h1",
            30 * MIN + i * 10_000 + 5,
            1000.0,
            200 + i as usize,
        ));
    }
    for cfg in cfgs {
        let d = det(cfg.clone());
        let (f, _) = with_idle_check(events.clone(), 40 * MIN);
        let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 3)).await;
        assert!(
            out.drafts.is_empty(),
            "{cfg}: {:?}",
            out.drafts.first().map(|d| &d.attributes["coverage"])
        );
        assert_eq!(out.state.count_prefix("c/"), 0);
        let mut s = out.state.clone();
        let meta = WindowedDetector::<NumericLogic>::meta(&mut s)
            .await
            .unwrap();
        assert_eq!(meta.counters.incomplete_windows, 1, "{cfg}");
    }
}

#[tokio::test]
async fn resume_after_gap_never_refires_and_does_not_pollute_the_baseline() {
    let cfg = json!({"detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                     "field": "value", "aggregate": "sum", "relative_rise": 2.0,
                     "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 20}}});
    let d = det(cfg);
    let (mut f, mut cl) = with_idle_check(burst_then_silence(30), 40 * MIN);
    let mut tail = Vec::new();
    for i in 0..4 {
        tail.push(ev(
            "src-a",
            "h1",
            30 * MIN + 40_000 + i * 1000,
            2_000_000.0,
            300 + i as usize,
        ));
    }
    let mut rng = Rng::new(77);
    for m in 41..90 {
        for i in 0..6 {
            let v = if m == 70 {
                1_000_000.0
            } else {
                1000.0 + 200.0 * rng.f64()
            };
            tail.push(ev("src-a", "h1", m * MIN + i * 10_000 + 5, v, i as usize));
        }
    }
    tail.push(flush(KIND, 200));
    tail.push(flush(KIND, 201));
    for (k, e) in tail.iter_mut().enumerate() {
        e.ingest_time = t_ms(45 * MIN + k as i64 * 100).max(e.event_time);
    }
    f.extend(cl.feed(tail));
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 8)).await;
    let minutes: Vec<i64> = for_host(&out.drafts, "h1")
        .iter()
        .map(|d| window_minute(d))
        .collect();
    assert_eq!(
        minutes,
        vec![30, 70],
        "one observation per burst window, no re-fire"
    );
    let second = for_host(&out.drafts, "h1")[1];
    assert!(
        second.attributes["late_events"].as_u64().unwrap() >= 4,
        "backfill counted as late"
    );
    let expected = second.expected_value.as_ref().unwrap().as_f64().unwrap();
    assert!(
        expected < 10_000.0,
        "baseline not polluted by the burst window: {expected}"
    );
    assert!(
        second.attributes["baseline"]["incomplete_windows_skipped"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let mut events = burst_then_silence(30);
    let mut cl = Classifier::new(lateness(), Some(IDLE));
    let mut replay = cl.feed(events.drain(..));
    let mut tail2 = Vec::new();
    for m in 41..90 {
        for i in 0..6 {
            tail2.push(ev(
                "src-a",
                "h1",
                m * MIN + i * 10_000 + 5,
                1000.0,
                i as usize,
            ));
        }
    }
    tail2.push(flush(KIND, 200));
    tail2.push(flush(KIND, 201));
    replay.extend(cl.feed(tail2));
    let out = assert_split_invariant(d.as_ref(), &replay, &Split::standard(replay.len(), 9)).await;
    let minutes: Vec<i64> = for_host(&out.drafts, "h1")
        .iter()
        .map(|d| window_minute(d))
        .collect();
    assert_eq!(minutes, vec![30]);
}

#[tokio::test]
async fn multi_source_key_with_one_idle_source() {
    let d = det(
        json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                       "field": "value", "aggregate": "sum", "above": 100000.0}),
    );
    let mut cl = Classifier::new(lateness(), Some(IDLE));
    let mut f = Feed::default();
    let mut first = Vec::new();
    for s in 0..(33 * 6) {
        let ms = s * 10_000 + 5;
        let v = if (31 * MIN..31 * MIN + 30_000).contains(&ms) {
            500_000.0
        } else {
            100.0
        };
        first.push(ev("src-a", "h1", ms, v, 0));
        if ms < 30 * MIN {
            first.push(ev("src-b", "h1", ms + 1, 100.0, 1));
        }
    }
    f.extend(cl.feed(first));
    let idle = cl.idle_check(t_ms(33 * MIN));
    assert_eq!(idle.gaps.len(), 1, "only src-b is idle");
    f.items.push(idle);
    let split_at = f.len();
    let mut rest = Vec::new();
    for s in (33 * 6)..(60 * 6) {
        rest.push(ev("src-a", "h1", s * 10_000 + 5, 100.0, 0));
    }
    f.extend(cl.feed(rest));

    let head = Feed {
        items: f.items[..split_at].to_vec(),
    };
    let out = whole(d.as_ref(), &head).await;
    assert!(out.drafts.is_empty());
    assert!(out.state.count_prefix("c/") > 0, "windows of h1 stay open");

    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 4)).await;
    assert_eq!(out.drafts.len(), 1);
    assert_eq!(window_minute(&out.drafts[0]), 31);
    let cov = &out.drafts[0].attributes["coverage"];
    assert_eq!(cov["status"], "incomplete_window");
    assert!(
        !closed_at_gap_open(&out.drafts[0]),
        "closed by the live source's watermark: {cov}"
    );
}

#[tokio::test]
async fn gap_only_batches_are_split_invariant_and_unknown_sources_ignored() {
    let d = det(
        json!({"detector": "rate", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                       "ratio": 3.0, "min_count": 10, "fill_empty_windows": "5m",
                       "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 10}}}),
    );
    let mut cl = Classifier::new(lateness(), Some(IDLE));
    let mut f = Feed::default();
    for round in 0..4i64 {
        let base = round * 30 * MIN;
        let events: Vec<Event> = (0..(20 * 6))
            .map(|s| {
                let ms = base + s * 10_000 + 5;
                let src = if s % 2 == 0 { "src-a" } else { "src-b" };
                ev(src, "h1", ms, 1.0, (s % 2) as usize)
            })
            .collect();
        f.extend(cl.feed(events));
        f.items.push(cl.idle_check(t_ms(base + 25 * MIN)));
    }
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 17)).await;
    assert!(out.drafts.is_empty());
    assert_eq!(
        out.state.count_prefix("c/"),
        0,
        "no empty windows are materialised while idle"
    );

    // A gap for a source this detector never heard from changes nothing.
    let mut other = Classifier::new(lateness(), Some(IDLE));
    let mut g = Feed::default();
    g.extend(other.feed(vec![
        event("x1", "src-z", "other.kind", t_ms(0)).entity("host", "h9").build(),
    ]));
    g.items.push(other.idle_check(t_ms(10 * MIN)));
    let out = whole(d.as_ref(), &g).await;
    assert!(out.state.is_empty() || out.state.count_prefix("k/") == 0);
}
