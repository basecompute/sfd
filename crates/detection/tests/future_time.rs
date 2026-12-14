mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use sfd_contracts::Event;
use sfd_detection::testing::{Classifier, Feed, Split, assert_split_invariant, event, run, t_ms};

const GPU: &str = "metric.gpu_temp";
const FUTURE: i64 = 74 * 365 * 24 * 60 * MIN;

fn gpu(src: &str, host: &str, ms: i64, v: f64, seq: usize) -> Event {
    event(format!("{host}-{ms}-{seq}"), src, GPU, t_ms(ms))
        .entity("host", host)
        .attr("value", v)
        .build()
}

fn series(src: &str) -> Vec<Event> {
    let mut out = Vec::new();
    for m in 0..30 {
        for i in 0..6 {
            let ms = m * MIN + (i as i64 * MIN) / 6 + 7;
            let v = if (3..8).contains(&m) { 95.0 } else { 60.0 };
            out.push(gpu(src, "h1", ms, v, i));
        }
    }
    out
}

fn threshold() -> Box<dyn sfd_plugins::Detector> {
    det(
        json!({"detector": "threshold", "signal": GPU, "key": {"entity": "host"}, "window": "1m",
               "field": "value", "aggregate": "max", "above": 90.0, "sustained_windows": 2}),
    )
}

fn baseline() -> Box<dyn sfd_plugins::Detector> {
    det(
        json!({"detector": "baseline-deviation", "signal": GPU, "key": {"entity": "host"}, "window": "1m",
               "field": "value", "aggregate": "max", "relative_rise": 0.3,
               "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 2}}}),
    )
}

fn feed_of(events: Vec<Event>) -> Feed {
    Feed::from_events(events, Duration::from_secs(300))
}

fn with_flush(mut v: Vec<Event>) -> Vec<Event> {
    v.push(gpu("src-a", "flush-host", 100 * MIN, 0.0, 0));
    v
}

fn forged(src: &str, host: &str, arrival_ms: i64, seq: usize) -> Event {
    let mut e = gpu(src, host, FUTURE + seq as i64, 0.0, seq);
    e.ingest_time = t_ms(arrival_ms);
    e
}

async fn control(d: &dyn sfd_plugins::Detector) -> Vec<sfd_plugins::ObservationDraft> {
    let out = run(d, &feed_of(with_flush(series("src-a"))), &Split::Whole)
        .await
        .unwrap();
    assert!(!out.drafts.is_empty());
    out.drafts
}

#[tokio::test]
async fn reviewer_probe_same_source_attack_changes_nothing() {
    for d in [threshold(), baseline()] {
        let want = control(d.as_ref()).await;
        // Exactly the reviewer's construction: ingest time equals the forged event time.
        let mut ev = vec![gpu("src-a", "attacker", FUTURE, 0.0, 0)];
        ev.extend(series("src-a"));
        let f = feed_of(with_flush(ev));
        assert!(
            f.events().filter(|e| e.is_late()).count() > 100,
            "the pipeline marks the source late"
        );
        let out = run(d.as_ref(), &f, &Split::Whole).await.unwrap();
        assert_eq!(out.drafts, want);
        let mut ev = series("src-a");
        ev.insert(40, forged("src-a", "attacker", 6 * MIN, 0));
        let f = feed_of(with_flush(ev));
        let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 3)).await;
        assert_eq!(out.drafts, want);
    }
}

#[tokio::test]
async fn reviewer_probe_cross_source_attack_changes_nothing() {
    for d in [threshold(), baseline()] {
        let want = control(d.as_ref()).await;
        let mut ev = vec![gpu("src-a", "h1", 0, 60.0, 99)];
        ev.push(gpu("src-evil", "x", FUTURE, 0.0, 0));
        ev.push(gpu("src-evil", "x", FUTURE + 1, 0.0, 1));
        ev.extend(series("src-a"));
        let f = feed_of(with_flush(ev));
        let out = run(d.as_ref(), &f, &Split::Whole).await.unwrap();
        assert_eq!(out.drafts.len(), want.len());
        assert_eq!(
            out.drafts.iter().map(|d| d.window).collect::<Vec<_>>(),
            want.iter().map(|d| d.window).collect::<Vec<_>>()
        );
        // Realistic ingest times, repeated forged records, split- and crash-invariant.
        let mut ev = series("src-a");
        for k in 0..5 {
            ev.insert(
                10 + k * 20,
                forged("src-evil", "x", (2 + k as i64 * 3) * MIN, k),
            );
        }
        let mut cl = Classifier::new(Duration::from_secs(300), None);
        let f = cl.feed(with_flush(ev));
        let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 4)).await;
        assert_eq!(out.drafts, want);
        let crashes = sfd_detection::testing::standard_crashes(f.len());
        sfd_detection::testing::assert_crash_invariant(d.as_ref(), &f, &crashes).await;
    }
}

#[tokio::test]
async fn a_source_inside_the_bound_cannot_release_current_sources() {
    use sfd_detection::testing::{MemoryState, run_into_at};
    let now = t_ms(100 * MIN);
    for d in [threshold(), baseline()] {
        let mut s = MemoryState::new();
        let want = run_into_at(
            d.as_ref(),
            &feed_of(with_flush(series("src-a"))),
            &Split::Whole,
            &mut s,
            now,
        )
        .await
        .unwrap();
        assert!(!want.is_empty());
        let mut ev = series("src-a");
        for k in 0..6 {
            // 14 minutes ahead of the clock: accepted, but cannot release src-a.
            let mut e = gpu("src-evil", "x", 114 * MIN + k, 0.0, k as usize);
            e.ingest_time = t_ms((k * 4 + 1) * MIN);
            ev.insert(10 + k as usize * 25, e);
        }
        let mut s = MemoryState::new();
        let got = run_into_at(
            d.as_ref(),
            &feed_of(with_flush(ev)),
            &Split::Whole,
            &mut s,
            now,
        )
        .await
        .unwrap();
        assert_eq!(got, want);
    }
}

#[test]
fn max_future_skew_must_be_below_source_skew() {
    let r = sfd_detection::Registry::builtin();
    let e = r
        .create_inline(
            sfd_contracts::DetectorId::new("x").unwrap(),
            &json!({"detector": "threshold", "signal": GPU, "key": {"entity": "host"}, "window": "1m",
                    "above": 1, "max_future_skew": "2h"}),
        )
        .err()
        .unwrap();
    assert_eq!(e.field, "max_future_skew");
    let v = |c: serde_json::Value| det(c).descriptor().version.clone();
    let base = json!({"detector": "threshold", "signal": GPU, "key": {"entity": "host"}, "window": "1m", "above": 1});
    let mut explicit = base.clone();
    explicit["max_future_skew"] = json!("15m");
    assert_eq!(v(base.clone()), v(explicit));
    let mut other = base.clone();
    other["max_future_skew"] = json!("5m");
    assert_ne!(v(base), v(other));
}

#[tokio::test]
async fn a_poisoned_idle_gap_is_ignored() {
    use sfd_core::processor::DataGap;
    use sfd_detection::testing::FeedItem;
    for d in [threshold(), baseline()] {
        let gap = |watermark_after: i64| DataGap {
            source_id: sfd_contracts::SourceId::new("src-a").unwrap(),
            last_ingest_time: t_ms(30 * MIN),
            last_event_time: t_ms(30 * MIN),
            idle_deadline: t_ms(32 * MIN),
            watermark_before: t_ms(25 * MIN),
            watermark_after: t_ms(watermark_after),
            resumed_at: None,
        };
        let run_feed = |watermark_after: i64| {
            let mut f = feed_of(series("src-a"));
            f.items.push(FeedItem {
                gaps: vec![gap(watermark_after)],
                event: None,
            });
            f
        };
        let clean = run(d.as_ref(), &run_feed(30 * MIN), &Split::Whole)
            .await
            .unwrap();
        let poisoned = run(d.as_ref(), &run_feed(FUTURE), &Split::Whole)
            .await
            .unwrap();
        assert!(!clean.drafts.is_empty());
        assert_eq!(poisoned.drafts, clean.drafts);
        let mut s = poisoned.state.clone();
        let meta = sfd_detection::WindowedDetector::<sfd_detection::detectors::common::NumericLogic>::meta(&mut s)
            .await
            .unwrap();
        assert_eq!(meta.counters.implausible_watermarks, 1);
    }
}

#[tokio::test]
async fn implausible_carried_watermarks_are_counted() {
    let d = threshold();
    let mut ev = vec![gpu("src-a", "attacker", FUTURE, 0.0, 0)];
    ev.extend(series("src-a"));
    let out = run(d.as_ref(), &feed_of(with_flush(ev)), &Split::Whole)
        .await
        .unwrap();
    let mut s = out.state.clone();
    let meta =
        sfd_detection::WindowedDetector::<sfd_detection::detectors::common::NumericLogic>::meta(
            &mut s,
        )
        .await
        .unwrap();
    assert_eq!(meta.counters.future_rejected, 1);
    assert_eq!(meta.counters.implausible_watermarks, 181);
}
