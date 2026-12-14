//! `baseline-deviation` contract tests.

mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use sfd_contracts::Classification;
use sfd_detection::testing::{
    Classifier, Feed, MemoryState, Rng, Split, assert_split_invariant, run, run_into,
};

const KIND: &str = "metric.throughput";

fn cfg() -> serde_json::Value {
    json!({
        "detector": "baseline-deviation",
        "signal": KIND,
        "key": {"entity": "host"},
        "window": "1m",
        "field": "value",
        "aggregate": "mean",
        "relative_drop": 0.30,
        "sustained_windows": 3,
        "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 30}}
    })
}

fn workload(seed: u64, minutes: i64, drop: Option<(i64, i64)>) -> Vec<sfd_contracts::Event> {
    let mut rng = Rng::new(seed);
    series(KIND, "h1", 0, minutes, 12, |m, _| {
        let base = if drop.is_some_and(|(a, b)| m >= a && m < b) {
            50.0
        } else {
            100.0
        };
        (base + 25.0 * rng.normal()).max(0.0)
    })
}

#[tokio::test]
async fn fires_on_labelled_drop_and_only_there() {
    let d = det(cfg());
    let mut ev = workload(1, 120, Some((80, 90)));
    ev.push(flush(KIND, 200));
    let out = whole(d.as_ref(), &feed(ev)).await;
    let h1 = for_host(&out.drafts, "h1");
    assert!(!h1.is_empty(), "the drop is detected");
    check_drafts(&out.drafts);
    for d in &h1 {
        let start = ms_of(d.window.start) / MIN;
        let end = ms_of(d.window.end) / MIN;
        assert!(
            start >= 80 && end <= 90,
            "fires only inside the labelled anomaly: {start}..{end}"
        );
        assert_eq!(d.attributes["direction"], "drop");
        assert!(d.expected_value.as_ref().unwrap().as_f64().unwrap() > 85.0);
        assert!(d.observed_value.as_ref().unwrap().as_f64().unwrap() < 70.0);
        assert!(d.threshold.is_some());
    }
    assert_eq!(ms_of(h1[0].window.start) / MIN, 80);
    assert_eq!(ms_of(h1[0].window.end) / MIN, 83);
    assert!(h1.iter().all(|d| d.dedupe_key == h1[0].dedupe_key));
    let mut ends: Vec<_> = h1.iter().map(|d| d.window.end).collect();
    ends.dedup();
    assert_eq!(ends.len(), h1.len());
    assert_eq!(
        h1.len(),
        8,
        "windows 82..89 each confirm the sustained drop"
    );
}

#[tokio::test]
async fn quiet_on_normal_high_variance_data() {
    let d = det(cfg());
    for seed in 0..5 {
        let mut ev = workload(100 + seed, 240, None);
        ev.push(flush(KIND, 400));
        let out = whole(d.as_ref(), &feed(ev)).await;
        assert!(
            out.drafts.is_empty(),
            "seed {seed}: {:?}",
            out.drafts.first()
        );
    }
}

#[tokio::test]
async fn sustained_for_suppresses_short_dips() {
    let d = det(cfg());
    let mut ev = workload(2, 120, Some((80, 82)));
    ev.push(flush(KIND, 200));
    assert!(whole(d.as_ref(), &feed(ev)).await.drafts.is_empty());
    let mut c = cfg();
    c.as_object_mut().unwrap().remove("sustained_windows");
    c["sustained_for"] = json!("5m");
    let d = det(c);
    let mut ev = workload(2, 120, Some((80, 84)));
    ev.push(flush(KIND, 200));
    assert!(
        whole(d.as_ref(), &feed(ev)).await.drafts.is_empty(),
        "4 windows < 5m"
    );
    let mut ev = workload(2, 120, Some((80, 85)));
    ev.push(flush(KIND, 200));
    let out = whole(d.as_ref(), &feed(ev)).await;
    assert_eq!(out.drafts.len(), 1);
    assert_eq!(
        ms_of(out.drafts[0].window.end) - ms_of(out.drafts[0].window.start),
        5 * MIN
    );
}

#[tokio::test]
async fn warm_up_never_fires_but_can_report_coverage() {
    let d = det(cfg());
    let mut ev = workload(3, 25, Some((5, 20)));
    ev.push(flush(KIND, 100));
    assert!(whole(d.as_ref(), &feed(ev.clone())).await.drafts.is_empty());

    let mut c = cfg();
    c["report_insufficient_coverage"] = json!(true);
    let d = det(c);
    let out = whole(d.as_ref(), &feed(ev)).await;
    let cov = with_signal(&out.drafts, "detection.insufficient_coverage");
    assert_eq!(
        cov.len(),
        1,
        "one coverage observation per key while warming up"
    );
    assert_eq!(out.drafts.len(), 1);
    assert_eq!(
        cov[0].attributes["coverage"]["status"],
        "insufficient_history"
    );
    assert_eq!(cov[0].score, 0.0);
}

/// The source stops mid-window and is reported idle; the partial window must not read as a drop.
#[tokio::test]
async fn data_gap_is_not_a_drop() {
    let mut ev = workload(4, 60, None);
    ev.retain(|e| ms_of(e.event_time) < 50 * MIN + 30_000);
    ev.extend(
        workload(5, 80, None)
            .into_iter()
            .filter(|e| ms_of(e.event_time) >= 70 * MIN),
    );
    ev.push(flush(KIND, 200));
    let mut c = cfg();
    c["sustained_windows"] = json!(1);
    c.as_object_mut().unwrap().remove("field");
    c["aggregate"] = json!("count");
    let d = det(c);

    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(120)));
    let gap_feed = cl.feed(ev.clone());
    assert!(
        gap_feed.items.iter().any(|i| !i.gaps.is_empty()),
        "the classifier reports the gap"
    );
    let out = whole(d.as_ref(), &gap_feed).await;
    assert!(
        out.drafts.is_empty(),
        "no observation because of a gap: {:?}",
        out.drafts.first().map(|d| d.window)
    );

    let control = whole(d.as_ref(), &feed(ev)).await;
    assert!(
        !control.drafts.is_empty(),
        "control: without the gap record the half window looks like a drop"
    );

    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(120)));
    let mut f = Feed::default();
    let (before, after): (Vec<_>, Vec<_>) = workload(4, 80, None)
        .into_iter()
        .filter(|e| ms_of(e.event_time) < 50 * MIN + 30_000 || ms_of(e.event_time) >= 70 * MIN)
        .partition(|e| ms_of(e.event_time) < 60 * MIN);
    f.extend(cl.feed(before));
    f.items
        .push(cl.idle_check(sfd_detection::testing::t_ms(55 * MIN)));
    f.extend(cl.feed(after));
    f.extend(cl.feed(vec![flush(KIND, 200)]));
    let out = whole(d.as_ref(), &f).await;
    assert!(out.drafts.is_empty());
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 9)).await;
    assert!(out.drafts.is_empty());
}

#[tokio::test]
async fn batch_split_invariance() {
    let d = det(cfg());
    let mut ev = workload(6, 120, Some((70, 80)));
    ev.extend(series(KIND, "h2", 0, 120, 3, |m, _| {
        if m > 100 { 10.0 } else { 40.0 }
    }));
    ev.sort_by_key(|e| e.event_time);
    ev.push(flush(KIND, 300));
    let f = feed(ev);
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 42)).await;
    assert!(!out.drafts.is_empty());
}

#[tokio::test]
async fn out_of_order_within_lateness_matches_in_order() {
    let d = det(cfg());
    let mut ev = workload(7, 120, Some((70, 80)));
    let in_order = {
        let mut v = ev.clone();
        v.push(flush(KIND, 300));
        whole(d.as_ref(), &feed(v)).await
    };
    for seed in 0..3 {
        ev = shuffle_locally(&workload(7, 120, Some((70, 80))), 200_000, seed);
        ev.push(flush(KIND, 300));
        let f = feed(ev);
        assert!(
            f.events().all(|e| e.is_on_time()),
            "shuffle stays within the allowed lateness"
        );
        let out = whole(d.as_ref(), &f).await;
        assert_eq!(out.drafts, in_order.drafts, "seed {seed}");
        assert_eq!(out.state, in_order.state, "seed {seed}: state bytes");
    }
}

#[tokio::test]
async fn late_events_never_refire_a_closed_window() {
    let mut c = cfg();
    c["sustained_windows"] = json!(1);
    let d = det(c);
    let mut ev = workload(8, 100, None);
    // Late events that would have made minute 60 a deep drop arrive now: they must not fire.
    for i in 0..200 {
        ev.push(sample(
            KIND,
            "h1",
            60 * MIN + i * 100,
            0.0,
            1000 + i as usize,
        ));
    }
    let f = feed(ev.clone());
    let late = f.events().filter(|e| e.is_late()).count();
    assert_eq!(late, 200);
    let mut state = MemoryState::new();
    let drafts = run_into(d.as_ref(), &f, &Split::Each, &mut state)
        .await
        .unwrap();
    assert!(drafts.is_empty());
    let mut cl = Classifier::new(lateness(), None);
    let mut all = cl.feed(workload(8, 100, None));
    let mut late_ev = Vec::new();
    for i in 0..200 {
        late_ev.push(sample(
            KIND,
            "h1",
            60 * MIN + i * 100,
            0.0,
            1000 + i as usize,
        ));
    }
    all.extend(cl.feed(late_ev));
    let mut tail = workload(9, 140, Some((110, 120)));
    tail.retain(|e| ms_of(e.event_time) >= 100 * MIN);
    tail.push(flush(KIND, 300));
    all.extend(cl.feed(tail));
    let out = whole(d.as_ref(), &all).await;
    assert!(!out.drafts.is_empty());
    assert!(
        out.drafts
            .iter()
            .all(|d| ms_of(d.window.start) >= 110 * MIN)
    );
    assert_eq!(out.drafts[0].attributes["late_events"], 200);
}

#[tokio::test]
async fn classification_is_highest_of_contributing_events_carried_across_windows() {
    let d = det(cfg());
    let ev: Vec<_> = workload(10, 120, Some((80, 90)))
        .into_iter()
        .map(|e| {
            // One confidential sample in the first anomalous window; the firing (third) window has
            // only internal data, so the class must be carried by the streak.
            if ms_of(e.event_time) / MIN == 80
                && e.attributes["value"].as_f64().is_some()
                && ms_of(e.event_time) % MIN < 6000
            {
                class_of(e, Classification::Confidential)
            } else {
                e
            }
        })
        .chain([flush(KIND, 200)])
        .collect();
    let out = whole(d.as_ref(), &feed(ev)).await;
    let h1 = for_host(&out.drafts, "h1");
    assert!(!h1.is_empty());
    assert_eq!(h1[0].classification, Classification::Confidential);

    let ev: Vec<_> = workload(10, 120, Some((80, 90)))
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            if i == 3 {
                class_of(e, Classification::Restricted)
            } else {
                e
            }
        })
        .chain([flush(KIND, 200)])
        .collect();
    let out = whole(d.as_ref(), &feed(ev)).await;
    assert_eq!(
        for_host(&out.drafts, "h1")[0].classification,
        Classification::Restricted
    );
}

#[tokio::test]
async fn state_bounded_under_many_keys_and_long_runs() {
    let mut c = cfg();
    c["max_keys"] = json!(500);
    c["key_ttl"] = json!("30m");
    let d = det(c);
    let mut ev = Vec::new();
    for h in 0..3000i64 {
        let host = format!("host-{h}");
        let m = h / 20;
        ev.extend(series(KIND, &host, m, m + 2, 2, |_, _| 100.0));
    }
    ev.sort_by_key(|e| e.event_time);
    ev.push(flush(KIND, 400));
    let f = feed(ev);
    let mut state = MemoryState::new();
    run_into(d.as_ref(), &f, &Split::Chunks(500), &mut state)
        .await
        .unwrap();
    assert!(
        state.count_prefix("k/") <= 500,
        "{} keys",
        state.count_prefix("k/")
    );
    assert_eq!(state.count_prefix("k/"), state.count_prefix("e/"));

    let d = det(cfg());
    let mut rng = Rng::new(11);
    let mut ev = series(KIND, "h1", 0, 5000, 2, |_, _| 100.0 + rng.normal());
    ev.push(flush(KIND, 6000));
    let out = run(d.as_ref(), &feed(ev), &Split::Chunks(1000))
        .await
        .unwrap();
    let rec = out.state.max_value_len("k/");
    assert!(rec < 4_096, "record size {rec}");
    assert!(
        out.state.count_prefix("c/") <= 8,
        "{}",
        out.state.count_prefix("c/")
    );
}

#[tokio::test]
async fn seasonal_baseline_learns_daily_shape() {
    let cfgv = json!({
        "detector": "baseline-deviation",
        "signal": KIND,
        "key": {"entity": "host"},
        "window": "1h",
        "field": "value",
        "aggregate": "mean",
        "direction": "both",
        "relative_change": 0.5,
        // Cold hour buckets are judged against the global baseline (safe seasonality); a robust
        // z-score lets the bimodal day/night shape be learned instead of reported.
        "z_threshold": 3.0,
        "combine": "all",
        "baseline": {"seasonality": "hour_of_day", "warmup": {"min_windows": 24, "min_bucket_windows": 3}}
    });
    let d = det(cfgv);
    let mut rng = Rng::new(12);
    let hour = 60;
    let mut ev = Vec::new();
    for h in 0..(24 * 8) {
        let day = (h % 24) >= 8 && (h % 24) < 20;
        let surge = h == 24 * 7 + 3;
        for i in 0..6 {
            let base = if surge {
                500.0
            } else if day {
                1000.0
            } else {
                100.0
            };
            ev.push(sample(
                KIND,
                "h1",
                h * hour * MIN + i * 10 * MIN,
                base * (1.0 + 0.05 * rng.normal()),
                i as usize,
            ));
        }
    }
    ev.push(flush(KIND, 24 * 9 * hour));
    let out = whole(d.as_ref(), &feed(ev)).await;
    assert_eq!(
        out.drafts.len(),
        1,
        "{:?}",
        out.drafts
            .iter()
            .map(|d| ms_of(d.window.start) / (hour * MIN))
            .collect::<Vec<_>>()
    );
    assert_eq!(ms_of(out.drafts[0].window.start) / (hour * MIN), 24 * 7 + 3);
    assert_eq!(out.drafts[0].attributes["seasonal_bucket"], 3);
}
