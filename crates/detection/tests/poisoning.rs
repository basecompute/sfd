//! Baseline poisoning resistance, exercised through `baseline-deviation`.

mod common;

use common::*;
use serde_json::json;
use sfd_detection::testing::Rng;

const KIND: &str = "metric.bytes_out";

fn cfg(drift_alarm: Option<f64>) -> serde_json::Value {
    let mut c = json!({
        "detector": "baseline-deviation",
        "signal": KIND,
        "key": {"entity": "host"},
        "window": "1m",
        "field": "value",
        "aggregate": "mean",
        "direction": "both",
        "z_threshold": 5.0,
        "relative_change": 0.2,
        "baseline": {
            "learning": {"enabled": false},
            "warmup": {"min_windows": 60},
            "poisoning": {"max_drift": 0.25, "drift_period": "1h", "drift_alarm_period": "6h"}
        }
    });
    if let Some(a) = drift_alarm {
        c["baseline"]["poisoning"]["drift_alarm"] = json!(a);
    }
    c
}

#[tokio::test]
async fn slow_ramp_is_caught_by_the_drift_alarm() {
    let mut rng = Rng::new(21);
    let hours = 36;
    let ramp_from = 12 * 60;
    let mut ev = series(KIND, "h1", 0, hours * 60, 1, |m, _| {
        let level = if m < ramp_from {
            100.0
        } else {
            100.0 * (1.0 + 0.0002 * (m - ramp_from) as f64)
        };
        level * (1.0 + 0.01 * rng.normal())
    });
    ev.push(flush(KIND, hours * 60 + 100));
    let f = feed(ev);

    let quiet = whole(det(cfg(None)).as_ref(), &f).await;
    assert!(
        quiet.drafts.is_empty(),
        "the per-window test alone misses the slow ramp"
    );

    let out = whole(det(cfg(Some(0.05))).as_ref(), &f).await;
    let drift = with_signal(&out.drafts, "anomaly.baseline_deviation.baseline_drift");
    assert!(!drift.is_empty(), "the drift alarm reports the ramp");
    assert!(
        drift
            .iter()
            .all(|d| ms_of(d.window.start) >= ramp_from * MIN)
    );
    assert!(drift.iter().all(|d| d.dedupe_key == drift[0].dedupe_key));
    check_drafts(&out.drafts);

    let mut rng = Rng::new(22);
    let mut ev = series(KIND, "h1", 0, hours * 60, 1, |_, _| {
        100.0 * (1.0 + 0.01 * rng.normal())
    });
    ev.push(flush(KIND, hours * 60 + 100));
    assert!(
        whole(det(cfg(Some(0.05))).as_ref(), &feed(ev))
            .await
            .drafts
            .is_empty()
    );
}

#[tokio::test]
async fn step_change_is_learned_only_at_the_capped_rate() {
    let mut rng = Rng::new(23);
    let mut ev = series(KIND, "h1", 0, 6 * 60, 1, |m, _| {
        let level = if m < 120 { 100.0 } else { 300.0 };
        level * (1.0 + 0.01 * rng.normal())
    });
    ev.push(flush(KIND, 600));
    let out = whole(det(cfg(None)).as_ref(), &feed(ev)).await;
    let rises: Vec<_> = out
        .drafts
        .iter()
        .filter(|d| d.attributes["direction"] == "rise")
        .collect();
    assert!(!rises.is_empty());
    // Expected value per firing never moves faster than 25% per hour.
    let mut last: Option<(i64, f64)> = None;
    for d in &rises {
        let h = ms_of(d.window.end) / (60 * MIN);
        let e = d.expected_value.as_ref().unwrap().as_f64().unwrap();
        if let Some((lh, le)) = last
            && h > lh
        {
            assert!(
                e <= le * 1.25f64.powi((h - lh) as i32) + 1e-6,
                "baseline jumped from {le} to {e}"
            );
        }
        last = Some((h, e));
        assert!(e < 300.0);
    }
    assert!(rises.iter().all(|d| d.dedupe_key == rises[0].dedupe_key));
}

#[tokio::test]
async fn burst_does_not_shift_the_baseline() {
    let mut rng = Rng::new(24);
    let mut ev = series(KIND, "h1", 0, 300, 1, |m, _| {
        let level = if (120..125).contains(&m) {
            5000.0
        } else if (250..256).contains(&m) {
            75.0
        } else {
            100.0
        };
        level * (1.0 + 0.01 * rng.normal())
    });
    ev.push(flush(KIND, 400));
    let out = whole(det(cfg(None)).as_ref(), &feed(ev)).await;
    let minutes: Vec<i64> = out
        .drafts
        .iter()
        .map(|d| ms_of(d.window.end) / MIN - 1)
        .collect();
    assert!(
        minutes.iter().any(|m| (120..125).contains(m)),
        "burst detected"
    );
    assert!(
        minutes.iter().any(|m| (250..256).contains(m)),
        "later 25% drop detected against the unpoisoned baseline"
    );
    assert!(
        minutes
            .iter()
            .all(|m| (120..125).contains(m) || (250..256).contains(m)),
        "no fallout after the burst: {minutes:?}"
    );
    let after: Vec<_> = out
        .drafts
        .iter()
        .filter(|d| ms_of(d.window.start) >= 250 * MIN)
        .collect();
    let expected = after[0].expected_value.as_ref().unwrap().as_f64().unwrap();
    assert!(
        (expected - 100.0).abs() < 3.0,
        "baseline after burst: {expected}"
    );
    assert!(
        after[0].attributes["baseline"]["quarantined_total"]
            .as_u64()
            .unwrap()
            >= 5
    );
}
