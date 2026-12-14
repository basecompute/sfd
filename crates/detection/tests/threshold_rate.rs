//! `threshold` and `rate` contract tests.

mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use sfd_contracts::{Classification, Event};
use sfd_detection::testing::{
    Classifier, MemoryState, Rng, Split, assert_split_invariant, event, run_into, t_ms,
};

const GPU: &str = "metric.gpu_temp";

fn threshold_cfg() -> serde_json::Value {
    json!({
        "detector": "threshold",
        "signal": GPU,
        "key": {"entity": "host"},
        "window": "1m",
        "field": "value",
        "aggregate": "max",
        "above": 90.0,
        "sustained_windows": 2
    })
}

fn temps(seed: u64, minutes: i64, hot: Option<(i64, i64)>) -> Vec<Event> {
    let mut rng = Rng::new(seed);
    series(GPU, "h1", 0, minutes, 6, |m, _| {
        if hot.is_some_and(|(a, b)| m >= a && m < b) {
            95.0 + rng.f64()
        } else {
            60.0 + 25.0 * rng.f64()
        }
    })
}

#[tokio::test]
async fn threshold_fires_sustained_with_stable_dedupe_and_no_warmup() {
    let d = det(threshold_cfg());
    let mut ev = temps(1, 30, Some((3, 8)));
    ev.push(flush(GPU, 100));
    let out = whole(d.as_ref(), &feed(ev)).await;
    check_drafts(&out.drafts);
    let h1 = for_host(&out.drafts, "h1");
    assert_eq!(h1.len(), 4, "windows 4..7 meet the 2-window requirement");
    assert!(h1.iter().all(|d| d.dedupe_key == h1[0].dedupe_key));
    assert_eq!(ms_of(h1[0].window.start), 3 * MIN);
    assert_eq!(h1[0].threshold, Some(json!({"above": 90.0})));
    assert!(h1[0].expected_value.is_none());

    let mut ev = temps(2, 30, Some((10, 11)));
    ev.push(flush(GPU, 100));
    assert!(whole(d.as_ref(), &feed(ev)).await.drafts.is_empty());
}

#[tokio::test]
async fn threshold_split_order_late_class() {
    let d = det(threshold_cfg());
    let mut ev = temps(3, 60, Some((20, 30)));
    ev[20 * 6 + 1] = class_of(ev[20 * 6 + 1].clone(), Classification::Restricted);
    ev.push(flush(GPU, 200));
    let f = feed(ev.clone());
    let base = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 3)).await;
    assert_eq!(
        base.drafts[0].classification,
        Classification::Restricted,
        "carried from window 20"
    );
    assert_eq!(base.drafts[1].classification, Classification::Restricted);

    let mut shuffled = shuffle_locally(&ev[..ev.len() - 1], 200_000, 5);
    shuffled.push(ev.last().unwrap().clone());
    let out = whole(d.as_ref(), &feed(shuffled)).await;
    assert_eq!(out.drafts, base.drafts);
    assert_eq!(out.state, base.state);

    // Late hot readings for a closed window never fire.
    let mut ev = temps(4, 40, None);
    for i in 0..10 {
        ev.push(sample(
            GPU,
            "h1",
            5 * MIN + i * 1000,
            99.0,
            500 + i as usize,
        ));
        ev.push(sample(
            GPU,
            "h1",
            6 * MIN + i * 1000,
            99.0,
            600 + i as usize,
        ));
    }
    ev.push(flush(GPU, 200));
    let f = feed(ev);
    assert_eq!(f.events().filter(|e| e.is_late()).count(), 20);
    assert!(whole(d.as_ref(), &f).await.drafts.is_empty());
}

#[tokio::test]
async fn threshold_below_ignores_gaps_and_bounds_keys() {
    // `below` on a count: a silent source must not read as low activity.
    let c = json!({
        "detector": "threshold", "signal": GPU, "key": {"entity": "host"},
        "window": "1m", "below": 3.0, "sustained_windows": 1
    });
    let d = det(c);
    let mut ev = temps(5, 20, None);
    ev.retain(|e| ms_of(e.event_time) < 10 * MIN + 20_000);
    ev.extend(
        temps(5, 40, None)
            .into_iter()
            .filter(|e| ms_of(e.event_time) >= 25 * MIN),
    );
    ev.push(flush(GPU, 200));
    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(120)));
    let out = whole(d.as_ref(), &cl.feed(ev.clone())).await;
    assert!(
        out.drafts.is_empty(),
        "{:?}",
        out.drafts.first().map(|d| d.window)
    );
    assert!(!whole(d.as_ref(), &feed(ev)).await.drafts.is_empty());

    let c = json!({
        "detector": "threshold", "signal": GPU, "key": {"entity": "host"},
        "window": "1m", "above": 1000.0, "max_keys": 100, "key_ttl": "5m"
    });
    let d = det(c);
    let mut ev = Vec::new();
    for h in 0..2000i64 {
        ev.push(sample(GPU, &format!("h{h}"), h * 1000, 1.0, 0));
    }
    ev.push(flush(GPU, 200));
    let mut s = MemoryState::new();
    run_into(d.as_ref(), &feed(ev), &Split::Chunks(97), &mut s)
        .await
        .unwrap();
    assert!(s.count_prefix("k/") <= 100);
}

const AUTH: &str = "auth.failure";

fn rate_cfg() -> serde_json::Value {
    json!({
        "detector": "rate",
        "signal": AUTH,
        "key": {"entity": "account"},
        "window": "1m",
        "ratio": 4.0,
        "min_count": 10,
        "fill_empty_windows": "30m",
        "baseline": {"learning": {"enabled": false}, "warmup": {"min_windows": 30}}
    })
}

fn failure(account: &str, ms: i64, seq: usize, class: Classification) -> Event {
    event(format!("{account}-{ms}-{seq}"), "idp", AUTH, t_ms(ms))
        .entity("account", account)
        .attr("outcome", "failure")
        .classification(class)
        .build()
}

fn failures(seed: u64, minutes: i64, attack: Option<(i64, i64)>) -> Vec<Event> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::new();
    for m in 0..minutes {
        let n = if attack.is_some_and(|(a, b)| m >= a && m < b) {
            60
        } else {
            rng.below(5) as usize
        };
        for i in 0..n {
            out.push(failure(
                "alice",
                m * MIN + (i as i64) * 900 + 11,
                i,
                Classification::Confidential,
            ));
        }
    }
    out.insert(0, failure("alice", 1, 999, Classification::Confidential));
    out.sort_by_key(|e| e.event_time);
    out
}

#[tokio::test]
async fn rate_fires_on_burst_not_on_noise_or_warmup() {
    let d = det(rate_cfg());
    let mut ev = failures(1, 120, Some((90, 93)));
    ev.push(flush(AUTH, 300));
    let out = whole(d.as_ref(), &feed(ev)).await;
    check_drafts(&out.drafts);
    let alice = for_host(&out.drafts, "alice");
    assert_eq!(alice.len(), 3);
    assert!(alice.iter().all(|d| d.dedupe_key == alice[0].dedupe_key));
    assert_eq!(alice[0].observed_value, Some(json!(60.0)));
    assert_eq!(alice[0].classification, Classification::Confidential);

    for seed in 10..14 {
        let mut ev = failures(seed, 240, None);
        ev.push(flush(AUTH, 400));
        assert!(
            whole(d.as_ref(), &feed(ev)).await.drafts.is_empty(),
            "seed {seed}"
        );
    }
    let mut ev = failures(2, 60, Some((10, 15)));
    ev.push(flush(AUTH, 300));
    assert!(whole(d.as_ref(), &feed(ev)).await.drafts.is_empty());
}

#[tokio::test]
async fn rate_static_ceiling_and_split_invariance() {
    let d = det(json!({
        "detector": "rate", "kinds": [AUTH], "key": {"entity": "account"},
        "window": "5m", "hop": "1m", "above": 100, "sustained_for": "7m"
    }));
    let mut ev = failures(3, 60, Some((30, 34)));
    ev.push(flush(AUTH, 300));
    let f = feed(ev.clone());
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 77)).await;
    assert!(!out.drafts.is_empty());
    for d in &out.drafts {
        assert!(ms_of(d.window.end) - ms_of(d.window.start) >= 7 * MIN);
    }
    let mut shuffled = shuffle_locally(&ev[..ev.len() - 1], 200_000, 9);
    shuffled.push(ev.last().unwrap().clone());
    let out2 = whole(d.as_ref(), &feed(shuffled)).await;
    assert_eq!(out2.drafts, out.drafts);
    assert_eq!(out2.state, out.state);
}

#[tokio::test]
async fn rate_late_events_and_gaps() {
    let d = det(rate_cfg());
    let mut ev = failures(4, 100, None);
    for i in 0..80 {
        ev.push(failure(
            "alice",
            50 * MIN + i * 500,
            5000 + i as usize,
            Classification::Internal,
        ));
    }
    ev.push(flush(AUTH, 300));
    let f = feed(ev);
    assert_eq!(f.events().filter(|e| e.is_late()).count(), 80);
    assert!(whole(d.as_ref(), &f).await.drafts.is_empty());

    let mut ev = failures(5, 120, Some((100, 102)));
    ev.retain(|e| !(40 * MIN..60 * MIN).contains(&ms_of(e.event_time)));
    ev.push(flush(AUTH, 300));
    let mut cl = Classifier::new(lateness(), Some(Duration::from_secs(180)));
    let f = cl.feed(ev);
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 21)).await;
    assert_eq!(
        for_host(&out.drafts, "alice").len(),
        2,
        "the real burst is still detected"
    );
    let baseline = &out.drafts[0].attributes["baseline"];
    let incomplete = baseline["incomplete_windows_skipped"].as_u64().unwrap();
    assert!(incomplete >= 1, "the window cut by the gap is skipped");
    let samples = baseline["samples"].as_u64().unwrap();
    assert!(
        samples <= 80,
        "gap windows were not learned as zero: {samples} samples"
    );
}
