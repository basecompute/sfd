mod common;

use chrono::{DateTime, Duration, Utc};
use common::*;
use serde_json::json;
use sfd_correlation::testing::{ClockPolicy, MemoryState, WatermarkPolicy, at, observation};

fn far_future() -> DateTime<Utc> {
    at("2100-01-01T00:00:00Z")
}

fn canon_key(end: DateTime<Utc>, start: DateTime<Utc>, id: &str) -> String {
    let k = |t: DateTime<Utc>| {
        let n = i128::from(t.timestamp_nanos_opt().unwrap()) - i128::from(i64::MIN);
        format!("{n:020}")
    };
    format!("{}/{}/{id}", k(end), k(start))
}

fn seed_meta(state: &mut MemoryState, frontier: DateTime<Utc>, high_water: Option<String>) {
    let meta = json!({
        "frontier": frontier,
        "min_expiry": null,
        "high_water": high_water,
        "pending": 0,
    });
    state
        .entries
        .insert("m".into(), serde_json::to_vec(&meta).unwrap());
}

/// Verifier's test: a frontier stored at 2100 before the fix must not keep dropping real input.
#[tokio::test]
async fn frontier_poisoned_before_the_fix_is_repaired() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    h.clock_policy = ClockPolicy::Manual;
    h.clock.advance_to(m(120));
    seed_meta(h.state("account-compromise"), far_future(), None);
    let out = h.ingest(scenario(0, 15, 30, 50).all()).await.unwrap();
    assert_eq!(out.len(), 1, "real input must be correlated");
    assert_eq!(h.stats("account-compromise").late_dropped, 0);
}

#[tokio::test]
async fn high_water_poisoned_before_the_fix_is_repaired() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    h.clock_policy = ClockPolicy::Manual;
    h.clock.advance_to(m(120));
    let poisoned = canon_key(far_future(), far_future(), "obs_future");
    seed_meta(h.state("account-compromise"), far_future(), Some(poisoned));
    let out = h.ingest(scenario(0, 15, 30, 50).all()).await.unwrap();
    assert_eq!(out.len(), 1);
    let stats = h.stats("account-compromise");
    assert_eq!(
        stats.late_inputs, 4,
        "before the clamped key: processed on arrival"
    );
    assert!(stats.future_repaired >= 2, "{stats:?}");
    h.clock.advance_to(m(400));
    let mut later = scenario(300, 315, 330, 350);
    for o in [
        &mut later.login,
        &mut later.process,
        &mut later.docs,
        &mut later.outbound,
    ] {
        o.observation_id =
            sfd_contracts::ObservationId::new(format!("{}_2", o.observation_id)).unwrap();
    }
    let out = h.ingest(later.all()).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(h.stats("account-compromise").late_inputs, 4);
}

#[tokio::test]
async fn incident_poisoned_before_the_fix_does_not_absorb_real_matches() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    h.clock_policy = ClockPolicy::Manual;
    h.clock.advance_to(m(120));
    let anchor = m(-600);
    let incident = json!({
        "exp": 9_000_000_000_000_000i64,
        "items": [{
            "anchor": anchor,
            "start": anchor,
            "end": far_future(),
            "rank": [true, 3, 4],
            "explained": false,
            "emitted_end": far_future(),
        }]
    });
    let state = h.state("account-compromise");
    state.entries.insert(
        "i/account/alice".into(),
        serde_json::to_vec(&incident).unwrap(),
    );
    let biased = i128::from(9_000_000_000_000_000i64) - i128::from(i64::MIN);
    let index = format!("x/{biased:020}/i/account/alice");
    state.entries.insert(index.clone(), Vec::new());
    let out = h.ingest(scenario(0, 15, 30, 50).all()).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].dedupe_key.as_str(),
        "account-compromise:account:alice:2026-12-12T06:00:00Z",
        "a new incident, not the poisoned one"
    );
    let dump = h.state("account-compromise").dump();
    assert!(!dump.contains("2100-"), "{dump}");
    assert!(!h.state("account-compromise").entries.contains_key(&index));
}

#[tokio::test]
async fn pending_future_input_from_before_the_fix_is_removed() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    h.clock_policy = ClockPolicy::Manual;
    h.clock.advance_to(m(120));
    let future = observation("obs_future")
        .signal("network.outbound.unusual")
        .entity("host", "ws-17")
        .at(far_future())
        .build();
    let state = h.state("account-compromise");
    state.entries.insert(
        format!("p/{}", canon_key(far_future(), far_future(), "obs_future")),
        serde_json::to_vec(&future).unwrap(),
    );
    let meta = json!({"frontier": null, "min_expiry": null, "high_water": null, "pending": 1});
    state
        .entries
        .insert("m".into(), serde_json::to_vec(&meta).unwrap());
    let out = h.ingest(scenario(0, 15, 30, 50).all()).await.unwrap();
    assert_eq!(out.len(), 1);
    let stats = h.stats("account-compromise");
    assert_eq!(stats.pending, 0);
    assert!(stats.future_repaired >= 1);
    assert!(!h.state("account-compromise").dump().contains("2100-"));
}

#[tokio::test]
async fn future_input_is_refused_and_moves_no_state() {
    let run = |with_future: bool| async move {
        let mut h = harness(def(ACCOUNT_COMPROMISE));
        h.watermark_policy = WatermarkPolicy::Manual;
        h.clock_policy = ClockPolicy::Manual;
        h.clock.advance_to(m(120));
        let s = scenario(0, 15, 30, 50);
        let mut batch = vec![s.login.clone(), s.process.clone()];
        if with_future {
            batch.push(
                observation("obs_future")
                    .signal("network.outbound.unusual")
                    .entity("host", "ws-17")
                    .at(far_future())
                    .build(),
            );
        }
        h.low_watermark = Some(m(20));
        let a = h.ingest(batch).await.unwrap();
        h.low_watermark = Some(m(61));
        let b = h
            .ingest(vec![s.docs.clone(), s.outbound.clone()])
            .await
            .unwrap();
        let refused = h.stats("account-compromise").future_refused;
        (a, b, h.state("account-compromise").dump(), refused)
    };
    let clean = run(false).await;
    let mixed = run(true).await;
    assert_eq!(mixed.3, 1, "the future input is counted");
    assert_eq!(clean.3, 0);
    assert_eq!(clean.0, mixed.0);
    assert_eq!(clean.1, mixed.1);
    assert_eq!(clean.1.len(), 1);
    assert_eq!(
        clean.2, mixed.2,
        "state identical with and without the future input"
    );
}

#[tokio::test]
async fn input_at_the_bound_is_accepted() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    h.clock_policy = ClockPolicy::Manual;
    h.clock.advance_to(m(55));
    let out = h.ingest(scenario(0, 15, 30, 50).all()).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(h.stats("account-compromise").future_refused, 0);
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    h.clock_policy = ClockPolicy::Manual;
    h.clock.advance_to(m(55) - Duration::seconds(1));
    let out = h.ingest(scenario(0, 15, 30, 50).all()).await.unwrap();
    assert!(out.is_empty());
    assert_eq!(h.stats("account-compromise").future_refused, 1);
}
