mod common;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::Observation;
use sfd_correlation::DeclarativeCorrelator;
use sfd_correlation::testing::{ClockPolicy, CorrelationHarness, WatermarkPolicy, observation};

fn arrivals() -> Vec<Observation> {
    let mut out: Vec<(chrono::DateTime<chrono::Utc>, Observation)> = Vec::new();
    let mut push = |o: Observation, jitter_min: i64| {
        let arrive = o.window.end + Duration::minutes(jitter_min);
        out.push((arrive, o));
    };
    let users = [("alice", "ws-1"), ("bob", "ws-2"), ("carol", "ws-3")];
    for (k, (user, host)) in users.iter().enumerate() {
        let base = k as i64 * 20;
        let j = |n: i64| (n * 7 + k as i64 * 5) % 4;
        let id = |s: &str| format!("obs_{s}_{user}");
        push(
            observation(&id("login"))
                .detector("idp-anomaly")
                .signal("identity.login.unfamiliar_device")
                .entity("account", user)
                .entity("host", host)
                .at(m(base))
                .build(),
            j(1),
        );
        push(
            observation(&id("risky"))
                .detector("idp-risk")
                .signal("identity.login.risky")
                .entity("account", user)
                .attr("session_id", json!(format!("s-{user}")))
                .at(m(base + 2))
                .build(),
            j(2),
        );
        push(
            observation(&id("proc"))
                .detector("edr-process")
                .signal("endpoint.process.unusual")
                .entity("host", host)
                .attr("session_id", json!(format!("s-{user}")))
                .at(m(base + 10))
                .build(),
            j(3),
        );
        push(
            observation(&id("docs"))
                .detector("file-audit")
                .signal("file.access.abnormal_volume")
                .entity("account", user)
                .entity("host", host)
                .window(m(base + 12), m(base + 25))
                .build(),
            20 + j(4),
        );
        push(
            observation(&id("out"))
                .detector("netflow-volume")
                .signal("network.outbound.unusual")
                .entity("host", host)
                .window(m(base + 30), m(base + 45))
                .severity(sfd_contracts::Severity::High)
                .build(),
            j(5),
        );
    }
    push(
        observation("obs_maint_ws3")
            .detector("change-calendar")
            .signal("ops.maintenance_window")
            .entity("host", "ws-3")
            .window(m(20), m(70))
            .build(),
        2,
    );
    // A forged, future-dated observation arriving mid-stream: refused in every split, it must
    // change nothing.
    out.push((
        m(31),
        observation("obs_future")
            .detector("edr-process")
            .signal("endpoint.process.unusual")
            .entity("host", "ws-1")
            .attr("session_id", json!("s-alice"))
            .window(
                sfd_correlation::testing::at("2100-01-01T00:00:00Z"),
                sfd_correlation::testing::at("2100-01-01T00:15:00Z"),
            )
            .build(),
    ));
    out.sort_by(|a, b| (a.0, &a.1.observation_id).cmp(&(b.0, &b.1.observation_id)));
    out.into_iter().map(|(_, o)| o).collect()
}

fn correlators() -> Vec<DeclarativeCorrelator> {
    [ACCOUNT_COMPROMISE, PROCESS_FILE, CROSS_TYPE]
        .iter()
        .map(|y| DeclarativeCorrelator::from_definition(def(y)).unwrap())
        .collect()
}

async fn run(chunk: usize) -> (Vec<String>, String) {
    let mut h = CorrelationHarness::declarative(correlators()).unwrap();
    h.watermark_policy = WatermarkPolicy::Lag(Duration::minutes(25));
    h.clock_policy = ClockPolicy::Manual;
    h.clock.advance_to(m(24 * 60));
    let inputs = arrivals();
    let mut emitted: Vec<Observation> = Vec::new();
    for batch in inputs.chunks(chunk) {
        emitted.extend(h.ingest(batch.to_vec()).await.unwrap());
    }
    emitted.extend(h.advance_watermark(m(24 * 60)).await.unwrap());
    let mut by_correlator: Vec<(String, String)> = emitted
        .iter()
        .map(|o| (o.detector_id.to_string(), serde_json::to_string(o).unwrap()))
        .collect();
    by_correlator.sort_by(|a, b| a.0.cmp(&b.0));
    let observations = by_correlator.into_iter().map(|(_, o)| o).collect();
    for id in [
        "account-compromise",
        "host-process-file",
        "account-host-activity",
    ] {
        let d = h.stats(id);
        assert_eq!(d.future_refused, 1, "{id}: {d:?}");
    }
    let state = h
        .states()
        .iter()
        .map(|(id, s)| format!("## {id}\n{}", s.dump()))
        .collect();
    (observations, state)
}

#[tokio::test]
async fn batch_splits_1_7_and_all_produce_identical_observations_and_state() {
    let inputs = arrivals();
    // The arrival order really is out of window order (otherwise this proves little).
    let starts: Vec<_> = inputs.iter().map(|o| o.window.start).collect();
    let ends: Vec<_> = inputs.iter().map(|o| o.window.end).collect();
    assert!(!starts.is_sorted() && !ends.is_sorted());

    let all = run(inputs.len()).await;
    let ones = run(1).await;
    let sevens = run(7).await;
    assert!(
        all.0.len() >= 4,
        "the fixture must exercise every correlator: {:#?}",
        all.0
    );
    for o in &all.0 {
        assert!(
            !o.contains("late_input") && !o.contains("\"bounds\""),
            "{o}"
        );
    }
    assert_eq!(ones.0, all.0, "split 1 vs all: observations differ");
    assert_eq!(sevens.0, all.0, "split 7 vs all: observations differ");
    assert_eq!(ones.1, all.1, "split 1 vs all: state differs");
    assert_eq!(sevens.1, all.1, "split 7 vs all: state differs");
}

#[tokio::test]
async fn without_a_watermark_input_waits_instead_of_assuming_completeness() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    h.watermark_policy = WatermarkPolicy::Manual;
    h.low_watermark = None;
    let s = scenario(0, 15, 30, 50);
    assert!(h.ingest(s.all()).await.unwrap().is_empty());
    assert_eq!(h.stats("account-compromise").pending, 4);
    assert!(h.advance_watermark(m(60)).await.unwrap().is_empty());
    let out = h
        .advance_watermark(m(60) + Duration::seconds(1))
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(h.stats("account-compromise").pending, 0);
}

#[tokio::test]
async fn pending_buffer_is_bounded_and_forced_releases_are_counted() {
    let mut d = def(ACCOUNT_COMPROMISE);
    d.limits.max_pending = 2;
    let mut h = harness(d);
    h.watermark_policy = WatermarkPolicy::Manual;
    let s = scenario(0, 15, 30, 50);
    h.ingest(s.all()).await.unwrap();
    let stats = h.stats("account-compromise");
    assert_eq!(stats.forced_releases, 2);
    assert_eq!(stats.pending, 2);
}

#[tokio::test]
async fn rolled_back_and_retried_transaction_is_identical() {
    let inputs = arrivals();
    let (first, second) = inputs.split_at(inputs.len() / 2);
    let mut h = CorrelationHarness::declarative(correlators()).unwrap();
    h.watermark_policy = WatermarkPolicy::Lag(Duration::minutes(25));
    h.clock_policy = ClockPolicy::Manual;
    h.clock.advance_to(m(24 * 60));
    h.ingest(first.to_vec()).await.unwrap();

    let store = h.store.clone();
    let states = h.states().clone();
    let watermark = h.low_watermark;
    let a = h.ingest(second.to_vec()).await.unwrap();
    let a_state = h.states().clone();

    // Roll back: the transaction never committed.
    h.store = store;
    for (id, s) in states {
        *h.state(id.as_str()) = s;
    }
    h.low_watermark = watermark;
    let b = h.ingest(second.to_vec()).await.unwrap();
    assert_eq!(a, b);
    assert_eq!(&a_state, h.states());
}
