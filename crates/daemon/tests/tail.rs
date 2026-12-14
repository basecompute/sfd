mod common;

use std::time::Duration;

use common::api::{Api, Auth};
use common::{TENANT, append, records, wait_for, write_file};
use reqwest::StatusCode;
use sfd_daemon::{Daemon, DaemonOptions};

fn source(id: &str, path: &std::path::Path, class: &str) -> String {
    let mapping = common::MAPPING.replace("\n        ", "\n          ");
    format!(
        r#"
  - id: {id}
    type: jsonl
    path: {path}
    mode: follow
    poll_interval_ms: 20
    expected: false
    default_classification: {class}
    format:
      json:{mapping}
"#,
        path = path.display()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_tail_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let open = dir.path().join("open.jsonl");
    let secret = dir.path().join("secret.jsonl");
    write_file(&open, "");
    write_file(&secret, "");
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{a}{b}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            a = source("open", &open, "internal"),
            b = source("secret", &secret, "restricted"),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = admin.expect("setup");
    let operator = Auth::Session(api.user(&admin, "olivia", "operator").await);
    let viewer = Auth::Session(api.user(&admin, "victor", "viewer").await);

    let r = api.get("/v1/events/tail", &viewer).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);

    let picked_before = daemon.health().live_view.map_or(0, |l| l.events_picked);
    let tail = api.sse("/v1/events/tail?max_rate=200", &operator).await;
    // At a steady pace: a tail gets a token bucket of its rate (20/s by default) with a burst of a
    // tenth of it, so a burst beyond that is dropped and counted (by design).
    for i in 0..5 {
        append(&open, &records("open", i..i + 1));
        tokio::time::sleep(Duration::from_millis(150)).await;
        append(&secret, &records("secret", i..i + 1));
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let items_now = || -> Vec<serde_json::Value> {
        tail.named("events")
            .iter()
            .flat_map(|b| b["items"].as_array().cloned().unwrap_or_default())
            .collect()
    };
    let items = wait_for(
        Duration::from_secs(30),
        "tailed events of the internal source",
        || async {
            let items = items_now();
            (items.iter().filter(|i| i["source_id"] == "open").count() >= 5).then_some(items)
        },
    )
    .await;
    let open_item = items.iter().find(|i| i["source_id"] == "open").unwrap();
    assert!(open_item["attributes"].is_object(), "{open_item}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let secret: Vec<_> = items_now()
        .into_iter()
        .filter(|i| i["source_id"] == "secret")
        .collect();
    assert!(secret.is_empty(), "above the clearance: {secret:?}");
    assert!(!tail.named("status").is_empty() || !tail.named("ready").is_empty());

    // A flood while one client never reads (connection open, body never polled) and the tail above
    // reads at its own pace: the pipeline keeps going and the tap stays bounded.
    let stalled = api
        .client
        .get(format!("{}/v1/events/tail", api.base))
        .header(
            "cookie",
            match &operator {
                Auth::Session(s) => s.cookie.clone(),
                _ => unreachable!(),
            },
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stalled.status(), StatusCode::OK);
    const FLOOD: u64 = 20_000;
    let before = daemon.health().pipeline.metrics.events_processed;
    for chunk in 0..(FLOOD / 1000) {
        append(
            &open,
            &records("flood", chunk * 1000 + 100..(chunk + 1) * 1000 + 100),
        );
    }
    let started = std::time::Instant::now();
    wait_for(Duration::from_secs(120), "the flood processed", || async {
        (daemon.health().pipeline.metrics.events_processed >= before + FLOOD).then_some(())
    })
    .await;
    common::loud(&format!(
        "flood of {FLOOD} events processed in {:?} with a stalled tail client",
        started.elapsed()
    ));
    let h = daemon.health();
    let lv = h.live_view.expect("live view status");
    assert!(lv.enabled);
    assert!(lv.ring_items <= 500, "rings bounded: {lv:?}");
    assert!(lv.subscribers >= 1, "{lv:?}");
    assert!(
        lv.ring_bytes + lv.queued_items * 4096 <= lv.memory_bound_bytes,
        "accounted memory within the configured bound: {lv:?}"
    );
    drop(stalled);

    tokio::time::sleep(Duration::from_secs(3)).await;
    let picked = daemon.health().live_view.map_or(0, |l| l.events_picked) - picked_before;
    let statuses = tail.named("status");
    assert!(!statuses.is_empty());
    assert!(
        !statuses[0]["source_rate_per_second"].is_null(),
        "a rate from the first status: {}",
        statuses[0]
    );
    for st in &statuses {
        let n = |k: &str| st[k].as_u64().unwrap_or(0);
        assert_eq!(
            n("offered"),
            n("delivered") + n("dropped_rate_limit"),
            "offered = delivered + dropped_rate_limit: {st}"
        );
    }
    let last = statuses.last().unwrap();
    let matched = last["offered"].as_u64().unwrap() + last["dropped_upstream"].as_u64().unwrap();
    common::loud(&format!(
        "tail identity: matched {matched}, tap picked {picked}, last status {last}"
    ));
    // The tap picks every event; the 5 restricted ones are above the operator's clearance and are
    // never matched or counted for this subscription.
    const ABOVE_CLEARANCE: u64 = 5;
    assert_eq!(
        matched,
        picked - ABOVE_CLEARANCE,
        "every picked event within the clearance was offered or counted, exactly once"
    );
    // Truncated attributes arrive as a string prefix with the flag, never a wrapper object.
    let truncated: Vec<serde_json::Value> = tail
        .named("events")
        .iter()
        .flat_map(|b| b["items"].as_array().cloned().unwrap_or_default())
        .filter(|i| i["attributes_truncated"] == true)
        .collect();
    for t in &truncated {
        assert!(t["attributes"].is_string(), "{t}");
    }
    daemon.stop().await.expect("clean stop");
}
