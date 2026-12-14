mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use common::api::{Api, Auth};
use common::{TENANT, append, jsonl_source, records, wait_for, write_file};
use serde_json::{Value, json};
use sfd_daemon::{Daemon, DaemonOptions};

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<(HeaderMap, Bytes)>>>);

async fn slack(State(s): State<Seen>, headers: HeaderMap, body: Bytes) -> axum::Json<Value> {
    let n = {
        let mut g = s.0.lock().unwrap();
        g.push((headers, body));
        g.len()
    };
    axum::Json(json!({"ok": true, "channel": "C0123456789", "ts": format!("1700000000.{n:06}")}))
}

async fn otlp(State(s): State<Seen>, headers: HeaderMap, body: Bytes) -> &'static [u8] {
    s.0.lock().unwrap().push((headers, body));
    b""
}

async fn serve(app: Router) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slack_and_otlp_outputs_through_the_outbox() {
    let slack_seen = Seen::default();
    let otlp_seen = Seen::default();
    let slack_addr = serve(
        Router::new()
            .route("/api/chat.postMessage", post(slack))
            .with_state(slack_seen.clone()),
    )
    .await;
    let otlp_addr = serve(
        Router::new()
            .route("/v1/logs", post(otlp))
            .with_state(otlp_seen.clone()),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(
        dir.path().join("secrets/slack-bot"),
        "xoxb-test-bot-token-0123456789",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("secrets/collector-auth"),
        "Bearer collector-secret-42",
    )
    .unwrap();
    let input = dir.path().join("events.jsonl");
    write_file(&input, "");
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
outputs:
  - id: chat
    type: slack
    token: secret://slack-bot
    channel: C0123456789
    api_base: http://{slack_addr}/api
    dashboard_base_url: http://127.0.0.1:8081
  - id: collector
    type: otlp
    endpoint: http://{otlp_addr}
    headers: {{authorization: secret://collector-auth}}
egress:
  allow:
    - {{host: 127.0.0.1, ports: [{sp}, {op}], class: loopback}}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://slack-bot, consumers: [output:chat], destinations: [http://{slack_addr}]}}, {{secret: secret://collector-auth, consumers: [output:collector], destinations: [http://{otlp_addr}]}}]}}
delivery: {{idle_poll: 50ms}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            source = jsonl_source("events", &input),
            sp = slack_addr.port(),
            op = otlp_addr.port(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    append(&input, &records("e", 0..5));
    wait_for(Duration::from_secs(30), "records processed", || async {
        (daemon.health().pipeline.metrics.events_processed >= 5).then_some(())
    })
    .await;

    let r = api
        .post("/v1/diagnostics/synthetic-finding", &admin, json!({}))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let fid = r.json()["finding_id"].as_str().unwrap().to_owned();
    let mut outputs: Vec<String> = r.json()["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    outputs.sort();
    assert_eq!(outputs, vec!["chat", "collector"]);

    wait_for(
        Duration::from_secs(60),
        "both deliveries at both fakes",
        || async {
            (slack_seen.0.lock().unwrap().len() >= 2 && otlp_seen.0.lock().unwrap().len() >= 2)
                .then_some(())
        },
    )
    .await;
    let slack_calls = slack_seen.0.lock().unwrap().clone();
    for (h, body) in &slack_calls {
        assert_eq!(
            h.get("authorization").unwrap().to_str().unwrap(),
            "Bearer xoxb-test-bot-token-0123456789"
        );
        let v: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(v["channel"], "C0123456789");
        assert!(body.windows(fid.len()).any(|w| w == fid.as_bytes()), "{v}");
        assert!(
            v.to_string().to_lowercase().contains("test"),
            "marked as a test: {v}"
        );
    }
    let second: Value = serde_json::from_slice(&slack_calls[1].1).unwrap();
    assert_eq!(
        second["thread_ts"], "1700000000.000001",
        "the resolution threads: {second}"
    );
    for (h, body) in otlp_seen.0.lock().unwrap().iter() {
        assert_eq!(
            h.get("content-type").unwrap().to_str().unwrap(),
            "application/x-protobuf"
        );
        assert_eq!(
            h.get("authorization").unwrap().to_str().unwrap(),
            "Bearer collector-secret-42"
        );
        assert!(body.windows(fid.len()).any(|w| w == fid.as_bytes()));
    }
    let deliveries = api
        .get(&format!("/v1/findings/{fid}/deliveries"), &admin)
        .await
        .json();
    let items = deliveries["items"].as_array().cloned().unwrap_or_default();
    assert!(items.len() >= 4, "{deliveries}");
    assert!(
        items.iter().all(|d| d["state"] == "delivered"),
        "{deliveries}"
    );
    for id in ["chat", "collector"] {
        let r = api
            .post(&format!("/v1/outputs/{id}/test"), &admin, json!({}))
            .await;
        assert!(r.status.is_success(), "{id}: {}", r.text);
        assert_eq!(r.json()["outcome"], "delivered", "{id}: {}", r.text);
    }
    daemon.stop().await.expect("clean stop");
}
