mod common;

use std::time::Duration;

use common::api::{Api, Auth};
use common::receiver::Receiver;
use common::{TENANT, activity, append, jsonl_source, records, wait_for, write_file};
use reqwest::StatusCode;
use serde_json::json;
use sfd_daemon::{Daemon, DaemonOptions};

const SECRET: &[u8] = b"synthetic-test-signing-secret-0123456789";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synthetic_check_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let receiver = Receiver::start(SECRET).await;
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
  - id: webhook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://webhook-signing]
    min_severity: high
egress:
  allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback}}]
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook], destinations: [http://127.0.0.1:{port}]}}]}}
delivery: {{idle_poll: 50ms}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            source = jsonl_source("events", &input),
            url = receiver.url(),
            port = receiver.addr.port(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));

    append(&input, &records("real", 0..50));
    wait_for(Duration::from_secs(30), "the records processed", || async {
        (daemon.health().pipeline.metrics.events_processed >= 50).then_some(())
    })
    .await;
    let before = activity(&loaded.config.state.path).await;

    let r = api
        .post("/v1/diagnostics/synthetic-finding", &admin, json!({}))
        .await;
    assert!(r.status.is_success(), "{} {}", r.status, r.text);
    let res = r.json();
    let run_id = res["run_id"].as_str().unwrap().to_owned();
    let fid = res["finding_id"].as_str().unwrap().to_owned();
    assert_eq!(res["source_id"], "events");
    assert_eq!(res["dedupe_key"], format!("sfd:synthetic-check:{run_id}"));
    assert_eq!(res["outputs"], json!(["webhook"]));

    let d = wait_for(Duration::from_secs(30), "the test delivery", || async {
        receiver
            .received()
            .into_iter()
            .find(|d| d.finding_id() == fid)
    })
    .await;
    assert!(d.test, "the delivery is marked as a synthetic test");
    let f = d.finding();
    assert_eq!(f["pack_id"], "sfd-test");
    assert_eq!(f["type"], "sfd.synthetic_test");
    assert_eq!(f["severity"], "info");
    assert_eq!(f["classification"], "public");
    assert!(
        f["title"].as_str().unwrap().contains("[SYNTHETIC TEST]"),
        "{f}"
    );
    let stored = api.get(&format!("/v1/findings/{fid}"), &admin).await.json();
    assert!(
        stored["finding"]["title"]
            .as_str()
            .unwrap()
            .starts_with("[SYNTHETIC TEST]"),
        "{stored}"
    );
    assert_eq!(f["dedupe_key"], format!("sfd:synthetic-check:{run_id}"));

    let path = format!("/v1/findings/{fid}");
    wait_for(
        Duration::from_secs(30),
        "the finding to resolve itself",
        || async {
            let r = api.get(&path, &admin).await;
            (r.json()["finding"]["status"] == "resolved").then_some(())
        },
    )
    .await;
    let hist = api
        .get(&format!("/v1/findings/{fid}/revisions"), &admin)
        .await
        .json();
    let last = hist["items"].as_array().unwrap().last().cloned().unwrap();
    assert_eq!(last["actor"]["kind"], "engine", "{hist}");
    assert_eq!(last["actor"]["component"], "synthetic-check", "{hist}");
    assert_eq!(receiver.bad_signatures(), 0);

    let list = api.get("/v1/findings?limit=100", &admin).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(
        list.json()["items"].as_array().unwrap().len(),
        0,
        "{}",
        list.text
    );
    append(&input, &records("real", 50..60));
    wait_for(Duration::from_secs(30), "later records", || async {
        (daemon.health().pipeline.metrics.events_processed >= 61).then_some(())
    })
    .await;
    let m = daemon.health().pipeline.metrics;
    assert_eq!(
        m.late_events, 0,
        "the synthetic event did not move the watermark: {m:?}"
    );
    daemon.stop().await.expect("clean stop");
    let after = activity(&loaded.config.state.path).await;
    assert_eq!(after.entities, before.entities, "no synthetic entity");
    assert_eq!(
        after.host_events, 60,
        "only the real records count: {after:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synthetic_check_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let mut receiver = Receiver::start(SECRET).await;
    let input = dir.path().join("events.jsonl");
    write_file(&input, "");
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 2s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
outputs:
  - id: webhook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://webhook-signing]
egress:
  allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback}}]
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook], destinations: [http://127.0.0.1:{port}]}}]}}
delivery: {{idle_poll: 50ms, base_backoff: 200ms, max_backoff: 1s}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            source = jsonl_source("events", &input),
            url = receiver.url(),
            port = receiver.addr.port(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let start = || Daemon::start(&loaded, DaemonOptions::new(common::clock()));
    let finding_status = |fid: String| {
        let db = loaded.config.state.path.clone();
        async move {
            let store = sfd_state::Store::open(&db, common::clock()).await.unwrap();
            let mut c = store.read().await.unwrap();
            let id = sfd_contracts::FindingId::new(fid).unwrap();
            let f = sfd_state::Findings::get(&mut c, &common::tenant(), &id)
                .await
                .unwrap()
                .map(|f| f.status);
            drop(c);
            store.close().await;
            f
        }
    };

    receiver.stop().await;
    let daemon = start().await.expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    append(&input, &records("real", 0..5));
    let r = api
        .post("/v1/diagnostics/synthetic-finding", &admin, json!({}))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let fid = r.json()["finding_id"].as_str().unwrap().to_owned();
    wait_for(Duration::from_secs(30), "the synthetic finding", || async {
        let r = api.get(&format!("/v1/findings/{fid}"), &admin).await;
        (r.status == StatusCode::OK).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    daemon.stop().await.expect("clean stop");
    assert_eq!(
        finding_status(fid.clone()).await,
        Some(sfd_contracts::FindingStatus::Open),
        "still open at stop: its delivery is pending"
    );
    receiver.restart().await;
    let daemon = start().await.expect("daemon restarts");
    let db_fid = fid.clone();
    let mut resolved = false;
    for _ in 0..600 {
        if finding_status(db_fid.clone()).await == Some(sfd_contracts::FindingStatus::Resolved) {
            resolved = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        resolved,
        "the restarted daemon resolved the synthetic finding"
    );
    assert!(
        receiver
            .received()
            .iter()
            .any(|d| d.finding_id() == fid && d.test)
    );

    // Deliveries that never complete: resolved at the deadline by the sweep alone.
    receiver.always(503);
    let api = Api::for_daemon(&daemon);
    let admin = Auth::Session(api.login_ok("admin", common::api::PASSWORD).await);
    let r = api
        .post("/v1/diagnostics/synthetic-finding", &admin, json!({}))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let fid2 = r.json()["finding_id"].as_str().unwrap().to_owned();
    wait_for(
        Duration::from_secs(30),
        "the second synthetic finding",
        || async {
            let r = api.get(&format!("/v1/findings/{fid2}"), &admin).await;
            (r.status == StatusCode::OK).then_some(())
        },
    )
    .await;
    daemon.stop().await.expect("clean stop");
    assert_eq!(
        finding_status(fid2.clone()).await,
        Some(sfd_contracts::FindingStatus::Open)
    );
    let later: sfd_contracts::SharedClock = std::sync::Arc::new(sfd_contracts::ManualClock::new(
        chrono::Utc::now() + chrono::Duration::minutes(61),
    ));
    let store = sfd_state::Store::open(&loaded.config.state.path, later)
        .await
        .unwrap();
    let n = sfd_daemon::synthetic::sweep(
        &store,
        &common::tenant(),
        &[sfd_contracts::SinkId::new("webhook").unwrap()],
    )
    .await
    .unwrap();
    assert_eq!(n, 1, "the deadline resolves it");
    store.close().await;
    assert_eq!(
        finding_status(fid2).await,
        Some(sfd_contracts::FindingStatus::Resolved)
    );
}
