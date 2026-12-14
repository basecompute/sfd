mod common;

use std::time::Duration;

use common::api::{Api, Auth};
use common::receiver::Receiver;
use common::{TENANT, activity, append, jsonl_source, records, wait_for, write_file};
use reqwest::StatusCode;
use serde_json::json;
use sfd_daemon::{Daemon, DaemonOptions};

const SECRET: &[u8] = b"config-api-test-signing-secret-0123456789";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validate_apply_rollback_and_failed_activation() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let receiver = Receiver::start(SECRET).await;
    let second = Receiver::start(SECRET).await;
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
egress:
  allow:
    - {{host: 127.0.0.1, ports: [{port}, {port2}], class: loopback}}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook, output:second], destinations: [http://127.0.0.1:{port}, http://127.0.0.1:{second_port}]}}]}}
delivery: {{idle_poll: 50ms}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            source = jsonl_source("events", &input),
            url = receiver.url(),
            port = receiver.addr.port(),
            second_port = second.addr.port(),
            port2 = second.addr.port(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    let revisions = |api: Api, admin: Auth| async move {
        api.get("/v1/config/revisions", &admin).await.json()["items"]
            .as_array()
            .unwrap()
            .len()
    };

    let bad = json!({"id": "bad", "type": "webhook", "endpoint": "http://10.9.9.9:9/x",
        "signing_secrets": ["secret://webhook-signing"]});
    let r = api
        .post(
            "/v1/config/validate",
            &admin,
            json!({"base_revision": 1, "changes": [{"op": "create_output", "definition": bad}]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let report = r.json();
    assert_eq!(report["valid"], false, "{report}");
    let issue = &report["issues"][0];
    assert!(
        issue["path"]
            .as_str()
            .is_some_and(|p| p.contains("outputs")),
        "{report}"
    );
    assert!(
        issue["message"].as_str().unwrap().contains("egress"),
        "{report}"
    );
    let r = api
        .post(
            "/v1/outputs",
            &admin,
            json!({"base_revision": 1, "definition": bad, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(
        revisions(api.clone(), admin.clone()).await,
        1,
        "nothing committed"
    );
    assert_eq!(
        api.get("/v1/outputs", &admin).await.json()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // A plaintext secret is refused before it reaches the runtime, and never echoed.
    let r = api
        .post(
            "/v1/outputs",
            &admin,
            json!({"base_revision": 1, "definition": {"id": "plain", "type": "webhook",
                "endpoint": second.url(), "signing_secrets": ["hunter2hunter2hunter2"]},
                "confirm_egress_widening": true}),
        )
        .await;
    assert!(r.status.is_client_error(), "{}", r.text);
    assert!(!r.text.contains("hunter2hunter2hunter2"), "{}", r.text);

    const N: u64 = 3000;
    let writer = {
        let input = input.clone();
        tokio::spawn(async move {
            for chunk in 0..(N / 100) {
                append(&input, &records("flow", chunk * 100..(chunk + 1) * 100));
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    let r = api
        .post(
            "/v1/outputs",
            &admin,
            json!({"base_revision": 1, "definition": {"id": "second", "type": "webhook",
                "endpoint": second.url(), "signing_secrets": ["secret://webhook-signing"]},
                "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["applied"]["activation"], "live", "{}", r.text);
    assert_eq!(r.json()["applied"]["revision"], 2, "{}", r.text);
    writer.await.unwrap();
    wait_for(
        Duration::from_secs(60),
        "every record processed",
        || async {
            let m = daemon.health().pipeline.metrics;
            (m.events_processed + m.duplicates_skipped >= N).then_some(())
        },
    )
    .await;
    let outputs = api.get("/v1/outputs", &admin).await.json();
    assert_eq!(outputs["items"].as_array().unwrap().len(), 2, "{outputs}");

    let r = api
        .post(
            "/v1/config/revisions/1/rollback",
            &admin,
            json!({"base_revision": 2}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["revision"], 3);
    assert_eq!(r.json()["activation"], "live");
    let outputs = api.get("/v1/outputs", &admin).await.json();
    assert_eq!(outputs["items"].as_array().unwrap().len(), 1, "{outputs}");
    let r = api
        .post(
            "/v1/config/revisions/2/validate-rollback",
            &admin,
            json!({"base_revision": 3}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["valid"], true, "{}", r.text);
    assert!(
        !r.json()["changes"].as_array().unwrap().is_empty(),
        "{}",
        r.text
    );
    assert_eq!(revisions(api.clone(), admin.clone()).await, 3);

    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let r = api
        .post(
            "/v1/sources",
            &admin,
            json!({"base_revision": 3, "definition": {"id": "push", "type": "http",
                "listen": format!("127.0.0.1:{port}"),
                "mapping": {"kind": "test.push", "event_time": {"field": "ts"}}}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let applied = &r.json()["applied"];
    assert_eq!(applied["revision"], 4, "{}", r.text);
    assert_eq!(applied["activation"], "restart_required", "{}", r.text);
    let msg = applied["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("could not be activated") && msg.contains("restored as revision 5"),
        "{msg}"
    );
    let sources = api.get("/v1/sources", &admin).await.json();
    let ids: Vec<&str> = sources["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["events"], "{sources}");
    let revs = api.get("/v1/config/revisions", &admin).await.json();
    assert_eq!(revs["items"][0]["revision"], 5, "{revs}");
    assert_eq!(
        revs["items"][0]["author"], "system:activation-rollback",
        "{revs}"
    );
    let cfg = api.get("/v1/config", &admin).await.json();
    assert_eq!(cfg["revision"]["revision"], 5, "{cfg}");
    assert!(
        cfg["document"]["sources"].as_array().unwrap().len() == 1,
        "{cfg}"
    );
    drop(taken);
    append(&input, &records("after", 0..100));
    wait_for(
        Duration::from_secs(30),
        "records after the failed activation",
        || async {
            let m = daemon.health().pipeline.metrics;
            (m.events_processed + m.duplicates_skipped >= N + 100).then_some(())
        },
    )
    .await;

    daemon.stop().await.expect("clean stop");
    let a = activity(&loaded.config.state.path).await;
    assert_eq!(
        a.host_events,
        N + 100,
        "every record processed exactly once: {a:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packs_directory_is_file_only() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("events.jsonl");
    write_file(&input, "");
    let (dir_a, dir_b) = (dir.path().join("packs-a"), dir.path().join("packs-b"));
    std::fs::create_dir_all(dir_a.join("zz-private-entry-k4")).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    let cfg_path = dir.path().join("sfd.yaml");
    let text = |packs: &std::path::Path| {
        format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
packs: {{directory: {packs}, enabled: []}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            source = jsonl_source("events", &input),
            packs = packs.display(),
        )
    };
    write_file(&cfg_path, &text(&dir_a));
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    assert_eq!(daemon.config_revision(), 1);
    daemon.stop().await.expect("clean stop");
    write_file(&cfg_path, &text(&dir_b));
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    assert_eq!(daemon.config_revision(), 2);
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));

    let r = api
        .post(
            "/v1/config/revisions/1/validate-rollback",
            &admin,
            json!({"base_revision": 2}),
        )
        .await;
    // Either way the change is refused and the private directory entry never appears.
    assert!(!r.text.contains("zz-private-entry-k4"), "{}", r.text);
    if r.status == StatusCode::OK {
        let body = r.json();
        assert_eq!(body["valid"], false, "{body}");
        assert!(
            body["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["path"] == "packs.directory" && i["level"] == "error"),
            "{body}"
        );
    } else {
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
        assert!(r.text.contains("packs.directory"), "{}", r.text);
    }
    let r = api
        .post(
            "/v1/config/revisions/1/rollback",
            &admin,
            json!({"base_revision": 2, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(!r.text.contains("zz-private-entry-k4"), "{}", r.text);
    assert_eq!(daemon.config_revision(), 2);
    daemon.stop().await.expect("clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_writes_never_apply_unconfirmed_widening() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let receiver = Receiver::start(SECRET).await;
    let second = Receiver::start(SECRET).await;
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
egress:
  allow:
    - {{host: 127.0.0.1, ports: [{port}, {port2}], class: loopback}}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook, output:second], destinations: [http://127.0.0.1:{port}, http://127.0.0.1:{port2}]}}]}}
delivery: {{idle_poll: 50ms}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            source = jsonl_source("events", &input),
            url = receiver.url(),
            port = receiver.addr.port(),
            port2 = second.addr.port(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    let b_output = json!({"id": "second", "type": "webhook", "endpoint": second.url(),
        "signing_secrets": ["secret://webhook-signing"]});
    let refused = |status: StatusCode, text: &str| {
        status == StatusCode::CONFLICT
            && (text.contains("config_conflict") || text.contains("egress_confirmation_required"))
    };

    let r = api
        .post(
            "/v1/outputs",
            &admin,
            json!({"base_revision": 2, "definition": b_output}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert!(r.text.contains("config_conflict"), "{}", r.text);

    let mut base = 1u64;
    let mut conflicts = 0;
    for i in 0..8 {
        let tag = base.to_string();
        let a = api.patch(
            "/v1/outputs/webhook",
            &admin,
            json!({"base_revision": base, "enabled": i % 2 == 1,
                   "confirm_egress_widening": true}),
            &tag,
        );
        let b = api.post(
            "/v1/outputs",
            &admin,
            json!({"base_revision": base + 1, "definition": b_output}),
        );
        let (a, b) = tokio::join!(a, b);
        assert!(a.status.is_success(), "write A: {}", a.text);
        assert!(
            refused(b.status, &b.text),
            "write B: {} {}",
            b.status,
            b.text
        );
        conflicts += usize::from(b.text.contains("config_conflict"));
        base += 1;
    }
    let revs = api.get("/v1/config/revisions", &admin).await.json();
    assert_eq!(
        revs["items"].as_array().unwrap().len() as u64,
        base,
        "only the A writes committed: {revs}"
    );
    let cfg = api.get("/v1/config", &admin).await;
    assert!(!cfg.text.contains("\"second\""), "{}", cfg.text);
    eprintln!(
        "racing writes: {conflicts} of 8 refused as config_conflict, the rest as unconfirmed"
    );

    let policy = api.get("/v1/egress", &admin).await.json();
    let allow = policy["allow"].clone();
    let r = api
        .put(
            "/v1/egress",
            &admin,
            json!({"base_revision": base, "network_mode": "external", "allow": allow}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert!(r.text.contains("network_mode_external"), "{}", r.text);
    let revs = api.get("/v1/config/revisions", &admin).await.json();
    assert_eq!(
        revs["items"].as_array().unwrap().len() as u64,
        base,
        "{revs}"
    );
    let r = api
        .put(
            "/v1/egress",
            &admin,
            json!({"base_revision": base, "network_mode": "external", "allow": allow,
                   "confirm_egress_widening": true}),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    daemon.stop().await.unwrap();
}
