mod common;

use std::sync::Arc;
use std::time::Duration;

use common::api::{Api, Auth, PASSWORD};
use common::receiver::Receiver;
use common::{TENANT, fixtures, tenant, wait_for, write_file};
use reqwest::StatusCode;
use serde_json::json;
use sfd_contracts::finding::RevisionActor;
use sfd_contracts::{FindingStatus, ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};
use sfd_state::{Findings, Store};

const SECRET: &[u8] = b"api-exit-test-signing-secret-0123456789";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_exit_flow() {
    common::test_logs();
    let set = fixtures::load_packs();
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let receiver = Receiver::start(SECRET).await;
    let second = Receiver::start(SECRET).await;
    let inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "exfil-burst",
        &inputs_dir,
        None,
    );
    let sources = fixtures::sources_yaml(&inputs);
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{sources}
outputs:
  - id: webhook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://webhook-signing]
    redaction: {{max_classification: restricted, on_exceed: mark}}
    min_severity: low
egress:
  allow:
    - {{host: 127.0.0.1, ports: [{port}, {port2}], class: loopback}}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook, output:second], destinations: [http://127.0.0.1:{port}, http://127.0.0.1:{second_port}]}}]}}
delivery: {{idle_poll: 50ms, base_backoff: 1s, max_backoff: 5s}}
packs:
  directory: {packs}
  enabled: [{{id: network-security}}]
web:
  enabled: true
  listen: "127.0.0.1:0"
  session: {{absolute: 30d, idle: 24h}}
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            url = receiver.url(),
            port = receiver.addr.port(),
            second_port = second.addr.port(),
            port2 = second.addr.port(),
            packs = fixtures::packs_dir().display(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).expect("config loads");
    let first = fixtures::first_time(&inputs);
    let mclock = ManualClock::new(first - chrono::Duration::minutes(1));
    let shared: SharedClock = Arc::new(mclock.clone());
    let daemon = Daemon::start(
        &loaded,
        DaemonOptions {
            clock: shared,
            stream_override: None,
            demo: false,
            provider_overrides: Vec::new(),
            egress_resolver: None,
            store_handle: None,
            demo_note: None,
            free_space_probe: None,
        },
    )
    .await
    .expect("daemon starts");
    let api = Api::for_daemon(&daemon);

    let r = api.get("/v1/setup", &Auth::None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["setup_complete"], false, "{}", r.text);
    assert_eq!(r.json()["setup_token_required"], true, "{}", r.text);
    let (r, admin) = api.setup("admin", None).await;
    let admin = admin.unwrap_or_else(|| panic!("setup: {} {}", r.status, r.text));
    let (r, again) = api.setup("admin2", None).await;
    assert!(
        again.is_none() && r.status.is_client_error(),
        "{} {}",
        r.status,
        r.text
    );
    let admin = Auth::Session(admin);
    let admin_again = api.login_ok("admin", PASSWORD).await;
    assert!(!admin_again.cookie.is_empty());

    let Auth::Session(admin_s) = &admin else {
        unreachable!()
    };
    let operator_s = api.user(admin_s, "olivia", "operator").await;
    let viewer_s = api.user(admin_s, "victor", "viewer").await;
    let (operator, viewer) = (Auth::Session(operator_s.clone()), Auth::Session(viewer_s));
    for (who, auth, path, expect) in [
        (
            "anonymous",
            &Auth::None,
            "/v1/findings",
            StatusCode::UNAUTHORIZED,
        ),
        ("viewer", &viewer, "/v1/findings", StatusCode::OK),
        ("viewer", &viewer, "/v1/sources", StatusCode::FORBIDDEN),
        ("viewer", &viewer, "/v1/config", StatusCode::FORBIDDEN),
        ("operator", &operator, "/v1/findings", StatusCode::OK),
        ("operator", &operator, "/v1/users", StatusCode::FORBIDDEN),
        ("admin", &admin, "/v1/sources", StatusCode::OK),
        ("admin", &admin, "/v1/config", StatusCode::OK),
        ("admin", &admin, "/v1/users", StatusCode::OK),
    ] {
        let r = api.get(path, auth).await;
        assert_eq!(r.status, expect, "{who} GET {path}: {}", r.text);
    }
    let new_output = json!({
        "id": "second",
        "type": "webhook",
        "endpoint": second.url(),
        "signing_secrets": ["secret://webhook-signing"],
        "redaction": {"max_classification": "restricted", "on_exceed": "mark"},
        "min_severity": "low",
    });
    let r = api
        .post(
            "/v1/outputs",
            &operator,
            json!({"base_revision": 1, "definition": new_output}),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "operator adds an output: {}",
        r.text
    );
    // Configuration as served never contains secret values.
    let cfg = api.get("/v1/config", &admin).await;
    assert!(
        !cfg.text.contains(std::str::from_utf8(SECRET).unwrap()),
        "{}",
        cfg.text
    );

    let r = api
        .post(
            "/v1/outputs",
            &admin,
            json!({"base_revision": 1, "definition": new_output, "comment": "second receiver",
                "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let applied = &r.json()["applied"];
    assert_eq!(applied["revision"], 2, "{}", r.text);
    assert_eq!(applied["activation"], "live", "{}", r.text);
    let outputs = api.get("/v1/outputs", &admin).await.json();
    let ids: Vec<&str> = outputs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["webhook", "second"], "{outputs}");
    let r = api
        .post(
            "/v1/outputs",
            &admin,
            json!({"base_revision": 1, "definition": new_output, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json()["code"], "config_conflict", "{}", r.text);

    let stream = api.stream(&viewer).await;
    fixtures::feed_in_event_time(&inputs, &mclock, || daemon.health()).await;
    let hs = daemon.health_state();
    wait_for(Duration::from_secs(60), "the outbox to drain", || async {
        hs.refresh().await;
        let h = hs.snapshot();
        let d = h.delivery.as_ref()?;
        (d.sinks.len() == 2 && d.sinks.iter().all(|s| s.pending == 0 && s.leased == 0))
            .then_some(())
    })
    .await;
    let list = api.get("/v1/findings?limit=100", &viewer).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text);
    let items = list.json()["items"].as_array().cloned().unwrap_or_default();
    assert!(
        !items.is_empty(),
        "the fixture produced findings: {}",
        list.text
    );
    let finding = &items[0];
    let fid = finding["finding_id"].as_str().unwrap().to_owned();
    assert_eq!(finding["pack_id"], "network-security");
    wait_for(
        Duration::from_secs(10),
        "the finding on the live stream",
        || async {
            stream
                .changes()
                .iter()
                .any(|c| c["subject_id"] == fid.as_str())
                .then_some(())
        },
    )
    .await;
    for r in [&receiver, &second] {
        assert!(
            r.received().iter().any(|d| d.finding_id() == fid),
            "both receivers got the finding (the second one was added live)"
        );
    }

    let detail = api.get(&format!("/v1/findings/{fid}"), &viewer).await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    let rev: u64 = detail.etag().parse().unwrap();
    assert_eq!(detail.json()["finding"]["revision"], rev);
    let ev = api
        .get(&format!("/v1/findings/{fid}/evidence"), &viewer)
        .await;
    assert_eq!(ev.status, StatusCode::OK, "{}", ev.text);
    let ev_items = ev.json()["items"].as_array().cloned().unwrap_or_default();
    assert!(
        !ev_items.is_empty(),
        "the finding has evidence: {}",
        ev.text
    );
    let eid = ev_items[0]["evidence_id"].as_str().unwrap().to_owned();
    let one = api.get(&format!("/v1/evidence/{eid}"), &viewer).await;
    assert_eq!(one.status, StatusCode::OK, "{}", one.text);

    let path = format!("/v1/findings/{fid}");
    let r = api
        .patch(
            &path,
            &viewer,
            json!({"action": "acknowledge"}),
            &rev.to_string(),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "viewer acknowledges: {}",
        r.text
    );
    let r = api
        .patch(
            &path,
            &operator,
            json!({"action": "acknowledge"}),
            &(rev - 1).to_string(),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::PRECONDITION_FAILED,
        "stale If-Match: {}",
        r.text
    );
    let r = api
        .patch(
            &path,
            &operator,
            json!({"action": "acknowledge"}),
            &rev.to_string(),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let acked = r.json();
    let new_rev = acked["revision"].as_u64().unwrap();
    assert_eq!(new_rev, rev + 1);
    assert_eq!(r.etag(), new_rev.to_string());
    assert_eq!(acked["status"], "acknowledged");

    let history = api
        .get(&format!("/v1/findings/{fid}/revisions?limit=100"), &viewer)
        .await;
    assert_eq!(history.status, StatusCode::OK, "{}", history.text);
    let last = history.json()["items"]
        .as_array()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(last["revision"], new_rev, "{}", history.text);
    assert_eq!(last["actor"]["kind"], "operator", "{}", history.text);
    assert_eq!(
        last["actor"]["id"],
        format!("user:{}", operator_s.user_id),
        "{}",
        history.text
    );
    wait_for(
        Duration::from_secs(10),
        "the acknowledgement on the stream",
        || async {
            stream
                .changes()
                .iter()
                .any(|c| c["subject_id"] == fid.as_str() && c["revision"] == new_rev)
                .then_some(())
        },
    )
    .await;
    let delivered = wait_for(
        Duration::from_secs(30),
        "the acknowledged revision delivered",
        || async {
            receiver
                .received()
                .into_iter()
                .find(|d| d.finding_id() == fid && d.revision() == new_rev)
        },
    )
    .await;
    assert_eq!(delivered.finding()["status"], "acknowledged");
    assert_eq!(receiver.bad_signatures(), 0, "every delivery verified");
    assert_eq!(second.bad_signatures(), 0);

    let r = api
        .post(
            "/v1/config/revisions/1/rollback",
            &admin,
            json!({"base_revision": 2, "comment": "back to the file"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["revision"], 3, "{}", r.text);
    assert_eq!(r.json()["activation"], "live", "{}", r.text);
    let outputs = api.get("/v1/outputs", &admin).await.json();
    assert_eq!(outputs["items"].as_array().unwrap().len(), 1, "{outputs}");
    let revs = api.get("/v1/config/revisions", &admin).await.json();
    assert_eq!(revs["items"][0]["revision"], 3, "{revs}");

    let health = api.get("/v1/health", &viewer).await;
    assert_eq!(health.status, StatusCode::OK, "{}", health.text);
    let h = health.json();
    assert!(
        h["report"]["components"]
            .as_array()
            .is_some_and(|c| !c.is_empty()),
        "{h}"
    );
    let metrics = api.get("/metrics", &admin).await;
    assert_eq!(metrics.status, StatusCode::OK, "{}", metrics.text);
    assert!(metrics.text.contains("sfd_pipeline_"), "{}", metrics.text);

    daemon.stop().await.expect("clean stop");
    wait_for(Duration::from_secs(10), "the stream to end", || async {
        stream.ended().then_some(())
    })
    .await;

    let store = Store::open(&loaded.config.state.path, common::clock())
        .await
        .unwrap();
    let id = sfd_contracts::FindingId::new(fid.clone()).unwrap();
    let mut conn = store.read().await.unwrap();
    let f = Findings::get(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u64::from(f.revision), new_rev);
    assert_eq!(f.status, FindingStatus::Acknowledged);
    let hist = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    let last = hist.last().unwrap();
    assert_eq!(u64::from(last.revision.revision), new_rev);
    assert_eq!(
        last.actor,
        Some(RevisionActor::Operator {
            id: format!("user:{}", operator_s.user_id)
        })
    );
    let revs = sfd_state::ConfigRevisions::list(&mut conn, &tenant(), None, 10)
        .await
        .unwrap();
    let authors: Vec<String> = revs.items.iter().map(|r| r.author.clone()).collect();
    assert_eq!(authors.len(), 3, "{authors:?}");
    assert!(authors[2].starts_with("file:"), "{authors:?}");
    assert!(authors[1].starts_with("user:"), "{authors:?}");
    drop(conn);
    store.close().await;
}
