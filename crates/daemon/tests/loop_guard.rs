//! Alert-loop prevention against a real daemon.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::api::{Api, Auth};
use common::receiver::Receiver;
use common::{TENANT, append, fixtures, wait_for, write_file};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sfd_contracts::{Clock, ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};

const SECRET: &[u8] = b"loop-guard-test-signing-secret-0123456789";

fn echo_source(id: &str, path: &std::path::Path, kind: &str) -> String {
    format!(
        r#"
  - id: {id}
    type: jsonl
    path: {path}
    mode: follow
    poll_interval_ms: 20
    expected: false
    default_classification: internal
    format: {{"json": {{"kind": "{kind}", "event_time": {{"field": "time"}}}}}}
"#,
        path = path.display()
    )
}

fn status_source(id: &str, path: &std::path::Path, kind: &str) -> String {
    format!(
        "{}    accept_external_status: true\n",
        echo_source(id, path, kind)
    )
}

fn signed(body: &Value, status: &str, now: chrono::DateTime<chrono::Utc>, nonce: &str) -> Value {
    let mut b = body.clone();
    let fid = b["subject"].as_str().unwrap().to_owned();
    let rev = b["data"]["finding"]["revision"].as_u64().unwrap();
    let key = sfd_connectors::signing::SigningKey::from_secret(SECRET).unwrap();
    let ts = now.timestamp();
    let sig = key.sign(
        nonce,
        ts,
        &sfd_daemon::reconcile::status_signing_body(&fid, rev, status),
    );
    b["sfdexternalstatus"] = json!(status);
    b["sfdstatussig"] = json!(sig);
    b["sfdstatusnonce"] = json!(nonce);
    b["sfdstatustime"] = json!(ts.to_string());
    b
}

fn line(v: &Value) -> String {
    format!("{}\n", serde_json::to_string(v).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn returned_findings_are_untrusted_claims() {
    let set = fixtures::load_packs();
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let receiver = Receiver::start(SECRET).await;
    let inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "exfil-burst",
        &inputs_dir,
        None,
    );
    let returns = dir.path().join("returns.jsonl");
    let returns2 = dir.path().join("returns2.jsonl");
    let flows = dir.path().join("flows.jsonl");
    let telemetry = dir.path().join("telemetry.jsonl");
    for p in [&returns, &returns2, &flows, &telemetry] {
        write_file(p, "");
    }
    let sources = format!(
        "{}{}{}{}{}",
        fixtures::sources_yaml(&inputs),
        status_source("returns", &returns, "ticket.update"),
        status_source("returns2", &returns2, "ticket.update"),
        echo_source("flows", &flows, "network.flow"),
        echo_source("telemetry", &telemetry, "app.log"),
    );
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
  allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback}}]
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook], destinations: [http://127.0.0.1:{port}]}}]}}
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
            packs = fixtures::packs_dir().display(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).expect("config loads");
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(
        report.contains("source \"returns\" accepts external status")
            && !report.contains("source \"telemetry\" accepts"),
        "{report}"
    );
    let mclock = ManualClock::new(fixtures::first_time(&inputs) - chrono::Duration::minutes(1));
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
    fixtures::feed_in_event_time(&inputs, &mclock, || daemon.health()).await;
    let hs = daemon.health_state();
    wait_for(Duration::from_secs(60), "the outbox to drain", || async {
        hs.refresh().await;
        let h = hs.snapshot();
        let d = h.delivery.as_ref()?;
        d.sinks
            .iter()
            .all(|s| s.pending == 0 && s.leased == 0)
            .then_some(())
    })
    .await;
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = admin.expect("setup");
    let operator = Auth::Session(api.user(&admin, "olivia", "operator").await);

    let received = receiver.received();
    assert!(
        !received.is_empty(),
        "the fixture's findings were delivered"
    );
    let fid = received[0].finding_id();
    let genuine = received
        .iter()
        .filter(|d| d.finding_id() == fid)
        .max_by_key(|d| d.revision())
        .unwrap()
        .clone();
    let rev = genuine.revision();
    let finding = |api: Api| {
        let path = format!("/v1/findings/{fid}");
        let operator = operator.clone();
        async move { api.get(&path, &operator).await.json()["finding"].clone() }
    };
    assert_eq!(
        finding(api.clone()).await["revision"],
        rev,
        "the delivery is current"
    );
    let reconciliation = || daemon.health().reconciliation;

    // H1: ordinary telemetry cannot change a finding's status.
    let mut forged_resolve = genuine.body.clone();
    forged_resolve["sfdexternalstatus"] = json!("resolved");
    append(&telemetry, &line(&forged_resolve));
    wait_for(Duration::from_secs(30), "the echo recorded", || async {
        (reconciliation().verified >= 1).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let f = finding(api.clone()).await;
    assert_ne!(f["status"], "resolved", "telemetry resolved a finding: {f}");
    assert_eq!(f["revision"], rev, "nothing changed: {f}");
    assert_eq!(reconciliation().applied, 0);
    assert_eq!(reconciliation().status_refused, 1, "{:?}", reconciliation());

    let mut unsigned = genuine.body.clone();
    unsigned["sfdexternalstatus"] = json!("acknowledged");
    append(&returns, &line(&unsigned));
    wait_for(
        Duration::from_secs(30),
        "the unsigned status refused",
        || async { (reconciliation().status_refused == 2).then_some(()) },
    )
    .await;
    assert_eq!(
        finding(api.clone()).await["revision"],
        rev,
        "unsigned changed nothing"
    );
    let mut forged_sig = signed(
        &genuine.body,
        "acknowledged",
        mclock.now(),
        "nonce-forged-0000001",
    );
    forged_sig["sfdstatussig"] = json!("v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    append(&returns, &line(&forged_sig));
    wait_for(
        Duration::from_secs(30),
        "the forged signature refused",
        || async { (reconciliation().status_refused == 3).then_some(()) },
    )
    .await;
    let stale_sig = signed(
        &genuine.body,
        "acknowledged",
        mclock.now() - chrono::Duration::hours(1),
        "nonce-stale-00000001",
    );
    append(&returns, &line(&stale_sig));
    wait_for(
        Duration::from_secs(30),
        "the stale signature refused",
        || async { (reconciliation().status_refused == 4).then_some(()) },
    )
    .await;
    assert_eq!(finding(api.clone()).await["revision"], rev);

    let ack = signed(
        &genuine.body,
        "acknowledged",
        mclock.now(),
        "nonce-ack-0000000001",
    );
    append(&returns, &line(&ack));
    wait_for(Duration::from_secs(30), "the echo reconciled", || async {
        (reconciliation().applied == 1).then_some(())
    })
    .await;
    let f = finding(api.clone()).await;
    assert_eq!(f["status"], "acknowledged", "{f}");
    assert_eq!(f["revision"], rev + 1, "{f}");
    let hist = api
        .get(&format!("/v1/findings/{fid}/revisions"), &operator)
        .await
        .json();
    let last = hist["items"].as_array().unwrap().last().cloned().unwrap();
    assert_eq!(last["actor"]["kind"], "sink_reconciliation", "{hist}");
    assert_eq!(last["actor"]["sink_id"], "webhook", "{hist}");
    let src = daemon.health();
    let returns_health = src.sources.iter().find(|s| s.id == "returns").unwrap();
    // Four echoes through this source so far (unsigned, forged, stale, then the signed one): all
    // suppressed from detection and reconciled (recorded); one status applied.
    assert_eq!(
        returns_health.metrics.loop_suppressed, 4,
        "{returns_health:?}"
    );
    assert_eq!(returns_health.metrics.reconciled, 4, "{returns_health:?}");

    append(&returns, &line(&ack));
    wait_for(Duration::from_secs(30), "the replay counted", || async {
        (reconciliation().duplicates == 1).then_some(())
    })
    .await;
    assert_eq!(reconciliation().applied, 1);
    assert_eq!(finding(api.clone()).await["revision"], rev + 1);
    append(&returns2, &line(&ack));
    wait_for(
        Duration::from_secs(30),
        "the nonce replay refused",
        || async { (reconciliation().replays == 1).then_some(()) },
    )
    .await;
    assert_eq!(finding(api.clone()).await["revision"], rev + 1);

    // A forged claim: structurally valid, never delivered by this deployment.
    let forged_id = sfd_contracts::FindingId::derive(
        &common::tenant(),
        &sfd_contracts::DedupeKey::new("forged:claim".to_owned()).unwrap(),
        "obs_forged",
    )
    .unwrap()
    .to_string();
    let mut forged = ack.clone();
    forged["subject"] = json!(forged_id);
    forged["data"]["origin"]["finding_id"] = json!(forged_id);
    forged["data"]["finding"]["finding_id"] = json!(forged_id);
    forged["sfdexternalstatus"] = json!("resolved");
    append(&returns, &line(&forged));
    wait_for(
        Duration::from_secs(30),
        "the forged claim counted",
        || async { (reconciliation().unverified == 1).then_some(()) },
    )
    .await;
    assert_eq!(reconciliation().applied, 1);

    let r = api
        .patch(
            &format!("/v1/findings/{fid}"),
            &operator,
            json!({"action": "investigate"}),
            &(rev + 1).to_string(),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let stale = signed(
        &genuine.body,
        "resolved",
        mclock.now(),
        "nonce-stale-claim-001",
    );
    append(&returns2, &line(&stale));
    wait_for(
        Duration::from_secs(30),
        "the stale claim counted",
        || async { (reconciliation().stale == 1).then_some(()) },
    )
    .await;
    let f = finding(api.clone()).await;
    assert_eq!(
        f["status"], "investigating",
        "a stale claim changes nothing: {f}"
    );
    assert_eq!(f["revision"], rev + 2);

    let severe = receiver
        .received()
        .into_iter()
        .filter(|d| matches!(d.finding()["severity"].as_str(), Some("high" | "critical")))
        .max_by_key(|d| d.revision())
        .expect("the fixture delivers a high-severity finding");
    let sid = severe.finding_id();
    let before = api
        .get(&format!("/v1/findings/{sid}"), &operator)
        .await
        .json()["finding"]
        .clone();
    let resolve = signed(
        &severe.body,
        "resolved",
        mclock.now(),
        "nonce-severe-0000001",
    );
    append(&returns, &line(&resolve));
    wait_for(Duration::from_secs(30), "the assertion held", || async {
        (reconciliation().held_for_confirmation == 1).then_some(())
    })
    .await;
    let after = api
        .get(&format!("/v1/findings/{sid}"), &operator)
        .await
        .json()["finding"]
        .clone();
    assert_eq!(after["status"], before["status"], "{after}");
    assert_eq!(after["revision"], before["revision"], "{after}");

    let control = daemon.control();
    let held = control.external_assertions(&sid).await.unwrap();
    assert!(
        held.iter()
            .any(|a| !a.applied && a.asserted_status == "resolved"),
        "{held:?}"
    );
    let first = control.external_assertions(&fid).await.unwrap();
    let refused: Vec<&str> = first
        .iter()
        .filter(|a| !a.applied)
        .filter_map(|a| a.reason.as_deref())
        .collect();
    assert!(
        refused.iter().any(|r| r.contains("unauthenticated")),
        "{first:?}"
    );
    assert!(refused.iter().any(|r| r.contains("replayed")), "{first:?}");
    assert!(
        refused.iter().all(|r| r.starts_with("refused")),
        "{first:?}"
    );
    assert!(
        first.iter().any(|a| a.applied),
        "the signed one applied: {first:?}"
    );
    let pending = control
        .pending_external_assertions(&[fid.clone(), sid.clone()])
        .await
        .unwrap();
    assert_eq!(pending.get(&sid), Some(&1), "{pending:?}");
    assert_eq!(pending.get(&fid), None, "{pending:?}");

    // A forged own marker on a kind a detector consumes still reaches detection.
    let before = daemon.health().pipeline.metrics.events_processed;
    append(&flows, &line(&genuine.body));
    wait_for(
        Duration::from_secs(30),
        "the protected record processed",
        || async {
            let h = daemon.health();
            let s = h.sources.iter().find(|s| s.id == "flows")?;
            (s.metrics.loop_protected == 1 && h.pipeline.metrics.events_processed > before)
                .then_some(())
        },
    )
    .await;

    daemon.stop().await.expect("clean stop");
}
