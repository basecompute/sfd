mod common;

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use common::api::{Api, Auth};
use common::receiver::Receiver;
use common::{TENANT, fixtures, free_port, wait_for, write_file};
use serde_json::{Value, json};
use sfd_contracts::{ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};

const SECRET: &[u8] = b"presets-e2e-test-signing-secret-0123456789";
const TYPE: &str = "security.suspected_data_exfiltration";

fn config(dir: &std::path::Path, receiver: &Receiver, sources: &str) -> std::path::PathBuf {
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    std::fs::write(dir.join("secrets/webhook-signing"), SECRET).unwrap();
    let path = dir.join("sfd.yaml");
    write_file(
        &path,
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
    - {{host: 127.0.0.1, ports: [{port}], class: loopback}}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook], destinations: [http://127.0.0.1:{port}]}}]}}
delivery: {{idle_poll: 50ms}}
packs:
  directory: {packs}
  enabled: [{{id: network-security}}]
"#,
            url = receiver.url(),
            port = receiver.addr.port(),
            packs = fixtures::packs_dir().display(),
        ),
    );
    path
}

fn exfil_inputs(dir: &std::path::Path) -> Vec<fixtures::Input> {
    let set = fixtures::load_packs();
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "exfil-burst",
        &staging,
        None,
    )
}

async fn run_to_finding(cfg: &std::path::Path, inputs: &[fixtures::Input], receiver: &Receiver) {
    let loaded = sfd_daemon::config::load(cfg).expect("config loads");
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(report.contains("input preset"), "{report}");
    let mclock = ManualClock::new(fixtures::first_time(inputs) - chrono::Duration::minutes(1));
    let shared: SharedClock = Arc::new(mclock.clone());
    let daemon = Daemon::start(&loaded, DaemonOptions::new(shared))
        .await
        .expect("daemon starts");
    fixtures::feed_in_event_time(inputs, &mclock, || daemon.health()).await;
    let h = daemon.health();
    for s in &h.sources {
        assert_eq!(s.metrics.records_rejected, 0, "{}: {:?}", s.id, s.metrics);
    }
    let created = wait_for(
        Duration::from_secs(60),
        "the exfiltration finding",
        || async {
            receiver
                .received()
                .into_iter()
                .find(|d| d.finding()["type"] == TYPE && d.event_type == "finding.created")
        },
    )
    .await;
    let f = created.finding();
    assert!(
        f.to_string().contains("10.0.0.13"),
        "the finding names the exfiltrating host: {f}"
    );
    assert_eq!(receiver.bad_signatures(), 0);
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zeek_logs_reach_the_pack_without_a_collector() {
    let dir = tempfile::tempdir().unwrap();
    let receiver = Receiver::start(SECRET).await;
    let logs = dir.path().join("zeek/current");
    std::fs::create_dir_all(&logs).unwrap();
    let mut inputs = exfil_inputs(dir.path());
    let mut sources = String::new();
    for inp in &mut inputs {
        let file = if inp.source_id.ends_with("conn") {
            "conn.log"
        } else {
            "dns.log"
        };
        inp.path = logs.join(file);
        std::fs::write(&inp.path, "").unwrap();
        sources.push_str(&format!(
            r#"
  - id: {id}
    type: jsonl
    path: {path}
    mode: follow
    poll_interval_ms: 10
    log_type_field: _path
    lateness: {{allowed_lateness: 60000ms, idle_timeout: none}}
    format: {{json: {{preset: zeek}}}}
"#,
            id = inp.source_id,
            path = inp.path.display(),
        ));
    }
    let cfg = config(dir.path(), &receiver, &sources);
    let report = sfd_daemon::cli::describe(&sfd_daemon::config::load(&cfg).unwrap());
    assert!(
        report.contains("input preset zeek"),
        "config check names the preset: {report}"
    );
    run_to_finding(&cfg, &inputs, &receiver).await;
}

fn to_eve(zeek: &Value, conn: bool, n: usize) -> Value {
    let ts = zeek["ts"].as_f64().unwrap_or_default();
    let secs = ts.trunc() as i64;
    let nanos = ((ts - ts.trunc()) * 1e9) as u32;
    let timestamp = chrono::DateTime::from_timestamp(secs, nanos)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let common = json!({
        "timestamp": timestamp,
        "src_ip": zeek["id.orig_h"],
        "src_port": zeek["id.orig_p"],
        "dest_ip": zeek["id.resp_h"],
        "dest_port": zeek["id.resp_p"],
        "proto": zeek["proto"].as_str().unwrap_or("tcp").to_uppercase(),
    });
    let mut e = common.as_object().unwrap().clone();
    if conn {
        e.insert("event_type".into(), json!("flow"));
        e.insert("flow_id".into(), json!(1_000_000 + n));
        if let Some(s) = zeek["service"].as_str() {
            e.insert("app_proto".into(), json!(s));
        }
        e.insert(
            "flow".into(),
            json!({
                "bytes_toserver": zeek["orig_bytes"],
                "bytes_toclient": zeek["resp_bytes"],
                "age": zeek["duration"],
                "state": zeek["conn_state"],
            }),
        );
    } else {
        e.insert("event_type".into(), json!("dns"));
        e.insert(
            "dns".into(),
            json!({
                "type": "query",
                "rrname": zeek["query"],
                "rrtype": zeek["qtype_name"],
                "rcode": zeek["rcode_name"],
            }),
        );
    }
    Value::Object(e)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_eve_reaches_the_same_pack() {
    let dir = tempfile::tempdir().unwrap();
    let receiver = Receiver::start(SECRET).await;
    let zeek = exfil_inputs(dir.path());
    let mut lines = Vec::new();
    for inp in &zeek {
        let conn = inp.source_id.ends_with("conn");
        for (i, (t, l)) in inp.lines.iter().enumerate() {
            let v: Value = serde_json::from_str(l).unwrap();
            lines.push((*t, to_eve(&v, conn, i).to_string()));
        }
    }
    lines.sort_by_key(|(t, _)| *t);
    let path = dir.path().join("suricata/eve.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "").unwrap();
    let inputs = vec![fixtures::Input {
        source_id: "eve".into(),
        path: path.clone(),
        lines,
        source_yaml: String::new(),
    }];
    let sources = format!(
        r#"
  - id: eve
    type: jsonl
    path: {path}
    mode: follow
    poll_interval_ms: 10
    lateness: {{allowed_lateness: 60000ms, idle_timeout: none}}
    format: {{json: {{preset: suricata}}}}
"#,
        path = path.display()
    );
    let cfg = config(dir.path(), &receiver, &sources);
    run_to_finding(&cfg, &inputs, &receiver).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cef_over_syslog_is_normalised_with_entities() {
    let dir = tempfile::tempdir().unwrap();
    let receiver = Receiver::start(SECRET).await;
    let tcp = free_port();
    let sources = format!(
        r#"
  - id: firewall
    type: syslog
    expected: false
    tcp: 127.0.0.1:{tcp}
    default_classification: internal
    mapping: {{preset: cef}}
"#
    );
    let cfg = config(dir.path(), &receiver, &sources);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str("web:\n  enabled: true\n  listen: \"127.0.0.1:0\"\n  password: {memory_kib: 19456, iterations: 2, parallelism: 1}\n");
    write_file(&cfg, &text);
    let loaded = sfd_daemon::config::load(&cfg).expect("config loads");
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(report.contains("input preset cef"), "{report}");
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    let now = chrono::Utc::now().timestamp_millis();
    let cef = format!(
        "<134>1 2026-12-14T10:00:00Z fw-1 cef - - - CEF:0|Acme|Firewall|1.0|100|Blocked \
         outbound|5|src=10.1.2.3 dst=203.0.113.9 spt=51515 dpt=443 proto=TCP act=blocked \
         rt={now} shost=laptop-7"
    );
    let mut s = std::net::TcpStream::connect(("127.0.0.1", tcp)).unwrap();
    s.write_all(format!("{cef}\n").as_bytes()).unwrap();
    s.flush().unwrap();
    drop(s);
    wait_for(
        Duration::from_secs(30),
        "the CEF event processed",
        || async {
            let h = daemon.health();
            let src = h.sources.iter().find(|s| s.id == "firewall")?;
            assert_eq!(src.metrics.records_rejected, 0, "{:?}", src.metrics);
            (src.metrics.events_accepted >= 1 && h.pipeline.metrics.events_processed >= 1)
                .then_some(())
        },
    )
    .await;
    let sample = wait_for(Duration::from_secs(30), "the live sample", || async {
        let r = api
            .post("/v1/sources/firewall/test", &admin, json!({}))
            .await;
        r.text.contains("cef.acme.firewall").then_some(r.json())
    })
    .await;
    let event = sample["sample"]
        .as_array()
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(|| panic!("a sampled event: {sample}"));
    assert_eq!(event["kind"], "cef.acme.firewall", "{event}");
    let entities = event["entities"].to_string();
    for want in ["10.1.2.3", "203.0.113.9", "laptop-7"] {
        assert!(entities.contains(want), "{want} is an entity: {event}");
    }
    assert!(entities.contains("destination"), "{event}");
    daemon.stop().await.unwrap();
}
