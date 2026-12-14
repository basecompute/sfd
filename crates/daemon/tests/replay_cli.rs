//! `sfd replay run` / `sfd replay compare` through the binary.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use common::receiver::Receiver;
use common::*;
use sfd_contracts::{ContentHash, ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};
use sfd_ingest::{Normaliser, RecordContext};
use sfd_state::{FindingFilter, FindingSort, Findings, Store};

const SECRET: &[u8] = b"replay-cli-signing-secret-0123456789";
const PACK: &str = "network-security";
const FIXTURE: &str = "exfil-burst";

fn sfd(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(args)
        .env("SFD_LOG", "warn")
        .output()
        .expect("run sfd")
}

fn sfd_paths(args: &[&str], paths: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(args)
        .args(paths)
        .env("SFD_LOG", "warn")
        .output()
        .expect("run sfd")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn write_config(dir: &Path, data: &str, sources: &str, receiver: &Receiver) -> PathBuf {
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    std::fs::write(dir.join("secrets/webhook-signing"), SECRET).unwrap();
    let cfg = dir.join(format!("{data}.yaml"));
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./{data}/state.db, durability: normal}}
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
delivery: {{idle_poll: 50ms, base_backoff: 1s, max_backoff: 5s}}
packs:
  directory: {packs}
  enabled: [{{id: {PACK}}}]
"#,
            url = receiver.url(),
            port = receiver.addr.port(),
            packs = fixtures::packs_dir().display(),
        ),
    );
    cfg
}

type FindingKeys = BTreeSet<(String, String, String)>;

fn severity_name<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

async fn live_run(cfg: &Path, inputs: &[fixtures::Input], receiver: &Receiver) -> FindingKeys {
    let loaded = sfd_daemon::config::load(cfg).expect("config loads");
    let first = fixtures::first_time(inputs);
    let mclock = ManualClock::new(first - chrono::Duration::minutes(1));
    let shared: SharedClock = Arc::new(mclock.clone());
    let daemon = Daemon::start(&loaded, DaemonOptions::new(shared))
        .await
        .expect("daemon starts");
    fixtures::feed_in_event_time(inputs, &mclock, || daemon.health()).await;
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
    tokio::time::sleep(Duration::from_millis(300)).await;
    daemon.stop().await.expect("clean stop");
    assert!(receiver.requests() > 0, "the live run delivered nothing");

    let store = Store::open(&loaded.config.state.path, clock())
        .await
        .unwrap();
    let mut conn = store.read().await.unwrap();
    let findings = Findings::list(
        &mut conn,
        &tenant(),
        &FindingFilter::default(),
        FindingSort::CreatedDesc,
        None,
        1000,
    )
    .await
    .unwrap()
    .items;
    drop(conn);
    store.close().await;
    findings
        .iter()
        .map(|f| {
            (
                f.finding_type.to_string(),
                f.dedupe_key.to_string(),
                severity_name(&f.severity),
            )
        })
        .collect()
}

fn write_archive(path: &Path, inputs: &[fixtures::Input]) {
    let set = fixtures::load_packs();
    let fx = set.get(PACK).unwrap().fixtures().get(FIXTURE).unwrap();
    let first = fixtures::first_time(inputs);
    let step = chrono::Duration::minutes(1);
    let mut events: Vec<(DateTime<Utc>, usize, usize, String)> = Vec::new();
    for (k, inp) in inputs.iter().enumerate() {
        let spec = fx
            .inputs
            .iter()
            .find(|i| i.source_id.as_ref().map(|s| s.as_str()) == Some(inp.source_id.as_str()))
            .unwrap();
        let normaliser = Normaliser::new(
            tenant(),
            spec.source_id.clone().unwrap(),
            spec.mapping.clone().unwrap(),
        )
        .unwrap();
        for (n, (et, line)) in inp.lines.iter().enumerate() {
            let j = (*et - first).num_milliseconds() / step.num_milliseconds() + 1;
            let ingest = first + step * (j as i32) + chrono::Duration::seconds(1);
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let e = normaliser
                .normalise(
                    &v,
                    &RecordContext {
                        ingest_time: ingest,
                        default_classification: spec.default_classification,
                        offset: None,
                    },
                )
                .unwrap();
            events.push((ingest, k, n, serde_json::to_string(&e).unwrap()));
        }
    }
    events.sort();
    let mut text = String::new();
    for (_, _, _, line) in events {
        text.push_str(&line);
        text.push('\n');
    }
    std::fs::write(path, text).unwrap();
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let bytes = std::fs::read(&p).unwrap();
                out.insert(
                    p.strip_prefix(dir).unwrap().to_path_buf(),
                    ContentHash::sha256(&bytes).to_string(),
                );
            }
        }
    }
    out
}

fn report(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn report_findings(r: &serde_json::Value) -> FindingKeys {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["finding_type"].as_str().unwrap().to_owned(),
                f["dedupe_key"].as_str().unwrap().to_owned(),
                f["severity"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn replay_run(cfg: &Path, archive: &Path, out: &Path, extra: &[&str]) -> Output {
    let mut args: Vec<String> = vec![
        "replay".into(),
        "run".into(),
        "-c".into(),
        cfg.display().to_string(),
        "--archive".into(),
        archive.display().to_string(),
        "--out".into(),
        out.display().to_string(),
    ];
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    sfd(&refs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_of_an_archive_matches_the_live_run_without_side_effects() {
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    let set = fixtures::load_packs();
    let inputs = fixtures::inputs_for(set.get(PACK).unwrap(), FIXTURE, &inputs_dir, None);
    let sources = fixtures::sources_yaml(&inputs);

    let live_receiver = Receiver::start(SECRET).await;
    let live_cfg = write_config(dir.path(), "data", &sources, &live_receiver);
    let live = live_run(&live_cfg, &inputs, &live_receiver).await;
    loud(&format!("live findings: {live:?}"));
    assert!(
        live.iter()
            .any(|f| f.0 == "security.suspected_data_exfiltration"),
        "the live run found the incident: {live:?}"
    );

    let archive = dir.path().join("exfil-burst.archive.jsonl");
    write_archive(&archive, &inputs);
    let live_data = dir.path().join("data");
    let before = snapshot(&live_data);
    let delivered_live = live_receiver.requests();

    let r1 = dir.path().join("r1.json");
    let out = replay_run(&live_cfg, &archive, &r1, &[]);
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}\n{stdout}",
        text(&out.stderr)
    );
    loud(&stdout);
    assert!(stdout.contains("determinism digest: sha256:"), "{stdout}");
    assert!(stdout.contains("findings: "), "{stdout}");
    let rep1 = report(&r1);
    assert_eq!(report_findings(&rep1), live, "replay vs live findings");
    assert_eq!(rep1["kind"], "sfd.replay.run");
    // The archive is the only input (no clock workaround input) and the run has no warning.
    let replay_inputs = rep1["report"]["inputs"].as_array().unwrap();
    assert_eq!(replay_inputs.len(), 1, "{replay_inputs:?}");
    assert_eq!(replay_inputs[0]["mode"], "recorded_events");
    assert!(
        !rep1["report"]["inputs"]
            .to_string()
            .contains("sfd-replay-clock")
    );
    assert!(
        rep1["report"].get("warnings").is_none(),
        "{}",
        rep1["report"]
    );
    assert!(!stdout.contains("WARNING"), "{stdout}");
    assert!(rep1["summary"]["events_accepted"].as_u64().unwrap() > 0);
    assert!(rep1["summary"]["observations"].as_u64().unwrap() > 0);
    assert!(rep1["summary"]["deliveries_recorded"].as_u64().unwrap() > 0);
    assert_eq!(
        snapshot(&live_data),
        before,
        "the live data directory changed"
    );
    assert_eq!(
        live_receiver.requests(),
        delivered_live,
        "the replay contacted the live output"
    );

    let fresh_receiver = Receiver::start(SECRET).await;
    let fresh_cfg = write_config(dir.path(), "fresh-data", &sources, &fresh_receiver);
    let (r2, r2b) = (dir.path().join("r2.json"), dir.path().join("r2b.json"));
    for r in [&r2, &r2b] {
        let out = replay_run(&fresh_cfg, &archive, r, &[]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    }
    assert!(
        !dir.path().join("fresh-data").exists(),
        "the replay created the data directory"
    );
    assert_eq!(
        fresh_receiver.requests(),
        0,
        "the replay contacted an output"
    );
    let (rep2, rep2b) = (report(&r2), report(&r2b));
    assert_eq!(report_findings(&rep2), live);
    assert_eq!(rep2["determinism_digest"], rep2b["determinism_digest"]);
    let out = sfd_paths(&["replay", "compare"], &[&r2, &r2b]);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}{}", text(&out.stderr));
    assert!(stdout.contains("result: identical"), "{stdout}");
    assert!(stdout.contains("determinism digests: equal"), "{stdout}");
    let out = sfd_paths(&["replay", "compare"], &[&r1, &r2]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));

    let r3 = dir.path().join("r3.json");
    let out = replay_run(&fresh_cfg, &archive, &r3, &["--to", "2026-12-01T05:00:00Z"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("line(s) left out"), "{stdout}");
    assert!(
        stdout.contains(
            "events, no observations: check that the archive's kinds match the enabled packs"
        ),
        "{stdout}"
    );
    let rep3 = report(&r3);
    assert!(
        !report_findings(&rep3)
            .iter()
            .any(|f| f.0 == "security.suspected_data_exfiltration"),
        "{rep3}"
    );
    let out = sfd_paths(&["replay", "compare"], &[&r2, &r3]);
    let stdout = text(&out.stdout);
    loud(&stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}{}", text(&out.stderr));
    assert!(stdout.contains("result: different"), "{stdout}");
    assert!(
        stdout.contains("  - high security.suspected_data_exfiltration ["),
        "{stdout}"
    );
    assert!(stdout.contains("findings added (in B only): 0"), "{stdout}");
    assert!(stdout.contains("events_accepted: "), "{stdout}");
    assert!(!dir.path().join("fresh-data").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_refuses_while_a_daemon_holds_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    write_file(&input, "");
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db}}
stream: {{provider: in-process}}
sources:{}"#,
            jsonl_source("files", &input)
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let mapping = match &loaded.config.sources[0].transport {
        sfd_daemon::config::SourceTransport::Jsonl(j) => match &j.format {
            sfd_ingest::RecordFormat::Json(m) => (**m).clone(),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    let normaliser = Normaliser::new(
        tenant(),
        sfd_contracts::SourceId::new("files").unwrap(),
        mapping,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&record("r", 1)).unwrap();
    let e = normaliser
        .normalise(
            &v,
            &RecordContext {
                ingest_time: "2026-12-12T01:00:02Z".parse().unwrap(),
                default_classification: sfd_contracts::Classification::Internal,
                offset: None,
            },
        )
        .unwrap();
    let archive = dir.path().join("one.archive.jsonl");
    write_file(
        &archive,
        &format!("{}\n", serde_json::to_string(&e).unwrap()),
    );

    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .expect("daemon starts");
    let state_before = snapshot(&dir.path().join("data")).len();
    let out = sfd_paths(
        &["replay", "run", "--archive"],
        &[&archive, Path::new("-c"), &cfg],
    );
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}{}", text(&out.stdout));
    assert!(stderr.contains("sfd.lock is held"), "{stderr}");
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    daemon.stop().await.unwrap();
    assert!(state_before > 0);

    let out = sfd_paths(
        &["replay", "run", "--archive"],
        &[&archive, Path::new("-c"), &cfg],
    );
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}{stdout}", text(&out.stderr));
    assert!(stdout.contains("events: 1 read, 1 accepted"), "{stdout}");

    let sha = ContentHash::sha256(&std::fs::read(&archive).unwrap()).to_string();
    let manifest = |tenant: &str| {
        serde_json::json!({
            "format": 1,
            "tenant": tenant,
            "inputs": [{"mode": "recorded_events",
                        "archive": {"path": "one.archive.jsonl",
                                    "sha256": sha.trim_start_matches("sha256:")}}],
            "clock": {"end": {"kind": "complete"}}
        })
        .to_string()
    };
    let m = dir.path().join("manifest.json");
    write_file(&m, &manifest(TENANT));
    let out = sfd_paths(
        &["replay", "run", "--manifest"],
        &[&m, Path::new("-c"), &cfg],
    );
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}{stdout}", text(&out.stderr));
    assert!(stdout.contains("(manifest)"), "{stdout}");
    assert!(stdout.contains("events: 1 read, 1 accepted"), "{stdout}");
    write_file(&m, &manifest("other-tenant"));
    let out = sfd_paths(
        &["replay", "run", "--manifest"],
        &[&m, Path::new("-c"), &cfg],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
    assert!(
        text(&out.stderr).contains("other-tenant"),
        "{}",
        text(&out.stderr)
    );

    let second = normaliser
        .normalise(
            &serde_json::from_str(&record("r", 1000)).unwrap(),
            &RecordContext {
                ingest_time: "2026-12-12T01:16:41Z".parse().unwrap(),
                default_classification: sfd_contracts::Classification::Internal,
                offset: None,
            },
        )
        .unwrap();
    let two = dir.path().join("two.archive.jsonl");
    write_file(
        &two,
        &format!(
            "{}\n{}\n",
            serde_json::to_string(&e).unwrap(),
            serde_json::to_string(&second).unwrap()
        ),
    );
    let sha = ContentHash::sha256(&std::fs::read(&two).unwrap()).to_string();
    write_file(
        &m,
        &serde_json::json!({
            "format": 1,
            "tenant": TENANT,
            "inputs": [{"mode": "recorded_events",
                        "archive": {"path": "two.archive.jsonl",
                                    "sha256": sha.trim_start_matches("sha256:")}}],
            "recorded_clock": "markers"
        })
        .to_string(),
    );
    let report_path = dir.path().join("warned.json");
    let out = sfd_paths(
        &["replay", "run", "--manifest"],
        &[&m, Path::new("-c"), &cfg, Path::new("--out"), &report_path],
    );
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(6), "{stderr}{stdout}");
    assert!(
        stdout.contains("WARNING: clock behind the events"),
        "{stdout}"
    );
    assert!(stderr.contains("--allow-warnings"), "{stderr}");
    let warned = report(&report_path);
    assert_eq!(warned["report"]["warnings"].as_array().unwrap().len(), 1);
    let out = sfd_paths(
        &["replay", "run", "--allow-warnings", "--manifest"],
        &[&m, Path::new("-c"), &cfg],
    );
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}{stdout}", text(&out.stderr));
    assert!(
        stdout.contains("WARNING: clock behind the events"),
        "{stdout}"
    );
    assert!(stdout.contains("events: 2 read, 2 accepted"), "{stdout}");
}

#[test]
fn exit_codes_for_usage_configuration_and_missing_files() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    write_file(&input, "");
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream: {{provider: in-process}}
sources:{}"#,
            jsonl_source("files", &input)
        ),
    );
    let archive = dir.path().join("a.jsonl");
    write_file(&archive, "");
    let c = cfg.as_path();
    let a = archive.as_path();
    let code = |o: &Output| o.status.code();

    assert_eq!(code(&sfd_paths(&["replay", "run", "-c"], &[c])), Some(2));
    let o = sfd_paths(
        &["replay", "run", "-c"],
        &[c, Path::new("--archive"), a, Path::new("--manifest"), a],
    );
    assert_eq!(code(&o), Some(2), "{}", text(&o.stderr));
    let o = sfd_paths(
        &["replay", "run", "-c"],
        &[
            c,
            Path::new("--archive"),
            a,
            Path::new("--from"),
            Path::new("2026-12-02T00:00:00Z"),
            Path::new("--to"),
            Path::new("2026-12-01T00:00:00Z"),
        ],
    );
    assert_eq!(code(&o), Some(2), "{}", text(&o.stderr));
    let o = sfd_paths(
        &["replay", "run", "--deployment-id", "d", "-c"],
        &[c, Path::new("--manifest"), a],
    );
    assert_eq!(code(&o), Some(2), "{}", text(&o.stderr));
    let o = sfd_paths(
        &["replay", "run", "--from", "yesterday", "-c"],
        &[c, Path::new("--archive"), a],
    );
    assert_eq!(code(&o), Some(2), "{}", text(&o.stderr));
    let o = sfd_paths(
        &["replay", "run", "-c"],
        &[
            c,
            Path::new("--archive"),
            a,
            Path::new("--out"),
            &dir.path().join("data/report.json"),
        ],
    );
    assert_eq!(code(&o), Some(2), "{}", text(&o.stderr));
    assert!(text(&o.stderr).contains("inside the daemon's data directory"));

    let o = sfd_paths(
        &["replay", "run", "-c"],
        &[c, Path::new("--archive"), &dir.path().join("nope.jsonl")],
    );
    assert_eq!(code(&o), Some(5), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr).contains("no such input file"),
        "{}",
        text(&o.stderr)
    );
    let o = sfd_paths(
        &["replay", "run", "-c"],
        &[c, Path::new("--manifest"), &dir.path().join("nope.json")],
    );
    assert_eq!(code(&o), Some(5), "{}", text(&o.stderr));

    let bad = dir.path().join("bad.yaml");
    write_file(
        &bad,
        "runtime: {tenant: Not-Valid}\nstate: {provider: sqlite, path: ./x/state.db}\nstream: {provider: in-process}\n",
    );
    let o = sfd_paths(&["replay", "run", "-c"], &[&bad, Path::new("--archive"), a]);
    assert_eq!(code(&o), Some(3), "{}", text(&o.stderr));
    let o = sfd_paths(
        &["replay", "run", "-c"],
        &[&dir.path().join("missing.yaml"), Path::new("--archive"), a],
    );
    assert_eq!(code(&o), Some(1), "{}", text(&o.stderr));

    let capture = dir.path().join("cap.jsonl");
    write_file(
        &capture,
        &format!(
            "{}\n",
            serde_json::json!({"sfd_capture": 1, "transport": "syslog", "source_id": "edge",
                "config_hash": format!("sha256:{}", "0".repeat(64)), "classification": "internal",
                "note": sfd_ingest::capture::CAPTURE_NOTE})
        ),
    );
    let o = sfd_paths(
        &["replay", "run", "-c"],
        &[c, Path::new("--capture"), &capture],
    );
    assert_eq!(code(&o), Some(1), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr).contains("does not have"),
        "{}",
        text(&o.stderr)
    );

    let o = sfd_paths(
        &["replay", "compare"],
        &[&dir.path().join("a.json"), &dir.path().join("b.json")],
    );
    assert_eq!(code(&o), Some(5), "{}", text(&o.stderr));
    let o = sfd_paths(&["replay", "compare"], &[c, c]);
    assert_eq!(code(&o), Some(1), "{}", text(&o.stderr));
    assert_eq!(code(&sfd(&["replay", "compare"])), Some(2));

    assert!(!dir.path().join("data").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_of_a_syslog_capture_uses_the_configured_source() {
    let dir = tempfile::tempdir().unwrap();
    let udp = free_port();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:
  - id: sl
    type: syslog
    expected: false
    default_classification: confidential
    udp: 127.0.0.1:{udp}
    capture: {{path: captures/sl.jsonl}}
"#
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .expect("daemon starts");
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..10 {
        let line =
            format!("<34>1 2026-12-12T10:00:{i:02}Z host-a app 1234 ID47 - message number {i}");
        sock.send_to(line.as_bytes(), ("127.0.0.1", udp)).unwrap();
    }
    let processed = wait_for(
        Duration::from_secs(30),
        "the messages processed",
        || async {
            let h = daemon.health();
            let s = h.sources.iter().find(|s| s.id == "sl")?;
            let written = s.transport.as_ref()?.capture.as_ref()?.records_written;
            let m = &h.pipeline.metrics;
            (written >= 10 && m.events_processed >= 10).then_some(m.events_processed)
        },
    )
    .await;
    daemon.stop().await.unwrap();
    let capture = dir.path().join("data/captures/sl.jsonl");
    let before = snapshot(&dir.path().join("data"));

    let out = sfd_paths(
        &["replay", "run", "-c"],
        &[&cfg, Path::new("--capture"), &capture],
    );
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}{stdout}", text(&out.stderr));
    loud(&stdout);
    assert!(stdout.contains("(capture)"), "{stdout}");
    assert!(
        stdout.contains(&format!("events: 10 read, {processed} accepted")),
        "{stdout}"
    );
    assert!(stdout.contains("rejections: 0"), "{stdout}");
    assert_eq!(snapshot(&dir.path().join("data")), before);

    assert!(stdout.contains("the loop guard is not applied"), "{stdout}");
    let guarded = dir.path().join("guarded.json");
    let out = sfd_paths(
        &[
            "replay",
            "run",
            "--deployment-id",
            "sfd-test-deployment",
            "-c",
        ],
        &[
            &cfg,
            Path::new("--capture"),
            &capture,
            Path::new("--out"),
            &guarded,
        ],
    );
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}{stdout}", text(&out.stderr));
    assert!(
        !stdout.contains("the loop guard is not applied"),
        "{stdout}"
    );
    let g = report(&guarded);
    assert!(g["report"]["loop_guard"].is_object(), "{}", g["report"]);
    assert_eq!(snapshot(&dir.path().join("data")), before);

    let out = sfd_paths(
        &["replay", "run", "--to", "2000-01-01T00:00:00Z", "-c"],
        &[&cfg, Path::new("--capture"), &capture],
    );
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}{stdout}", text(&out.stderr));
    assert!(stdout.contains("events: 0 read, 0 accepted"), "{stdout}");
    assert!(stdout.contains("(10 line(s) left out)"), "{stdout}");
}

/// Runs `sfd` with `args`; kills it after `limit` (a read that never ends) and returns `None`.
fn sfd_within(args: &[&std::ffi::OsStr], limit: Duration) -> Option<Output> {
    let child = daemon_command()
        .args(args)
        .env("SFD_LOG", "warn")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run sfd");
    let mut guard = ChildGuard::new(child);
    let t0 = std::time::Instant::now();
    while t0.elapsed() < limit {
        if guard.try_wait().unwrap().is_some() {
            return Some(guard.0.take().unwrap().wait_with_output().unwrap());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

fn mkfifo(path: &Path) {
    let st = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(st.success());
}

#[test]
fn replay_refuses_special_files_and_overlong_lines() {
    use std::ffi::OsStr;
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream: {{provider: in-process}}
sources:
  - id: edge
    type: syslog
    expected: false
    default_classification: internal
    udp: 127.0.0.1:{}
"#,
            free_port()
        ),
    );
    let limit = Duration::from_secs(20);
    let os = |p: &Path| p.as_os_str().to_owned();
    let refused = |o: Option<Output>, what: &str| {
        let o = o.unwrap_or_else(|| panic!("{what}: sfd never finished (an unbounded read)"));
        let err = text(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{what}: {err}");
        err
    };

    let fifo = dir.path().join("fifo.jsonl");
    mkfifo(&fifo);
    let o = sfd_within(
        &[
            OsStr::new("replay"),
            OsStr::new("run"),
            OsStr::new("-c"),
            cfg.as_os_str(),
            OsStr::new("--archive"),
            fifo.as_os_str(),
        ],
        limit,
    );
    let err = refused(o, "a FIFO archive");
    assert!(err.contains("not a regular file"), "{err}");

    let capture = dir.path().join("cap.jsonl");
    write_file(
        &capture,
        &format!(
            "{}\n",
            serde_json::json!({"sfd_capture": 1, "transport": "syslog", "source_id": "edge",
                "config_hash": format!("sha256:{}", "0".repeat(64)), "classification": "internal",
                "note": sfd_ingest::capture::CAPTURE_NOTE})
        ),
    );
    mkfifo(&dir.path().join("cap.jsonl.1"));
    let o = sfd_within(
        &[
            OsStr::new("replay"),
            OsStr::new("run"),
            OsStr::new("-c"),
            cfg.as_os_str(),
            OsStr::new("--capture"),
            capture.as_os_str(),
        ],
        limit,
    );
    let err = refused(o, "a FIFO among a capture's files");
    assert!(err.contains("not a regular file"), "{err}");

    let manifest = sfd_replay::ReplayManifest::new(
        tenant(),
        vec![sfd_replay::ReplayInput::RecordedEvents(
            sfd_replay::RecordedEventsInput {
                archive: sfd_replay::PinnedFile {
                    path: PathBuf::from("/dev/zero"),
                    sha256: "0".repeat(64),
                },
            },
        )],
    );
    let mpath = dir.path().join("manifest.json");
    std::fs::write(&mpath, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let o = sfd_within(
        &[
            OsStr::new("replay"),
            OsStr::new("run"),
            OsStr::new("-c"),
            cfg.as_os_str(),
            OsStr::new("--manifest"),
            mpath.as_os_str(),
        ],
        limit,
    );
    let err = refused(o, "a manifest pinning /dev/zero");
    assert!(err.contains("not a regular file"), "{err}");

    let report = dir.path().join("report.fifo");
    mkfifo(&report);
    let o = sfd_within(
        &[
            OsStr::new("replay"),
            OsStr::new("compare"),
            &os(&report),
            &os(&report),
        ],
        limit,
    );
    let err = refused(o, "a FIFO report");
    assert!(err.contains("not a regular file"), "{err}");

    let long = dir.path().join("long.jsonl");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&long).unwrap();
        let chunk = vec![b'x'; 1 << 20];
        for _ in 0..17 {
            f.write_all(&chunk).unwrap();
        }
        f.write_all(b"\n").unwrap();
    }
    for window in [false, true] {
        let mut args = vec![
            OsStr::new("replay").to_owned(),
            OsStr::new("run").to_owned(),
            OsStr::new("-c").to_owned(),
            os(&cfg),
            OsStr::new("--archive").to_owned(),
            os(&long),
        ];
        if window {
            args.push(OsStr::new("--from").to_owned());
            args.push(OsStr::new("2026-01-01T00:00:00Z").to_owned());
        }
        let refs: Vec<&OsStr> = args.iter().map(|a| a.as_os_str()).collect();
        let err = refused(sfd_within(&refs, limit), "an over-long archive line");
        assert!(err.contains("longer than"), "window {window}: {err}");
    }
}
