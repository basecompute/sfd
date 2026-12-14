mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use common::api::{Api, Auth};
use common::receiver::{Received, Receiver};
use common::*;
use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;
use reqwest::StatusCode;
use serde_json::{Value, json};
use sfd_contracts::{ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions, HealthSnapshot};
use sfd_state::{AuditFilter, AuditLog, FindingFilter, FindingSort, Findings, Store};

const SECRET: &[u8] = b"workers-test-signing-secret-0123456789";
const DETECTOR: &str = "dns-tunnel-entropy";
const SIGNAL: &str = "dns.tunnel.high_entropy_subdomains";
const TUNNEL_KEY: &str = "dns-tunnel-entropy:10.0.0.11:tunnel-exfil.example";
const FINDING_KEY: &str =
    "worker-dns-tunnel-entropy|dns-tunnel-entropy:10.0.0.11:tunnel-exfil.example";
const FINDINGS_PACK: &str = "worker-dns-tunnel-entropy";

fn scratch() -> tempfile::TempDir {
    let base = std::env::var_os("SFD_TEST_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    std::fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new()
        .prefix("sfd-workers-")
        .tempdir_in(base)
        .unwrap()
}

fn sdk_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/python")
}

fn sdk_src() -> PathBuf {
    let p = sdk_dir().join("src");
    p.canonicalize().unwrap_or(p)
}

fn python(test: &str) -> Option<PathBuf> {
    let p = sdk_dir().join(".venv/bin/python");
    let ok = p.exists()
        && Command::new(&p)
            .args(["-c", "import grpc, google.protobuf"])
            .output()
            .is_ok_and(|o| o.status.success());
    if ok {
        Some(p)
    } else {
        loud(&format!(
            "SKIPPED: {test}: no Python virtualenv with grpcio at {} (create it with `uv sync \
             --frozen` in sdk/python)",
            p.display()
        ));
        None
    }
}

const TEST_WORKER_TIMING: &str = "workers_timing: {call_ceiling: 20s, slow_call: 20s, \
slow_calls_to_trip: 0, stage_budget: 25s}\npipeline: {processor_time_budget: 30s, \
batch_time_budget: 60s}\n";

fn worker_yaml(command: &Path, sources: &[&str]) -> String {
    format!(
        r#"{TEST_WORKER_TIMING}
workers:
  - detector_id: {DETECTOR}
    command: {command}
    args: ["-m", "sfd_worker", "serve", "sfd_detectors.dns_tunnel:DnsTunnelDetector"]
    env: {{PYTHONPATH: {src}}}
    config: {{window_seconds: 300}}
    limits: {{start_timeout_ms: 30000, call_timeout_ms: 15000}}
    restart: {{initial_backoff_ms: 50, max_backoff_ms: 500}}
worker_detectors:
  - detector_id: {DETECTOR}
    sources: [{sources}]
    event_kinds: [dns.query]
    rules:
      - id: dns-tunnel
        signal: {SIGNAL}
        finding:
          type: security.dns_tunnel_suspected
          title: "Possible DNS tunnelling from {{entity}}"
          summary: "High-entropy subdomains: {{observed}}"
          severity: {{fixed: high}}
          recommended_actions: ["Check the host for DNS tunnelling tools."]
      # The detector (version 2) reports evicted windows: a low finding, so an operator sees
      # that tunnel detection lost coverage (e.g. a flood of distinct domains).
      - id: dns-coverage
        signal: dns.tunnel.coverage_degraded
        finding:
          type: detection.coverage_degraded
          title: "DNS tunnel detection lost coverage near {{entity}}"
          summary: "Open DNS windows were evicted: {{observed}}"
          severity: {{fixed: low}}
          recommended_actions: ["Check for a flood of distinct DNS domains; consider raising max_open_windows."]
"#,
        command = command.display(),
        src = sdk_src().display(),
        sources = sources.join(", "),
    )
}

struct Setup {
    dir: tempfile::TempDir,
    cfg: PathBuf,
    db: PathBuf,
    clock: ManualClock,
    inputs: Vec<fixtures::Input>,
}

fn setup(receiver: &Receiver, extra: &str, dns_only: bool, pack: bool) -> Setup {
    let dir = scratch();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/hook-signing"), SECRET).unwrap();
    let set = fixtures::load_packs();
    let mut inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "dns-tunnel",
        &inputs_dir,
        None,
    );
    if dns_only {
        inputs.retain(|i| i.source_id == "zeek-dns");
    }
    let packs = if pack {
        format!(
            "packs:\n  directory: {}\n  enabled: [{{id: network-security}}]\n",
            fixtures::packs_dir().display()
        )
    } else {
        String::new()
    };
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{sources}
outputs:
  - id: hook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://hook-signing]
    timeout: 2s
    connect_timeout: 1s
    redaction: {{max_classification: restricted, on_exceed: mark}}
    min_severity: low
egress:
  allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback}}]
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://hook-signing, consumers: [output:hook], destinations: [http://127.0.0.1:{port}]}}]}}
delivery: {{call_timeout: 3s, base_backoff: 1s, max_backoff: 2s, max_attempts: 5000, idle_poll: 50ms}}
{packs}{extra}"#,
            sources = fixtures::sources_yaml(&inputs),
            url = receiver.url(),
            port = receiver.addr.port(),
        ),
    );
    let clock = ManualClock::new(fixtures::first_time(&inputs) - chrono::Duration::minutes(1));
    Setup {
        db: dir.path().join("data/state.db"),
        dir,
        cfg,
        clock,
        inputs,
    }
}

async fn start(s: &Setup) -> Daemon {
    let loaded = sfd_daemon::config::load(&s.cfg).unwrap();
    let clock: SharedClock = Arc::new(s.clock.clone());
    Daemon::start(&loaded, DaemonOptions::new(clock))
        .await
        .expect("the daemon starts")
}

async fn health(d: &Daemon) -> HealthSnapshot {
    let hs = d.health_state();
    hs.refresh().await;
    hs.snapshot()
}

fn worker_pid(h: &HealthSnapshot) -> Option<u32> {
    h.workers
        .iter()
        .find(|w| w.detector_id == DETECTOR && w.state == "running")
        .and_then(|w| w.pid)
}

async fn feed(
    inputs: &[fixtures::Input],
    clock: &ManualClock,
    d: &Daemon,
    kill_at: Option<DateTime<Utc>>,
) -> Option<u32> {
    let first = fixtures::first_time(inputs);
    let last = fixtures::last_time(inputs);
    let step = chrono::Duration::minutes(1);
    let mut t = first - step;
    let mut cursor = vec![0usize; inputs.len()];
    let mut appended = 0u64;
    let mut killed = None;
    while t <= last {
        let end = t + step;
        clock.advance_to(end + chrono::Duration::seconds(1));
        let mut any = false;
        for (k, inp) in inputs.iter().enumerate() {
            let mut chunk = String::new();
            while cursor[k] < inp.lines.len() && inp.lines[cursor[k]].0 < end {
                chunk.push_str(&inp.lines[cursor[k]].1);
                chunk.push('\n');
                cursor[k] += 1;
                appended += 1;
            }
            if !chunk.is_empty() {
                append(&inp.path, &chunk);
                any = true;
            }
        }
        if killed.is_none()
            && kill_at.is_some_and(|k| end > k)
            && let Some(pid) = worker_pid(&d.health())
        {
            kill(Pid::from_raw(pid as i32), Signal::SIGKILL).unwrap();
            loud(&format!("killed worker pid {pid} at event time {end}"));
            killed = Some(pid);
        }
        if any {
            wait_for(
                Duration::from_secs(90),
                "the step to be processed",
                || async {
                    let h = d.health();
                    let received: u64 = h.sources.iter().map(|s| s.metrics.records_received).sum();
                    let m = &h.pipeline.metrics;
                    (received == appended
                        && m.sink_accepted + m.sink_duplicates >= received
                        && m.events_processed + m.duplicates_skipped >= m.sink_accepted)
                        .then_some(())
                },
            )
            .await;
        }
        t = end;
    }
    for minutes in [5, 10, 16, 20, 30, 45, 60] {
        clock.advance_to(last + chrono::Duration::minutes(minutes));
        tokio::time::sleep(Duration::from_millis(1200)).await;
    }
    killed
}

async fn delivered(receiver: &Receiver, clock: &ManualClock, pack: &str) -> Vec<Received> {
    for _ in 0..300 {
        let got: Vec<Received> = receiver
            .received()
            .into_iter()
            .filter(|r| !r.test && r.finding()["pack_id"] == pack)
            .collect();
        if !got.is_empty() {
            return got;
        }
        clock.advance_by(chrono::Duration::seconds(3));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "no {pack} finding delivered; received: {:?}",
        receiver
            .received()
            .iter()
            .map(|r| r.finding().clone())
            .collect::<Vec<_>>()
    );
}

async fn findings(db: &Path) -> Vec<(String, String, String, u64, usize)> {
    let store = Store::open(db, clock()).await.unwrap();
    let mut conn = store.read().await.unwrap();
    let items = Findings::list(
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
    let mut out = Vec::new();
    for f in &items {
        let ledger = sfd_findings::read_ledger(&mut conn, &tenant(), &f.finding_id)
            .await
            .unwrap()
            .unwrap_or_default();
        out.push((
            f.dedupe_key.to_string(),
            f.finding_type.to_string(),
            f.pack_id.to_string(),
            u64::from(f.revision),
            ledger.observations as usize,
        ));
    }
    drop(conn);
    store.close().await;
    out.sort();
    out
}

fn metric(control: &Arc<dyn sfd_api::ControlPlane>, name: &str) -> Option<f64> {
    control
        .metrics()
        .into_iter()
        .find(|f| f.name == name)?
        .samples
        .into_iter()
        .find(|s| {
            s.labels
                .iter()
                .any(|(k, v)| k == "detector" && v == DETECTOR)
        })
        .map(|s| s.value)
}

struct DnsRun {
    findings: Vec<(String, String, String, u64, usize)>,
    received: Vec<Received>,
    restarts: u64,
    killed: Option<u32>,
}

async fn run_dns(py: &Path, kill_at: Option<DateTime<Utc>>) -> DnsRun {
    let receiver = Receiver::start(SECRET).await;
    let s = setup(&receiver, &worker_yaml(py, &["zeek-dns"]), true, false);
    let d = start(&s).await;
    let h = health(&d).await;
    let w = h
        .workers
        .iter()
        .find(|w| w.detector_id == DETECTOR)
        .expect("worker in health");
    assert_eq!(w.state, "running", "{w:?}");
    assert!(
        w.pid.is_some()
            && w.version.as_deref().is_some_and(|v| v
                .split_once("+cfg.")
                .is_some_and(|(n, h)| !n.is_empty() && h.len() == 12)),
        "{w:?}"
    );
    assert_eq!(w.event_kinds, ["dns.query"]);
    assert!(
        !h.problem_details.iter().any(|p| p.kind == "plugin.worker"),
        "{:?}",
        h.problem_details
    );
    let control = d.control();
    assert_eq!(metric(&control, "sfd_worker_up"), Some(1.0));

    let killed = feed(&s.inputs, &s.clock, &d, kill_at).await;
    let restarts = if let Some(old) = killed {
        let h = wait_for(Duration::from_secs(60), "the worker to restart", || async {
            let h = health(&d).await;
            worker_pid(&h).filter(|p| *p != old).map(|_| h)
        })
        .await;
        let w = h
            .workers
            .iter()
            .find(|w| w.detector_id == DETECTOR)
            .unwrap();
        assert!(w.restarts >= 1, "{w:?}");
        assert!(
            kill(Pid::from_raw(old as i32), None).is_err(),
            "old pid gone"
        );
        w.restarts
    } else {
        0
    };
    let received = delivered(&receiver, &s.clock, FINDINGS_PACK).await;
    let calls = metric(&control, "sfd_worker_calls_total").unwrap_or(0.0);
    assert!(calls > 0.0, "the worker was called");
    assert_eq!(
        metric(&control, "sfd_worker_restarts_total"),
        Some(restarts as f64)
    );
    d.stop().await.unwrap();
    let findings = findings(&s.db).await;
    drop(s.dir);
    DnsRun {
        findings,
        received,
        restarts,
        killed,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn python_worker_detector_finding_reaches_the_webhook() {
    test_logs();
    let Some(py) = python("python_worker_detector_finding_reaches_the_webhook") else {
        return;
    };
    let run = run_dns(&py, None).await;
    assert_eq!(FINDING_KEY, format!("{FINDINGS_PACK}|{TUNNEL_KEY}"));
    let tunnel: Vec<_> = run.findings.iter().filter(|f| f.0 == FINDING_KEY).collect();
    assert_eq!(tunnel.len(), 1, "{:?}", run.findings);
    assert_eq!(tunnel[0].1, "security.dns_tunnel_suspected");
    assert_eq!(tunnel[0].2, FINDINGS_PACK);
    assert!(
        tunnel[0].4 >= 1,
        "observations in the ledger: {:?}",
        tunnel[0]
    );
    assert!(
        run.findings.iter().all(|f| f.2 == FINDINGS_PACK),
        "only the worker's rule produces findings: {:?}",
        run.findings
    );
    let r = &run.received[0];
    assert_eq!(r.finding()["dedupe_key"], FINDING_KEY, "{}", r.body);
    assert_eq!(r.finding()["severity"], "high", "{}", r.body);
    assert_eq!(
        r.finding()["type"],
        "security.dns_tunnel_suspected",
        "{}",
        r.body
    );
    loud(&format!(
        "python worker e2e: findings {:?}, {} deliveries",
        run.findings,
        run.received.len()
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn python_worker_killed_mid_run_restarts_and_findings_match() {
    test_logs();
    let Some(py) = python("python_worker_killed_mid_run_restarts_and_findings_match") else {
        return;
    };
    let clean = run_dns(&py, None).await;
    let set = fixtures::load_packs();
    let dir = scratch();
    let first = {
        let mut inputs = fixtures::inputs_for(
            set.get("network-security").unwrap(),
            "dns-tunnel",
            dir.path(),
            None,
        );
        inputs.retain(|i| i.source_id == "zeek-dns");
        fixtures::first_time(&inputs)
    };
    let day = first.date_naive().and_hms_opt(5, 10, 0).unwrap().and_utc();
    let kill_at = if day > first { day } else { first };
    let killed = run_dns(&py, Some(kill_at)).await;
    assert!(killed.killed.is_some(), "the worker was killed");
    assert!(killed.restarts >= 1);
    assert!(!clean.findings.is_empty());
    assert_eq!(
        clean.findings, killed.findings,
        "the same findings (dedupe keys, types, revisions, ledger observations) as an \
         uninterrupted run"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn python_worker_is_kept_across_an_unrelated_reconfiguration() {
    test_logs();
    let Some(py) = python("python_worker_is_kept_across_an_unrelated_reconfiguration") else {
        return;
    };
    let dir = scratch();
    let input = dir.path().join("dns.jsonl");
    write_file(&input, "");
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
{workers}"#,
            source = jsonl_source("dns", &input),
            workers = worker_yaml(&py, &["dns"]),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    let before = d.health().workers[0].clone();
    assert_eq!(before.state, "running", "{before:?}");
    let outcome = d
        .control()
        .apply(
            &sfd_api::control::ConfigProposal {
                base_revision: Some(1),
                changes: vec![sfd_api::control::ConfigChange::CreateSource {
                    definition: json!({"id": "push", "type": "http", "listen": "127.0.0.1:0",
                        "mapping": {"kind": "app.event", "event_time": {"field": "ts"}}}),
                }],
            },
            &sfd_api::control::ChangeAuthor {
                actor: "user:usr_test".into(),
                display_name: "test".into(),
                comment: "add a push source".into(),
                request_id: "req-1".into(),
            },
        )
        .await
        .expect("applied");
    assert_eq!(outcome.revision, 2);
    let after = d.health().workers[0].clone();
    assert_eq!(
        (
            after.state.as_str(),
            after.pid,
            after.generation,
            after.restarts
        ),
        ("running", before.pid, before.generation, 0),
        "the unchanged worker kept running across the reconfiguration"
    );
    d.stop().await.unwrap();
    let pid = before.pid.unwrap() as i32;
    assert!(
        kill(Pid::from_raw(pid), None).is_err(),
        "stopped with the daemon"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_dying_during_a_call_fails_that_batch_and_the_next_succeeds() {
    test_logs();
    let Some(py) = python("a_worker_dying_during_a_call_fails_that_batch_and_the_next_succeeds")
    else {
        return;
    };
    let rogue = sdk_dir().join("tests/fixtures/rogue_worker.py");
    let dir = scratch();
    let input = dir.path().join("dns.jsonl");
    write_file(&input, "");
    let marker = dir.path().join("died-once");
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:
  - id: dns
    type: jsonl
    path: {input}
    mode: follow
    poll_interval_ms: 25
    default_classification: internal
    format:
      json:
        kind: dns.query
        event_time: {{field: ts}}
        entities: [{{type: host, field: host, required: true}}]
        attributes: {{include: [query]}}
        identity: {{basis: native, native_id_field: uid}}
workers:
  - detector_id: rogue
    command: {py}
    args: [{rogue}, die, --marker, {marker}]
    env: {{PYTHONPATH: {src}}}
    limits: {{start_timeout_ms: 30000}}
    restart: {{initial_backoff_ms: 50, max_backoff_ms: 500}}
worker_detectors:
  - {{detector_id: rogue, event_kinds: [dns.query]}}
{TEST_WORKER_TIMING}"#,
            input = input.display(),
            py = py.display(),
            rogue = rogue.display(),
            marker = marker.display(),
            src = sdk_src().display(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let lines: String = (0..5)
        .map(|i| format!("{{\"uid\":\"q-{i}\",\"ts\":\"{now}\",\"host\":\"h1\",\"query\":\"a{i}.example.com\"}}\n"))
        .collect();
    append(&input, &lines);
    let control = d.control();
    let snapshot = || {
        let h = d.health();
        format!(
            "workers {:?}\nintel {:?}\npipeline {:?}",
            h.workers, h.intel, h.pipeline
        )
    };
    let mut first = None;
    for _ in 0..600 {
        let h = d.health();
        if let Some(x) = h.workers.first()
            && x.calls >= 1
            && x.restarts >= 1
            && x.state == "running"
        {
            first = Some(x.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let first =
        first.unwrap_or_else(|| panic!("the worker did not die and restart: {}", snapshot()));
    assert!(marker.exists(), "the first worker process died in its call");
    assert_eq!(first.restarts, 1, "{first:?}");
    // No retry inside the batch: exactly one call, which failed (or, on the macOS race, which
    // succeeded before the process died).
    assert_eq!(
        first.calls, 1,
        "one call for the first batch, not retried: {first:?}"
    );
    let more: String = (5..10)
        .map(|i| format!("{{\"uid\":\"q-{i}\",\"ts\":\"{now}\",\"host\":\"h1\",\"query\":\"a{i}.example.com\"}}\n"))
        .collect();
    append(&input, &more);
    let w = wait_for(
        Duration::from_secs(60),
        "a successful call on the restarted worker",
        || async {
            d.health()
                .workers
                .first()
                .filter(|x| x.calls >= 2 && x.calls > x.failed_calls)
                .cloned()
        },
    )
    .await;
    assert_eq!(w.restarts, 1, "{w:?}");
    assert_eq!(
        w.failed_calls, first.failed_calls,
        "only the first batch failed: {w:?}"
    );
    if w.failed_calls == 1 {
        loud("worker died during the call: that batch failed, the next one succeeded");
    }
    let plugin = |name: &str| {
        control
            .metrics()
            .into_iter()
            .find(|f| f.name == name)
            .and_then(|f| {
                f.samples
                    .into_iter()
                    .find(|s| s.labels.iter().any(|(k, v)| k == "plugin" && v == "rogue"))
            })
            .map(|s| s.value)
    };
    assert_eq!(
        plugin("sfd_intel_plugin_failures_total"),
        Some(w.failed_calls as f64),
        "the intel stage saw the failed batch: {}",
        snapshot()
    );
    let crashed = control
        .metrics()
        .into_iter()
        .find(|f| f.name == "sfd_worker_failed_calls_total")
        .and_then(|f| {
            f.samples.into_iter().find(|s| {
                s.labels
                    .iter()
                    .any(|(k, v)| k == "detector" && v == "rogue")
                    && s.labels.iter().any(|(k, v)| k == "cause" && v == "crashed")
            })
        })
        .map(|s| s.value);
    assert_eq!(crashed, Some(w.failed_calls as f64), "{}", snapshot());
    d.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_to_sfd_run_leaves_no_worker_process() {
    test_logs();
    let Some(py) = python("sigterm_to_sfd_run_leaves_no_worker_process") else {
        return;
    };
    let dir = scratch();
    let input = dir.path().join("dns.jsonl");
    write_file(&input, "");
    let port = free_port();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
web:
  enabled: true
  listen: "127.0.0.1:{port}"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
{workers}"#,
            source = jsonl_source("dns", &input),
            workers = worker_yaml(&py, &["dns"]),
        ),
    );
    let o = sfd_cli(
        &["users", "create-admin", "--username", "admin"],
        &cfg,
        Some("correct horse battery staple\n"),
    );
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let o = sfd_cli(
        &[
            "tokens",
            "create",
            "--name",
            "reader",
            "--scope",
            "admin",
            "--never-expires",
        ],
        &cfg,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let token = String::from_utf8_lossy(&o.stdout)
        .lines()
        .find_map(|l| l.split(": ").nth(1).filter(|s| s.starts_with("sfd_st_")))
        .expect("token secret")
        .to_owned();

    let log = dir.path().join("daemon.log");
    let logf = std::fs::File::create(&log).unwrap();
    let mut daemon = ChildGuard::new(
        daemon_command()
            .args(["run", "--config"])
            .arg(&cfg)
            .env("SFD_LOG", "info")
            .stdin(Stdio::null())
            .stdout(logf.try_clone().unwrap())
            .stderr(logf)
            .spawn()
            .expect("spawn sfd run"),
    );
    let api = Api::http(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    let auth = Auth::Bearer(token);
    let logs = || std::fs::read_to_string(&log).unwrap_or_default();
    let mut pid = None;
    for _ in 0..600 {
        if let Ok(Some(_)) = daemon.try_wait() {
            panic!("sfd run exited early:\n{}", logs());
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let r = api.get("/v1/health", &auth).await;
        if r.status == StatusCode::OK {
            let report = r.json();
            let comp = report["report"]["components"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|c| c["name"] == format!("worker:{DETECTOR}"))
                .cloned();
            if let Some(c) = comp
                && let Some(n) = c["message"]
                    .as_str()
                    .and_then(|m| m.strip_prefix("pid "))
                    .and_then(|m| m.split(',').next())
                    .and_then(|n| n.parse::<i32>().ok())
            {
                assert_eq!(c["kind"], "plugin_worker", "{c}");
                assert_eq!(c["state"], "running", "{c}");
                pid = Some(n);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let pid = pid.unwrap_or_else(|| panic!("no worker pid in health:\n{}", logs()));
    let _worker = WorkerGuard(pid);
    assert!(kill(Pid::from_raw(pid), None).is_ok(), "the worker runs");
    assert!(
        process_command(pid).contains("sfd_worker"),
        "pid {pid} is the worker: {}",
        process_command(pid)
    );
    let m = api.get("/metrics", &auth).await;
    assert_eq!(m.status, StatusCode::OK, "{}", m.text);
    assert!(
        m.text
            .contains(&format!("sfd_worker_up{{detector=\"{DETECTOR}\"}} 1")),
        "{}",
        m.text
    );

    kill(Pid::from_raw(daemon.id() as i32), Signal::SIGTERM).unwrap();
    let mut status = None;
    for _ in 0..300 {
        if let Ok(Some(s)) = daemon.try_wait() {
            status = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let status = status.unwrap_or_else(|| panic!("sfd run did not exit:\n{}", logs()));
    assert_eq!(status.code(), Some(0), "{}", logs());
    let mut gone = false;
    for _ in 0..50 {
        if kill(Pid::from_raw(pid), None).is_err() && killpg(Pid::from_raw(pid), None).is_err() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        gone,
        "worker pid {pid} outlived sfd run ({}):\n{}",
        process_command(pid),
        logs()
    );
    assert!(logs().contains("worker detector stopped"), "{}", logs());
}

struct WorkerGuard(i32);

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if kill(Pid::from_raw(self.0), None).is_ok()
            && process_command(self.0).contains("sfd_worker")
        {
            let _ = killpg(Pid::from_raw(self.0), Signal::SIGKILL);
        }
    }
}

fn process_command(pid: i32) -> String {
    Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_that_cannot_start_leaves_the_daemon_and_packs_running() {
    test_logs();
    let receiver = Receiver::start(SECRET).await;
    let missing = PathBuf::from("/nonexistent/sfd-test/no-such-python");
    let s = setup(&receiver, &worker_yaml(&missing, &[]), false, true);
    let d = start(&s).await;
    let h = health(&d).await;
    let p = h
        .problem_details
        .iter()
        .find(|p| p.kind == "plugin.worker")
        .unwrap_or_else(|| panic!("no plugin.worker problem: {:?}", h.problem_details));
    assert_eq!(p.severity, sfd_daemon::health::ProblemSeverity::Critical);
    assert_eq!(p.subject.as_deref(), Some(DETECTOR));
    assert!(p.detail_restricted, "{p:?}");
    for part in [
        "no-such-python",
        "dns.query",
        "worker-dns-tunnel-entropy/dns-tunnel",
        "[unavailable]",
        "output",
    ] {
        assert!(p.message.contains(part), "{part}: {}", p.message);
    }
    let w = &h.workers[0];
    assert_eq!(w.state, "not_started", "{w:?}");
    assert!(w.start_error.is_some());
    assert!(
        !h.intel
            .as_ref()
            .unwrap()
            .plugins
            .iter()
            .any(|p| p.id.as_str() == DETECTOR),
        "its detector is left out of the intelligence stage"
    );
    let control = d.control();
    assert_eq!(metric(&control, "sfd_worker_up"), Some(0.0));
    let report = control.health().await;
    let comp = report
        .components
        .iter()
        .find(|c| c.name == format!("worker:{DETECTOR}"))
        .expect("worker component");
    assert_eq!(comp.state, sfd_api::control::ComponentState::Failed);

    // Other detection is unaffected: the network-security pack still finds the tunnel.
    fixtures::feed_in_event_time(&s.inputs, &s.clock, || d.health()).await;
    let got = delivered(&receiver, &s.clock, "network-security").await;
    assert!(!got.is_empty());
    assert_eq!(
        d.health().status,
        sfd_daemon::OverallStatus::Degraded,
        "running, degraded by the missing worker"
    );
    d.stop().await.unwrap();
}

fn sfd_cli(args: &[&str], cfg: &Path, stdin: Option<&str>) -> Output {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(args)
        .arg("--config")
        .arg(cfg)
        .env("SFD_LOG", "warn")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut i = child.stdin.take().unwrap();
        if let Some(s) = stdin {
            i.write_all(s.as_bytes()).unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

fn out(o: &Output) -> String {
    format!(
        "status {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn config_check_prints_the_command_env_names_and_isolation() {
    let dir = scratch();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream: {{provider: in-process}}
workers:
  - detector_id: {DETECTOR}
    command: ./venv/bin/python
    args: ["-m", "sfd_worker", "serve", "sfd_detectors.dns_tunnel:DnsTunnelDetector", "two words"]
    working_dir: ./work
    env: {{PYTHONPATH: /opt/value-not-shown, FOO_SETTING: also-not-shown}}
    inherit_env: [LANG]
    rlimits: {{cpu_seconds: 3600, open_files: 256}}
  - detector_id: unused
    command: python3
worker_detectors:
  - detector_id: {DETECTOR}
    event_kinds: [dns.query]
    rules:
      - id: dns-tunnel
        signal: {SIGNAL}
        finding: {{type: security.dns_tunnel_suspected, title: "DNS tunnel {{entity}}", summary: "x", severity: {{fixed: high}}}}
"#
        ),
    );
    let o = sfd_cli(&["config", "check", "--file", "--offline"], &cfg, None);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    let base = dir.path().canonicalize().unwrap_or(dir.path().to_owned());
    let py = dir.path().join("venv/bin/python");
    for want in [
        format!(
            "{}: {} -m sfd_worker serve sfd_detectors.dns_tunnel:DnsTunnelDetector 'two words'",
            DETECTOR,
            py.display()
        ),
        format!("working directory: {}", dir.path().join("work").display()),
        "environment (names only): FOO_SETTING, PYTHONPATH".to_owned(),
        "inherited from the daemon: LANG".to_owned(),
        "NOT a sandbox".to_owned(),
        "runs as the daemon's OS user".to_owned(),
        "file-system and network access".to_owned(),
        "running the worker as a different user is not supported".to_owned(),
        "confine it with a same-uid wrapper".to_owned(),
        "a fully detached descendant survives".to_owned(),
        "cpu 3600 s, open files 256, core dumps off".to_owned(),
        "unused: python3 [allowlisted, NOT started".to_owned(),
        "command python3 is not an absolute path".to_owned(),
        "WARNING: no enabled source it reads produces event kind dns.query".to_owned(),
        "rule worker-dns-tunnel-entropy/dns-tunnel: signal dns.tunnel.high_entropy_subdomains -> finding \
         security.dns_tunnel_suspected"
            .to_owned(),
    ] {
        assert!(
            text.contains(&want),
            "missing {want:?} (base {}):\n{text}",
            base.display()
        );
    }
    assert!(
        !text.contains("value-not-shown") && !text.contains("also-not-shown"),
        "{text}"
    );
}

#[test]
fn invalid_worker_configurations_are_refused() {
    let base = format!(
        r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: /tmp/sfd-never-opened/state.db}}
stream: {{provider: in-process}}
sources:{source}"#,
        source = http_source("dns", 1)
    );
    let check = |extra: &str| -> Vec<String> {
        let c = sfd_daemon::config::parse_str(&format!("{base}{extra}"))
            .unwrap_or_else(|e| panic!("parse: {e}\n{extra}"));
        c.validate()
    };
    let w = |id: &str, extra: &str| {
        format!("  - {{detector_id: {id}, command: /usr/bin/python3{extra}}}\n")
    };
    let cases: Vec<(String, &str)> = vec![
        (
            format!(
                "workers:\n{}worker_detectors:\n  - {{detector_id: other}}\n",
                w("dns", "")
            ),
            "not listed in `workers:`",
        ),
        (
            format!("workers:\n{}{}", w("dns", ""), w("dns", "")),
            "duplicate detector_id dns",
        ),
        (
            format!("workers:\n{}", w("dns", ", env: {PYTHONHASHSEED: \"1\"}")),
            "PYTHONHASHSEED is set by the host",
        ),
        (
            format!("workers:\n{}", w("dns", ", env: {API_TOKEN: abc}")),
            "credentials must be given as a secret:// reference",
        ),
        (
            format!(
                "workers:\n{}worker_detectors:\n  - {{detector_id: dns, sources: [nope]}}\n",
                w("dns", "")
            ),
            "no source \"nope\" is configured",
        ),
        (
            format!(
                "workers:\n{}worker_detectors:\n  - {{detector_id: dns}}\n  - {{detector_id: dns}}\n",
                w("dns", "")
            ),
            "used by more than one entry",
        ),
        (
            format!(
                "workers:\n{}worker_detectors:\n  - detector_id: dns\n    rules:\n      - {{id: \"Bad Id\", signal: a.b, finding: {{type: x.y, title: t, summary: s}}}}\n",
                w("dns", "")
            ),
            "rule id must be",
        ),
        (
            format!(
                "packs: {{directory: /nonexistent, enabled: [{{id: network-security}}]}}\nworkers:\n{}worker_detectors:\n  - {{detector_id: dns, findings_pack_id: network-security}}\n",
                w("dns", "")
            ),
            "is an enabled pack's id",
        ),
        // The intel stage cuts an out-of-process call at 2 s: the worker's own deadline must fire
        // first.
        (
            format!(
                "workers:\n{}",
                w("dns", ", limits: {call_timeout_ms: 5000}")
            ),
            "limits.call_timeout_ms",
        ),
    ];
    for (extra, want) in cases {
        let errs = check(&extra);
        assert!(
            errs.iter().any(|e| e.contains(want)),
            "expected {want:?} in {errs:?} for\n{extra}"
        );
    }
    let ok = format!(
        "workers:\n{}worker_detectors:\n  - detector_id: dns\n    sources: [dns]\n    rules:\n      - {{id: r1, signal: a.b, min_score: 0.5, finding: {{type: x.y, title: \"t {{entity}}\", summary: s, severity: {{fixed: high}}}}}}\n",
        w("dns", "")
    );
    let c = sfd_daemon::config::parse_str(&format!("{base}{ok}")).unwrap();
    let errs: Vec<String> = c
        .validate()
        .into_iter()
        .filter(|e| !e.contains("state") && !e.contains("source"))
        .collect();
    assert!(errs.is_empty(), "{errs:?}");
    let doc = c.to_document();
    assert_eq!(
        sfd_daemon::DaemonConfig::from_document(&doc).unwrap(),
        c,
        "round trip"
    );
    let plain = sfd_daemon::config::parse_str(&base).unwrap().to_document();
    assert!(plain.get("workers").is_none() && plain.get("worker_detectors").is_none());
}

#[test]
fn the_commented_example_is_a_valid_worker_configuration() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sfd.example.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text.find("# workers:").expect("commented workers example");
    let uncommented: String = text[start..]
        .lines()
        .map(|l| l.strip_prefix("# ").unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n");
    let c = sfd_daemon::config::parse_str(&format!("{text}\n{uncommented}\n"))
        .unwrap_or_else(|e| panic!("{e}\n{uncommented}"));
    assert_eq!(c.workers.len(), 1);
    assert_eq!(c.worker_detectors.len(), 1);
    let errs: Vec<String> = c
        .validate()
        .into_iter()
        .filter(|e| e.contains("worker"))
        .collect();
    assert!(errs.is_empty(), "{errs:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_worker_command_needs_confirmation_and_is_audited() {
    test_logs();
    let dir = scratch();
    let cfg = dir.path().join("sfd.yaml");
    let input = dir.path().join("dns.jsonl");
    write_file(&input, "");
    let text = |command: &str| {
        format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
{workers}"#,
            source = jsonl_source("dns", &input),
            workers = worker_yaml(Path::new(command), &["dns"]),
        )
    };
    let (a, b) = ("/nonexistent/a/python", "/nonexistent/b/python");
    write_file(&cfg, &text(a));
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(d.config_revision(), 1);
    d.stop().await.unwrap();

    write_file(&cfg, &text(b));
    let o = sfd_cli(&["config", "adopt-file"], &cfg, None);
    assert_eq!(o.status.code(), Some(3), "{}", out(&o));
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        err.contains("worker_command")
            && err.contains(b)
            && err.contains("--confirm-egress-widening"),
        "{}",
        out(&o)
    );
    let o = sfd_cli(
        &["config", "adopt-file", "--confirm-egress-widening"],
        &cfg,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("committed the file as revision 2"),
        "{}",
        out(&o)
    );
    let widened = audit_widenings(&loaded.config.state.path).await;
    assert!(
        widened
            .iter()
            .any(|d| d["via"] == "sfd config adopt-file" && has_worker_command(d)),
        "{widened:?}"
    );

    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(d.config_revision(), 2);
    assert_eq!(d.health().workers[0].command, b);
    let api = Api::for_daemon(&d);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    let r = api
        .post(
            "/v1/config/revisions/1/rollback",
            &admin,
            json!({"base_revision": 2}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let body = r.json();
    assert_eq!(body["code"], "validation_failed", "{body}");
    assert!(
        body["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "workers"),
        "{body}"
    );
    let r = api
        .post(
            "/v1/config/revisions/1/rollback",
            &admin,
            json!({"base_revision": 2, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("workers"), "{}", r.text);
    assert_eq!(d.config_revision(), 2);
    assert_eq!(d.health().workers[0].command, b);
    d.stop().await.unwrap();
    let widened = audit_widenings(&loaded.config.state.path).await;
    assert!(
        !widened.iter().any(|d| d["via"] == "rollback"),
        "{widened:?}"
    );
    assert!(
        widened
            .iter()
            .any(|d| d["from_revision"] == 1 && has_worker_command(d)),
        "{widened:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rollback_cannot_restore_a_removed_worker() {
    test_logs();
    let dir = scratch();
    let cfg = dir.path().join("sfd.yaml");
    let input = dir.path().join("dns.jsonl");
    write_file(&input, "");
    let text = |workers: &str| {
        format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
{workers}"#,
            source = jsonl_source("dns", &input),
        )
    };
    let worker_a = "/nonexistent/worker-a/python";
    write_file(&cfg, &text(&worker_yaml(Path::new(worker_a), &["dns"])));
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(d.config_revision(), 1);
    assert_eq!(d.health().workers.len(), 1);
    d.stop().await.unwrap();

    write_file(&cfg, &text(""));
    let o = sfd_cli(&["config", "adopt-file"], &cfg, None);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));

    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(d.config_revision(), 2);
    assert!(d.health().workers.is_empty());
    let api = Api::for_daemon(&d);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    let r = api
        .post(
            "/v1/config/revisions/1/validate-rollback",
            &admin,
            json!({"base_revision": 2}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let body = r.json();
    assert!(
        body["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "workers"),
        "{body}"
    );
    let r = api
        .post(
            "/v1/config/revisions/1/rollback",
            &admin,
            json!({"base_revision": 2, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("workers"), "{}", r.text);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(d.config_revision(), 2);
    assert!(d.health().workers.is_empty(), "{:?}", d.health().workers);
    let revs = api.get("/v1/config/revisions", &admin).await.json();
    assert_eq!(revs["items"][0]["revision"], 2, "{revs}");
    d.stop().await.unwrap();
}

fn has_worker_command(detail: &Value) -> bool {
    detail["widening"]
        .as_array()
        .is_some_and(|a| a.iter().any(|w| w["kind"] == "worker_command"))
}

async fn audit_widenings(db: &Path) -> Vec<Value> {
    let store = Store::open(db, clock()).await.unwrap();
    let mut conn = store.read().await.unwrap();
    let page = AuditLog::list_desc(
        &mut conn,
        &tenant(),
        &AuditFilter {
            action_prefix: Some("config.egress_widened".into()),
            ..AuditFilter::default()
        },
        None,
        100,
    )
    .await
    .unwrap();
    drop(conn);
    store.close().await;
    page.items.into_iter().map(|r| r.detail).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_declaring_a_pack_namespaced_signal_is_left_out_not_fatal() {
    test_logs();
    let Some(py) = python("a_worker_declaring_a_pack_namespaced_signal_is_left_out_not_fatal")
    else {
        return;
    };
    let receiver = Receiver::start(SECRET).await;
    let modules = scratch();
    write_file(
        &modules.path().join("rogue_ns.py"),
        r#"
from sfd_worker import Descriptor, Detector, StateNeeds

class RogueNs(Detector):
    def describe(self):
        return Descriptor(
            id="rogue-ns",
            version="1",
            required_kinds=("dns.query",),
            signals=("network-security.forged_signal",),
            state=StateNeeds(prefixes=("r/",)),
        )

    def detect(self, batch, state, ctx):
        return []
"#,
    );
    let rogue = format!(
        r#"
  - detector_id: rogue-ns
    command: {py}
    args: ["-m", "sfd_worker", "serve", "rogue_ns:RogueNs"]
    env: {{PYTHONPATH: "{src}:{modules}"}}
    limits: {{start_timeout_ms: 30000}}
"#,
        py = py.display(),
        src = sdk_src().display(),
        modules = modules.path().display(),
    );
    let extra = worker_yaml(&py, &[]).replacen(
        "worker_detectors:\n",
        &format!(
            "{rogue}worker_detectors:\n  - {{detector_id: rogue-ns, event_kinds: [dns.query]}}\n"
        ),
        1,
    );
    let s = setup(&receiver, &extra, false, true);
    let d = start(&s).await;
    let h = health(&d).await;
    let p = h
        .problem_details
        .iter()
        .find(|p| p.kind == "plugin.worker" && p.subject.as_deref() == Some("rogue-ns"))
        .unwrap_or_else(|| {
            panic!(
                "no plugin.worker problem for rogue-ns: {:?}",
                h.problem_details
            )
        });
    assert_eq!(p.severity, sfd_daemon::health::ProblemSeverity::Critical);
    assert!(p.detail_restricted, "{p:?}");
    for part in ["network-security.forged_signal", "network-security"] {
        assert!(p.message.contains(part), "{part}: {}", p.message);
    }
    let rogue_view = h
        .workers
        .iter()
        .find(|w| w.detector_id == "rogue-ns")
        .expect("the rogue's view");
    assert_eq!(rogue_view.state, "not_started", "{rogue_view:?}");
    let plugins = &h.intel.as_ref().unwrap().plugins;
    assert!(
        !plugins.iter().any(|p| p.id.as_str() == "rogue-ns"),
        "the rogue is left out of the intelligence stage"
    );
    assert!(
        plugins.iter().any(|p| p.id.as_str() == DETECTOR),
        "the well-behaved worker is registered"
    );
    assert!(worker_pid(&h).is_some(), "the well-behaved worker runs");
    let leftover = Command::new("pgrep")
        .args(["-f", "rogue_ns:RogueNs"])
        .output()
        .unwrap();
    let pids = String::from_utf8_lossy(&leftover.stdout).trim().to_owned();
    assert!(
        pids.is_empty(),
        "the rogue worker process was stopped: {pids}"
    );
    fixtures::feed_in_event_time(&s.inputs, &s.clock, || d.health()).await;
    let got = delivered(&receiver, &s.clock, "network-security").await;
    assert!(!got.is_empty());
    d.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_findings_pack_id_of_an_installed_pack_is_refused() {
    test_logs();
    let receiver = Receiver::start(SECRET).await;
    let missing = PathBuf::from("/nonexistent/sfd-test/no-such-python");
    let yaml = worker_yaml(&missing, &[]).replacen(
        "    rules:\n",
        "    findings_pack_id: compute-infrastructure\n    rules:\n",
        1,
    );
    let s = setup(&receiver, &yaml, false, true);
    let loaded = sfd_daemon::config::load(&s.cfg).unwrap();
    let clock: SharedClock = Arc::new(s.clock.clone());
    let err = match Daemon::start(&loaded, DaemonOptions::new(clock)).await {
        Ok(d) => {
            d.stop().await.unwrap();
            panic!("the daemon started with findings under an installed pack's id");
        }
        Err(e) => e,
    };
    assert!(
        matches!(err, sfd_daemon::DaemonError::Config(_)),
        "a configuration error: {err}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("compute-infrastructure") && msg.contains("installed"),
        "{msg}"
    );
}
