mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::receiver::Receiver;
use common::*;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use sfd_state::{FindingFilter, FindingSort, Findings, Outbox, OutboxFilter, OutboxState, Store};

const SECRET: &[u8] = b"crash-findings-signing-secret-01234567";

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kill {
    Never,
    AtInput(f64),
    AfterInput,
    AtFirstDelivery,
}

struct Proc(Option<Child>);

impl Proc {
    fn sigkill(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.0.as_mut().and_then(|c| c.try_wait().ok().flatten())
    }
    fn pid(&self) -> Pid {
        Pid::from_raw(self.0.as_ref().unwrap().id() as i32)
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            common::kill_group_if_running(&mut c);
        }
    }
}

struct Run {
    dir: tempfile::TempDir,
    cfg: PathBuf,
    db: PathBuf,
    pid_file: PathBuf,
    starts: u32,
    nats_pids: BTreeSet<i32>,
}

fn alive(pid: i32) -> bool {
    kill(Pid::from_raw(pid), None).is_ok()
}

impl Run {
    fn ours(&self, pid: i32) -> bool {
        Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "command="])
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout).contains(&self.dir.path().display().to_string())
            })
            .unwrap_or(false)
    }

    fn nats_pid(&mut self) -> Option<i32> {
        let pid: i32 = std::fs::read_to_string(&self.pid_file)
            .ok()?
            .trim()
            .parse()
            .ok()?;
        self.nats_pids.insert(pid);
        Some(pid)
    }

    fn spawn(&mut self) -> Proc {
        self.starts += 1;
        let log =
            std::fs::File::create(self.dir.path().join(format!("daemon-{}.log", self.starts)))
                .unwrap();
        Proc(Some(
            common::daemon_command()
                .args(["run", "--config"])
                .arg(&self.cfg)
                .env("SFD_LOG", "info,async_nats=warn")
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap(),
        ))
    }

    fn logs(&self) -> String {
        let mut out = String::new();
        for n in 1..=self.starts {
            let t = std::fs::read_to_string(self.dir.path().join(format!("daemon-{n}.log")))
                .unwrap_or_default();
            let l: Vec<&str> = t.lines().collect();
            out.push_str(&format!(
                "==== run {n}\n{}\n",
                l[l.len().saturating_sub(30)..].join("\n")
            ));
        }
        out
    }

    async fn wait_ready(&mut self, p: &mut Proc) {
        let t0 = Instant::now();
        loop {
            if let Some(s) = p.exited() {
                panic!("daemon exited during startup ({s})\n{}", self.logs());
            }
            let log = std::fs::read_to_string(
                self.dir.path().join(format!("daemon-{}.log", self.starts)),
            )
            .unwrap_or_default();
            if log.contains("sfd daemon running") {
                self.nats_pid();
                return;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "not ready\n{}",
                self.logs()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn wait_dead(&self, pid: i32) {
        let t0 = Instant::now();
        while alive(pid) && self.ours(pid) {
            assert!(
                t0.elapsed() < Duration::from_secs(15),
                "nats-server {pid} survived"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        for pid in self.nats_pids.clone() {
            if alive(pid) && self.ours(pid) {
                let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
            }
        }
        if std::thread::panicking() {
            loud(&self.logs());
        }
    }
}

struct Outcome {
    deliveries: BTreeMap<(String, u64), usize>,
    findings: BTreeMap<String, serde_json::Value>,
    evidence: BTreeMap<String, serde_json::Value>,
    starts: u32,
}

fn strip_clock_fields(mut v: serde_json::Value) -> serde_json::Value {
    if let Some(m) = v.as_object_mut() {
        for k in ["created_at", "updated_at", "closed_at"] {
            m.remove(k);
        }
    }
    v
}

async fn outbox_drained(db: &Path) -> Option<usize> {
    let store = Store::open(db, clock()).await.ok()?;
    let mut conn = store.read().await.ok()?;
    let page = Outbox::list(&mut conn, &tenant(), &OutboxFilter::default(), None, 1000)
        .await
        .ok()?;
    drop(conn);
    store.close().await;
    page.items
        .iter()
        .all(|d| d.state == OutboxState::Delivered)
        .then_some(page.items.len())
}

async fn run(
    nats_bin: &Path,
    kill_at: Kill,
    expected: Option<&BTreeSet<(String, u64)>>,
) -> Outcome {
    let dir = tempfile::Builder::new()
        .prefix("sfd-crashf-")
        .tempdir()
        .unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/hook-signing"), SECRET).unwrap();
    let set = fixtures::load_packs();
    let mut inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "exfil-burst",
        &inputs_dir,
        Some("20s"),
    );
    inputs.extend(fixtures::inputs_for(
        set.get("compute-infrastructure").unwrap(),
        "thermal-throttle",
        &inputs_dir,
        Some("20s"),
    ));
    let receiver = Receiver::start(SECRET).await;
    let nats_port = free_port();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime:
  tenant: {TENANT}
  shutdown_drain: 10s
  health_log_interval: 5s
  supervisor: {{source_restart_initial: 200ms, source_restart_max: 2s}}
state: {{provider: sqlite, path: ./data/state.db}}
stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:{nats_port}
  managed: true
  server: {{binary: {nats}, startup_timeout: 20s}}
pipeline: {{ack_wait: 3s, health_check_interval: 1s}}
sources:{sources}
outputs:
  - id: webhook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://hook-signing]
    redaction: {{max_classification: restricted, on_exceed: mark}}
    min_severity: low
egress:
  allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback}}]
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://hook-signing, consumers: [output:webhook], destinations: [http://127.0.0.1:{port}]}}]}}
delivery: {{idle_poll: 100ms, base_backoff: 1s, max_backoff: 2s, max_attempts: 1000}}
packs:
  directory: {packs}
  enabled: [{{id: network-security}}, {{id: compute-infrastructure}}]
"#,
            nats = nats_bin.display(),
            sources = fixtures::sources_yaml(&inputs),
            url = receiver.url(),
            port = receiver.addr.port(),
            packs = fixtures::packs_dir().display(),
        ),
    );
    let mut r = Run {
        db: dir.path().join("data/state.db"),
        pid_file: dir.path().join("data/nats/nats-server.pid"),
        cfg,
        dir,
        starts: 0,
        nats_pids: BTreeSet::new(),
    };
    let mut daemon = r.spawn();
    r.wait_ready(&mut daemon).await;

    let mut lines: Vec<(chrono::DateTime<chrono::Utc>, usize, &str)> = Vec::new();
    for (k, inp) in inputs.iter().enumerate() {
        for (t, l) in &inp.lines {
            lines.push((*t, k, l.as_str()));
        }
    }
    lines.sort_by_key(|(t, k, _)| (*t, *k));
    let total = lines.len();
    let mut killed = kill_at == Kill::Never;
    let do_kill = |r: &mut Run, daemon: &mut Proc, why: &str| {
        loud(&format!("  [{kill_at:?}] SIGKILL daemon: {why}"));
        let nats = r.nats_pid();
        daemon.sigkill();
        nats
    };
    for (i, chunk) in lines.chunks(100).enumerate() {
        let mut per_file: BTreeMap<usize, String> = BTreeMap::new();
        for (_, k, l) in chunk {
            let s = per_file.entry(*k).or_default();
            s.push_str(l);
            s.push('\n');
        }
        for (k, text) in per_file {
            append(&inputs[k].path, &text);
        }
        if let Kill::AtInput(f) = kill_at
            && !killed
            && (i + 1) * 100 >= (total as f64 * f) as usize
        {
            killed = true;
            let nats = do_kill(
                &mut r,
                &mut daemon,
                &format!("{} of {total} lines written", (i + 1) * 100),
            );
            if let Some(p) = nats {
                r.wait_dead(p).await;
            }
            daemon = r.spawn();
            r.wait_ready(&mut daemon).await;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let fed_at = Instant::now();
    if kill_at == Kill::AfterInput {
        tokio::time::sleep(Duration::from_secs(1)).await;
        killed = true;
        let nats = do_kill(&mut r, &mut daemon, "1 s after the last line");
        if let Some(p) = nats {
            r.wait_dead(p).await;
        }
        daemon = r.spawn();
        r.wait_ready(&mut daemon).await;
    }

    let deadline = Instant::now() + Duration::from_secs(180);
    let mut stable_since: Option<(Instant, usize)> = None;
    loop {
        if let Some(s) = daemon.exited() {
            panic!("daemon exited ({s})\n{}", r.logs());
        }
        if !killed && kill_at == Kill::AtFirstDelivery && !receiver.received().is_empty() {
            killed = true;
            let nats = do_kill(&mut r, &mut daemon, "first delivery received");
            if let Some(p) = nats {
                r.wait_dead(p).await;
            }
            daemon = r.spawn();
            r.wait_ready(&mut daemon).await;
        }
        let got: BTreeSet<(String, u64)> = receiver
            .received()
            .iter()
            .map(|d| (d.finding_id(), d.revision()))
            .collect();
        let drained = outbox_drained(&r.db).await;
        let done = match expected {
            Some(exp) => drained.is_some() && got.is_superset(exp),
            None => match drained {
                Some(n) if fed_at.elapsed() > Duration::from_secs(30) && n > 0 => {
                    match stable_since {
                        Some((t, m)) if m == n && t.elapsed() > Duration::from_secs(10) => true,
                        Some((_, m)) if m == n => false,
                        _ => {
                            stable_since = Some((Instant::now(), n));
                            false
                        }
                    }
                }
                _ => false,
            },
        };
        if done && killed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "[{kill_at:?}] run did not finish: received {got:?}, expected {expected:?}\n{}",
            r.logs()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    let nats = r.nats_pid();
    kill(daemon.pid(), Signal::SIGTERM).unwrap();
    let t0 = Instant::now();
    let status = loop {
        if let Some(s) = daemon.exited() {
            break s;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(25),
            "no stop after SIGTERM"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(status.success(), "exit {status}\n{}", r.logs());
    if let Some(p) = nats {
        r.wait_dead(p).await;
    }
    for p in r.nats_pids.clone() {
        assert!(!(alive(p) && r.ours(p)), "nats-server {p} survived");
    }
    assert_eq!(receiver.bad_signatures(), 0);

    let mut deliveries = BTreeMap::new();
    for d in receiver.received() {
        *deliveries
            .entry((d.finding_id(), d.revision()))
            .or_insert(0) += 1;
    }
    let store = Store::open(&r.db, clock()).await.unwrap();
    let mut conn = store.read().await.unwrap();
    let page = Findings::list(
        &mut conn,
        &tenant(),
        &FindingFilter::default(),
        FindingSort::CreatedDesc,
        None,
        1000,
    )
    .await
    .unwrap();
    let mut evidence = BTreeMap::new();
    for f in &page.items {
        for id in &f.evidence_refs {
            if let Ok(Some(e)) = sfd_state::EvidenceStore::get(&mut conn, &tenant(), id).await {
                evidence.insert(id.to_string(), serde_json::to_value(&e).unwrap());
            }
        }
    }
    drop(conn);
    store.close().await;
    let findings = page
        .items
        .into_iter()
        .map(|f| {
            (
                f.finding_id.to_string(),
                strip_clock_fields(serde_json::to_value(&f).unwrap()),
            )
        })
        .collect();
    Outcome {
        deliveries,
        findings,
        evidence,
        starts: r.starts,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigkill_with_findings_matches_clean_run() {
    let Some(nats) = nats_binary() else {
        loud(
            "SKIPPED crash_findings::sigkill_with_findings_matches_clean_run: nats-server not found",
        );
        return;
    };
    let _ = http_client();
    let clean = run(&nats, Kill::Never, None).await;
    let expected: BTreeSet<(String, u64)> = clean.deliveries.keys().cloned().collect();
    loud(&format!(
        "clean run: {} findings, {} (finding, revision) deliveries",
        clean.findings.len(),
        expected.len()
    ));
    assert!(
        clean.findings.len() >= 4,
        "the fixtures must produce findings"
    );
    for k in [
        Kill::AtInput(0.25),
        Kill::AtInput(0.6),
        Kill::AfterInput,
        Kill::AtFirstDelivery,
    ] {
        let o = run(&nats, k, Some(&expected)).await;
        let got: BTreeSet<(String, u64)> = o.deliveries.keys().cloned().collect();
        let dups: usize = o.deliveries.values().map(|n| n - 1).sum();
        loud(&format!(
            "  [{k:?}] {} daemon starts, {} (finding, revision) deliveries, {dups} duplicate deliveries",
            o.starts,
            got.len()
        ));
        assert_eq!(
            got, expected,
            "[{k:?}] delivered (finding, revision) set differs from the clean run"
        );
        assert_eq!(
            o.findings.keys().collect::<Vec<_>>(),
            clean.findings.keys().collect::<Vec<_>>(),
            "[{k:?}] finding ids differ"
        );
        for (id, doc) in &o.findings {
            let want = &clean.findings[id];
            if doc != want {
                let refs = |d: &serde_json::Value| -> BTreeSet<String> {
                    d["evidence_refs"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let (got_refs, want_refs) = (refs(doc), refs(want));
                for e in got_refs.symmetric_difference(&want_refs) {
                    loud(&format!(
                        "  [{k:?}] evidence {e}\n    crash run: {}\n    clean run: {}",
                        o.evidence
                            .get(e)
                            .map_or("(absent)".into(), |v| v.to_string()),
                        clean
                            .evidence
                            .get(e)
                            .map_or("(absent)".into(), |v| v.to_string()),
                    ));
                }
            }
            assert_eq!(doc, want, "[{k:?}] finding {id} differs from the clean run");
        }
    }
}
