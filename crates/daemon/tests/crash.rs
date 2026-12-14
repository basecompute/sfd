//! Process-level failure recovery.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

const FILE_CHUNKS: u64 = 40;
const FILE_CHUNK: u64 = 100;
const HTTP_BATCHES: u64 = 20;
const HTTP_BATCH: u64 = 50;
const TOTAL: u64 = FILE_CHUNKS * FILE_CHUNK + HTTP_BATCHES * HTTP_BATCH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Nothing,
    Daemon,
    DaemonAndNats,
    /// SIGKILL only nats-server; the daemon must restart it and carry on.
    NatsOnly,
}

struct Scenario {
    name: &'static str,
    target: Target,
    kill_after: u64,
}

struct Daemon {
    child: Option<Child>,
}

impl Daemon {
    fn pid(&self) -> Pid {
        Pid::from_raw(self.child.as_ref().unwrap().id() as i32)
    }

    fn sigkill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child
            .as_mut()
            .and_then(|c| c.try_wait().ok().flatten())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            common::kill_group_if_running(&mut c);
        }
    }
}

struct Env {
    dir: tempfile::TempDir,
    config: PathBuf,
    db: PathBuf,
    input: PathBuf,
    http_port: u16,
    pid_file: PathBuf,
    starts: u32,
    /// Every nats-server pid seen; all must be gone at the end.
    nats_pids: Vec<i32>,
}

fn alive(pid: i32) -> bool {
    kill(Pid::from_raw(pid), None).is_ok()
}

impl Env {
    fn new(nats_bin: &Path) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("sfd-crash-")
            .tempdir()
            .unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let input = data.join("in.jsonl");
        std::fs::write(&input, "").unwrap();
        let http_port = free_port();
        let nats_port = free_port();
        let sync = std::env::var("SFD_CRASH_SYNC").unwrap_or_else(|_| "interval".into());
        let text = format!(
            r#"
runtime:
  tenant: {TENANT}
  shutdown_drain: 10s
  health_log_interval: 2s
  supervisor: {{source_restart_initial: 200ms, source_restart_max: 2s}}
state:
  provider: sqlite
  path: ./data/state.db
stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:{nats_port}
  managed: true
  server: {{binary: {}, sync: {sync}, startup_timeout: 20s}}
pipeline:
  ack_wait: 3s
sources:{}{}"#,
            nats_bin.display(),
            jsonl_source("files", &input),
            http_source("push", http_port)
        );
        let config = dir.path().join("sfd.yaml");
        write_file(&config, &text);
        Env {
            config,
            db: data.join("state.db"),
            input,
            http_port,
            pid_file: data.join("nats/nats-server.pid"),
            starts: 0,
            nats_pids: Vec::new(),
            dir,
        }
    }

    fn log_path(&self, n: u32) -> PathBuf {
        self.dir.path().join(format!("daemon-{n}.log"))
    }

    fn spawn(&mut self) -> Daemon {
        self.starts += 1;
        let log = std::fs::File::create(self.log_path(self.starts)).unwrap();
        let child = common::daemon_command()
            .args(["run", "--config"])
            .arg(&self.config)
            .env("SFD_LOG", "info,async_nats=warn")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("spawn sfd");
        Daemon { child: Some(child) }
    }

    fn logs(&self) -> String {
        let mut out = String::new();
        for n in 1..=self.starts {
            let text = std::fs::read_to_string(self.log_path(n)).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            out.push_str(&format!("==== daemon run {n} (last 40 lines)\n"));
            out.push_str(&lines[lines.len().saturating_sub(40)..].join("\n"));
            out.push('\n');
        }
        out
    }

    fn final_counters(&self, n: u32) -> String {
        let text = std::fs::read_to_string(self.log_path(n)).unwrap_or_default();
        let Some(line) = text.lines().rev().find(|l| l.contains("processed=")) else {
            return "(no health line: killed before the first report)".into();
        };
        let keys = [
            "processed",
            "duplicates_skipped",
            "sink_accepted",
            "sink_duplicates",
            "pipeline_restarts",
            "dead_lettered",
        ];
        line.split_whitespace()
            .filter(|kv| keys.iter().any(|k| kv.starts_with(&format!("{k}="))))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn current_nats_pid(&mut self) -> Option<i32> {
        let pid: i32 = std::fs::read_to_string(&self.pid_file)
            .ok()?
            .trim()
            .parse()
            .ok()?;
        if !self.nats_pids.contains(&pid) {
            self.nats_pids.push(pid);
        }
        Some(pid)
    }

    fn ours(&self, pid: i32) -> bool {
        Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "command="])
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout).contains(&self.dir.path().display().to_string())
            })
            .unwrap_or(false)
    }

    async fn wait_ready(&mut self, d: &mut Daemon) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = d.exited() {
                panic!("daemon exited during startup ({status})\n{}", self.logs());
            }
            if std::net::TcpStream::connect(("127.0.0.1", self.http_port)).is_ok() {
                self.current_nats_pid();
                return;
            }
            assert!(
                Instant::now() < deadline,
                "daemon not ready in 60 s\n{}",
                self.logs()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn wait_dead(&self, pid: i32, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while alive(pid) && self.ours(pid) {
            assert!(
                Instant::now() < deadline,
                "{what} (pid {pid}) still alive 15 s later\n{}",
                self.logs()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // Never leave a nats-server behind, even when the test failed.
        let pids = self.nats_pids.clone();
        for pid in pids {
            if alive(pid) && self.ours(pid) {
                let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
            }
        }
        if std::thread::panicking() {
            loud(&self.logs());
        }
    }
}

async fn write_file_input(path: PathBuf) {
    for c in 0..FILE_CHUNKS {
        append(&path, &records("f", c * FILE_CHUNK..(c + 1) * FILE_CHUNK));
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn post_http_input(port: u16, stop: Arc<AtomicBool>) {
    let client = http_client();
    let url = format!("http://127.0.0.1:{port}/v1/events");
    for b in 0..HTTP_BATCHES {
        let body = records("h", b * HTTP_BATCH..(b + 1) * HTTP_BATCH);
        loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match client
                .post(&url)
                .header("content-type", "application/x-ndjson")
                .body(body.clone())
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => break,
                Ok(r) if r.status().as_u16() == 429 || r.status().as_u16() == 503 => {}
                Ok(r) => panic!(
                    "batch {b} refused: {} {}",
                    r.status(),
                    r.text().await.unwrap_or_default()
                ),
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

async fn processed(db: &Path) -> u64 {
    if !db.exists() {
        return 0;
    }
    activity(db).await.host_events
}

async fn run_scenario(nats_bin: &Path, sc: &Scenario) -> ActivitySummary {
    let started = Instant::now();
    let mut env = Env::new(nats_bin);
    let mut daemon = env.spawn();
    env.wait_ready(&mut daemon).await;

    let stop_http = Arc::new(AtomicBool::new(false));
    let file_task = tokio::spawn(write_file_input(env.input.clone()));
    let http_task = tokio::spawn(post_http_input(env.http_port, stop_http.clone()));

    let mut killed = sc.target == Target::Nothing;
    let mut broker_back: Option<(Instant, u64)> = None;
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let n = processed(&env.db).await;
        env.current_nats_pid();
        if let Some((at, n0)) = broker_back
            && (n > n0 || n >= TOTAL)
        {
            let took = at.elapsed();
            loud(&format!(
                "  [{}] pipeline progressed {:?} after the broker was back ({n0} -> {n})",
                sc.name, took
            ));
            // The pre-fix behaviour was a stall of up to max_batch x request_timeout (256 x 5 s);
            // recovery must be a matter of seconds.
            assert!(
                took < Duration::from_secs(20),
                "[{}] pipeline took {took:?} to progress after the broker returned\n{}",
                sc.name,
                env.logs()
            );
            broker_back = None;
        }
        if !killed && n >= sc.kill_after.max(1) {
            killed = true;
            let nats = env.current_nats_pid().expect("nats pid");
            loud(&format!(
                "  [{}] SIGKILL {:?} at {n}/{TOTAL} processed (nats pid {nats})",
                sc.name, sc.target
            ));
            match sc.target {
                Target::Nothing => {}
                Target::Daemon => {
                    daemon.sigkill();
                    // The wrapper's watcher must take the orphaned broker down.
                    env.wait_dead(nats, "nats-server after daemon SIGKILL")
                        .await;
                    daemon = env.spawn();
                    env.wait_ready(&mut daemon).await;
                }
                Target::DaemonAndNats => {
                    let _ = kill(Pid::from_raw(nats), Signal::SIGKILL);
                    daemon.sigkill();
                    env.wait_dead(nats, "nats-server").await;
                    daemon = env.spawn();
                    env.wait_ready(&mut daemon).await;
                    broker_back = Some((Instant::now(), processed(&env.db).await));
                }
                Target::NatsOnly => {
                    let _ = kill(Pid::from_raw(nats), Signal::SIGKILL);
                    env.wait_dead(nats, "nats-server").await;
                    let restarted = Instant::now();
                    loop {
                        if let Some(status) = daemon.exited() {
                            panic!("daemon exited after its nats-server was killed ({status})");
                        }
                        if let Some(p) = env.current_nats_pid()
                            && p != nats
                            && alive(p)
                        {
                            break;
                        }
                        assert!(
                            restarted.elapsed() < Duration::from_secs(30),
                            "daemon did not restart nats-server\n{}",
                            env.logs()
                        );
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    broker_back = Some((Instant::now(), processed(&env.db).await));
                }
            }
        }
        if let Some(status) = daemon.exited() {
            panic!("daemon exited unexpectedly ({status})");
        }
        if n >= TOTAL && file_task.is_finished() && http_task.is_finished() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "[{}] only {n} of {TOTAL} events processed after 180 s\n{}",
            sc.name,
            env.logs()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop_http.store(true, Ordering::Relaxed);
    file_task.await.unwrap();
    http_task.await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;

    let nats = env.current_nats_pid();
    let t0 = Instant::now();
    kill(daemon.pid(), Signal::SIGTERM).unwrap();
    let status = loop {
        if let Some(s) = daemon.exited() {
            break s;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "daemon did not stop within 20 s of SIGTERM"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(status.success(), "daemon exit status {status}");
    if let Some(p) = nats {
        env.wait_dead(p, "nats-server after graceful stop").await;
    }
    for p in env.nats_pids.clone() {
        assert!(!(alive(p) && env.ours(p)), "nats-server {p} survived");
    }

    let summary = activity(&env.db).await;
    assert_eq!(summary.host_events, TOTAL, "[{}] host event count", sc.name);
    assert_eq!(summary.user_events, TOTAL, "[{}] user event count", sc.name);

    let verify = Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(["audit", "verify", "--config"])
        .arg(&env.config)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "audit verify failed: {}",
        String::from_utf8_lossy(&verify.stdout)
    );
    loud(&format!(
        "  [{}] ok in {:?}: {} events, {} daemon start(s), {} nats-server pid(s), digest {}",
        sc.name,
        started.elapsed(),
        summary.host_events,
        env.starts,
        env.nats_pids.len(),
        &summary.digest[..16]
    ));
    for n in 1..=env.starts {
        loud(&format!(
            "      run {n} final counters: {}",
            env.final_counters(n)
        ));
    }
    summary
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigkill_recovery_matches_clean_run() {
    let Some(nats_bin) = nats_binary() else {
        loud(
            "SKIPPED crash::sigkill_recovery_matches_clean_run: nats-server not found (install it or set NATS_SERVER_BIN)",
        );
        return;
    };
    let scenarios = [
        Scenario {
            name: "clean",
            target: Target::Nothing,
            kill_after: 0,
        },
        Scenario {
            name: "daemon-early",
            target: Target::Daemon,
            kill_after: 1,
        },
        Scenario {
            name: "daemon-mid",
            target: Target::Daemon,
            kill_after: TOTAL / 2,
        },
        Scenario {
            name: "daemon-late",
            target: Target::Daemon,
            kill_after: TOTAL * 9 / 10,
        },
        Scenario {
            name: "daemon+nats",
            target: Target::DaemonAndNats,
            kill_after: TOTAL * 2 / 5,
        },
        Scenario {
            name: "nats-only",
            target: Target::NatsOnly,
            kill_after: TOTAL * 3 / 10,
        },
    ];
    loud(&format!(
        "crash recovery: {TOTAL} events per run ({} JSONL, {} HTTP)",
        FILE_CHUNKS * FILE_CHUNK,
        HTTP_BATCHES * HTTP_BATCH
    ));
    let mut baseline: Option<ActivitySummary> = None;
    let only = std::env::var("SFD_CRASH_ONLY").ok();
    for sc in &scenarios {
        if let Some(only) = &only
            && sc.target != Target::Nothing
            && !only.split(',').any(|n| n == sc.name)
        {
            continue;
        }
        let s = run_scenario(&nats_bin, sc).await;
        match &baseline {
            None => baseline = Some(s),
            Some(b) => assert_eq!(
                &s, b,
                "[{}] final state differs from the clean run",
                sc.name
            ),
        }
    }
}
