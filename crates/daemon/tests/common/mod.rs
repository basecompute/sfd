//! Shared test helpers: deterministic input records, configuration files and state readers.
#![allow(dead_code)]

pub mod api;
pub mod fixtures;
pub mod model_server;
pub mod receiver;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sfd_contracts::{SharedClock, SystemClock, TenantId};
use sfd_core::{EntityActivity, EntityActivityRecord, namespace_digest};
use sfd_state::{KvState, Store};

pub const TENANT: &str = "test-tenant";

pub fn tenant() -> TenantId {
    TenantId::new(TENANT).unwrap()
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap()
}

pub fn clock() -> SharedClock {
    Arc::new(SystemClock)
}

pub fn loud(msg: &str) {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "{msg}");
    let _ = err.flush();
}

pub fn record(prefix: &str, i: u64) -> String {
    let secs = i % 3600;
    format!(
        "{{\"uid\":\"{prefix}-{i}\",\"ts\":\"2026-12-12T{:02}:{:02}:{:02}Z\",\"host\":\"h{}\",\"user\":\"u{}\",\"kind\":\"{}\",\"bytes\":{}}}",
        secs / 3600 + 1,
        (secs / 60) % 60,
        secs % 60,
        i % 17,
        i % 13,
        ["flow", "login", "dns"][(i % 3) as usize],
        i * 7
    )
}

pub fn records(prefix: &str, range: std::ops::Range<u64>) -> String {
    let mut s = String::new();
    for i in range {
        s.push_str(&record(prefix, i));
        s.push('\n');
    }
    s
}

pub fn append(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
    f.flush().unwrap();
}

pub const MAPPING: &str = r#"
        kind: {field: kind, prefix: "test.", default: test.other}
        event_time: {field: ts}
        entities:
          - {type: host, field: host, required: true}
          - {type: user, field: user}
        identity: {basis: native, native_id_field: uid}"#;

pub fn jsonl_source(id: &str, path: &Path) -> String {
    let mapping = MAPPING.replace("\n        ", "\n          ");
    format!(
        r#"
  - id: {id}
    type: jsonl
    path: {path}
    mode: follow
    poll_interval_ms: 25
    default_classification: internal
    format:
      json:{mapping}
"#,
        path = path.display()
    )
}

pub fn http_source(id: &str, port: u16) -> String {
    let mapping = MAPPING.replace("\n        ", "\n      ");
    format!(
        r#"
  - id: {id}
    type: http
    listen: 127.0.0.1:{port}
    authentication: none
    default_classification: confidential
    mapping:{mapping}
"#
    )
}

pub fn write_file(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivitySummary {
    pub digest: String,
    pub entities: usize,
    pub host_events: u64,
    pub user_events: u64,
}

pub async fn activity(db: &Path) -> ActivitySummary {
    let store = Store::open(db, clock()).await.expect("open state store");
    let s = activity_in(&store).await;
    store.close().await;
    s
}

pub async fn activity_in(store: &Store) -> ActivitySummary {
    let t = tenant();
    let digest = namespace_digest(store, &t, EntityActivity::NAMESPACE)
        .await
        .unwrap();
    let mut conn = store.read().await.unwrap();
    let (mut entities, mut host_events, mut user_events) = (0, 0, 0);
    let mut after: Option<String> = None;
    loop {
        let page = KvState::scan(
            &mut conn,
            &t,
            EntityActivity::NAMESPACE,
            "",
            after.as_deref(),
            1000,
        )
        .await
        .unwrap();
        for e in &page.entries {
            let r = EntityActivityRecord::decode(&e.value).unwrap();
            entities += 1;
            if e.key.starts_with("host/") {
                host_events += r.event_count;
            } else if e.key.starts_with("user/") {
                user_events += r.event_count;
            }
        }
        match page.next_after {
            Some(a) => after = Some(a),
            None => break,
        }
    }
    ActivitySummary {
        digest,
        entities,
        host_events,
        user_events,
    }
}

pub async fn wait_for<T, F, Fut>(timeout: Duration, what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out after {timeout:?} waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub fn nats_binary() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("NATS_SERVER_BIN") {
        let p = PathBuf::from(p);
        return p.is_file().then_some(p);
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.push("/opt/homebrew/bin".into());
    dirs.push("/usr/local/bin".into());
    dirs.into_iter()
        .map(|d| d.join("nats-server"))
        .find(|p| p.is_file())
}

pub fn test_logs() {
    if let Ok(f) = std::env::var("SFD_TEST_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(f))
            .with_test_writer()
            .try_init();
    }
}

pub struct ChildGuard(pub Option<std::process::Child>);

impl ChildGuard {
    pub fn new(c: std::process::Child) -> Self {
        Self(Some(c))
    }
}

impl std::ops::Deref for ChildGuard {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("child")
    }
}

impl std::ops::DerefMut for ChildGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("child")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            kill_group_if_running(&mut c);
        }
    }
}

pub fn kill_group_if_running(c: &mut std::process::Child) {
    if matches!(c.try_wait(), Ok(None)) {
        let pgid = nix::unistd::Pid::from_raw(c.id() as i32);
        let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGKILL);
        let _ = c.kill();
        let _ = c.wait();
    }
}

pub fn daemon_command() -> std::process::Command {
    use std::os::unix::process::CommandExt;
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sfd"));
    c.process_group(0);
    c
}
