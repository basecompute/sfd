//! Shared test fixtures: a realistic fixture generator, live pipeline rigs and a private
//! `nats-server` harness.
#![allow(dead_code)]

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Value, json};
use sfd_contracts::{Classification, Event, ManualClock, SharedClock, SourceId, TenantId};
use sfd_core::{
    EntityActivity, EventPipeline, EventProcessor, LatenessPolicy, PipelineConfig, PipelineMetrics,
    PipelineMetricsSnapshot, StreamEventSink, WatermarkConfig, WatermarkTracker, namespace_digest,
};
use sfd_ingest::MappingConfig;
use sfd_replay::{ArchiveRecorder, EventRecorder, Recording};
use sfd_state::Store;
use sfd_stream::{ConsumerName, EventStream};
use tokio_util::sync::CancellationToken;

pub const CONSUMER: &str = "pipeline";
pub const SOURCE: &str = "auth-gw";
pub const LATENESS_SECS: u64 = 120;
pub const IDLE_SECS: u64 = 600;

pub fn tenant() -> TenantId {
    TenantId::new("tenant_a").unwrap()
}

pub fn source() -> SourceId {
    SourceId::new(SOURCE).unwrap()
}

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 8, 0, 0).unwrap()
}

pub fn watermark_config() -> WatermarkConfig {
    WatermarkConfig {
        default: LatenessPolicy {
            allowed_lateness: Duration::from_secs(LATENESS_SECS),
            idle_timeout: Some(Duration::from_secs(IDLE_SECS)),
        },
        per_source: Default::default(),
    }
}

pub fn mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": {"field": "kind"},
        "event_time": {"field": "ts", "formats": ["rfc3339"]},
        "entities": [
            {"type": "user", "field": "user"},
            {"type": "host", "field": "host", "required": true},
            {"type": "destination", "field": "dst"}
        ],
        "identity": {"basis": "auto", "native_id_field": "uid"}
    }))
    .unwrap()
}

#[derive(Debug, Clone)]
pub struct Line {
    pub text: String,
    pub event_time: Option<DateTime<Utc>>,
    pub rejected: bool,
}

pub struct Fixture {
    pub lines: Vec<Line>,
    pub unique_events: u64,
    pub rejected: u64,
    pub duplicates: u64,
}

impl Fixture {
    pub fn text(&self) -> String {
        let mut s = String::new();
        for l in &self.lines {
            s.push_str(&l.text);
            s.push('\n');
        }
        s
    }

    pub fn write(&self, path: &Path) {
        std::fs::write(path, self.text()).unwrap();
    }
}

pub fn fixture() -> Fixture {
    let users = ["alice", "bob", "carol", "dave", "erin"];
    let hosts = ["h01", "h02", "h03", "h04", "h05", "h06", "h07"];
    let dsts = ["10.0.0.1", "10.0.0.2", "192.168.1.9", "8.8.8.8"];
    let mut lines = Vec::new();
    for i in 0..300i64 {
        let mut secs = i * 10;
        if i >= 150 {
            secs += 1800;
        }
        if i % 13 == 5 {
            secs -= 60;
        }
        if [100, 200, 250].contains(&i) {
            secs -= 600;
        }
        let et = t0() + chrono::Duration::seconds(secs);
        let ts = et.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let rec = if i % 3 == 0 {
            json!({
                "uid": format!("r{i:04}"), "ts": ts, "kind": "network.flow",
                "user": users[i as usize % 5], "host": hosts[i as usize % 7],
                "dst": dsts[i as usize % 4], "bytes": 1000 + i * 37, "proto": "tcp"
            })
        } else {
            json!({
                "uid": format!("r{i:04}"), "ts": ts, "kind": "auth.login",
                "user": users[i as usize % 5], "host": hosts[i as usize % 7],
                "result": if i % 11 == 0 { "fail" } else { "ok" }
            })
        };
        let text = serde_json::to_string(&rec).unwrap();
        lines.push(Line {
            text: text.clone(),
            event_time: Some(et),
            rejected: false,
        });
        if i == 42 {
            lines.push(Line {
                text,
                event_time: Some(et),
                rejected: false,
            });
        }
        if i == 77 {
            lines.push(Line {
                text: r#"{"uid": "r_bad", "ts": "2026-12-01T08:13:00Z", "kind": "#.into(),
                event_time: None,
                rejected: true,
            });
        }
        if i == 120 {
            lines.push(Line {
                text: r#"{"uid":"r_nots","kind":"auth.login","user":"bob","host":"h01"}"#.into(),
                event_time: None,
                rejected: true,
            });
        }
    }
    Fixture {
        lines,
        unique_events: 300,
        rejected: 2,
        duplicates: 1,
    }
}

pub fn without_ingest(e: &Event) -> Event {
    let mut e = e.clone();
    e.ingest_time = DateTime::UNIX_EPOCH;
    e
}

pub fn clock_at(t: DateTime<Utc>) -> (ManualClock, SharedClock) {
    let c = ManualClock::new(t);
    let s: SharedClock = Arc::new(c.clone());
    (c, s)
}

pub struct Live {
    pub clock: ManualClock,
    pub shared_clock: SharedClock,
    pub store: Store,
    pub metrics: Arc<PipelineMetrics>,
    pub sink: Arc<StreamEventSink>,
    pub recorder: Arc<EventRecorder>,
    pub archive: Arc<ArchiveRecorder>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<EventPipeline>,
}

pub struct LiveResult {
    pub recording: Recording,
    pub archive_path: PathBuf,
    pub entity_digest: String,
    pub watermark_digest: String,
    pub watermarks: WatermarkTracker,
    pub metrics: PipelineMetricsSnapshot,
}

impl Live {
    pub async fn start(
        stream: Option<Arc<dyn EventStream>>,
        start: DateTime<Utc>,
        archive_path: PathBuf,
    ) -> Live {
        let (clock, shared_clock) = clock_at(start);
        let stream = stream.unwrap_or_else(|| {
            Arc::new(sfd_stream::InProcessStream::new(shared_clock.clone())) as Arc<dyn EventStream>
        });
        let store = Store::open_temporary(shared_clock.clone()).await.unwrap();
        let metrics = Arc::new(PipelineMetrics::new());
        let mut config = PipelineConfig::new(tenant(), ConsumerName::new(CONSUMER).unwrap());
        config.watermarks = watermark_config();
        config.fetch_wait = Duration::from_millis(20);
        let sink = Arc::new(
            StreamEventSink::new(
                tenant(),
                Arc::clone(&stream),
                store.clone(),
                Some(&config.events_stream),
                Arc::clone(&metrics),
            )
            .await
            .unwrap(),
        );
        let recorder = Arc::new(EventRecorder::new("live").unwrap());
        let archive = Arc::new(ArchiveRecorder::new("live", archive_path).unwrap());
        let processors: Vec<Arc<dyn EventProcessor>> = vec![
            Arc::new(EntityActivity::new()),
            recorder.clone(),
            archive.clone(),
        ];
        let mut pipeline = EventPipeline::new(
            config,
            stream,
            store.clone(),
            shared_clock.clone(),
            processors,
            Arc::clone(&metrics),
        )
        .await
        .unwrap();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            pipeline.run(token).await.unwrap();
            pipeline
        });
        Live {
            clock,
            shared_clock,
            store,
            metrics,
            sink,
            recorder,
            archive,
            shutdown,
            task,
        }
    }

    pub async fn wait_for(&self, what: &str, cond: impl Fn(&PipelineMetricsSnapshot) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let m = self.metrics.snapshot();
            if cond(&m) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {m:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    pub async fn finish(self, events: u64, gaps_before_trailing: u64) -> LiveResult {
        self.finish_sources(events, gaps_before_trailing, 1).await
    }

    pub async fn finish_sources(
        self,
        events: u64,
        gaps_before_trailing: u64,
        sources: u64,
    ) -> LiveResult {
        self.wait_for("all events processed", |m| m.events_processed == events)
            .await;
        self.wait_for("gaps", |m| m.data_gaps >= gaps_before_trailing)
            .await;
        self.clock
            .advance_by(chrono::Duration::seconds(IDLE_SECS as i64));
        self.wait_for("trailing data gap", |m| {
            m.data_gaps == gaps_before_trailing + sources
        })
        .await;
        self.shutdown.cancel();
        let pipeline = self.task.await.unwrap();
        self.archive.seal(&self.store, &tenant()).await.unwrap();
        let recording = self
            .recorder
            .committed(&self.store, &tenant())
            .await
            .unwrap();
        let entity_digest = namespace_digest(&self.store, &tenant(), EntityActivity::NAMESPACE)
            .await
            .unwrap();
        let watermark_digest =
            namespace_digest(&self.store, &tenant(), pipeline.watermark_namespace())
                .await
                .unwrap();
        LiveResult {
            recording,
            archive_path: self.archive.path().to_path_buf(),
            entity_digest,
            watermark_digest,
            watermarks: pipeline.watermarks().clone(),
            metrics: self.metrics.snapshot(),
        }
    }
}

pub fn default_classification() -> Classification {
    Classification::Internal
}

pub fn records(lines: &[Line]) -> Vec<Value> {
    lines
        .iter()
        .filter_map(|l| serde_json::from_str(&l.text).ok())
        .collect()
}

pub struct NatsServer {
    child: Child,
    pub url: String,
    _store: tempfile::TempDir,
}

fn find_nats_server() -> Option<PathBuf> {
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

pub fn loud(msg: &str) {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "{msg}");
    let _ = err.flush();
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap()
}

impl NatsServer {
    pub async fn start(test: &str) -> Option<Self> {
        let Some(bin) = find_nats_server() else {
            loud(&format!(
                "SKIPPED {test}: nats-server not found on PATH (install it or set NATS_SERVER_BIN)"
            ));
            return None;
        };
        for _attempt in 0..5 {
            let store = tempfile::tempdir().unwrap();
            let port = free_port();
            let child = Command::new(&bin)
                .args(["-js", "-a", "127.0.0.1", "-p", &port.to_string(), "-sd"])
                .arg(store.path())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut server = NatsServer {
                child,
                url: format!("nats://127.0.0.1:{port}"),
                _store: store,
            };
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = server.child.try_wait() {
                    break; // lost the port race; retry
                }
                if let Ok(client) = async_nats::connect(&server.url).await {
                    let js = async_nats::jetstream::new(client);
                    if js.query_account().await.is_ok() {
                        return Some(server);
                    }
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            drop(server);
        }
        panic!("nats-server at {} did not become ready", bin.display());
    }
}

impl Drop for NatsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn syslog_config(capture: Option<&Path>) -> sfd_ingest::syslog::SyslogConfig {
    let mut v = json!({
        "tcp": "127.0.0.1:0",
        "limits": {"batch_max_delay_ms": 10},
        "retry": {"initial_backoff_ms": 1, "max_backoff_ms": 5}
    });
    if let Some(p) = capture {
        v["capture"] = json!({"path": p});
    }
    serde_json::from_value(v).unwrap()
}

pub fn write_syslog_capture(
    path: &Path,
    source: &str,
    cfg: &sfd_ingest::syslog::SyslogConfig,
    messages: &[(String, DateTime<Utc>)],
) {
    let header = sfd_ingest::capture::CaptureHeader {
        sfd_capture: sfd_ingest::capture::CAPTURE_FORMAT_VERSION,
        transport: sfd_ingest::capture::CaptureTransport::Syslog,
        source_id: source.to_owned(),
        config_hash: sfd_ingest::capture::ReplayConfig::Syslog(cfg.clone()).config_hash(),
        classification: Classification::Internal,
        note: sfd_ingest::capture::CAPTURE_NOTE.to_owned(),
    };
    let mut text = serde_json::to_string(&header).unwrap();
    text.push('\n');
    for (i, (m, at)) in messages.iter().enumerate() {
        text.push_str(
            &json!({
                "data": b64(m.as_bytes()),
                "transport": "tcp",
                "peer": "127.0.0.1:40000",
                "sequence": i + 1,
                "received_at": at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            })
            .to_string(),
        );
        text.push('\n');
    }
    std::fs::write(path, text).unwrap();
}
