mod common;

use std::sync::Arc;

use common::*;
use serde_json::{Value, json};
use sfd_contracts::{Classification, Event};
use sfd_core::source::{Source, SourceError, SourcePosition};
use sfd_ingest::capture::{
    CaptureError, CaptureReader, CaptureReplay, CaptureTransport, ReplayConfig, capture_files,
};
use sfd_ingest::kafka::{KafkaConfig, KafkaPosition, KafkaSource};
use sfd_ingest::nats::{NatsConfig, NatsSource};
use sfd_ingest::netpolicy::LoopbackOnlyApprover;
use sfd_ingest::syslog::{SyslogConfig, SyslogSource};
use sfd_ingest::test_support::kafka::{TestKafka, TestRecord};
use sfd_ingest::test_support::nats::NatsServer;
use sfd_ingest::test_support::syslog::{Framing, send_tcp, send_udp};

async fn replay(path: &std::path::Path, cfg: ReplayConfig, source: &str) -> Vec<Event> {
    let pipelines = cfg
        .pipelines(tenant(), source_id(source), Classification::Internal, None)
        .unwrap();
    let items: Vec<_> = CaptureReplay::open(path, cfg)
        .unwrap()
        .map(|i| {
            let i = i.unwrap();
            (pipelines.get(&i.route).clone(), i.record)
        })
        .collect();
    replay_records(items).await
}

fn header(path: &std::path::Path) -> sfd_ingest::capture::CaptureHeader {
    let f = std::io::BufReader::new(std::fs::File::open(path).unwrap());
    CaptureReader::new(f).unwrap().header().clone()
}

fn syslog_cfg(capture: Value) -> SyslogConfig {
    serde_json::from_value(json!({
        "udp": "127.0.0.1:0", "tcp": "127.0.0.1:0",
        "rfc3164": {"timezone": "+05:30"},
        "limits": {"batch_max_delay_ms": 10},
        "retry": {"initial_backoff_ms": 1, "max_backoff_ms": 5},
        "capture": capture
    }))
    .unwrap()
}

struct SyslogRun {
    sink: Arc<FakeSink>,
    health: Arc<sfd_ingest::health::SourceHealth>,
    metrics: Arc<sfd_ingest::IngestMetrics>,
}

async fn syslog_run(cfg: SyslogConfig, udp: &[&str], tcp: &[&str], expect: usize) -> SyslogRun {
    let src = SyslogSource::bind(source_id("syslog"), cfg, None, None)
        .await
        .unwrap();
    let (u, t) = (src.udp_addr().unwrap(), src.tcp_addr().unwrap());
    let (health, metrics) = (src.health(), src.metrics());
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
    for m in udp {
        send_udp(u, &[m.as_bytes()]).await.unwrap();
        // Datagrams and the TCP stream race; keep a stable order for the comparison.
        wait_until("udp", || {
            sink.events().len() + metrics.snapshot().records_rejected as usize > 0
        })
        .await;
    }
    let tcp: Vec<&[u8]> = tcp.iter().map(|m| m.as_bytes()).collect();
    send_tcp(t, Framing::OctetCounting, &tcp).await.unwrap();
    wait_until("syslog events", || sink.events().len() >= expect).await;
    token.cancel();
    task.await.unwrap().unwrap();
    SyslogRun {
        sink,
        health,
        metrics,
    }
}

const BSD: &str = "<34>Dec 12 06:00:01 fw1 sshd[4242]: Failed password for root";

#[tokio::test(flavor = "multi_thread")]
async fn syslog_capture_replays_to_the_live_events() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("syslog.jsonl");
    let cfg = syslog_cfg(json!({"path": path, "classification": "confidential"}));
    let r = syslog_run(
        cfg.clone(),
        &["<165>1 2026-12-12T06:00:00.003Z router1 app 42 ID47 - over udp"],
        // Identical BSD lines: occurrence numbering must replay too.
        &[
            BSD,
            BSD,
            BSD,
            "no pri at all",
            "<13>1 2026-12-12T06:00:09Z h a - - - \u{fffd}x",
        ],
        6,
    )
    .await;
    let live = r.sink.events();
    assert_eq!(live.len(), 6);

    let h = header(&path);
    assert_eq!(h.transport, CaptureTransport::Syslog);
    assert_eq!(h.source_id, "syslog");
    assert_eq!(h.classification, Classification::Confidential);
    assert_eq!(
        h.config_hash,
        ReplayConfig::Syslog(cfg.clone()).config_hash()
    );
    let cap = r.health.snapshot().capture.unwrap();
    assert_eq!((cap.records_written, cap.records_dropped), (6, 0));

    assert_eq!(
        replay(&path, ReplayConfig::Syslog(cfg), "syslog").await,
        live
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn syslog_capture_rotates_and_replays_across_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rot.jsonl");
    let cfg = syslog_cfg(json!({"path": path, "max_file_bytes": 4096, "keep_files": 100}));
    let lines: Vec<String> = (0..120)
        .map(|i| {
            format!(
                "<13>1 2026-12-12T06:00:{:02}Z host-{i} app - - - message number {i}",
                i % 60
            )
        })
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let r = syslog_run(cfg.clone(), &[], &refs, 120).await;
    let live = r.sink.events();
    let files = capture_files(&path);
    assert!(files.len() > 2, "{files:?}");
    let cap = r.health.snapshot().capture.unwrap();
    assert_eq!(cap.records_written, 120);
    assert!(cap.files_rotated >= 2);
    assert_eq!(
        replay(&path, ReplayConfig::Syslog(cfg), "syslog").await,
        live
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn capture_failure_never_blocks_ingestion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing-dir/cap.jsonl");
    let r = syslog_run(syslog_cfg(json!({"path": path})), &[], &[BSD, BSD, BSD], 3).await;
    assert_eq!(r.sink.events().len(), 3, "ingestion unaffected");
    let cap = r.health.snapshot().capture.unwrap();
    assert_eq!((cap.records_written, cap.records_dropped), (0, 3));
    assert!(cap.last_error.unwrap().contains("open"));
    assert_eq!(r.metrics.snapshot().capture_dropped, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_refuses_another_parsing_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("syslog.jsonl");
    let cfg = syslog_cfg(json!({"path": path}));
    syslog_run(cfg.clone(), &[], &[BSD], 1).await;
    let mut other = cfg.clone();
    other.rfc3164.timezone = "+00:00".into();
    match CaptureReplay::open(&path, ReplayConfig::Syslog(other)) {
        Err(CaptureError::ConfigMismatch { .. }) => {}
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("accepted"),
    }
    let kafka: KafkaConfig = serde_json::from_value(json!({
        "bootstrap": ["127.0.0.1:9092"], "topics": [{"name": "t", "format": {"otlp_json": {}}}]
    }))
    .unwrap();
    assert!(matches!(
        CaptureReplay::open(&path, ReplayConfig::Kafka(kafka)),
        Err(CaptureError::Transport { .. })
    ));
    let mut remapped = cfg.clone();
    remapped.mapping.payload = sfd_ingest::normalise::PayloadMode::Embed;
    assert!(CaptureReplay::open(&path, ReplayConfig::Syslog(remapped)).is_ok());
}

#[test]
fn reader_refuses_unknown_versions_and_fields() {
    let read = |text: &str| CaptureReader::new(std::io::Cursor::new(text.to_owned()));
    let header = |v: u32| {
        format!(
            r#"{{"sfd_capture":{v},"transport":"syslog","source_id":"s","config_hash":"sha256:{}","classification":"internal","note":"n"}}"#,
            "0".repeat(64)
        )
    };
    assert!(matches!(read(&header(2)), Err(CaptureError::Version(2))));
    let mut r = read(&format!(
        "{}\n{}\n",
        header(1),
        r#"{"data":"aGk=","transport":"udp","peer":"127.0.0.1:1","sequence":1,"received_at":"2026-12-12T06:00:00Z","extra":1}"#
    ))
    .unwrap();
    assert!(matches!(
        r.next_message(),
        Err(CaptureError::Format { line: 2, .. })
    ));
    let mut r = read(&format!(
        "{}\n{}\n",
        header(1),
        r#"{"data":"not base64!","transport":"udp","peer":"127.0.0.1:1","sequence":1,"received_at":"2026-12-12T06:00:00Z"}"#
    ))
    .unwrap();
    assert!(matches!(
        r.next_message(),
        Err(CaptureError::Format { line: 2, .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn kafka_capture_replays_to_the_live_events() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kafka.jsonl");
    let kafka = TestKafka::start().await.unwrap();
    kafka.create_topic("events", 1);
    let mut records: Vec<TestRecord> = (0..4)
        .map(|i| {
            TestRecord::json(&record(i))
                .key(vec![0xff, i as u8])
                .header("trace", "abc")
                .null_header("empty")
                .timestamp_ms(1_765_519_200_000 + i as i64)
        })
        .collect();
    records.push(TestRecord::tombstone().key("gone"));
    records.push(TestRecord::value("not json"));
    kafka.produce("events", 0, &records).await.unwrap();
    let cfg: KafkaConfig = serde_json::from_value(json!({
        "bootstrap": [kafka.bootstrap()],
        "topics": [{"name": "events", "format": {"json": serde_json::to_value(mapping()).unwrap()}}],
        "metadata_field": "@kafka",
        "limits": {"poll_timeout_ms": 100, "metadata_refresh_ms": 500, "connect_timeout_ms": 2000, "request_timeout_ms": 5000},
        "retry": {"initial_backoff_ms": 10, "max_backoff_ms": 200},
        "capture": {"path": path}
    }))
    .unwrap();
    let src = KafkaSource::new(
        source_id("kafka"),
        cfg.clone(),
        Arc::new(LoopbackOnlyApprover),
        None,
    )
    .unwrap();
    let (metrics, health) = (src.metrics(), src.health());
    let sink = FakeSink::new();
    let c = ctx(&clock(), Vec::<SourcePosition>::new());
    let token = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
    wait_until("all six records consumed", || {
        sink.batches()
            .iter()
            .filter_map(|b| b.position.clone())
            .any(|p| KafkaPosition::decode(&p).unwrap().next_offset == 6)
    })
    .await;
    token.cancel();
    task.await.unwrap().unwrap();
    let live = sink.events();
    assert_eq!(live.len(), 4);
    assert_eq!(metrics.snapshot().records_rejected, 2);
    assert_eq!(health.snapshot().capture.unwrap().records_written, 6);
    assert_eq!(header(&path).transport, CaptureTransport::Kafka);
    assert_eq!(replay(&path, ReplayConfig::Kafka(cfg), "kafka").await, live);
}

fn nats_cfg(url: &str, mode: Value, path: &std::path::Path) -> NatsConfig {
    let mut v = json!({
        "servers": [url],
        "metadata_field": "@nats",
        "limits": {"batch_max_delay_ms": 20, "fetch_expires_ms": 200, "progress_interval_ms": 300},
        "retry": {"initial_backoff_ms": 20, "max_backoff_ms": 200},
        "capture": {"path": path}
    });
    for (k, x) in mode.as_object().unwrap() {
        v[k] = x.clone();
    }
    serde_json::from_value(v).unwrap()
}

async fn nats_live(cfg: NatsConfig, expect: usize, publish: impl AsyncFnOnce()) -> Vec<Event> {
    let src =
        NatsSource::new(source_id("nats"), cfg, Arc::new(LoopbackOnlyApprover), None).unwrap();
    let health = src.health();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
    wait_until("connected", || {
        health.snapshot().state == sfd_ingest::health::SourceState::Running
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    publish().await;
    wait_until("nats events", || sink.events().len() >= expect).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    token.cancel();
    let r: Result<(), SourceError> = task.await.unwrap();
    r.unwrap();
    sink.events()
}

#[tokio::test(flavor = "multi_thread")]
async fn nats_jetstream_capture_replays_to_the_live_events() {
    let Some(server) = NatsServer::start("nats_jetstream_capture").await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("js.jsonl");
    let js = async_nats::jetstream::new(async_nats::connect(&server.url).await.unwrap());
    js.create_stream(async_nats::jetstream::stream::Config {
        name: "TELEMETRY".into(),
        subjects: vec!["zeek.>".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let mapping = serde_json::to_value(mapping()).unwrap();
    let cfg = nats_cfg(
        &server.url,
        json!({"jetstream": {"stream": "TELEMETRY", "consumer": "sfd", "create_consumer": true,
                "routes": [{"subject": "zeek.conn", "format": {"json": mapping}}]},
               "time_fallback": "message_timestamp"}),
        &path,
    );
    let live = nats_live(cfg.clone(), 3, async || {
        for i in 0..3 {
            let mut h = async_nats::HeaderMap::new();
            h.insert("x-tenant", "a");
            h.append("x-hop", "one");
            h.append("x-hop", "two");
            js.publish_with_headers("zeek.conn", h, record(i).to_string().into())
                .await
                .unwrap()
                .await
                .unwrap();
        }
        js.publish("zeek.dns", "{}".into())
            .await
            .unwrap()
            .await
            .unwrap();
        js.publish("zeek.conn", "{broken".into())
            .await
            .unwrap()
            .await
            .unwrap();
    })
    .await;
    assert_eq!(live.len(), 3);
    assert_eq!(
        live[0].attributes["@nats"]["headers"]["x-hop"],
        json!(["one", "two"])
    );
    assert_eq!(replay(&path, ReplayConfig::Nats(cfg), "nats").await, live);
}

#[tokio::test(flavor = "multi_thread")]
async fn nats_core_capture_replays_to_the_live_events() {
    let Some(server) = NatsServer::start("nats_core_capture").await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.jsonl");
    let mapping = serde_json::to_value(mapping()).unwrap();
    let cfg = nats_cfg(
        &server.url,
        json!({"core": {"routes": [
            {"subject": "app.json", "format": {"json": mapping}},
            {"subject": "app.>", "format": {"text": {"kind": "app.line", "event_time": {"field": "time", "missing": "ingest_time"}}}}
        ]}}),
        &path,
    );
    let url = server.url.clone();
    let live = nats_live(cfg.clone(), 4, async || {
        let c = async_nats::connect(&url).await.unwrap();
        for i in 0..2 {
            c.publish("app.json", record(i).to_string().into())
                .await
                .unwrap();
        }
        c.flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        for line in ["first line", "second line"] {
            c.publish("app.text", line.into()).await.unwrap();
        }
        c.flush().await.unwrap();
    })
    .await;
    assert_eq!(live.len(), 4);
    assert_eq!(replay(&path, ReplayConfig::Nats(cfg), "nats").await, live);
}

struct Endless {
    prefix: Vec<u8>,
    fill: u8,
    read: Arc<std::sync::atomic::AtomicU64>,
    limit: u64,
}

impl std::io::Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::sync::atomic::Ordering;
        let done = self.read.load(Ordering::Relaxed);
        if done >= self.limit {
            return Ok(0);
        }
        let n = buf.len().min((self.limit - done) as usize);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            let at = done as usize + i;
            *b = self.prefix.get(at).copied().unwrap_or(self.fill);
        }
        self.read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

fn endless(
    prefix: &[u8],
) -> (
    std::io::BufReader<Endless>,
    Arc<std::sync::atomic::AtomicU64>,
) {
    let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
    (
        std::io::BufReader::new(Endless {
            prefix: prefix.to_vec(),
            fill: b'a',
            read: read.clone(),
            // A safety stop far above the bound, so an unbounded reader fails the test instead of
            // exhausting memory.
            limit: 64 * 1024 * 1024,
        }),
        read,
    )
}

#[test]
fn an_endless_header_line_is_refused_at_the_bound() {
    let (r, read) = endless(b"");
    match CaptureReader::with_max_line(r, 1024 * 1024) {
        Err(CaptureError::LineTooLong { line: 1, max, .. }) => assert_eq!(max, 1024 * 1024),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("accepted"),
    }
    let n = read.load(std::sync::atomic::Ordering::Relaxed);
    assert!(n <= 1024 * 1024 + 16 * 1024, "read {n} bytes");
}

#[test]
fn an_endless_message_line_is_refused_at_the_bound() {
    let header = format!(
        "{}\n",
        serde_json::json!({"sfd_capture": 1, "transport": "syslog", "source_id": "s",
            "config_hash": format!("sha256:{}", "0".repeat(64)), "classification": "internal",
            "note": "n"})
    );
    let (r, read) = endless(header.as_bytes());
    let mut reader = CaptureReader::with_max_line(r, 256 * 1024).unwrap();
    assert!(matches!(
        reader.next_message(),
        Err(CaptureError::LineTooLong { line: 2, .. })
    ));
    let n = read.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        n <= 256 * 1024 + header.len() as u64 + 16 * 1024,
        "read {n} bytes"
    );
}

#[cfg(unix)]
#[test]
fn a_device_is_not_a_capture() {
    let cfg: SyslogConfig = serde_json::from_value(json!({"tcp": "127.0.0.1:0"})).unwrap();
    match CaptureReplay::open(
        std::path::Path::new("/dev/zero"),
        ReplayConfig::Syslog(cfg.clone()),
    ) {
        Err(CaptureError::Io { error, .. }) => {
            assert!(error.contains("not a regular file"), "{error}")
        }
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("accepted"),
    }
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        CaptureReplay::open_limited(dir.path(), ReplayConfig::Syslog(cfg), 1024),
        Err(CaptureError::Io { .. })
    ));
}
