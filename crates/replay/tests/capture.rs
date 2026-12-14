mod support;

use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::json;
use sfd_contracts::SourceId;
use sfd_core::source::{SharedEventSink, Source, SourceContext};
use sfd_core::{EntityActivity, EventProcessor, Timeliness};
use sfd_ingest::kafka::{KafkaConfig, KafkaSource};
use sfd_ingest::nats::{NatsConfig, NatsSource};
use sfd_ingest::netpolicy::LoopbackOnlyApprover;
use sfd_ingest::syslog::SyslogSource;
use sfd_ingest::test_support::kafka::{TestKafka, TestRecord};
use sfd_ingest::test_support::nats::NatsServer;
use sfd_ingest::test_support::syslog::{Framing, send_tcp};
use sfd_replay::{
    CaptureInput, CaptureSourceConfig, EventRecorder, ProcessorPin, Recording, ReplayError,
    ReplayInput, ReplayManifest, ReplayOptions, ReplayReport, RunEnd, start_replay,
};
use support::*;
use tokio_util::sync::CancellationToken;

fn context(live: &Live) -> SourceContext {
    SourceContext {
        tenant_id: tenant(),
        clock: live.shared_clock.clone(),
        default_classification: default_classification(),
        resume: Vec::new(),
        shutdown: CancellationToken::new(),
    }
}

async fn replay_capture(
    source: &str,
    path: &Path,
    config: CaptureSourceConfig,
) -> Result<(ReplayReport, Recording), ReplayError> {
    let mut input = CaptureInput::pin(SourceId::new(source).unwrap(), path, config)?;
    input.default_classification = default_classification();
    let mut m = ReplayManifest::new(tenant(), vec![ReplayInput::Capture(Box::new(input))]);
    m.lateness = watermark_config();
    m.clock.end = RunEnd::AllIdle;
    m.processors = vec![
        ProcessorPin::new("entity_activity", "1"),
        ProcessorPin::new("recorder:r", "1"),
    ];
    m.digest_namespaces = vec![EntityActivity::NAMESPACE.into()];
    let reparsed = ReplayManifest::from_json(&serde_json::to_vec(&m).unwrap()).unwrap();
    assert_eq!(reparsed.hash(), m.hash());
    let recorder = Arc::new(EventRecorder::new("r").unwrap());
    let processors: Vec<Arc<dyn EventProcessor>> =
        vec![Arc::new(EntityActivity::new()), recorder.clone()];
    let run = start_replay(&m, processors, ReplayOptions::default()).await?;
    let rec = recorder
        .committed(run.sandbox().store(), &tenant())
        .await
        .unwrap();
    Ok((run.close().await?, rec))
}

fn assert_same(live: &LiveResult, live_rejected: u64, replay: &(ReplayReport, Recording)) {
    let (report, rec) = replay;
    let events = |r: &Recording| r.events.iter().map(|c| c.event.clone()).collect::<Vec<_>>();
    assert_eq!(events(&live.recording), events(rec));
    let flags = |r: &Recording| {
        r.events
            .iter()
            .map(|c| c.timeliness)
            .collect::<Vec<Timeliness>>()
    };
    assert_eq!(flags(&live.recording), flags(rec));
    assert_eq!(live.recording.gaps, rec.gaps);
    assert_eq!(
        live.entity_digest,
        report.state_digests[EntityActivity::NAMESPACE]
    );
    assert_eq!(report.counts.records_rejected, live_rejected);
    assert_eq!(report.inputs[0].mode, "capture");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_syslog_capture_replays_to_the_live_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("syslog.capture");
    let cfg = syslog_config(Some(&path));
    let live = Live::start(None, t0(), dir.path().join("live.archive")).await;
    let src = SyslogSource::bind(SourceId::new("syslog-in").unwrap(), cfg.clone(), None, None)
        .await
        .unwrap();
    let addr = src.tcp_addr().unwrap();
    let metrics = src.metrics();
    let ctx = context(&live);
    let stop = ctx.shutdown.clone();
    let sink: SharedEventSink = live.sink.clone();
    let task = tokio::spawn(Box::new(src).run(ctx, sink));
    let bsd = "<34>Dec  1 08:00:01 fw1 sshd[4242]: Failed password for root";
    let messages = [
        "<165>1 2026-12-01T08:00:00.003Z router1 app 42 ID47 - started",
        bsd,
        bsd,
        "<13>1 2026-12-01T08:00:09Z h1 app - - - done",
    ];
    let bytes: Vec<&[u8]> = messages.iter().map(|m| m.as_bytes()).collect();
    send_tcp(addr, Framing::OctetCounting, &bytes)
        .await
        .unwrap();
    live.wait_for("syslog events", |m| m.events_processed >= 4)
        .await;
    stop.cancel();
    task.await.unwrap().unwrap();
    let rejected = metrics.snapshot().records_rejected;
    let live = live.finish(4, 0).await;

    let replay = replay_capture("syslog-in", &path, CaptureSourceConfig::Syslog(cfg))
        .await
        .unwrap();
    assert_same(&live, rejected, &replay);
    assert_eq!(replay.1.events.len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kafka_capture_replays_to_the_live_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kafka.capture");
    let kafka = TestKafka::start().await.unwrap();
    kafka.create_topic("events", 1);
    let mut records: Vec<TestRecord> = records(4)
        .iter()
        .enumerate()
        .map(|(i, r)| {
            TestRecord::json(r)
                .key(vec![0xff, i as u8])
                .header("trace", "abc")
                .timestamp_ms(1_796_112_000_000 + i as i64)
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
    let live = Live::start(None, t0(), dir.path().join("live.archive")).await;
    let src = KafkaSource::new(
        SourceId::new("kafka-in").unwrap(),
        cfg.clone(),
        Arc::new(LoopbackOnlyApprover),
        None,
    )
    .unwrap();
    let metrics = src.metrics();
    let ctx = context(&live);
    let stop = ctx.shutdown.clone();
    let sink: SharedEventSink = live.sink.clone();
    let task = tokio::spawn(Box::new(src).run(ctx, sink));
    wait_real("six kafka records", || {
        metrics.snapshot().records_received >= 6
    })
    .await;
    live.wait_for("kafka events", |m| m.events_processed >= 4)
        .await;
    stop.cancel();
    task.await.unwrap().unwrap();
    let rejected = metrics.snapshot().records_rejected;
    assert_eq!(rejected, 2, "the tombstone and the non-JSON value");
    let live = live.finish(4, 0).await;

    let replay = replay_capture("kafka-in", &path, CaptureSourceConfig::Kafka(cfg))
        .await
        .unwrap();
    assert_same(&live, rejected, &replay);
    assert!(
        replay.0.rejections.iter().all(|r| r
            .item
            .as_deref()
            .is_some_and(|i| i.contains("kafka:events"))),
        "{:?}",
        replay.0.rejections
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nats_jetstream_capture_replays_to_the_live_run() {
    let Some(server) = NatsServer::start("replay::a_nats_jetstream_capture_replays").await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nats.capture");
    let js = async_nats::jetstream::new(async_nats::connect(&server.url).await.unwrap());
    js.create_stream(async_nats::jetstream::stream::Config {
        name: "TELEMETRY".into(),
        subjects: vec!["auth.>".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let cfg: NatsConfig = serde_json::from_value(json!({
        "servers": [server.url],
        "jetstream": {"stream": "TELEMETRY", "consumer": "sfd", "create_consumer": true,
            "routes": [{"subject": "auth.events", "format": {"json": serde_json::to_value(mapping()).unwrap()}}]},
        "time_fallback": "message_timestamp",
        "metadata_field": "@nats",
        "limits": {"batch_max_delay_ms": 20, "fetch_expires_ms": 200, "progress_interval_ms": 300},
        "retry": {"initial_backoff_ms": 20, "max_backoff_ms": 200},
        "capture": {"path": path}
    }))
    .unwrap();
    let live = Live::start(None, t0(), dir.path().join("live.archive")).await;
    let src = NatsSource::new(
        SourceId::new("nats-in").unwrap(),
        cfg.clone(),
        Arc::new(LoopbackOnlyApprover),
        None,
    )
    .unwrap();
    let metrics = src.metrics();
    let health = src.health();
    let ctx = context(&live);
    let stop = ctx.shutdown.clone();
    let sink: SharedEventSink = live.sink.clone();
    let task = tokio::spawn(Box::new(src).run(ctx, sink));
    wait_real("nats source running", || {
        health.snapshot().state == sfd_ingest::health::SourceState::Running
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    for r in records(3) {
        js.publish("auth.events", r.to_string().into())
            .await
            .unwrap()
            .await
            .unwrap();
    }
    for (subject, body) in [("auth.other", "{}"), ("auth.events", "{broken")] {
        js.publish(subject, body.into())
            .await
            .unwrap()
            .await
            .unwrap();
    }
    live.wait_for("nats events", |m| m.events_processed >= 3)
        .await;
    wait_real("the broken payload", || {
        metrics.snapshot().records_rejected >= 1
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    stop.cancel();
    let r: Result<(), sfd_core::source::SourceError> = task.await.unwrap();
    r.unwrap();
    let rejected = metrics.snapshot().records_rejected;
    let live = live.finish(3, 0).await;

    let replay = replay_capture("nats-in", &path, CaptureSourceConfig::Nats(cfg))
        .await
        .unwrap();
    assert_same(&live, rejected, &replay);
    drop(server);
}

fn records(n: usize) -> Vec<serde_json::Value> {
    (0..n)
        .map(|i| {
            json!({
                "uid": format!("c{i:03}"),
                "ts": (t0() + chrono::Duration::seconds(i as i64 * 10)).to_rfc3339(),
                "kind": "auth.login",
                "user": format!("user{}", i % 2),
                "host": format!("h{:02}", i % 3),
            })
        })
        .collect()
}

async fn wait_real(what: &str, cond: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !cond() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

fn hand_capture(path: &Path, cfg: &sfd_ingest::syslog::SyslogConfig) {
    let at = |s: i64| -> DateTime<Utc> { t0() + chrono::Duration::seconds(s) };
    let messages: Vec<(String, DateTime<Utc>)> = (0..5)
        .map(|i| {
            (
                format!(
                    "<13>1 2026-12-01T08:00:{:02}Z h{i} app - - - message {i}",
                    i * 10
                ),
                at(i * 10 + 1),
            )
        })
        .collect();
    write_syslog_capture(path, "syslog-in", cfg, &messages);
}

#[tokio::test]
async fn tampered_or_mismatched_captures_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hand.capture");
    let cfg = syslog_config(None);
    hand_capture(&path, &cfg);

    let (report, rec) =
        replay_capture("syslog-in", &path, CaptureSourceConfig::Syslog(cfg.clone()))
            .await
            .unwrap();
    assert_eq!(rec.events.len(), 5);
    assert_eq!(report.counts.records_rejected, 0);
    assert_eq!(
        rec.events[2].event.ingest_time,
        t0() + chrono::Duration::seconds(21),
        "the recorded receive time is the ingest time"
    );

    let mut other = cfg.clone();
    other.rfc3164.timezone = "+05:30".into();
    let err = replay_capture("syslog-in", &path, CaptureSourceConfig::Syslog(other))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ReplayError::Manifest(m) if m.contains("parsing configuration")),
        "{err}"
    );

    let err = replay_capture(
        "other-source",
        &path,
        CaptureSourceConfig::Syslog(cfg.clone()),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, ReplayError::Manifest(m) if m.contains("recorded by source")),
        "{err}"
    );

    let mut input = CaptureInput::pin(
        SourceId::new("syslog-in").unwrap(),
        &path,
        CaptureSourceConfig::Syslog(cfg.clone()),
    )
    .unwrap();
    input.default_classification = default_classification();
    let mut m = ReplayManifest::new(tenant(), vec![ReplayInput::Capture(Box::new(input))]);
    m.lateness = watermark_config();
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("08:00:31", "08:00:32");
    std::fs::write(&path, text).unwrap();
    let err = start_replay(&m, Vec::new(), ReplayOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, ReplayError::FixtureChanged { .. }), "{err}");

    hand_capture(&path, &cfg);
    let m2 = {
        let input = CaptureInput::pin(
            SourceId::new("syslog-in").unwrap(),
            &path,
            CaptureSourceConfig::Syslog(cfg.clone()),
        )
        .unwrap();
        let mut m = ReplayManifest::new(tenant(), vec![ReplayInput::Capture(Box::new(input))]);
        m.lateness = watermark_config();
        m
    };
    std::fs::copy(&path, dir.path().join("hand.capture.1")).unwrap();
    let err = start_replay(&m2, Vec::new(), ReplayOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ReplayError::Manifest(m) if m.contains("not the pinned")),
        "{err}"
    );
}
