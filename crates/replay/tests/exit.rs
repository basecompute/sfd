mod support;

use std::path::Path;
use std::sync::Arc;

use chrono::DateTime;
use sfd_contracts::Event;
use sfd_core::source::{SharedEventSink, Source, SourceContext};
use sfd_core::{DataGap, EntityActivity, EventProcessor, Timeliness, WatermarkTracker};
use sfd_ingest::{
    HttpIngestConfig, HttpSource, IngestMetricsSnapshot, JsonlConfig, JsonlMode, JsonlSource,
    LoopbackOnly, RecordFormat,
};
use sfd_replay::{
    ArchiveRecorder, ClockPolicy, EventRecorder, PinnedFile, ProcessorPin, RawFixtureInput,
    RecordedEventsInput, Recording, ReplayInput, ReplayManifest, ReplayOptions, ReplayReport,
    RunEnd, start_replay,
};
use sfd_stream::{EventStream, JetStreamConfig, JetStreamStream};
use support::*;
use tokio_util::sync::CancellationToken;

async fn live_http(
    stream: Option<Arc<dyn EventStream>>,
    fx: &Fixture,
    archive: &Path,
) -> (LiveResult, IngestMetricsSnapshot) {
    let live = Live::start(stream, t0(), archive.to_path_buf()).await;
    let mut cfg = HttpIngestConfig::new(mapping());
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    let http = HttpSource::bind(source(), cfg, Arc::new(LoopbackOnly)).unwrap();
    let url = format!("http://{}/v1/events", http.local_addr().unwrap());
    let ingest_metrics = http.metrics();
    let shutdown = CancellationToken::new();
    let ctx = SourceContext {
        tenant_id: tenant(),
        clock: live.shared_clock.clone(),
        default_classification: default_classification(),
        resume: Vec::new(),
        shutdown: shutdown.clone(),
    };
    let sink: SharedEventSink = live.sink.clone();
    let server = tokio::spawn(Box::new(http).run(ctx, sink));

    let client = reqwest::Client::new();
    for line in &fx.lines {
        if let Some(et) = line.event_time {
            live.clock.advance_to(et + chrono::Duration::seconds(3));
        }
        let resp = client
            .post(&url)
            .header("content-type", "application/x-ndjson")
            .body(line.text.clone())
            .send()
            .await
            .unwrap();
        let expected = if line.rejected { 422 } else { 200 };
        assert_eq!(resp.status().as_u16(), expected, "{}", line.text);
    }
    let result = live.finish(fx.unique_events, 1).await;
    shutdown.cancel();
    server.await.unwrap().unwrap();
    (result, ingest_metrics.snapshot())
}

async fn live_jsonl(
    fixture_path: &Path,
    fx: &Fixture,
    archive: &Path,
) -> (LiveResult, IngestMetricsSnapshot) {
    let start = t0() + chrono::Duration::hours(6);
    let live = Live::start(None, start, archive.to_path_buf()).await;
    let src = JsonlSource::new(
        source(),
        JsonlConfig {
            path: fixture_path.to_path_buf(),
            mode: JsonlMode::Bounded,
            poll_interval_ms: 250,
            format: RecordFormat::Json(Box::new(mapping())),
            limits: Default::default(),
            retry: Default::default(),
            lines: Default::default(),
            log_type_field: None,
        },
    )
    .unwrap();
    let ingest_metrics = src.metrics();
    let ctx = SourceContext {
        tenant_id: tenant(),
        clock: live.shared_clock.clone(),
        default_classification: default_classification(),
        resume: Vec::new(),
        shutdown: CancellationToken::new(),
    };
    let sink: SharedEventSink = live.sink.clone();
    Box::new(src).run(ctx, sink).await.unwrap();
    let result = live.finish(fx.unique_events, 0).await;
    (result, ingest_metrics.snapshot())
}

struct ReplayResult {
    report: ReplayReport,
    recording: Recording,
    watermarks: WatermarkTracker,
}

fn base_manifest(input: ReplayInput, recorder: &str) -> ReplayManifest {
    let mut m = ReplayManifest::new(tenant(), vec![input]);
    m.label = "pipeline exit".into();
    m.consumer = CONSUMER.into();
    m.lateness = watermark_config();
    m.processors = vec![
        ProcessorPin::new("entity_activity", "core-0.1.0"),
        ProcessorPin::new(format!("recorder:{recorder}"), "1"),
    ];
    m.digest_namespaces = vec![EntityActivity::NAMESPACE.into()];
    m
}

async fn replay(
    manifest: &ReplayManifest,
    recorder_name: &str,
    extra: Vec<Arc<dyn EventProcessor>>,
) -> ReplayResult {
    let recorder = Arc::new(EventRecorder::new(recorder_name).unwrap());
    let mut processors: Vec<Arc<dyn EventProcessor>> =
        vec![Arc::new(EntityActivity::new()), recorder.clone()];
    processors.extend(extra);
    let run = start_replay(manifest, processors, ReplayOptions::default())
        .await
        .unwrap();
    let store = run.sandbox().store().clone();
    let recording = recorder.committed(&store, &tenant()).await.unwrap();
    let watermarks = {
        let mut conn = store.read().await.unwrap();
        WatermarkTracker::load(
            &mut conn,
            &tenant(),
            Arc::new(watermark_config()),
            WatermarkTracker::namespace_for(CONSUMER),
        )
        .await
        .unwrap()
    };
    drop(store);
    let report = run.close().await.unwrap();
    ReplayResult {
        report,
        recording,
        watermarks,
    }
}

async fn replay_raw(fixture_path: &Path) -> ReplayResult {
    let input = ReplayInput::RawFixture(Box::new(RawFixtureInput {
        source_id: source(),
        fixture: PinnedFile::pin(fixture_path).unwrap(),
        mapping: mapping(),
        default_classification: default_classification(),
        ingest_delay_ms: None,
        max_line_bytes: 1024 * 1024,
    }));
    let mut m = base_manifest(input, "raw");
    m.clock = ClockPolicy {
        ingest_delay_ms: 1000,
        start: None,
        end: RunEnd::AllIdle,
    };
    replay(&m, "raw", Vec::new()).await
}

async fn replay_archive(archive: &Path, rearchive: &Path) -> ReplayResult {
    let input = ReplayInput::RecordedEvents(RecordedEventsInput {
        archive: PinnedFile::pin(archive).unwrap(),
    });
    let mut m = base_manifest(input, "arch");
    m.processors.push(ProcessorPin::new("archive:rearch", "1"));
    let rec = Arc::new(ArchiveRecorder::new("rearch", rearchive).unwrap());
    replay(&m, "arch", vec![rec]).await
}

fn events(r: &Recording) -> Vec<Event> {
    r.events.iter().map(|c| c.event.clone()).collect()
}

fn normalised(r: &Recording) -> Vec<Event> {
    r.events.iter().map(|c| without_ingest(&c.event)).collect()
}

fn flags(r: &Recording) -> Vec<Timeliness> {
    r.events.iter().map(|c| c.timeliness).collect()
}

/// The parts of a gap record that do not depend on ingest times.
fn gap_shape(
    g: &DataGap,
) -> (
    String,
    DateTime<chrono::Utc>,
    DateTime<chrono::Utc>,
    DateTime<chrono::Utc>,
    bool,
) {
    (
        g.source_id.to_string(),
        g.last_event_time,
        g.watermark_before,
        g.watermark_after,
        g.is_open(),
    )
}

type WmView = Vec<(
    String,
    DateTime<chrono::Utc>,
    DateTime<chrono::Utc>,
    Option<(DateTime<chrono::Utc>, DateTime<chrono::Utc>)>,
)>;

/// The parts of the persisted watermark state that do not depend on ingest times.
fn wm_shape(t: &WatermarkTracker) -> WmView {
    t.partitions()
        .map(|(s, p)| {
            (
                s.to_string(),
                p.max_event_time,
                p.watermark,
                p.open_gap
                    .as_ref()
                    .map(|g| (g.last_event_time, g.watermark_after)),
            )
        })
        .collect()
}

fn assert_live_http_matches(
    label: &str,
    a: &LiveResult,
    a_ingest: &IngestMetricsSnapshot,
    fx: &Fixture,
    r: &ReplayResult,
    ar: &ReplayResult,
    rearchive: &Path,
) {
    assert_eq!(a.recording.events.len() as u64, fx.unique_events, "{label}");
    assert_eq!(
        normalised(&a.recording),
        normalised(&r.recording),
        "{label}: A vs R"
    );
    assert_eq!(
        events(&a.recording),
        events(&ar.recording),
        "{label}: A vs AR exactly"
    );
    assert!(
        events(&a.recording)
            .iter()
            .zip(events(&r.recording))
            .all(|(x, y)| x.ingest_time == y.ingest_time + chrono::Duration::seconds(2)),
        "{label}: ingest times differ by the configured delays only"
    );

    let ns = EntityActivity::NAMESPACE;
    assert_eq!(
        a.entity_digest, r.report.state_digests[ns],
        "{label}: A vs R"
    );
    assert_eq!(
        a.entity_digest, ar.report.state_digests[ns],
        "{label}: A vs AR"
    );

    // R's differs only in the ingest-time fields (last_ingest_time, open gap's last_ingest_time /
    // idle_deadline), because its ingest times are 2 s earlier; event-time fields are identical.
    assert_eq!(
        a.watermark_digest, ar.report.watermark_digest,
        "{label}: A vs AR"
    );
    assert_ne!(
        a.watermark_digest, r.report.watermark_digest,
        "{label}: ingest times differ"
    );
    assert_eq!(
        wm_shape(&a.watermarks),
        wm_shape(&r.watermarks),
        "{label}: A vs R"
    );

    assert_eq!(flags(&a.recording), flags(&ar.recording), "{label}");
    assert_eq!(flags(&a.recording), flags(&r.recording), "{label}");
    assert_eq!(
        a.recording.gaps, ar.recording.gaps,
        "{label}: gap records exactly"
    );
    let shapes = |x: &Recording| x.gaps.iter().map(gap_shape).collect::<Vec<_>>();
    assert_eq!(shapes(&a.recording), shapes(&r.recording), "{label}");
    assert_eq!(
        a.recording.gaps.len(),
        3,
        "{label}: open+close (silence), open (trailing)"
    );

    assert_eq!(a_ingest.records_rejected, fx.rejected, "{label}");
    assert_eq!(r.report.counts.records_rejected, fx.rejected, "{label}");
    assert_eq!(
        a.metrics.sink_duplicates + a.metrics.duplicates_skipped,
        fx.duplicates
    );
    assert_eq!(r.report.counts.duplicates_total, fx.duplicates, "{label}");
    assert_eq!(a.metrics.late_events, r.report.counts.late, "{label}");
    assert_eq!(a.metrics.late_events, ar.report.counts.late, "{label}");
    assert!(
        a.metrics.late_events >= 3,
        "{label}: the fixture has late records"
    );
    // AR never sees the rejected or duplicate records: they never reached A's processors.
    assert_eq!(ar.report.counts.records_rejected, 0);
    assert_eq!(ar.report.counts.duplicates_total, 0);

    assert!(ar.report.counts.idle_checks_replayed >= 1, "{label}");
    assert_eq!(ar.report.counts.data_gaps_opened, 2, "{label}");

    let original = std::fs::read(&a.archive_path).unwrap();
    assert_eq!(
        original,
        std::fs::read(rearchive).unwrap(),
        "{label}: archive bytes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_and_live_ingestion_agree() {
    let dir = tempfile::tempdir().unwrap();
    let fx = fixture();
    let fixture_path = dir.path().join("fixture.jsonl");
    fx.write(&fixture_path);

    let a_archive = dir.path().join("a.archive.jsonl");
    let (a, a_ingest) = live_http(None, &fx, &a_archive).await;

    let (b, b_ingest) = live_jsonl(&fixture_path, &fx, &dir.path().join("b.archive.jsonl")).await;

    let r = replay_raw(&fixture_path).await;
    let rearchive = dir.path().join("ar.archive.jsonl");
    let ar = replay_archive(&a_archive, &rearchive).await;

    assert_live_http_matches("in-process", &a, &a_ingest, &fx, &r, &ar, &rearchive);

    assert_eq!(normalised(&b.recording), normalised(&a.recording), "B vs A");
    assert_eq!(b.entity_digest, a.entity_digest, "B vs A");
    assert_eq!(b_ingest.records_rejected, fx.rejected);
    assert_eq!(
        b.metrics.sink_duplicates + b.metrics.duplicates_skipped,
        fx.duplicates
    );
    assert!(
        b.recording
            .events
            .iter()
            .all(|c| c.event.ingest_time == b.recording.events[0].event.ingest_time)
    );
    // Gaps are defined on ingest time on purpose (spec 6.1: an idle *source*), so this is the
    // correct behaviour, not a replay defect.
    assert_eq!(b.recording.gaps.len(), 1);
    assert_eq!(
        gap_shape(&b.recording.gaps[0]),
        gap_shape(&a.recording.gaps[2]),
        "trailing gap"
    );
    assert_ne!(b.watermark_digest, a.watermark_digest);
    assert_eq!(wm_shape(&b.watermarks), wm_shape(&a.watermarks));
    assert_eq!(flags(&b.recording), flags(&a.recording));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_http_on_jetstream_agrees_with_replay() {
    let Some(server) = NatsServer::start("exit::live_http_on_jetstream_agrees_with_replay").await
    else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fx = fixture();
    let fixture_path = dir.path().join("fixture.jsonl");
    fx.write(&fixture_path);

    let js = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    let stream: Arc<dyn EventStream> = Arc::new(js);
    let a_archive = dir.path().join("a-js.archive.jsonl");
    let (a, a_ingest) = live_http(Some(stream), &fx, &a_archive).await;

    let r = replay_raw(&fixture_path).await;
    let rearchive = dir.path().join("ar-js.archive.jsonl");
    let ar = replay_archive(&a_archive, &rearchive).await;
    assert_live_http_matches("jetstream", &a, &a_ingest, &fx, &r, &ar, &rearchive);
    loud("jetstream variant of the pipeline exit test ran against a real nats-server");
    drop(server);
}
