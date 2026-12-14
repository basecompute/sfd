//! Exact idle-check markers, mixed runs, the end-of-input tick, sandbox-only delivery and the
//! evaluation section.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::json;
use sfd_contracts::{
    Clock, DedupeKey, DetectorId, Finding, FindingId, ManualClock, Observation, ObservationId,
    SharedClock, SinkId, TimeRange,
};
use sfd_core::{
    Backoff, EntityActivity, EventPipeline, EventProcessor, PipelineConfig, PipelineMetrics,
    ProcessContext, ProcessorError, StreamEventSink,
};
use sfd_findings::record::PAYLOAD_VERSION;
use sfd_findings::{OutboxPayload, delivery_event_id, delivery_idempotency_key};
use sfd_plugins::FindingEventType;
use sfd_replay::{
    ArchiveRecorder, EventRecorder, PinnedFile, ProcessorPin, RawFixtureInput, RecordedEventsInput,
    ReplayInput, ReplayManifest, ReplayOptions, ReplayReport, RunEnd, read_archive, start_replay,
};
use sfd_state::{Findings, NewDelivery, Observations, Outbox, Store, WriteTx};
use sfd_stream::{ConsumerName, EventStream, InProcessStream};
use support::*;

fn raw_input(path: &std::path::Path) -> ReplayInput {
    ReplayInput::RawFixture(Box::new(RawFixtureInput {
        source_id: source(),
        fixture: PinnedFile::pin(path).unwrap(),
        mapping: mapping(),
        default_classification: default_classification(),
        ingest_delay_ms: None,
        max_line_bytes: 1024 * 1024,
    }))
}

struct Ticking(ManualClock);

impl Clock for Ticking {
    fn now(&self) -> DateTime<Utc> {
        self.0.advance_by(chrono::Duration::milliseconds(1));
        self.0.now()
    }
}

#[tokio::test]
async fn idle_check_markers_carry_the_exact_reading_and_replay_reproduces_them() {
    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("fixture.jsonl");
    fixture().write(&fixture_path);

    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(Ticking(manual.clone()));
    let store = Store::open_temporary(clock.clone()).await.unwrap();
    let stream: Arc<dyn EventStream> = Arc::new(InProcessStream::new(clock.clone()));
    let metrics = Arc::new(PipelineMetrics::new());
    let mut config = PipelineConfig::new(tenant(), ConsumerName::new(CONSUMER).unwrap());
    config.watermarks = watermark_config();
    config.fetch_wait = Duration::ZERO;
    config.backoff = Backoff::NONE;
    config.health_check_interval = Duration::ZERO;
    let sink = StreamEventSink::new(
        tenant(),
        stream.clone(),
        store.clone(),
        Some(&config.events_stream),
        metrics.clone(),
    )
    .await
    .unwrap();
    let archive_path = dir.path().join("live.jsonl");
    let archive = Arc::new(ArchiveRecorder::new("live", &archive_path).unwrap());
    let recorder = Arc::new(EventRecorder::new("live").unwrap());
    let mut pipeline = EventPipeline::new(
        config,
        stream,
        store.clone(),
        clock.clone(),
        vec![
            Arc::new(EntityActivity::new()),
            archive.clone(),
            recorder.clone(),
        ],
        metrics.clone(),
    )
    .await
    .unwrap();
    let norm = sfd_ingest::Normaliser::new(tenant(), source(), mapping()).unwrap();
    use sfd_core::source::{EventBatch, EventSink};
    for line in fixture().lines.iter().filter(|l| !l.rejected) {
        let et = line.event_time.unwrap();
        manual.advance_to(et + chrono::Duration::seconds(2));
        let value: serde_json::Value = serde_json::from_str(&line.text).unwrap();
        let event = norm
            .normalise(
                &value,
                &sfd_ingest::RecordContext {
                    ingest_time: manual.now(),
                    default_classification: default_classification(),
                    offset: None,
                },
            )
            .unwrap();
        sink.accept(EventBatch {
            source_id: source(),
            events: vec![event],
            position: None,
        })
        .await
        .unwrap();
        pipeline.run_until_idle(100).await.unwrap();
    }
    manual.advance_by(chrono::Duration::seconds(IDLE_SECS as i64 + 30));
    pipeline.run_until_idle(10).await.unwrap();
    archive.seal(&store, &tenant()).await.unwrap();
    let live = recorder.committed(&store, &tenant()).await.unwrap();
    assert!(
        !live.idle_checks.is_empty(),
        "the trailing gap was clock-driven"
    );

    let markers: Vec<DateTime<Utc>> = read_archive(&archive_path)
        .unwrap()
        .into_iter()
        .filter_map(|l| match l {
            sfd_replay::ArchiveLine::IdleCheck(t) => Some(t),
            _ => None,
        })
        .collect();
    assert_eq!(markers, live.idle_checks);

    let mut m = ReplayManifest::new(
        tenant(),
        vec![ReplayInput::RecordedEvents(RecordedEventsInput {
            archive: PinnedFile::pin(&archive_path).unwrap(),
        })],
    );
    m.lateness = watermark_config();
    m.processors = vec![
        ProcessorPin::new("recorder:replayed", "1"),
        ProcessorPin::new("archive:replayed", "1"),
    ];
    let rerecorded = dir.path().join("replayed.jsonl");
    let rec = Arc::new(EventRecorder::new("replayed").unwrap());
    let run = start_replay(
        &m,
        vec![
            rec.clone(),
            Arc::new(ArchiveRecorder::new("replayed", &rerecorded).unwrap()),
        ],
        ReplayOptions::default(),
    )
    .await
    .unwrap();
    let replayed = rec
        .committed(run.sandbox().store(), &tenant())
        .await
        .unwrap();
    run.close().await.unwrap();
    assert_eq!(replayed.idle_checks, live.idle_checks);
    assert_eq!(replayed.gaps, live.gaps);
    assert_eq!(
        std::fs::read(&archive_path).unwrap(),
        std::fs::read(&rerecorded).unwrap()
    );
}

#[tokio::test]
async fn a_mixed_run_is_deterministic_and_sees_both_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("fixture.jsonl");
    fixture().write(&fixture_path);
    let archive_path = dir.path().join("other.jsonl");
    {
        let mut input = raw_input(&fixture_path);
        if let ReplayInput::RawFixture(r) = &mut input {
            r.source_id = sfd_contracts::SourceId::new("auth-gw-2").unwrap();
        }
        let mut m = ReplayManifest::new(tenant(), vec![input]);
        m.lateness = watermark_config();
        m.processors = vec![ProcessorPin::new("archive:a", "1")];
        let a = Arc::new(ArchiveRecorder::new("a", &archive_path).unwrap());
        start_replay(&m, vec![a], ReplayOptions::default())
            .await
            .unwrap()
            .close()
            .await
            .unwrap();
    }
    let mut m = ReplayManifest::new(
        tenant(),
        vec![
            raw_input(&fixture_path),
            ReplayInput::RecordedEvents(RecordedEventsInput {
                archive: PinnedFile::pin(&archive_path).unwrap(),
            }),
        ],
    );
    m.lateness = watermark_config();
    m.clock.end = RunEnd::AllIdle;
    m.processors = vec![ProcessorPin::new("entity_activity", "1")];
    m.digest_namespaces = vec![EntityActivity::NAMESPACE.into()];
    let run = || async {
        start_replay(
            &m,
            vec![Arc::new(EntityActivity::new())],
            ReplayOptions::default(),
        )
        .await
        .unwrap()
        .close()
        .await
        .unwrap()
    };
    let a = run().await;
    let (b, c) = tokio::join!(run(), run());
    assert_eq!(a.deterministic_json(), b.deterministic_json());
    assert_eq!(a.deterministic_json(), c.deterministic_json());
    assert_eq!(a.counts.events_accepted, 600);
    assert_eq!(a.inputs[1].mode, "recorded_events");
    assert_eq!(
        a.counts.data_gaps_opened, 4,
        "both sources: silence and trailing"
    );
}

const FINDING: &str = r#"{
  "schema_version": "1.0", "finding_id": "fnd_001", "revision": 1, "tenant_id": "tenant_a",
  "pack_id": "network-security", "type": "security.suspected_data_exfiltration",
  "title": "Unusual outbound data transfer", "summary": "Outbound volume exceeds baseline.",
  "severity": "high", "confidence": {"level": "medium", "calibrated": false},
  "status": "open", "entities": [{"type": "host", "id": "h01"}],
  "first_observed_at": "2026-12-01T08:00:00Z", "last_observed_at": "2026-12-01T08:15:00Z",
  "facts": [], "hypotheses": [], "recommended_actions": [], "evidence_refs": ["ev_001"],
  "analysis_state": "pending", "dedupe_key": "test:h01", "external_refs": [],
  "created_at": "2026-12-01T08:16:00Z"
}"#;

struct FakeIntel {
    low_watermarks: Mutex<Vec<Option<DateTime<Utc>>>>,
}

#[async_trait]
impl EventProcessor for FakeIntel {
    fn name(&self) -> &str {
        "fake_intel"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        self.low_watermarks.lock().unwrap().push(ctx.low_watermark);
        let Some(ce) = ctx
            .events
            .iter()
            .find(|c| c.event.attributes.get("uid") == Some(&json!("r0050")))
        else {
            return Ok(());
        };
        let now = ctx.clock.now();
        let window = TimeRange {
            start: ce.event.event_time - chrono::Duration::minutes(5),
            end: ce.event.event_time,
        };
        let detector = DetectorId::new("test_volume").unwrap();
        let dedupe = DedupeKey::new("test:h01").unwrap();
        let id = ObservationId::derive(ctx.tenant, &detector, "1", &dedupe, &window).unwrap();
        let obs: Observation = serde_json::from_value(json!({
            "schema_version": "1.0", "observation_id": id, "tenant_id": ctx.tenant,
            "detector_id": detector, "detector_version": "1", "window": window,
            "entities": [{"type": "host", "id": "h01"}], "signal_type": "volume_spike",
            "score": 3.5, "score_calibrated": false, "evidence_refs": ["ev_001"],
            "dedupe_key": dedupe, "created_at": now
        }))
        .unwrap();
        Observations::insert(tx, ctx.tenant, &obs).await?;
        let mut finding: Finding = serde_json::from_str(FINDING).unwrap();
        finding.created_at = now + chrono::Duration::seconds(30);
        Findings::create(tx, ctx.tenant, &finding).await?;
        for sink in ["webhook-a", "webhook-b"] {
            let sink = SinkId::new(sink).unwrap();
            let fid = FindingId::new("fnd_001").unwrap();
            let ev = FindingEventType::Created;
            Outbox::enqueue(
                tx,
                ctx.tenant,
                &NewDelivery {
                    sink_id: sink.clone(),
                    finding_id: fid.clone(),
                    revision: 1,
                    event_type: "finding.created".into(),
                    event_id: delivery_event_id(ctx.tenant, &sink, &fid, 1, ev),
                    idempotency_key: delivery_idempotency_key(&sink, &fid, 1, ev).unwrap(),
                    payload: serde_json::to_value(OutboxPayload {
                        v: PAYLOAD_VERSION,
                        event_type: ev,
                        finding: finding.clone(),
                        actor: None,
                        incident_id: None,
                    })
                    .unwrap(),
                },
            )
            .await?;
        }
        Ok(())
    }
}

async fn intel_run(m: &ReplayManifest) -> (ReplayReport, Vec<Option<DateTime<Utc>>>) {
    let intel = Arc::new(FakeIntel {
        low_watermarks: Mutex::new(Vec::new()),
    });
    let mut run = start_replay(m, vec![intel.clone()], ReplayOptions::default())
        .await
        .unwrap();
    let sinks = [
        SinkId::new("webhook-a").unwrap(),
        SinkId::new("webhook-b").unwrap(),
    ];
    let deliveries = run.deliver(&sinks).await.unwrap();
    assert!(run.deliver(&sinks).await.unwrap().is_empty());
    run.attach_evaluation(deliveries).await.unwrap();
    let report = run.close().await.unwrap();
    let lows = intel.low_watermarks.lock().unwrap().clone();
    (report, lows)
}

fn intel_manifest(path: &std::path::Path, end: RunEnd) -> ReplayManifest {
    let mut m = ReplayManifest::new(tenant(), vec![raw_input(path)]);
    m.lateness = watermark_config();
    m.clock.end = end;
    m.processors = vec![ProcessorPin::new("fake_intel", "1")];
    m
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recording_sinks_capture_deliveries_and_the_evaluation_section_is_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.jsonl");
    fixture().write(&path);
    let m = intel_manifest(&path, RunEnd::complete());

    let (first, lows) = intel_run(&m).await;
    let eval = first.evaluation.as_ref().unwrap();
    assert_eq!(eval.deliveries.len(), 2);
    assert_eq!(
        eval.deliveries
            .iter()
            .map(|d| d.sink_id.to_string())
            .collect::<Vec<_>>(),
        ["webhook-a", "webhook-b"]
    );
    assert!(
        eval.deliveries
            .iter()
            .all(|d| d.event_type == "finding.created")
    );
    assert_eq!(eval.findings.len(), 1);
    assert_eq!(eval.findings[0].revisions, 1);
    assert_eq!(eval.observations_by_detector["test_volume"], 1);
    let lat = eval.latency["test_volume"];
    assert_eq!(lat.event_to_observation.count, 1);
    assert!(lat.event_to_observation.min_ms >= 1000, "{lat:?}");
    let to_finding = lat.event_to_finding.unwrap();
    assert_eq!(to_finding.min_ms, lat.event_to_observation.min_ms + 30_000);

    let last_event = first.virtual_time.last_event_time.unwrap();
    assert_eq!(
        lows.last().copied().flatten(),
        Some(last_event + chrono::Duration::days(1))
    );
    let (_, idle_lows) = intel_run(&intel_manifest(&path, RunEnd::AllIdle)).await;
    let idle_flush = last_event + chrono::Duration::seconds(IDLE_SECS as i64);
    assert!(idle_lows.iter().flatten().all(|w| *w <= idle_flush));
    assert_eq!(idle_lows.iter().flatten().max().copied(), Some(idle_flush));

    let (again, _) = intel_run(&m).await;
    let ((c1, _), (c2, _)) = tokio::join!(intel_run(&m), intel_run(&m));
    for r in [&again, &c1, &c2] {
        assert_eq!(first.deterministic_json(), r.deterministic_json());
    }
    assert!(first.deterministic_json().contains("\"evaluation\""));
}

#[tokio::test]
async fn the_recording_delivery_worker_delivers_during_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.jsonl");
    fixture().write(&path);
    let mut m = intel_manifest(&path, RunEnd::AllIdle);
    m.workers = vec![ProcessorPin::new("sfd.replay.delivery", "1")];
    let mut run = sfd_replay::start_replay_hosting(
        &m,
        |ctx: sfd_replay::SandboxContext| async move {
            let sinks = [
                SinkId::new("webhook-a").unwrap(),
                SinkId::new("webhook-b").unwrap(),
            ];
            let delivery = sfd_replay::RecordingDeliveryWorker::new(&ctx, &sinks)?;
            Ok(sfd_replay::SandboxComponents {
                processors: vec![Arc::new(FakeIntel {
                    low_watermarks: Mutex::new(Vec::new()),
                })],
                workers: vec![Arc::new(delivery)],
            })
        },
        ReplayOptions::default(),
    )
    .await
    .unwrap();
    let sinks = [
        SinkId::new("webhook-a").unwrap(),
        SinkId::new("webhook-b").unwrap(),
    ];
    assert!(run.deliver(&sinks).await.unwrap().is_empty());
    run.attach_evaluation(Vec::new()).await.unwrap();
    let report = run.close().await.unwrap();
    let summary = &report.evaluation.as_ref().unwrap().worker_summaries["sfd.replay.delivery"];
    assert_eq!(summary.as_array().unwrap().len(), 2);
    assert!(report.workers.as_ref().unwrap()[0].steps >= 1);
}
