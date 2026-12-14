//! OTLP/JSON fixtures (the OpenTelemetry Collector `file` exporter format): replay equals the live
//! JSONL source reading the same file.

mod support;

use std::path::Path;
use std::sync::Arc;

use sfd_core::source::{SharedEventSink, Source, SourceContext};
use sfd_core::{EntityActivity, EventProcessor};
use sfd_ingest::{JsonlConfig, JsonlMode, JsonlSource, OtlpMappingConfig, RecordFormat};
use sfd_replay::{
    EventRecorder, OtlpJsonInput, PinnedFile, ProcessorPin, ReplayInput, ReplayManifest,
    ReplayOptions, RunEnd, start_replay,
};
use support::*;
use tokio_util::sync::CancellationToken;

const SEC: i64 = 1_000_000_000;

fn ns(secs: i64) -> String {
    ((t0().timestamp() + secs) * SEC).to_string()
}

fn span(trace: &str, span_id: &str, name: &str, start: i64, user: &str) -> String {
    format!(
        r#"{{"traceId":"{trace}","spanId":"{span_id}","name":"{name}","kind":3,"startTimeUnixNano":"{}","endTimeUnixNano":"{}","attributes":[{{"key":"gen_ai.operation.name","value":{{"stringValue":"chat"}}}},{{"key":"enduser.id","value":{{"stringValue":"{user}"}}}},{{"key":"gen_ai.usage.output_tokens","value":{{"intValue":"{}"}}}}]}}"#,
        ns(start),
        ns(start + 2),
        100 + start
    )
}

fn traces(host: &str, spans: &[String]) -> String {
    format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"agent-runtime"}}}},{{"key":"host.name","value":{{"stringValue":"{host}"}}}}]}},"scopeSpans":[{{"spans":[{}]}}]}}]}}"#,
        spans.join(",")
    )
}

fn otlp_fixture() -> Vec<String> {
    let t = "5b8efff798038103d269b633813fc60c";
    let first = traces(
        "node-1",
        &[
            span(t, "eee19b7ec3c1b171", "chat a", 10, "alice"),
            span(t, "eee19b7ec3c1b172", "chat b", 5, "bob"),
            span(t, "eee19b7ec3c1b173", "chat c", 20, "alice"),
        ],
    );
    let logs = format!(
        r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"host.name","value":{{"stringValue":"node-2"}}}}]}},"scopeLogs":[{{"logRecords":[{{"timeUnixNano":"{}","severityText":"WARN","body":{{"stringValue":"slow upstream"}},"attributes":[{{"key":"log.record.uid","value":{{"stringValue":"l1"}}}}]}},{{"timeUnixNano":"{}","severityText":"INFO","body":{{"stringValue":"recovered"}},"attributes":[{{"key":"log.record.uid","value":{{"stringValue":"l2"}}}}]}}]}}]}}]}}"#,
        ns(30),
        ns(31)
    );
    let metrics = format!(
        r#"{{"resourceMetrics":[{{"resource":{{"attributes":[{{"key":"host.name","value":{{"stringValue":"node-1"}}}},{{"key":"service.name","value":{{"stringValue":"inference-server"}}}}]}},"scopeMetrics":[{{"metrics":[{{"name":"inference.throughput","unit":"tokens/s","gauge":{{"dataPoints":[{{"timeUnixNano":"{}","asDouble":1012.5}},{{"timeUnixNano":"{}","asDouble":990.0}}]}}}}]}}]}}]}}"#,
        ns(40),
        ns(45)
    );
    let mut no_time = span(t, "eee19b7ec3c1b175", "chat e", 70, "carol");
    no_time = no_time.replace(&format!(r#""startTimeUnixNano":"{}","#, ns(70)), "");
    let partial = traces(
        "node-3",
        &[span(t, "eee19b7ec3c1b174", "chat d", 60, "carol"), no_time],
    );
    vec![
        first.clone(),
        logs,
        metrics,
        r#"{"resourceSpans": ["#.to_owned(),
        partial,
        first,
    ]
}

fn write_lines(path: &Path, lines: &[String]) {
    let mut s = lines.join("\n");
    s.push('\n');
    std::fs::write(path, s).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn otlp_replay_equals_the_live_jsonl_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("collector.jsonl");
    write_lines(&path, &otlp_fixture());
    let mapping = OtlpMappingConfig::default();

    let live = Live::start(
        None,
        t0() + chrono::Duration::hours(2),
        dir.path().join("live.archive.jsonl"),
    )
    .await;
    let src = JsonlSource::new(
        source(),
        JsonlConfig {
            path: path.clone(),
            mode: JsonlMode::Bounded,
            poll_interval_ms: 250,
            format: RecordFormat::OtlpJson(mapping.clone()),
            limits: Default::default(),
            retry: Default::default(),
            lines: Default::default(),
            log_type_field: None,
        },
    )
    .unwrap();
    let ingest = src.metrics();
    let ctx = SourceContext {
        tenant_id: tenant(),
        clock: live.shared_clock.clone(),
        default_classification: default_classification(),
        resume: Vec::new(),
        shutdown: CancellationToken::new(),
    };
    let sink: SharedEventSink = live.sink.clone();
    Box::new(src).run(ctx, sink).await.unwrap();
    let live_ingest = ingest.snapshot();
    let accepted = live_ingest.events_accepted;
    let live = live.finish(accepted, 0).await;

    let mut input = OtlpJsonInput::new(source(), PinnedFile::pin(&path).unwrap(), mapping);
    input.default_classification = default_classification();
    input.ingest_delay_ms = Some(500);
    let mut m = ReplayManifest::new(tenant(), vec![ReplayInput::OtlpJson(Box::new(input))]);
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
    let run = start_replay(&m, processors, ReplayOptions::default())
        .await
        .unwrap();
    let rec = recorder
        .committed(run.sandbox().store(), &tenant())
        .await
        .unwrap();
    let report = run.close().await.unwrap();

    let strip = |r: &sfd_replay::Recording| {
        r.events
            .iter()
            .map(|c| without_ingest(&c.event))
            .collect::<Vec<_>>()
    };
    assert_eq!(strip(&live.recording), strip(&rec));
    assert_eq!(
        rec.events.len(),
        3 + 2 + 2 + 1,
        "duplicate line deduplicated"
    );
    assert_eq!(
        live.entity_digest,
        report.state_digests[EntityActivity::NAMESPACE]
    );

    assert_eq!(report.counts.records_read, live_ingest.records_received);
    assert_eq!(report.counts.records_rejected, live_ingest.records_rejected);
    assert_eq!(report.counts.records_rejected, 2);
    assert!(report.rejections.iter().any(|r| r.item.is_none()));
    let item = report
        .rejections
        .iter()
        .find(|r| r.item.is_some())
        .expect("an item rejection");
    assert!(item.item.as_deref().unwrap().contains("traces"), "{item:?}");
    assert_eq!(report.counts.duplicates_total, 3);

    let first: Vec<_> = rec.events.iter().take(3).collect();
    let line_arrival = t0() + chrono::Duration::milliseconds(20_500);
    assert!(first.iter().all(|c| c.event.ingest_time == line_arrival));
    let secs: Vec<i64> = first
        .iter()
        .map(|c| (c.event.event_time - t0()).num_seconds())
        .collect();
    assert_eq!(secs, [10, 5, 20]);
    assert_eq!(report.inputs[0].mode, "otlp_json");
}
