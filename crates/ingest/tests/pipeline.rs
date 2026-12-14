//! `RecordPipeline` used directly (as replay does) gives exactly what the live sources give.

mod common;

use std::io::Write;
use std::sync::Arc;

use async_trait::async_trait;
use common::*;
use serde_json::json;
use sfd_contracts::{Classification, FindingId, TenantId};
use sfd_core::source::Source;
use sfd_ingest::jsonl::FileLimits;
use sfd_ingest::loop_guard::{Arrival, ExternalRefMatch, ReturnedShape};
use sfd_ingest::normalise::RecordOffset;
use sfd_ingest::{
    ExternalRefLookup, IngestMetrics, JsonlConfig, JsonlMode, JsonlSource, LoopGuard,
    MappingConfig, OtlpMappingConfig, ReconcileError, RecordFormat, RecordInput, RecordLocation,
    RecordPipeline, RetryPolicy,
};

struct OneTicket;

#[async_trait]
impl ExternalRefLookup for OneTicket {
    async fn find_by_external_ref(
        &self,
        _: &TenantId,
        r: &str,
    ) -> Result<Option<ExternalRefMatch>, ReconcileError> {
        Ok((r == "JIRA-7").then(|| ExternalRefMatch {
            finding_id: FindingId::new("fnd_0123abcd").unwrap(),
            revision: None,
        }))
    }
}

fn offset_mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": "app.event",
        "event_time": {"field": "time"},
        "identity": {"basis": "offset"},
        "external_ref_field": "ticket"
    }))
    .unwrap()
}

fn input<'a>(offset: u64, partition: &'a str) -> RecordInput<'a> {
    RecordInput {
        ingest_time: t("2026-12-12T07:00:00Z"),
        arrival: Arrival::JsonlFile,
        location: RecordLocation::File {
            path: "fixture.jsonl".into(),
            offset,
        },
        offset: Some(RecordOffset { partition, offset }),
    }
}

#[tokio::test]
async fn guarded_offset_identity_and_caller_supplied_lookup() {
    let p = RecordPipeline::json(
        tenant(),
        source_id("fixture"),
        offset_mapping(),
        Classification::Internal,
        Some(LoopGuard::new("prod-eu").with_external_refs(Arc::new(OneTicket))),
    )
    .unwrap();
    let rec = br#"{"time": "2026-12-12T06:00:00Z", "ticket": "JIRA-1"}"#;
    let out = p
        .finish(p.prepare_line(rec, &input(40, "file:x#1:2")), None)
        .await
        .unwrap();
    assert_eq!(out.events.len(), 1);
    assert_eq!(out.counters.records_received, 1);
    let rec = br#"{"time": "2026-12-12T06:00:00Z", "ticket": "JIRA-7"}"#;
    let out = p
        .finish(
            p.prepare_line(rec, &input(80, "file:x#1:2")),
            Some(&OneTicket),
        )
        .await
        .unwrap();
    assert!(out.events.is_empty());
    assert_eq!(out.returned.len(), 1);
    assert_eq!(out.returned[0].shape, ReturnedShape::ExternalRef);
    assert_eq!(out.counters.external_ref_matches, 1);
    let out = p
        .finish(p.prepare_line(b"   ", &input(0, "p")), None)
        .await
        .unwrap();
    assert_eq!(out.counters.records_received, 0);
    let out = p
        .finish(p.prepare_line(b"{bad", &input(9, "p")), None)
        .await
        .unwrap();
    assert_eq!(
        out.rejected[0].0,
        RecordLocation::File {
            path: "fixture.jsonl".into(),
            offset: 9
        }
    );
}

#[tokio::test]
async fn otlp_item_rejections_keep_their_line_offset() {
    let p = RecordPipeline::otlp(
        tenant(),
        source_id("fixture"),
        OtlpMappingConfig::default(),
        Classification::Internal,
        None,
    )
    .unwrap();
    let line = br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"no time"}}]}]}]}"#;
    let out = p
        .finish(p.prepare_line(line, &input(123, "p")), None)
        .await
        .unwrap();
    assert!(matches!(
        out.rejected[0].0,
        RecordLocation::Otlp {
            line_offset: Some(123),
            ..
        }
    ));
}

#[tokio::test]
async fn pipeline_matches_the_jsonl_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f.jsonl");
    let mut f = std::fs::File::create(&path).unwrap();
    for i in 0..5 {
        writeln!(f, "{}", record(i)).unwrap();
    }
    writeln!(f, "{{bad").unwrap();
    drop(f);
    let format = RecordFormat::Json(Box::new(mapping()));
    let src = JsonlSource::new(
        source_id("f"),
        JsonlConfig {
            path: path.clone(),
            mode: JsonlMode::Bounded,
            poll_interval_ms: 10,
            format: format.clone(),
            limits: FileLimits::default(),
            retry: RetryPolicy::default(),
            lines: Default::default(),
            log_type_field: None,
        },
    )
    .unwrap();
    let live_metrics = src.metrics();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    Box::new(src).run(c, sink.clone()).await.unwrap();

    let p = RecordPipeline::new(
        tenant(),
        source_id("f"),
        &format,
        Classification::Internal,
        None,
    )
    .unwrap();
    let replay_metrics = IngestMetrics::new();
    let mut events = Vec::new();
    let text = std::fs::read(&path).unwrap();
    let mut offset = 0u64;
    for line in text.split_inclusive(|b| *b == b'\n') {
        let body = line.strip_suffix(b"\n").unwrap_or(line);
        let out = p
            .finish(
                p.prepare_line(
                    body,
                    &RecordInput {
                        ingest_time: t("2026-12-12T07:00:00Z"),
                        arrival: Arrival::JsonlFile,
                        location: RecordLocation::File {
                            path: path.display().to_string(),
                            offset,
                        },
                        offset: None,
                    },
                ),
                None,
            )
            .await
            .unwrap();
        replay_metrics.record_outcome(p.source_id(), &out);
        events.extend(out.events);
        offset += line.len() as u64;
    }
    assert_eq!(events, sink.events());
    let (a, b) = (live_metrics.snapshot(), replay_metrics.snapshot());
    assert_eq!(
        (a.records_received, a.records_rejected),
        (b.records_received, b.records_rejected)
    );
    assert_eq!(
        live_metrics.recent_rejections(),
        replay_metrics.recent_rejections()
    );
}
