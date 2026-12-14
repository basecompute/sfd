//! The virtual clock of archive-only runs, and the pipeline policy section.

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use sfd_core::{EventProcessor, ProcessContext, ProcessorError};
use sfd_replay::{
    ArchiveRecorder, PinnedFile, PipelinePolicySpec, ProcessorPin, RawFixtureInput, RecordedClock,
    RecordedEventsInput, ReplayInput, ReplayManifest, ReplayOptions, ReplayReport, RunEnd,
    run_replay, start_replay,
};
use sfd_state::{KvExpect, KvState, WriteTx};
use support::*;

const NS: &str = "test.future_bound";

struct FutureBound;

#[async_trait]
impl EventProcessor for FutureBound {
    fn name(&self) -> &str {
        "future_bound"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let bound = ctx.clock.now() + chrono::Duration::minutes(5);
        for ce in ctx.events {
            let key = if ce.event.event_time <= bound {
                "accepted"
            } else {
                "dropped"
            };
            let n: u64 = match KvState::get(tx, ctx.tenant, NS, key).await? {
                Some(e) => std::str::from_utf8(&e.value).unwrap().parse().unwrap(),
                None => 0,
            };
            KvState::put(
                tx,
                ctx.tenant,
                NS,
                key,
                (n + 1).to_string().as_bytes(),
                KvExpect::Any,
            )
            .await?;
        }
        Ok(())
    }
}

async fn archive(dir: &Path) -> PathBuf {
    let fixture_path = dir.join("fixture.jsonl");
    fixture().write(&fixture_path);
    let archive_path = dir.join("archive.jsonl");
    let mut m = ReplayManifest::new(
        tenant(),
        vec![ReplayInput::RawFixture(Box::new(RawFixtureInput {
            source_id: source(),
            fixture: PinnedFile::pin(&fixture_path).unwrap(),
            mapping: mapping(),
            default_classification: default_classification(),
            ingest_delay_ms: None,
            max_line_bytes: 1024 * 1024,
        }))],
    );
    m.lateness = watermark_config();
    m.clock.end = RunEnd::AllIdle;
    m.processors = vec![ProcessorPin::new("archive:a", "1")];
    let a = Arc::new(ArchiveRecorder::new("a", &archive_path).unwrap());
    run_replay(&m, vec![a]).await.unwrap();
    archive_path
}

fn archive_manifest(path: &Path) -> ReplayManifest {
    let mut m = ReplayManifest::new(
        tenant(),
        vec![ReplayInput::RecordedEvents(RecordedEventsInput {
            archive: PinnedFile::pin(path).unwrap(),
        })],
    );
    m.lateness = watermark_config();
    m.processors = vec![ProcessorPin::new("future_bound", "1")];
    m.digest_namespaces = vec![NS.into()];
    m
}

async fn counts(m: &ReplayManifest) -> (u64, u64, ReplayReport) {
    let run = start_replay(m, vec![Arc::new(FutureBound)], ReplayOptions::default())
        .await
        .unwrap();
    let mut conn = run.sandbox().store().read().await.unwrap();
    let get = async |conn: &mut sfd_state::ReadConn, k: &str| -> u64 {
        KvState::get(conn, &tenant(), NS, k)
            .await
            .unwrap()
            .map(|e| std::str::from_utf8(&e.value).unwrap().parse().unwrap())
            .unwrap_or(0)
    };
    let accepted = get(&mut conn, "accepted").await;
    let dropped = get(&mut conn, "dropped").await;
    drop(conn);
    (accepted, dropped, run.close().await.unwrap())
}

#[tokio::test]
async fn an_archive_replay_keeps_the_clock_with_the_events() {
    let dir = tempfile::tempdir().unwrap();
    let path = archive(dir.path()).await;

    let m = archive_manifest(&path);
    assert_eq!(m.recorded_clock, RecordedClock::IngestTime);
    let (accepted, dropped, report) = counts(&m).await;
    assert_eq!((accepted, dropped), (300, 0));
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);

    let mut markers = m.clone();
    markers.recorded_clock = RecordedClock::Markers;
    assert_ne!(
        markers.hash(),
        m.hash(),
        "the policy is part of the run's identity"
    );
    let (accepted, dropped, report) = counts(&markers).await;
    assert!(dropped > 200, "accepted {accepted}, dropped {dropped}");
    assert_eq!(report.warnings.len(), 1);
    assert!(
        report.warnings[0].starts_with("clock behind the events"),
        "{}",
        report.warnings[0]
    );
}

#[tokio::test]
async fn the_pipeline_policy_reaches_the_pipeline() {
    let dir = tempfile::tempdir().unwrap();
    let path = archive(dir.path()).await;
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut first: Value = serde_json::from_str(&lines[0]).unwrap();
    let et = chrono::DateTime::parse_from_rfc3339(first["event_time"].as_str().unwrap()).unwrap();
    first["ingest_time"] = Value::from(
        (et - chrono::Duration::minutes(10))
            .with_timezone(&chrono::Utc)
            .to_rfc3339(),
    );
    lines[0] = first.to_string();
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();

    let m = archive_manifest(&path);
    let json = serde_json::to_value(&m).unwrap();
    assert!(json.get("pipeline_policy").is_none());
    assert!(json.get("recorded_clock").is_none());
    let (_, _, report) = counts(&m).await;
    assert_eq!(
        report.pipeline_metrics.future_events, 1,
        "default bound: 5 minutes"
    );

    let mut wide = m.clone();
    wide.pipeline_policy = PipelinePolicySpec {
        max_future_skew_ms: 3_600_000,
        ..PipelinePolicySpec::default()
    };
    assert_ne!(wide.hash(), m.hash());
    let reparsed = ReplayManifest::from_json(&serde_json::to_vec(&wide).unwrap()).unwrap();
    assert_eq!(reparsed, wide);
    let (_, _, report) = counts(&wide).await;
    assert_eq!(report.pipeline_metrics.future_events, 0, "an hour's bound");
}
