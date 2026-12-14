mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use sfd_core::{EventProcessor, ProcessContext, ProcessorError};
use sfd_replay::{
    ArchiveRecorder, CaptureInput, CaptureSourceConfig, PinnedFile, ProcessorBudgetsSpec,
    ProcessorPin, RawFixtureInput, RecordedEventsInput, ReplayError, ReplayInput, ReplayManifest,
    ReplayOptions, RunEnd, run_replay, start_replay,
};
use sfd_state::WriteTx;
use support::*;

fn raw_manifest(path: &std::path::Path) -> ReplayManifest {
    let mut m = ReplayManifest::new(
        tenant(),
        vec![ReplayInput::RawFixture(Box::new(RawFixtureInput {
            source_id: source(),
            fixture: PinnedFile::pin(path).unwrap(),
            mapping: mapping(),
            default_classification: default_classification(),
            ingest_delay_ms: None,
            max_line_bytes: 1024 * 1024,
        }))],
    );
    m.lateness = watermark_config();
    m
}

#[tokio::test]
async fn an_over_long_archive_line_fails_the_run_with_file_and_line() {
    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("fixture.jsonl");
    fixture().write(&fixture_path);
    let archive_path = dir.path().join("archive.jsonl");
    let mut m = raw_manifest(&fixture_path);
    m.processors = vec![ProcessorPin::new("archive:a", "1")];
    let a = Arc::new(ArchiveRecorder::new("a", &archive_path).unwrap());
    run_replay(&m, vec![a]).await.unwrap();

    let mut m = ReplayManifest::new(
        tenant(),
        vec![ReplayInput::RecordedEvents(RecordedEventsInput {
            archive: PinnedFile::pin(&archive_path).unwrap(),
        })],
    );
    m.lateness = watermark_config();
    run_replay(&m, Vec::new()).await.unwrap();
    m.input_limits.max_archive_line_bytes = 64;
    let err = run_replay(&m, Vec::new()).await.unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("archive.jsonl line 1") && text.contains("max_archive_line_bytes 64"),
        "{text}"
    );
    let json = serde_json::to_value(&m).unwrap();
    assert_eq!(json["input_limits"]["max_archive_line_bytes"], 64);
    m.input_limits = Default::default();
    assert!(
        serde_json::to_value(&m)
            .unwrap()
            .get("input_limits")
            .is_none()
    );
}

#[tokio::test]
async fn an_over_long_capture_line_is_refused_before_the_capture_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("syslog.capture");
    let cfg = syslog_config(None);
    let long = format!(
        "<13>1 2026-12-01T08:00:00Z h app - - - {}",
        "x".repeat(4096)
    );
    write_syslog_capture(
        &path,
        "syslog-in",
        &cfg,
        &[(long, t0() + chrono::Duration::seconds(1))],
    );
    let input = CaptureInput::pin(
        sfd_contracts::SourceId::new("syslog-in").unwrap(),
        &path,
        CaptureSourceConfig::Syslog(cfg),
    )
    .unwrap();
    let mut m = ReplayManifest::new(tenant(), vec![ReplayInput::Capture(Box::new(input))]);
    m.lateness = watermark_config();
    m.clock.end = RunEnd::LastInput;
    run_replay(&m, Vec::new()).await.unwrap();
    m.input_limits.max_capture_line_bytes = 1024;
    let err = run_replay(&m, Vec::new()).await.unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("syslog.capture line 2: longer than 1024 bytes"),
        "{text}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn devices_and_oversized_manifests_are_refused_without_reading_them() {
    // /dev/zero is endless: hashing or reading it would never finish.
    let zero = std::path::Path::new("/dev/zero");
    assert!(
        matches!(PinnedFile::pin(zero), Err(ReplayError::Manifest(m)) if m.contains("not a regular file"))
    );
    assert!(
        matches!(ReplayManifest::load(zero), Err(ReplayError::Manifest(m)) if m.contains("not a regular file"))
    );

    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("fixture.jsonl");
    fixture().write(&fixture_path);
    let mut m = raw_manifest(&fixture_path);
    if let ReplayInput::RawFixture(r) = &mut m.inputs[0] {
        r.fixture.path = zero.to_path_buf();
    }
    let err = run_replay(&m, Vec::new()).await.unwrap_err();
    assert!(err.to_string().contains("not a regular file"), "{err}");

    let manifest_path = dir.path().join("m.json");
    let ok = raw_manifest(&fixture_path);
    std::fs::write(&manifest_path, serde_json::to_vec(&ok).unwrap()).unwrap();
    assert!(ReplayManifest::load(&manifest_path).is_ok());
    let err = ReplayManifest::load_limited(&manifest_path, 100).unwrap_err();
    assert!(err.to_string().contains("larger than 100 bytes"), "{err}");
}

struct Stuck(AtomicBool);

#[async_trait]
impl EventProcessor for Stuck {
    fn name(&self) -> &str {
        "stuck"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        _tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let hit = ctx
            .events
            .iter()
            .any(|c| c.event.attributes.get("uid").and_then(|v| v.as_str()) == Some("r0042"));
        if hit {
            self.0.store(true, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(800));
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stuck_processor_never_aborts_the_caller_and_the_report_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("fixture.jsonl");
    fixture().write(&fixture_path);
    let mut m = raw_manifest(&fixture_path);
    m.processors = vec![ProcessorPin::new("stuck", "1")];
    m.processor_budgets = ProcessorBudgetsSpec {
        processor_time_budget_ms: 200,
        batch_time_budget_ms: 400,
        processor_hard_ceiling_ms: 500,
    };
    let stuck = Arc::new(Stuck(AtomicBool::new(false)));
    let run = start_replay(&m, vec![stuck.clone()], ReplayOptions::default())
        .await
        .unwrap();
    let report = run.close().await.unwrap();
    assert!(stuck.0.load(Ordering::SeqCst), "the processor was stuck");
    assert_eq!(report.pipeline_metrics.coverage_gap_events, 1, "r0042 only");
    assert_eq!(report.counts.events_accepted, 300, "never dead-lettered");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.starts_with("coverage gap:")),
        "{:?}",
        report.warnings
    );
    // Still here: the replay reported the ceiling instead of aborting.
}
