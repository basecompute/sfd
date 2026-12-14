mod common;

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use common::*;
use sfd_core::source::{Source, SourceError, SourcePosition};
use sfd_ingest::jsonl::FileLimits;
use sfd_ingest::{FilePosition, JsonlConfig, JsonlMode, JsonlSource, RecordFormat, RetryPolicy};

fn config(path: &Path, mode: JsonlMode, batch: usize) -> JsonlConfig {
    JsonlConfig {
        path: path.to_owned(),
        mode,
        poll_interval_ms: 10,
        format: RecordFormat::Json(Box::new(mapping())),
        limits: FileLimits {
            batch_max_events: batch,
            max_line_bytes: 4096,
            ..FileLimits::default()
        },
        retry: RetryPolicy {
            initial_backoff_ms: 1,
            max_backoff_ms: 5,
        },
        lines: Default::default(),
        log_type_field: None,
    }
}

fn write_lines(path: &Path, range: std::ops::Range<usize>) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    for i in range {
        writeln!(f, "{}", record(i)).unwrap();
    }
}

fn source(cfg: JsonlConfig) -> Box<JsonlSource> {
    Box::new(JsonlSource::new(source_id("app-log"), cfg).unwrap())
}

fn ids(events: &[sfd_contracts::Event]) -> HashSet<String> {
    events.iter().map(|e| e.event_id.to_string()).collect()
}

#[tokio::test]
async fn bounded_reads_everything_in_bounded_batches() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..10);
    let sink = FakeSink::new();
    let clock = clock();
    let src = source(config(&path, JsonlMode::Bounded, 3));
    let metrics = src.metrics();
    src.run(ctx(&clock, vec![]), sink.clone()).await.unwrap();

    let batches = sink.batches();
    assert_eq!(
        batches.iter().map(|b| b.events.len()).collect::<Vec<_>>(),
        vec![3, 3, 3, 1]
    );
    let last = FilePosition::decode(&sink.last_position().unwrap()).unwrap();
    assert_eq!(last.offset, std::fs::metadata(&path).unwrap().len());
    assert_eq!(sink.unique_ids(), 10);
    let snap = metrics.snapshot();
    assert_eq!((snap.records_received, snap.events_accepted), (10, 10));
    assert_eq!(batches[0].events[0].kind.as_str(), "app.login");
    assert_eq!(batches[0].events[0].ingest_time, clock_now(&clock));
}

fn clock_now(c: &sfd_contracts::ManualClock) -> chrono::DateTime<chrono::Utc> {
    use sfd_contracts::Clock;
    c.now()
}

#[tokio::test]
async fn resume_after_crash_emits_no_duplicates_and_misses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..10);
    let clock = clock();

    let sink1 = FakeSink::new();
    let c1 = ctx(&clock, vec![]);
    sink1.cancel_after(2, c1.shutdown.clone());
    source(config(&path, JsonlMode::Bounded, 3))
        .run(c1, sink1.clone())
        .await
        .unwrap();
    assert_eq!(sink1.events().len(), 6);
    let checkpoint = sink1.last_position().unwrap();
    assert_eq!(FilePosition::decode(&checkpoint).unwrap().offset, {
        let text = std::fs::read_to_string(&path).unwrap();
        text.lines()
            .take(6)
            .map(|l| l.len() as u64 + 1)
            .sum::<u64>()
    });

    write_lines(&path, 10..12);

    let sink2 = FakeSink::new();
    source(config(&path, JsonlMode::Bounded, 3))
        .run(ctx(&clock, vec![checkpoint]), sink2.clone())
        .await
        .unwrap();
    let first = ids(&sink1.events());
    let second = ids(&sink2.events());
    assert_eq!(second.len(), 6);
    assert!(first.is_disjoint(&second), "no event emitted twice");
    let all: HashSet<String> = first.union(&second).cloned().collect();
    let expected = {
        let full = FakeSink::new();
        source(config(&path, JsonlMode::Bounded, 100))
            .run(ctx(&clock, vec![]), full.clone())
            .await
            .unwrap();
        ids(&full.events())
    };
    assert_eq!(all, expected, "nothing missed");
}

#[tokio::test]
async fn crash_between_durable_write_and_ack_redelivers_with_the_same_ids() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..6);
    let clock = clock();
    let sink = FakeSink::new();
    let c1 = ctx(&clock, vec![]);
    sink.crash_token(c1.shutdown.clone());
    sink.script([Step::Ok, Step::AcceptThenCrash]);
    source(config(&path, JsonlMode::Bounded, 3))
        .run(c1, sink.clone())
        .await
        .unwrap();
    let acknowledged = sink.batches()[0].position.clone().unwrap();
    source(config(&path, JsonlMode::Bounded, 3))
        .run(ctx(&clock, vec![acknowledged]), sink.clone())
        .await
        .unwrap();
    assert_eq!(sink.events().len(), 9);
    assert_eq!(sink.unique_ids(), 6);
}

#[tokio::test]
async fn overloaded_and_unavailable_are_retried_without_loss() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..5);
    let sink = FakeSink::new();
    sink.script([
        Step::Overloaded,
        Step::Unavailable,
        Step::Ok,
        Step::Overloaded,
        Step::Ok,
    ]);
    let src = source(config(&path, JsonlMode::Bounded, 3));
    let metrics = src.metrics();
    src.run(ctx(&clock(), vec![]), sink.clone()).await.unwrap();
    assert_eq!(sink.attempts(), 5);
    assert_eq!(sink.events().len(), 5);
    assert_eq!(sink.unique_ids(), 5);
    assert_eq!(metrics.snapshot().sink_retries, 3);
    assert_eq!(sink.batches()[0].events.len(), 3);
}

#[tokio::test]
async fn a_rejected_batch_is_split_and_delivered() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..5);
    let sink = FakeSink::new();
    sink.script([Step::Rejected]);
    let src = source(config(&path, JsonlMode::Bounded, 3));
    let metrics = src.metrics();
    src.run(ctx(&clock(), vec![]), sink.clone()).await.unwrap();
    assert_eq!(sink.events().len(), 5);
    assert!(sink.last_position().is_some());
    assert_eq!(metrics.snapshot().sink_rejections, 1);
}

#[tokio::test]
async fn shutdown_during_backoff_returns_without_advancing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..2);
    let sink = FakeSink::new();
    sink.script(std::iter::repeat_n(Step::Unavailable, 10_000));
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let mut cfg = config(&path, JsonlMode::Bounded, 3);
    cfg.retry = RetryPolicy {
        initial_backoff_ms: 5,
        max_backoff_ms: 20,
    };
    let task = tokio::spawn(source(cfg).run(c, sink.clone()));
    wait_until("a few retries", || sink.attempts() >= 3).await;
    token.cancel();
    task.await.unwrap().unwrap();
    assert!(sink.batches().is_empty());
}

#[tokio::test]
async fn bad_lines_are_counted_located_and_covered_by_the_position() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..1);
    let good_len = std::fs::metadata(&path).unwrap().len();
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(f).unwrap(); // blank: skipped, not an error
        writeln!(f, "{{not json").unwrap();
        writeln!(f, "{{\"id\": \"x\"}}").unwrap();
        writeln!(f, "{{\"id\": \"y\", \"ts\": \"{}\"}}", "z".repeat(5000)).unwrap();
        writeln!(f, "[1,2]").unwrap();
        write!(f, "\u{0}\u{1}garbage").unwrap();
    }
    let sink = FakeSink::new();
    let src = source(config(&path, JsonlMode::Bounded, 100));
    let metrics = src.metrics();
    src.run(ctx(&clock(), vec![]), sink.clone()).await.unwrap();
    assert_eq!(sink.unique_ids(), 1);
    let snap = metrics.snapshot();
    assert_eq!(snap.records_rejected, 5);
    let rejections = metrics.recent_rejections();
    let offsets: Vec<u64> = rejections
        .iter()
        .map(|r| match &r.location {
            sfd_ingest::RecordLocation::File { offset, .. } => *offset,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(offsets[0], good_len + 1);
    assert!(rejections[2].reason.contains("max_line_bytes"));
    assert!(rejections[1].reason.contains("missing event time"));
    let last = FilePosition::decode(&sink.last_position().unwrap()).unwrap();
    assert_eq!(last.offset, std::fs::metadata(&path).unwrap().len());
}

#[tokio::test]
async fn follow_waits_for_partial_lines_and_handles_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..2);
    let partial = record(2).to_string();
    let (head, tail) = partial.split_at(10);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(head.as_bytes())
        .unwrap();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let src = source(config(&path, JsonlMode::Follow, 100));
    let metrics = src.metrics();
    let task = tokio::spawn(src.run(c, sink.clone()));

    wait_until("first two records", || sink.unique_ids() == 2).await;
    let pos = FilePosition::decode(&sink.last_position().unwrap()).unwrap();
    let len = std::fs::metadata(&path).unwrap().len();
    assert_eq!(
        pos.offset,
        len - head.len() as u64,
        "position stops before the partial line"
    );

    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(format!("{tail}\n").as_bytes())
        .unwrap();
    wait_until("completed line", || sink.unique_ids() == 3).await;
    assert_eq!(metrics.snapshot().records_rejected, 0);

    std::fs::write(&path, b"").unwrap();
    write_lines(&path, 100..102);
    wait_until("records after truncation", || sink.unique_ids() == 5).await;
    assert_eq!(metrics.snapshot().truncations, 1);

    token.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn follow_handles_rename_rotation_without_loss() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    let rotated = dir.path().join("app.jsonl.1");
    write_lines(&path, 0..3);
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let src = source(config(&path, JsonlMode::Follow, 100));
    let metrics = src.metrics();
    let task = tokio::spawn(src.run(c, sink.clone()));
    wait_until("initial records", || sink.unique_ids() == 3).await;

    std::fs::rename(&path, &rotated).unwrap();
    write_lines(&rotated, 3..5);
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&rotated)
            .unwrap();
        write!(f, "{}", record(5)).unwrap();
    }
    write_lines(&path, 6..8);
    wait_until("all records across rotation", || sink.unique_ids() == 8).await;
    assert_eq!(metrics.snapshot().rotations, 1);
    assert_eq!(sink.events().len(), 8, "no re-emission");

    let pos = FilePosition::decode(&sink.last_position().unwrap()).unwrap();
    assert_eq!(pos.offset, std::fs::metadata(&path).unwrap().len());

    token.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn resume_finds_the_rotated_file_and_then_reads_the_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..3);
    let clock = clock();
    let sink = FakeSink::new();
    source(config(&path, JsonlMode::Bounded, 100))
        .run(ctx(&clock, vec![]), sink.clone())
        .await
        .unwrap();
    let checkpoint = sink.last_position().unwrap();

    write_lines(&path, 3..5);
    std::fs::rename(&path, dir.path().join("app.jsonl.1")).unwrap();
    write_lines(&path, 5..7);

    let src = source(config(&path, JsonlMode::Bounded, 100));
    let metrics = src.metrics();
    src.run(ctx(&clock, vec![checkpoint]), sink.clone())
        .await
        .unwrap();
    assert_eq!(sink.events().len(), 7, "no duplicates");
    assert_eq!(sink.unique_ids(), 7, "nothing missed");
    assert_eq!(metrics.snapshot().data_gaps, 0);
}

#[tokio::test]
async fn resume_reports_a_gap_when_the_old_file_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..3);
    let clock = clock();
    let sink = FakeSink::new();
    source(config(&path, JsonlMode::Bounded, 100))
        .run(ctx(&clock, vec![]), sink.clone())
        .await
        .unwrap();
    let checkpoint = sink.last_position().unwrap();
    std::fs::remove_file(&path).unwrap();
    write_lines(&path, 10..12);

    let src = source(config(&path, JsonlMode::Bounded, 100));
    let metrics = src.metrics();
    src.run(ctx(&clock, vec![checkpoint]), sink.clone())
        .await
        .unwrap();
    assert_eq!(sink.unique_ids(), 5);
    let s = metrics.snapshot();
    assert_eq!(s.data_gaps + s.truncations, 1);
}

#[tokio::test]
async fn resume_after_truncation_restarts_from_zero() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..3);
    let clock = clock();
    let sink = FakeSink::new();
    source(config(&path, JsonlMode::Bounded, 100))
        .run(ctx(&clock, vec![]), sink.clone())
        .await
        .unwrap();
    let checkpoint = sink.last_position().unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    write_lines(&path, 20..21);
    let src = source(config(&path, JsonlMode::Bounded, 100));
    let metrics = src.metrics();
    src.run(ctx(&clock, vec![checkpoint]), sink.clone())
        .await
        .unwrap();
    assert_eq!(sink.unique_ids(), 4);
    assert_eq!(metrics.snapshot().truncations, 1);
}

#[tokio::test]
async fn undecodable_checkpoint_rereads_and_counts_a_gap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.jsonl");
    write_lines(&path, 0..2);
    let src = source(config(&path, JsonlMode::Bounded, 100));
    let bogus = SourcePosition {
        partition: src.partition(),
        value: b"garbage".to_vec(),
    };
    let metrics = src.metrics();
    let sink = FakeSink::new();
    src.run(ctx(&clock(), vec![bogus]), sink.clone())
        .await
        .unwrap();
    assert_eq!(sink.unique_ids(), 2);
    assert_eq!(metrics.snapshot().data_gaps, 1);
}

#[tokio::test]
async fn missing_file_is_an_error_in_bounded_mode() {
    let dir = tempfile::tempdir().unwrap();
    let src = source(config(&dir.path().join("nope"), JsonlMode::Bounded, 10));
    let err = src
        .run(ctx(&clock(), vec![]), Arc::new(FakeSink::default()))
        .await
        .unwrap_err();
    assert!(matches!(err, SourceError::Io(_)));
}

#[test]
fn config_is_validated() {
    let mut cfg = config(Path::new("/x"), JsonlMode::Bounded, 0);
    assert!(JsonlSource::new(source_id("a"), cfg.clone()).is_err());
    cfg.limits.batch_max_events = 1;
    assert!(JsonlSource::new(source_id("a"), cfg.clone()).is_ok());
    let yaml_like = serde_json::json!({
        "path": "/var/log/app.jsonl",
        "mode": "follow",
        "format": {"json": {"kind": "app.event", "event_time": {"field": "ts"}}}
    });
    let parsed: JsonlConfig = serde_json::from_value(yaml_like).unwrap();
    assert_eq!(parsed.mode, JsonlMode::Follow);
    let otlp: JsonlConfig = serde_json::from_value(serde_json::json!({
        "path": "/x", "format": {"otlp_json": {}}
    }))
    .unwrap();
    assert!(matches!(otlp.format, RecordFormat::OtlpJson(_)));
}
