//! Replay harness behaviour: determinism, isolation, failure handling, archive semantics, the
//! virtual-clock policy, manifests and the holdout split.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use serde_json::json;
use sfd_core::{EntityActivity, EventProcessor, ProcessContext, ProcessorError};
use sfd_replay::{
    ArchiveLine, ArchiveRecorder, ClockPolicy, EventRecorder, HoldoutBoundary, Pace, Period,
    PinnedFile, ProcessorPin, RawFixtureInput, ReplayError, ReplayInput, ReplayManifest,
    ReplayOptions, ReplayReport, RunEnd, read_archive, run_replay, run_replay_with, start_replay,
};
use sfd_state::WriteTx;
use support::*;

fn raw_input(path: &Path) -> ReplayInput {
    ReplayInput::RawFixture(Box::new(RawFixtureInput {
        source_id: source(),
        fixture: PinnedFile::pin(path).unwrap(),
        mapping: mapping(),
        default_classification: default_classification(),
        ingest_delay_ms: None,
        max_line_bytes: 1024 * 1024,
    }))
}

fn manifest(path: &Path, processors: &[&str]) -> ReplayManifest {
    let mut m = ReplayManifest::new(tenant(), vec![raw_input(path)]);
    m.lateness = watermark_config();
    m.clock.end = RunEnd::AllIdle;
    m.processors = processors
        .iter()
        .map(|p| ProcessorPin::new(*p, "1"))
        .collect();
    m.digest_namespaces = vec![EntityActivity::NAMESPACE.into()];
    m
}

fn write_fixture(dir: &Path) -> std::path::PathBuf {
    let p = dir.join("fixture.jsonl");
    fixture().write(&p);
    p
}

struct Flaky {
    uid: &'static str,
    failures: AtomicU32,
}

impl Flaky {
    fn new(uid: &'static str, failures: u32) -> Arc<Self> {
        Arc::new(Self {
            uid,
            failures: AtomicU32::new(failures),
        })
    }
}

#[async_trait]
impl EventProcessor for Flaky {
    fn name(&self) -> &str {
        "flaky"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        _tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let hit = ctx
            .events
            .iter()
            .any(|c| c.event.attributes.get("uid").and_then(|v| v.as_str()) == Some(self.uid));
        if hit
            && self
                .failures
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            return Err(ProcessorError::Failed(format!(
                "injected failure on {}",
                self.uid
            )));
        }
        Ok(())
    }
}

async fn run_basic(m: &ReplayManifest, options: ReplayOptions) -> ReplayReport {
    run_replay_with(m, vec![Arc::new(EntityActivity::new())], options)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runs_of_one_manifest_produce_identical_reports() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let mut m = manifest(&path, &["entity_activity"]);
    m.holdout_boundary = Some(t0() + chrono::Duration::seconds(1000));

    let first = run_basic(&m, ReplayOptions::default()).await;
    let second = run_basic(&m, ReplayOptions::default()).await;
    let (third, fourth) = tokio::join!(
        run_basic(&m, ReplayOptions::default()),
        run_basic(&m, ReplayOptions::default())
    );
    let paced = run_basic(
        &m,
        ReplayOptions {
            pace: Pace::Speed { speed: 100_000.0 },
            ..ReplayOptions::default()
        },
    )
    .await;

    if std::env::var_os("SFD_PRINT_REPORT").is_some() {
        loud(&first.to_json());
    }
    let reference = first.deterministic_json();
    for (i, r) in [&second, &third, &fourth, &paced].into_iter().enumerate() {
        assert_eq!(reference, r.deterministic_json(), "run {}", i + 2);
    }
    assert_eq!(
        paced.nondeterministic.pace,
        Pace::Speed { speed: 100_000.0 }
    );
    assert!(!reference.contains("wall_clock_ms"));
    assert!(first.to_json().contains("wall_clock_ms"));
    assert_eq!(first.manifest_hash, m.hash());

    let c = &first.counts;
    assert_eq!(c.records_read, 303);
    assert_eq!(c.records_rejected, 2);
    assert_eq!(first.rejections.len(), 2);
    assert!(
        first.rejections[0].reason.starts_with("invalid JSON"),
        "{:?}",
        first.rejections
    );
    assert!(
        first.rejections[1].reason.contains("missing event time"),
        "{:?}",
        first.rejections
    );
    assert_eq!(c.events_emitted, 301);
    assert_eq!(c.events_published, 300);
    assert_eq!(c.duplicates_total, 1);
    assert_eq!(c.events_accepted, 300);
    assert_eq!((c.data_gaps_opened, c.data_gaps_closed), (2, 1));
    assert_eq!(c.dead_lettered, 0);
    assert!(c.late >= 3);
    assert_eq!(first.pipeline_metrics.events_processed, 300);
    let vt = &first.virtual_time;
    assert_eq!(
        vt.first_ingest_time,
        Some(t0() + chrono::Duration::seconds(1))
    );
    assert_eq!(
        vt.clock_end,
        vt.last_ingest_time.unwrap() + chrono::Duration::seconds(IDLE_SECS as i64)
    );
}

#[tokio::test]
async fn replay_has_no_effect_outside_its_sandbox() {
    let fixtures = tempfile::tempdir().unwrap();
    let path = write_fixture(fixtures.path());
    let mut m = manifest(&path, &[]);
    if let ReplayInput::RawFixture(r) = &mut m.inputs[0] {
        r.fixture.path = "fixture.jsonl".into();
    }
    let manifest_path = fixtures.path().join("manifest.json");
    std::fs::write(&manifest_path, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
    let loaded = ReplayManifest::load(&manifest_path).unwrap();
    assert_eq!(
        loaded.hash(),
        m.hash(),
        "the directory is not part of the hash"
    );

    let snapshot = |dir: &Path| -> BTreeMap<String, (Vec<u8>, std::time::SystemTime)> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let meta = e.metadata().unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    (std::fs::read(e.path()).unwrap(), meta.modified().unwrap()),
                )
            })
            .collect()
    };
    let before = snapshot(fixtures.path());
    let parent = tempfile::tempdir().unwrap();
    let run = start_replay(
        &loaded,
        Vec::new(),
        ReplayOptions {
            sandbox_parent: Some(parent.path().to_path_buf()),
            ..ReplayOptions::default()
        },
    )
    .await
    .unwrap();
    let sandbox_dir = run.sandbox().path().to_path_buf();
    assert!(sandbox_dir.starts_with(parent.path()));
    assert!(
        sandbox_dir.join("state.db").is_file(),
        "state lives in the sandbox"
    );
    assert_eq!(run.report.counts.events_accepted, 300);
    run.close().await.unwrap();

    assert_eq!(before, snapshot(fixtures.path()), "inputs untouched");
    assert!(!sandbox_dir.exists(), "sandbox removed");
    assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_processor_that_fails_once_ends_with_the_same_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let m = manifest(
        &path,
        &["entity_activity", "archive:a", "recorder:r", "flaky"],
    );

    let run = |failures: u32, archive: std::path::PathBuf| {
        let m = m.clone();
        async move {
            let recorder = Arc::new(EventRecorder::new("r").unwrap());
            let processors: Vec<Arc<dyn EventProcessor>> = vec![
                Arc::new(EntityActivity::new()),
                Arc::new(ArchiveRecorder::new("a", archive).unwrap()),
                recorder.clone(),
                Flaky::new("r0100", failures),
            ];
            let r = start_replay(&m, processors, ReplayOptions::default())
                .await
                .unwrap();
            let rec = recorder
                .committed(r.sandbox().store(), &tenant())
                .await
                .unwrap();
            (r.close().await.unwrap(), rec)
        }
    };
    let (clean, clean_rec) = run(0, dir.path().join("clean.jsonl")).await;
    let (flaky, flaky_rec) = run(1, dir.path().join("flaky.jsonl")).await;

    assert_eq!(flaky.pipeline_metrics.processing_failures, 1);
    assert_eq!(clean.pipeline_metrics.processing_failures, 0);
    let ns = EntityActivity::NAMESPACE;
    assert_eq!(clean.state_digests[ns], flaky.state_digests[ns]);
    assert_eq!(clean.watermark_digest, flaky.watermark_digest);
    assert_eq!(clean.counts, flaky.counts);
    assert_eq!(
        clean_rec, flaky_rec,
        "same events, flags and gaps, same order"
    );

    let archived = |p: &Path| -> Vec<String> {
        read_archive(p)
            .unwrap()
            .into_iter()
            .filter_map(|l| match l {
                ArchiveLine::Event(e) => Some(e.event_id.to_string()),
                ArchiveLine::IdleCheck(_) => None,
            })
            .collect()
    };
    let recorded: Vec<String> = flaky_rec
        .events
        .iter()
        .map(|c| c.event.event_id.to_string())
        .collect();
    assert_eq!(archived(&dir.path().join("flaky.jsonl")), recorded);
    assert_eq!(
        std::fs::read(dir.path().join("clean.jsonl")).unwrap(),
        std::fs::read(dir.path().join("flaky.jsonl")).unwrap()
    );
}

#[tokio::test]
async fn a_message_that_always_fails_is_dead_lettered_and_never_archived() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let mut m = manifest(
        &path,
        &["entity_activity", "archive:a", "recorder:r", "flaky"],
    );
    m.pipeline.max_deliver = 3;
    let archive_path = dir.path().join("archive.jsonl");
    let recorder = Arc::new(EventRecorder::new("r").unwrap());
    let archive = Arc::new(ArchiveRecorder::new("a", &archive_path).unwrap());
    let processors: Vec<Arc<dyn EventProcessor>> = vec![
        Arc::new(EntityActivity::new()),
        archive.clone(),
        recorder.clone(),
        Flaky::new("r0042", u32::MAX),
    ];
    let run = start_replay(&m, processors, ReplayOptions::default())
        .await
        .unwrap();
    let store = run.sandbox().store().clone();
    let rec = recorder.committed(&store, &tenant()).await.unwrap();
    let commit = archive.seal(&store, &tenant()).await.unwrap();
    drop(store);
    let report = run.close().await.unwrap();

    assert_eq!(report.counts.dead_lettered, 1);
    assert_eq!(report.counts.events_accepted, 299);
    assert_eq!(report.pipeline_metrics.poison_exhausted, 1);
    assert_eq!(rec.events.len(), 299);
    assert_eq!(commit.events, 299);
    assert_eq!(
        commit.bytes,
        std::fs::metadata(&archive_path).unwrap().len()
    );
    let ids: Vec<String> = read_archive(&archive_path)
        .unwrap()
        .into_iter()
        .filter_map(|l| match l {
            ArchiveLine::Event(e) => Some(e.event_id.to_string()),
            ArchiveLine::IdleCheck(_) => None,
        })
        .collect();
    let unique: BTreeSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "each event once");
    let recorded: Vec<String> = rec
        .events
        .iter()
        .map(|c| c.event.event_id.to_string())
        .collect();
    assert_eq!(ids, recorded, "commit order");
    assert!(
        rec.events
            .iter()
            .all(|c| c.event.attributes.get("uid") != Some(&json!("r0042")))
    );
}

#[tokio::test]
async fn out_of_order_and_untimed_records_follow_the_clock_policy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("small.jsonl");
    let at = |s: i64| (t0() + chrono::Duration::seconds(s)).to_rfc3339();
    let lines = [
        json!({"uid": "a", "ts": at(1000), "kind": "auth.login", "host": "h1"}),
        json!({"uid": "b", "ts": at(900), "kind": "auth.login", "host": "h1"}),
        json!({"uid": "c", "ts": at(1100), "kind": "auth.login", "host": "h1"}),
        json!({"uid": "d", "kind": "auth.login", "host": "h1"}),
    ];
    std::fs::write(
        &path,
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )
    .unwrap();
    let mut mapping = mapping();
    mapping.event_time.missing = sfd_ingest::normalise::MissingTimePolicy::IngestTime;
    let mut m = ReplayManifest::new(
        tenant(),
        vec![ReplayInput::RawFixture(Box::new(RawFixtureInput {
            source_id: source(),
            fixture: PinnedFile::pin(&path).unwrap(),
            mapping,
            default_classification: default_classification(),
            ingest_delay_ms: Some(5000),
            max_line_bytes: 1024,
        }))],
    );
    m.lateness = watermark_config();
    m.clock = ClockPolicy {
        ingest_delay_ms: 1,
        start: None,
        end: RunEnd::LastInput,
    };
    m.processors = vec![ProcessorPin::new("recorder:r", "1")];
    let recorder = Arc::new(EventRecorder::new("r").unwrap());
    let run = start_replay(&m, vec![recorder.clone()], ReplayOptions::default())
        .await
        .unwrap();
    let rec = recorder
        .committed(run.sandbox().store(), &tenant())
        .await
        .unwrap();
    let report = run.close().await.unwrap();
    let got: Vec<(i64, i64)> = rec
        .events
        .iter()
        .map(|c| {
            (
                (c.event.event_time - t0()).num_seconds(),
                (c.event.ingest_time - t0()).num_seconds(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![(1000, 1005), (900, 1005), (1100, 1105), (1105, 1105)]
    );
    assert_eq!(
        report.virtual_time.clock_start,
        t0() + chrono::Duration::seconds(1005)
    );
    assert_eq!(
        report.virtual_time.clock_end,
        t0() + chrono::Duration::seconds(1105)
    );
    assert_eq!(
        report.counts.late, 0,
        "100 s back is within the 120 s lateness"
    );
}

#[tokio::test]
async fn manifests_are_validated_and_hashed_stably() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let m = manifest(&path, &["entity_activity"]);

    let full = serde_json::to_value(&m).unwrap();
    let mut minimal = full.clone();
    let obj = minimal.as_object_mut().unwrap();
    for k in ["label", "consumer", "pipeline", "holdout_boundary"] {
        obj.remove(k);
    }
    let parsed = ReplayManifest::from_json(&serde_json::to_vec(&minimal).unwrap()).unwrap();
    assert_eq!(parsed, m);
    assert_eq!(parsed.hash(), m.hash());
    let mut relabelled = m.clone();
    relabelled.label = "other".into();
    assert_ne!(relabelled.hash(), m.hash());

    let mut unknown = full.clone();
    unknown["surprise"] = json!(1);
    assert!(ReplayManifest::from_json(&serde_json::to_vec(&unknown).unwrap()).is_err());
    let mut mixed = m.clone();
    mixed.inputs.push(ReplayInput::RecordedEvents(
        sfd_replay::RecordedEventsInput {
            archive: PinnedFile::pin(&path).unwrap(),
        },
    ));
    assert!(mixed.validate().is_ok());

    // Processors must match the pins.
    let err = run_replay(&m, Vec::new()).await.unwrap_err();
    assert!(matches!(err, ReplayError::ProcessorMismatch(_)), "{err}");

    std::fs::write(&path, b"{}\n").unwrap();
    let err = run_replay(&m, vec![Arc::new(EntityActivity::new())])
        .await
        .unwrap_err();
    assert!(matches!(err, ReplayError::FixtureChanged { .. }), "{err}");
}

#[tokio::test]
async fn the_holdout_boundary_splits_counts() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let boundary = t0() + chrono::Duration::seconds(1000);
    let mut m = manifest(&path, &["entity_activity", "recorder:r"]);
    m.holdout_boundary = Some(boundary);
    let recorder = Arc::new(EventRecorder::new("r").unwrap().with_boundary(m.holdout()));
    let run = start_replay(
        &m,
        vec![Arc::new(EntityActivity::new()), recorder.clone()],
        ReplayOptions::default(),
    )
    .await
    .unwrap();
    let rec = recorder
        .committed(run.sandbox().store(), &tenant())
        .await
        .unwrap();
    let report = run.close().await.unwrap();

    let split = report.periods.unwrap();
    assert_eq!(split.boundary, HoldoutBoundary::new(boundary));
    let (cal, hold) = (split.calibration, split.holdout);
    let c = report.counts;
    assert_eq!(
        cal.events_accepted + hold.events_accepted,
        c.events_accepted
    );
    assert_eq!(cal.late + hold.late, c.late);
    assert_eq!(
        cal.data_gaps_opened + hold.data_gaps_opened,
        c.data_gaps_opened
    );
    assert_eq!(
        cal.data_gaps_closed + hold.data_gaps_closed,
        c.data_gaps_closed
    );
    assert_eq!(
        cal.duplicates_at_sink + hold.duplicates_at_sink,
        c.duplicates_at_sink
    );
    let b = recorder.boundary().unwrap();
    let n_cal = rec.in_period(&b, Period::Calibration).count() as u64;
    assert_eq!(n_cal, cal.events_accepted);
    assert_eq!(n_cal, 101);
    assert_eq!(
        cal.duplicates_at_sink, 1,
        "r0042 is dated before the boundary"
    );
    let first = &rec.events[0].event;
    assert_eq!(recorder.period_of(first), Some(Period::Calibration));
}

#[tokio::test]
async fn several_sources_merge_by_arrival_then_manifest_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let mut m = manifest(&path, &["entity_activity", "recorder:r"]);
    let mut second = m.inputs[0].clone();
    if let ReplayInput::RawFixture(r) = &mut second {
        r.source_id = sfd_contracts::SourceId::new("auth-gw-2").unwrap();
    }
    m.inputs.push(second);
    let recorder = Arc::new(EventRecorder::new("r").unwrap());
    let run = start_replay(
        &m,
        vec![Arc::new(EntityActivity::new()), recorder.clone()],
        ReplayOptions::default(),
    )
    .await
    .unwrap();
    let rec = recorder
        .committed(run.sandbox().store(), &tenant())
        .await
        .unwrap();
    let report = run.close().await.unwrap();
    assert_eq!(report.counts.events_accepted, 600);
    assert_eq!(report.inputs[1].events_emitted, 301);
    let sources: Vec<String> = rec
        .events
        .iter()
        .take(4)
        .map(|c| c.event.source_id.to_string())
        .collect();
    assert_eq!(sources, ["auth-gw", "auth-gw-2", "auth-gw", "auth-gw-2"]);
    for pair in rec.events.windows(2) {
        assert!(pair[0].event.ingest_time <= pair[1].event.ingest_time);
    }
    assert_eq!(report.counts.data_gaps_opened, 4);
}
