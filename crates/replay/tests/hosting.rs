//! Hosting components built on the sandbox's store and clock, with a worker in the loop.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sfd_contracts::{SharedClock, TenantId};
use sfd_core::{EntityActivity, EventProcessor, ProcessContext, ProcessorError};
use sfd_replay::{
    PinnedFile, ProcessorPin, RawFixtureInput, ReplayError, ReplayInput, ReplayManifest,
    ReplayOptions, ReplayReport, RunEnd, SandboxComponents, SandboxContext, SandboxWorker,
    WorkerStep, start_replay_hosting,
};
use sfd_state::{KvExpect, KvState, Store, WriteTx};
use support::*;

const QUEUE: &str = "toy.queue";
const ANSWERS: &str = "toy.answers";
const FOLLOWUPS: &str = "toy.followups";
const SEEN: &str = "toy.seen";
const FOLLOWUP_AFTER_SECS: i64 = 45;

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

struct Tagger;

#[async_trait]
impl EventProcessor for Tagger {
    fn name(&self) -> &str {
        "toy.tagger"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        for ce in ctx.events {
            let uid = ce.event.attributes.get("uid").and_then(Value::as_str);
            if uid.is_some_and(|u| u.ends_with('0')) {
                KvState::put(
                    tx,
                    ctx.tenant,
                    QUEUE,
                    ce.event.event_id.as_str(),
                    ts(ce.event.event_time).as_bytes(),
                    KvExpect::Any,
                )
                .await?;
            }
        }
        if !ctx.events.is_empty() {
            let answers = KvState::scan(tx, ctx.tenant, ANSWERS, "", None, 10_000)
                .await?
                .entries
                .len();
            let key = format!("batch-{:06}", ctx.events[0].stream_sequence);
            KvState::put(
                tx,
                ctx.tenant,
                SEEN,
                &key,
                answers.to_string().as_bytes(),
                KvExpect::Any,
            )
            .await?;
        }
        Ok(())
    }
}

struct Answerer {
    store: Store,
    clock: SharedClock,
    tenant: TenantId,
    steps: AtomicU64,
}

impl Answerer {
    async fn keys(&self, ns: &str) -> Vec<(String, Vec<u8>)> {
        let mut conn = self.store.read().await.unwrap();
        KvState::scan(&mut conn, &self.tenant, ns, "", None, 10_000)
            .await
            .unwrap()
            .entries
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect()
    }

    async fn pending_followups(&self) -> Vec<(String, DateTime<Utc>)> {
        let done: Vec<String> = self
            .keys(FOLLOWUPS)
            .await
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        self.keys(ANSWERS)
            .await
            .into_iter()
            .filter(|(k, _)| !done.contains(k))
            .map(|(k, v)| {
                let at = DateTime::parse_from_rfc3339(std::str::from_utf8(&v).unwrap())
                    .unwrap()
                    .with_timezone(&Utc);
                (k, at + chrono::Duration::seconds(FOLLOWUP_AFTER_SECS))
            })
            .collect()
    }

    async fn write(&self, ns: &str, key: &str, value: &str) {
        let mut tx = self.store.begin_write().await.unwrap();
        KvState::put(
            &mut tx,
            &self.tenant,
            ns,
            key,
            value.as_bytes(),
            KvExpect::Any,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
}

#[async_trait]
impl SandboxWorker for Answerer {
    fn name(&self) -> &str {
        "toy.answerer"
    }

    async fn run_once(&self) -> Result<WorkerStep, String> {
        let now = self.clock.now();
        let answered: Vec<String> = self
            .keys(ANSWERS)
            .await
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        if let Some((key, _)) = self
            .keys(QUEUE)
            .await
            .into_iter()
            .find(|(k, _)| !answered.contains(k))
        {
            self.write(ANSWERS, &key, &ts(now)).await;
            self.steps.fetch_add(1, Ordering::SeqCst);
            return Ok(WorkerStep::Worked);
        }
        if let Some((key, _)) = self
            .pending_followups()
            .await
            .into_iter()
            .find(|(_, due)| *due <= now)
        {
            self.write(FOLLOWUPS, &key, &ts(now)).await;
            self.steps.fetch_add(1, Ordering::SeqCst);
            return Ok(WorkerStep::Worked);
        }
        Ok(WorkerStep::Idle)
    }

    async fn next_due(&self) -> Option<DateTime<Utc>> {
        self.pending_followups()
            .await
            .into_iter()
            .map(|(_, d)| d)
            .min()
    }

    async fn summary(&self) -> Option<Value> {
        Some(json!({
            "answers": self.keys(ANSWERS).await.len(),
            "followups": self.keys(FOLLOWUPS).await.len(),
        }))
    }
}

fn manifest(path: &std::path::Path, end: RunEnd) -> ReplayManifest {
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
    m.clock.end = end;
    m.processors = vec![
        ProcessorPin::new("entity_activity", "1"),
        ProcessorPin::new("toy.tagger", "1"),
    ];
    m.workers = vec![ProcessorPin::new("toy.answerer", "1")];
    m.digest_namespaces = [EntityActivity::NAMESPACE, QUEUE, ANSWERS, FOLLOWUPS, SEEN]
        .map(String::from)
        .to_vec();
    m
}

async fn run(m: &ReplayManifest) -> Result<ReplayReport, ReplayError> {
    let mut run = start_replay_hosting(
        m,
        |ctx: SandboxContext| async move {
            let answerer = Answerer {
                store: ctx.store.clone(),
                clock: ctx.clock.clone(),
                tenant: ctx.tenant.clone(),
                steps: AtomicU64::new(0),
            };
            Ok(SandboxComponents {
                processors: vec![Arc::new(EntityActivity::new()), Arc::new(Tagger)],
                workers: vec![Arc::new(answerer)],
            })
        },
        ReplayOptions::default(),
    )
    .await?;
    run.attach_evaluation(Vec::new()).await?;
    run.close().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_in_the_loop_is_deterministic_and_feeds_later_transactions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.jsonl");
    fixture().write(&path);
    let m = manifest(&path, RunEnd::AllIdle);

    let first = run(&m).await.unwrap();
    let second = run(&m).await.unwrap();
    let (c1, c2) = tokio::join!(run(&m), run(&m));
    for r in [&second, &c1.unwrap(), &c2.unwrap()] {
        assert_eq!(first.deterministic_json(), r.deterministic_json());
    }

    let summary = &first.evaluation.as_ref().unwrap().worker_summaries["toy.answerer"];
    assert_eq!(summary, &json!({"answers": 30, "followups": 30}));
    let w = &first.workers.as_ref().unwrap()[0];
    assert_eq!(w.name, "toy.answerer");
    assert_eq!(w.steps, 60);
    assert!(w.wakeups > 0, "follow-ups ran at their due times: {w:?}");
    // (`toy.seen` records transaction boundaries, so it is deliberately not batch-invariant:
    // records sharing an arrival instant are one or two transactions depending on the batch size.)
    let mut fine = m.clone();
    fine.pipeline.publish_batch = 1;
    let fine_report = run(&fine).await.unwrap();
    for ns in [ANSWERS, FOLLOWUPS, EntityActivity::NAMESPACE] {
        assert_eq!(
            fine_report.state_digests[ns], first.state_digests[ns],
            "{ns}"
        );
    }
    assert_eq!(fine_report.workers, first.workers);
}

const DEADLINES: &str = "toy.deadlines";
const COUNT: &str = "toy.count";
const OBSERVED: &str = "toy.observed";

struct Scheduler;

#[async_trait]
impl EventProcessor for Scheduler {
    fn name(&self) -> &str {
        "toy.scheduler"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        if ctx.events.is_empty() {
            return Ok(());
        }
        let n: u64 = match KvState::get(tx, ctx.tenant, COUNT, "n").await? {
            Some(e) => std::str::from_utf8(&e.value).unwrap().parse().unwrap(),
            None => 0,
        };
        let n = n + ctx.events.len() as u64;
        KvState::put(
            tx,
            ctx.tenant,
            COUNT,
            "n",
            n.to_string().as_bytes(),
            KvExpect::Any,
        )
        .await?;
        for ce in ctx.events {
            let key = match ce.event.attributes.get("uid").and_then(Value::as_str) {
                Some(u) => u.ends_with('5').then(|| u.to_owned()),
                None => (ce.event.event_time.timestamp() % 50 == 0)
                    .then(|| ce.event.event_id.to_string()),
            };
            if let Some(key) = key {
                let due = ce.event.ingest_time + chrono::Duration::seconds(25);
                KvState::put(
                    tx,
                    ctx.tenant,
                    DEADLINES,
                    &key,
                    ts(due).as_bytes(),
                    KvExpect::Any,
                )
                .await?;
            }
        }
        Ok(())
    }
}

struct Observer(Answerer);

impl Observer {
    async fn open(&self) -> Vec<(String, DateTime<Utc>)> {
        let seen: Vec<String> = self
            .0
            .keys(OBSERVED)
            .await
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        self.0
            .keys(DEADLINES)
            .await
            .into_iter()
            .filter(|(k, _)| !seen.contains(k))
            .map(|(k, v)| {
                let at = DateTime::parse_from_rfc3339(std::str::from_utf8(&v).unwrap())
                    .unwrap()
                    .with_timezone(&Utc);
                (k, at)
            })
            .collect()
    }
}

#[async_trait]
impl SandboxWorker for Observer {
    fn name(&self) -> &str {
        "toy.observer"
    }

    async fn run_once(&self) -> Result<WorkerStep, String> {
        let now = self.0.clock.now();
        let Some((key, _)) = self.open().await.into_iter().find(|(_, d)| *d <= now) else {
            return Ok(WorkerStep::Idle);
        };
        let count = self
            .0
            .keys(COUNT)
            .await
            .into_iter()
            .next()
            .map(|(_, v)| String::from_utf8(v).unwrap())
            .unwrap_or_default();
        self.0
            .write(OBSERVED, &key, &format!("{count} events at {}", ts(now)))
            .await;
        Ok(WorkerStep::Worked)
    }

    async fn next_due(&self) -> Option<DateTime<Utc>> {
        self.open().await.into_iter().map(|(_, d)| d).min()
    }

    async fn summary(&self) -> Option<Value> {
        let obs: serde_json::Map<String, Value> = self
            .0
            .keys(OBSERVED)
            .await
            .into_iter()
            .map(|(k, v)| (k, Value::from(String::from_utf8(v).unwrap())))
            .collect();
        Some(Value::Object(obs))
    }
}

async fn observe(path: &std::path::Path, publish_batch: usize) -> (Value, String) {
    observe_manifest(manifest(path, RunEnd::AllIdle), publish_batch).await
}

async fn observe_manifest(mut m: ReplayManifest, publish_batch: usize) -> (Value, String) {
    m.processors = vec![ProcessorPin::new("toy.scheduler", "1")];
    m.workers = vec![ProcessorPin::new("toy.observer", "1")];
    m.digest_namespaces = vec![OBSERVED.into(), EntityActivity::NAMESPACE.into()];
    m.pipeline.publish_batch = publish_batch;
    let mut run = start_replay_hosting(
        &m,
        |ctx: SandboxContext| async move {
            Ok(SandboxComponents {
                processors: vec![Arc::new(Scheduler)],
                workers: vec![Arc::new(Observer(Answerer {
                    store: ctx.store.clone(),
                    clock: ctx.clock.clone(),
                    tenant: ctx.tenant.clone(),
                    steps: AtomicU64::new(0),
                }))],
            })
        },
        ReplayOptions::default(),
    )
    .await
    .unwrap();
    run.attach_evaluation(Vec::new()).await.unwrap();
    let report = run.close().await.unwrap();
    let summary = report.evaluation.unwrap().worker_summaries["toy.observer"].clone();
    (summary, report.state_digests[OBSERVED].clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_due_time_created_mid_batch_is_honoured_at_any_batch_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.jsonl");
    fixture().write(&path);
    let (one, d1) = observe(&path, 1).await;
    let (b37, d37) = observe(&path, 37).await;
    let (b256, d256) = observe(&path, 256).await;
    assert_eq!(one, b37);
    assert_eq!(one, b256);
    assert_eq!((&d1, &d1), (&d37, &d256));
    let obs = one.as_object().unwrap();
    assert_eq!(obs.len(), 30, "one observation per record ending in 5");
    assert_eq!(obs["r0005"], "7 events at 2026-12-01T08:01:06.000000000Z");
}

#[tokio::test]
async fn components_must_match_the_pins_and_pinned_files_are_verified() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.jsonl");
    fixture().write(&path);
    let responses = dir.path().join("responses.json");
    std::fs::write(&responses, b"{\"recorded\": []}").unwrap();

    let mut m = manifest(&path, RunEnd::LastInput);
    m.pinned_files.insert(
        "model_responses".into(),
        PinnedFile::pin(&responses).unwrap(),
    );
    let seen = Arc::new(std::sync::Mutex::new(None));
    let s = seen.clone();
    let run = start_replay_hosting(
        &m,
        move |ctx: SandboxContext| async move {
            *s.lock().unwrap() = Some((
                ctx.pinned_files["model_responses"].clone(),
                ctx.dir.clone(),
                ctx.clock.now(),
            ));
            Ok(SandboxComponents {
                processors: vec![Arc::new(EntityActivity::new()), Arc::new(Tagger)],
                workers: vec![Arc::new(Answerer {
                    store: ctx.store.clone(),
                    clock: ctx.clock.clone(),
                    tenant: ctx.tenant.clone(),
                    steps: AtomicU64::new(0),
                })],
            })
        },
        ReplayOptions::default(),
    )
    .await
    .unwrap();
    let (pinned, sandbox_dir, clock_at_build) = seen.lock().unwrap().clone().unwrap();
    assert_eq!(pinned, responses);
    assert_eq!(sandbox_dir, run.sandbox().path());
    assert_eq!(clock_at_build, t0() + chrono::Duration::seconds(1));
    assert_eq!(run.sandbox().shared_clock().now(), run.sandbox().now());
    run.close().await.unwrap();

    let err = start_replay_hosting(
        &m,
        |_ctx: SandboxContext| async move {
            Ok(SandboxComponents::processors(vec![
                Arc::new(EntityActivity::new()),
                Arc::new(Tagger),
            ]))
        },
        ReplayOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ReplayError::ProcessorMismatch(_)), "{err}");

    let err = start_replay_hosting(
        &m,
        |_ctx: SandboxContext| async move { Err::<SandboxComponents, _>("no gateway".to_owned()) },
        ReplayOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ReplayError::Build(_)), "{err}");

    std::fs::write(&responses, b"{\"recorded\": [1]}").unwrap();
    let err = start_replay_hosting(
        &m,
        |_ctx: SandboxContext| async move { Ok(SandboxComponents::default()) },
        ReplayOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ReplayError::FixtureChanged { .. }), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_over_a_capture_is_batch_size_invariant() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("syslog.capture");
    let cfg = syslog_config(None);
    let messages: Vec<(String, DateTime<Utc>)> = (0..40i64)
        .map(|i| {
            let at = t0() + chrono::Duration::seconds(i * 10);
            (
                format!(
                    "<13>1 {} h{} app - - - message {i}",
                    at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    i % 4
                ),
                at + chrono::Duration::seconds(1),
            )
        })
        .collect();
    write_syslog_capture(&path, "syslog-in", &cfg, &messages);
    let input = sfd_replay::CaptureInput::pin(
        sfd_contracts::SourceId::new("syslog-in").unwrap(),
        &path,
        sfd_replay::CaptureSourceConfig::Syslog(cfg),
    )
    .unwrap();
    let mut m = ReplayManifest::new(tenant(), vec![ReplayInput::Capture(Box::new(input))]);
    m.lateness = watermark_config();
    m.clock.end = RunEnd::AllIdle;
    let (one, d1) = observe_manifest(m.clone(), 1).await;
    let (b37, d37) = observe_manifest(m.clone(), 37).await;
    let (b256, d256) = observe_manifest(m, 256).await;
    assert_eq!(one, b37);
    assert_eq!(one, b256);
    assert_eq!((&d1, &d1), (&d37, &d256));
    let obs = one.as_object().unwrap();
    assert_eq!(obs.len(), 8, "every fifth message schedules a check");
    assert!(
        obs.values()
            .any(|v| v == "3 events at 2026-12-01T08:00:26.000000000Z"),
        "{obs:?}"
    );
}
