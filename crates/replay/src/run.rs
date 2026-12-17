//! The replay driver: inputs -> `RecordPipeline` -> `StreamEventSink` -> in-process stream ->
//! `EventPipeline` (dedupe, watermarks, the caller's processors) inside a [`ReplaySandbox`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::json;
use sfd_contracts::{Clock, Event, ManualClock, SinkId, SourceId, TenantId};
use sfd_core::source::{EventBatch, EventSink};
use sfd_core::{
    Backoff, EventPipeline, EventProcessor, PipelineConfig, PipelineMetrics, ProcessContext,
    ProcessorError, StreamEventSink, WatermarkConfig, namespace_digest,
};
use sfd_state::{Store, WriteTx};
use sfd_stream::{ConsumerName, EventStream};

use crate::delivery::deliver_recorded;
use crate::error::ReplayError;
use crate::evaluation::{EvaluationSection, RecordedDelivery};
use crate::guard::LoopGuardSpec;
use crate::host::{SandboxComponents, SandboxContext, SandboxWorker, WorkerReport, WorkerStep};
use crate::input::{Body, CaptureSource, Input, Merge, RawInput, RecordedInput};
use crate::manifest::{RecordedClock, ReplayInput, ReplayManifest, RunEnd, file_sha256_lines};
use crate::recorder::{HoldoutBoundary, Period, read_json, write_json};
use crate::report::{
    Counts, InputReport, LoopGuardReport, Pace, PeriodCounts, PeriodSplit, REPORT_VERSION,
    RejectionReport, ReplayReport, ReturnedReport, RunInfo, VirtualTimeSpan,
};
use crate::sandbox::ReplaySandbox;
use sfd_ingest::capture::{CaptureReader, CaptureReplay, capture_files};
use sfd_ingest::{RecordLocation, RecordOutcome, RecordPipeline};
use std::fs::File;
use std::io::BufReader;

/// Run options that cannot change results.
#[derive(Debug, Clone)]
pub struct ReplayOptions {
    pub pace: Pace,
    pub sandbox_parent: Option<PathBuf>,
    pub max_reported_rejections: usize,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            pace: Pace::AsFastAsPossible,
            sandbox_parent: None,
            max_reported_rejections: 1000,
        }
    }
}

pub struct ReplayRun {
    pub report: ReplayReport,
    tenant: TenantId,
    workers: Vec<Arc<dyn SandboxWorker>>,
    sandbox: ReplaySandbox,
}

impl std::fmt::Debug for ReplayRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayRun")
            .field("tenant", &self.tenant)
            .field("sandbox", &self.sandbox)
            .field(
                "workers",
                &self.workers.iter().map(|w| w.name()).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl ReplayRun {
    pub fn sandbox(&self) -> &ReplaySandbox {
        &self.sandbox
    }

    pub async fn deliver(
        &mut self,
        sinks: &[SinkId],
    ) -> Result<Vec<RecordedDelivery>, ReplayError> {
        deliver_recorded(self.sandbox.store(), &self.tenant, sinks).await
    }

    pub async fn attach_evaluation(
        &mut self,
        deliveries: Vec<RecordedDelivery>,
    ) -> Result<&EvaluationSection, ReplayError> {
        let mut section =
            EvaluationSection::collect(self.sandbox.store(), &self.tenant, deliveries).await?;
        for w in &self.workers {
            if let Some(s) = w.summary().await {
                section.worker_summaries.insert(w.name().to_owned(), s);
            }
        }
        Ok(self.report.evaluation.insert(section))
    }

    /// Closes the sandbox and returns the report.
    pub async fn close(self) -> Result<ReplayReport, ReplayError> {
        self.sandbox.close().await?;
        Ok(self.report)
    }

    /// As [`close`](Self::close), keeping a copy of the sandbox's state store at `state`.
    pub async fn close_keeping_state(self, state: &Path) -> Result<ReplayReport, ReplayError> {
        self.sandbox.close_keeping(Some(state)).await?;
        Ok(self.report)
    }
}

/// Runs `manifest` as fast as possible in a fresh sandbox and returns the report.
pub async fn run_replay(
    manifest: &ReplayManifest,
    processors: Vec<Arc<dyn EventProcessor>>,
) -> Result<ReplayReport, ReplayError> {
    run_replay_with(manifest, processors, ReplayOptions::default()).await
}

/// [`run_replay`] with options.
pub async fn run_replay_with(
    manifest: &ReplayManifest,
    processors: Vec<Arc<dyn EventProcessor>>,
    options: ReplayOptions,
) -> Result<ReplayReport, ReplayError> {
    start_replay(manifest, processors, options)
        .await?
        .close()
        .await
}

/// Runs `manifest` and keeps the sandbox open (see [`ReplayRun`]).
pub async fn start_replay(
    manifest: &ReplayManifest,
    processors: Vec<Arc<dyn EventProcessor>>,
    options: ReplayOptions,
) -> Result<ReplayRun, ReplayError> {
    start_replay_hosting(
        manifest,
        move |_| async move { Ok(SandboxComponents::processors(processors)) },
        options,
    )
    .await
}

pub async fn start_replay_hosting<F, Fut>(
    manifest: &ReplayManifest,
    build: F,
    options: ReplayOptions,
) -> Result<ReplayRun, ReplayError>
where
    F: FnOnce(SandboxContext) -> Fut,
    Fut: std::future::Future<Output = Result<SandboxComponents, String>>,
{
    let started = Instant::now();
    manifest.validate()?;
    if let Pace::Speed { speed } = options.pace
        && !(speed.is_finite() && speed > 0.0)
    {
        return Err(ReplayError::Manifest(format!(
            "pace speed must be a positive finite number, got {speed}"
        )));
    }
    let mut pinned_files = BTreeMap::new();
    let capture_max = Some(manifest.input_limits.max_capture_line_bytes);
    let files = manifest
        .inputs
        .iter()
        .flat_map(|i| {
            let bound = matches!(i, ReplayInput::Capture(_))
                .then_some(capture_max)
                .flatten();
            i.files().into_iter().map(move |f| (None, f, bound))
        })
        .chain(
            manifest
                .pinned_files
                .iter()
                .map(|(n, f)| (Some(n), f, None)),
        );
    for input in &manifest.inputs {
        if let ReplayInput::Capture(c) = input {
            let on_disk = capture_files(&manifest.resolve(&c.capture.path));
            let pinned: Vec<PathBuf> = input
                .files()
                .iter()
                .map(|f| manifest.resolve(&f.path))
                .collect();
            if on_disk != pinned {
                return Err(ReplayError::Manifest(format!(
                    "capture {}: the files on disk {on_disk:?} are not the pinned {pinned:?}",
                    c.capture.path.display()
                )));
            }
        }
    }
    for (name, f, max_line) in files {
        let path = manifest.resolve(&f.path);
        let actual = file_sha256_lines(&path, max_line)?;
        if !actual.eq_ignore_ascii_case(&f.sha256) {
            return Err(ReplayError::FixtureChanged {
                path,
                expected: f.sha256.clone(),
                actual,
            });
        }
        if let Some(n) = name {
            pinned_files.insert(n.clone(), path);
        }
    }

    let mut merge = open_inputs(manifest)?;
    let start = match manifest.clock.start {
        Some(s) => s,
        None => match merge.peek_key()? {
            Some(Some(k)) => k,
            _ => first_timed_key(manifest)?.unwrap_or(DateTime::UNIX_EPOCH),
        },
    };
    let sandbox = ReplaySandbox::create(options.sandbox_parent.as_deref(), start).await?;
    let ctx = SandboxContext {
        store: sandbox.store().clone(),
        clock: sandbox.shared_clock(),
        tenant: manifest.tenant.clone(),
        consumer: manifest.consumer.clone(),
        dir: sandbox.path().to_path_buf(),
        pinned_files,
    };
    let built = build(ctx).await.map_err(ReplayError::Build);
    let result = match built.and_then(|c| check_components(manifest, &c).map(|()| c)) {
        Ok(components) => {
            let workers = components.workers.clone();
            drive(manifest, components, &options, &sandbox, merge, start)
                .await
                .map(|r| (r, workers))
        }
        Err(e) => Err(e),
    };
    match result {
        Ok((mut report, workers)) => {
            report.nondeterministic = RunInfo {
                wall_clock_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                pace: options.pace,
            };
            Ok(ReplayRun {
                report,
                tenant: manifest.tenant.clone(),
                workers,
                sandbox,
            })
        }
        Err(e) => {
            let _ = sandbox.close().await;
            Err(e)
        }
    }
}

fn check_components(manifest: &ReplayManifest, c: &SandboxComponents) -> Result<(), ReplayError> {
    let given: Vec<&str> = c.processors.iter().map(|p| p.name()).collect();
    let pinned: Vec<&str> = manifest
        .processors
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    if given != pinned {
        return Err(ReplayError::ProcessorMismatch(format!(
            "manifest pins {pinned:?}, supplied {given:?}"
        )));
    }
    let given: Vec<&str> = c.workers.iter().map(|w| w.name()).collect();
    let pinned: Vec<&str> = manifest.workers.iter().map(|p| p.name.as_str()).collect();
    if given != pinned {
        return Err(ReplayError::ProcessorMismatch(format!(
            "manifest pins workers {pinned:?}, supplied {given:?}"
        )));
    }
    Ok(())
}

fn guard_for<'m>(manifest: &'m ReplayManifest, input: &ReplayInput) -> Option<&'m LoopGuardSpec> {
    let source = input.source_id()?;
    manifest
        .loop_guard
        .as_ref()
        .filter(|g| g.applies_to(source))
}

fn open_inputs(manifest: &ReplayManifest) -> Result<Merge, ReplayError> {
    let mut inputs: Vec<Box<dyn Input + Send>> = Vec::new();
    for input in &manifest.inputs {
        let path = manifest.resolve(&input.file().path);
        let guard = guard_for(manifest, input).map(LoopGuardSpec::guard);
        let bad = |e: sfd_ingest::normalise::MappingError| {
            ReplayError::Manifest(format!(
                "{}: {e}",
                input.source_id().map_or("", |s| s.as_str())
            ))
        };
        let delay = |d: Option<u64>| d.unwrap_or(manifest.clock.ingest_delay_ms);
        match input {
            ReplayInput::RawFixture(r) => {
                let pipeline = RecordPipeline::json(
                    manifest.tenant.clone(),
                    r.source_id.clone(),
                    r.mapping.clone(),
                    r.default_classification,
                    guard,
                )
                .map_err(bad)?;
                inputs.push(Box::new(RawInput::open(
                    &path,
                    pipeline,
                    delay(r.ingest_delay_ms),
                    r.max_line_bytes,
                )?));
            }
            ReplayInput::OtlpJson(r) => {
                let pipeline = RecordPipeline::otlp(
                    manifest.tenant.clone(),
                    r.source_id.clone(),
                    r.mapping.clone(),
                    r.default_classification,
                    guard,
                )
                .map_err(bad)?;
                inputs.push(Box::new(RawInput::open(
                    &path,
                    pipeline,
                    delay(r.ingest_delay_ms),
                    r.max_line_bytes,
                )?));
            }
            ReplayInput::Capture(c) => {
                let cfg = c.config.to_replay_config();
                let pipelines = cfg
                    .pipelines(
                        manifest.tenant.clone(),
                        c.source_id.clone(),
                        c.default_classification,
                        guard,
                    )
                    .map_err(bad)?;
                let first = c.rotated.first().unwrap_or(&c.capture);
                let first = manifest.resolve(&first.path);
                let header = File::open(&first)
                    .map_err(|e| ReplayError::io(&first, e))
                    .and_then(|f| {
                        CaptureReader::new(BufReader::new(f))
                            .map(|r| r.header().clone())
                            .map_err(|e| ReplayError::Manifest(format!("capture: {e}")))
                    })?;
                if header.source_id != c.source_id.as_str() {
                    return Err(ReplayError::Manifest(format!(
                        "capture {} was recorded by source {}, the manifest names {}",
                        first.display(),
                        header.source_id,
                        c.source_id
                    )));
                }
                let replay = CaptureReplay::open(&path, cfg).map_err(|e| {
                    ReplayError::Manifest(format!("capture {}: {e}", path.display()))
                })?;
                inputs.push(Box::new(CaptureSource::new(replay, pipelines)));
            }
            ReplayInput::RecordedEvents(_) => inputs.push(Box::new(RecordedInput::open(
                &path,
                manifest.tenant.clone(),
                manifest.input_limits.max_archive_line_bytes,
            )?)),
        }
    }
    Ok(Merge::new(inputs))
}

fn first_timed_key(manifest: &ReplayManifest) -> Result<Option<DateTime<Utc>>, ReplayError> {
    let mut m = open_inputs(manifest)?;
    while let Some((_, item)) = m.next()? {
        if item.key.is_some() {
            return Ok(item.key);
        }
    }
    Ok(None)
}

/// Harness-internal processor counting per period (only when a boundary is set).
struct Tally {
    boundary: HoldoutBoundary,
}

const TALLY_NAMESPACE: &str = "sfd.replay/tally";

fn period_counts(v: &serde_json::Value, p: &str) -> PeriodCounts {
    v.get(p)
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or_default()
}

#[async_trait]
impl EventProcessor for Tally {
    fn name(&self) -> &str {
        "sfd.replay.tally"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let v = read_json(tx, ctx.tenant, TALLY_NAMESPACE, "periods")
            .await?
            .unwrap_or_else(|| json!({}));
        let mut cal = period_counts(&v, "calibration");
        let mut hold = period_counts(&v, "holdout");
        for ce in ctx.events {
            let c = match self.boundary.period_of(&ce.event) {
                Period::Calibration => &mut cal,
                Period::Holdout => &mut hold,
            };
            c.events_accepted += 1;
            c.late += u64::from(ce.is_late());
            c.corrections += u64::from(ce.is_correction());
        }
        for g in ctx.gaps {
            let c = match self.boundary.period_of_gap(g) {
                Period::Calibration => &mut cal,
                Period::Holdout => &mut hold,
            };
            if g.is_open() {
                c.data_gaps_opened += 1;
            } else {
                c.data_gaps_closed += 1;
            }
        }
        let value = json!({
            "calibration": serde_json::to_value(cal).map_err(|e| ProcessorError::Failed(e.to_string()))?,
            "holdout": serde_json::to_value(hold).map_err(|e| ProcessorError::Failed(e.to_string()))?,
        });
        write_json(tx, ctx.tenant, TALLY_NAMESPACE, "periods", &value).await?;
        Ok(())
    }
}

struct Driver<'a> {
    manifest: &'a ReplayManifest,
    tenant: TenantId,
    raw: bool,
    clock: ManualClock,
    store: Store,
    pipeline: EventPipeline,
    sink: StreamEventSink,
    metrics: Arc<PipelineMetrics>,
    watermarks: WatermarkConfig,
    boundary: Option<HoldoutBoundary>,
    pace: Pace,
    pace_cursor: Option<DateTime<Utc>>,
    publish_batch: usize,
    pending: Vec<Event>,
    pending_last_ingest: BTreeMap<SourceId, DateTime<Utc>>,
    counts: Counts,
    inputs: Vec<InputReport>,
    rejections: Vec<RejectionReport>,
    max_rejections: usize,
    dup_calibration: u64,
    dup_holdout: u64,
    span: VirtualTimeSpan,
    loop_report: Option<LoopGuardReport>,
    workers: Vec<Arc<dyn SandboxWorker>>,
    worker_stats: Vec<WorkerReport>,
    follow_recorded: bool,
    clock_lag: (u64, chrono::Duration),
}

async fn drive(
    manifest: &ReplayManifest,
    components: SandboxComponents,
    options: &ReplayOptions,
    sandbox: &ReplaySandbox,
    mut merge: Merge,
    start: DateTime<Utc>,
) -> Result<ReplayReport, ReplayError> {
    let tenant = manifest.tenant.clone();
    let consumer = ConsumerName::new(manifest.consumer.clone())
        .map_err(|e| ReplayError::Manifest(format!("consumer: {e}")))?;
    let p = &manifest.pipeline;
    let watermarks = manifest.lateness.clone();
    let mut config = PipelineConfig::new(tenant.clone(), consumer);
    config.events_stream.dedupe_window = Duration::from_secs(p.stream_dedupe_window_secs);
    config.max_batch = p.max_batch;
    config.max_ack_pending = p.max_batch;
    config.max_deliver = p.max_deliver;
    config.dedupe_horizon = Duration::from_secs(p.dedupe_horizon_secs);
    config.watermarks = watermarks.clone();
    config.fetch_wait = Duration::ZERO;
    config.backoff = Backoff::NONE;
    config.nak_delay = None;
    config.health_check_interval = Duration::ZERO;
    config.idle_flush_step = Duration::from_millis(p.idle_flush_step_ms);
    config.expected_sources = p.expected_sources.clone();
    manifest.pipeline_policy.apply(&mut config);
    // A replay never aborts its caller's process: a processor past the hard ceiling is reported,
    // not answered with an abort.
    manifest.processor_budgets.apply(&mut config);
    config.hard_ceiling_action = sfd_core::HardCeilingAction::Report;

    let store = sandbox.store().clone();
    let stream: Arc<dyn EventStream> = Arc::new(sandbox.stream().clone());
    let metrics = Arc::new(PipelineMetrics::new());
    let sink = StreamEventSink::new(
        tenant.clone(),
        Arc::clone(&stream),
        store.clone(),
        Some(&config.events_stream),
        Arc::clone(&metrics),
    )
    .await?;
    let boundary = manifest.holdout();
    let SandboxComponents {
        processors: mut procs,
        workers,
    } = components;
    if let Some(b) = boundary {
        procs.push(Arc::new(Tally { boundary: b }));
    }
    let pipeline = EventPipeline::new(
        config,
        stream,
        store.clone(),
        sandbox.shared_clock(),
        procs,
        Arc::clone(&metrics),
    )
    .await?;

    let inputs = manifest
        .inputs
        .iter()
        .map(|i| InputReport {
            mode: i.mode().to_owned(),
            source_id: i.source_id().map(|s| s.to_string()),
            path: i.file().path.display().to_string(),
            sha256: i.file().sha256.to_ascii_lowercase(),
            records_read: 0,
            records_rejected: 0,
            events_emitted: 0,
            idle_checks: 0,
        })
        .collect();

    let mut d = Driver {
        worker_stats: workers
            .iter()
            .map(|w| WorkerReport {
                name: w.name().to_owned(),
                steps: 0,
                wakeups: 0,
            })
            .collect(),
        workers,
        loop_report: manifest
            .loop_guard
            .as_ref()
            .map(|_| LoopGuardReport::default()),
        manifest,
        tenant,
        raw: manifest.is_raw(),
        follow_recorded: !manifest.is_raw() && manifest.recorded_clock == RecordedClock::IngestTime,
        clock_lag: (0, chrono::Duration::zero()),
        clock: sandbox.clock().clone(),
        store,
        pipeline,
        sink,
        metrics,
        watermarks,
        boundary,
        pace: options.pace,
        pace_cursor: Some(start),
        publish_batch: p.publish_batch,
        pending: Vec::new(),
        pending_last_ingest: BTreeMap::new(),
        counts: Counts::default(),
        inputs,
        rejections: Vec::new(),
        max_rejections: options.max_reported_rejections,
        dup_calibration: 0,
        dup_holdout: 0,
        span: VirtualTimeSpan {
            clock_start: start,
            clock_end: start,
            first_event_time: None,
            last_event_time: None,
            first_ingest_time: None,
            last_ingest_time: None,
        },
    };

    while let Some((idx, item)) = merge.next()? {
        match item.body {
            Body::Rejected(r) => {
                d.inputs[idx].records_read += r.items;
                d.reject(idx, r.line, r.offset, r.reason, None);
            }
            Body::Line {
                bytes,
                line,
                offset,
                timed,
            } => {
                if timed && let Some(k) = item.key {
                    d.advance_raw(k).await?;
                }
                let Some(raw) = merge.input(idx).raw() else {
                    return Err(ReplayError::Sandbox(
                        "a raw line from a non-raw input".into(),
                    ));
                };
                let pipeline = raw.pipeline();
                let prepared =
                    pipeline.prepare_line(&bytes, &raw.record_input(offset, d.clock.now()));
                let outcome = pipeline.finish(prepared, None).await.map_err(|e| {
                    ReplayError::Sandbox(format!("recorded external-reference lookup: {e}"))
                })?;
                d.apply_outcome(idx, line, offset, outcome).await?;
            }
            Body::Transport {
                route,
                record,
                index,
            } => {
                if let Some(k) = item.key {
                    d.advance_raw(k).await?;
                }
                let Some(pipelines) = merge.input(idx).capture() else {
                    return Err(ReplayError::Sandbox(
                        "a capture message from another input".into(),
                    ));
                };
                let pipeline = pipelines.get(&route);
                let outcome = pipeline
                    .finish(record.prepare(pipeline), None)
                    .await
                    .map_err(|e| {
                        ReplayError::Sandbox(format!("recorded external-reference lookup: {e}"))
                    })?;
                d.apply_outcome(idx, index, 0, outcome).await?;
            }
            Body::Event(event) => {
                d.inputs[idx].records_read += 1;
                if d.raw {
                    if let Some(k) = item.key {
                        d.advance_raw(k).await?;
                    }
                } else {
                    if let Some(k) = item.key {
                        d.next_instant(k).await?;
                        if d.follow_recorded {
                            d.pace(k).await;
                            d.clock.advance_to(k);
                        }
                    }
                    d.pace(event.ingest_time).await;
                }
                d.emit(idx, *event).await?;
            }
            Body::IdleCheck(at) => {
                if d.raw {
                    d.advance_raw(at).await?;
                    d.flush_and_drain().await?;
                } else {
                    d.flush_and_drain().await?;
                    d.settle_workers().await?;
                    d.pace(at).await;
                    d.clock.advance_to(at);
                    d.drain().await?;
                }
                d.settle_workers().await?;
                d.inputs[idx].idle_checks += 1;
                d.counts.idle_checks_replayed += 1;
            }
        }
    }
    d.flush_and_drain().await?;
    d.settle_workers().await?;
    match manifest.clock.end {
        RunEnd::LastInput => d.run_stops(false, None).await?,
        RunEnd::AllIdle => d.run_stops(true, None).await?,
        RunEnd::Complete { flush_horizon_ms } => d.complete(flush_horizon_ms).await?,
        RunEnd::At { time } => {
            if d.raw {
                d.idle_checks_before(time).await?;
            } else {
                d.run_stops(false, Some(time)).await?;
            }
            d.pace(time).await;
            d.clock.advance_to(time);
            d.drain().await?;
            d.settle_workers().await?;
        }
    }
    d.report().await
}

impl Driver<'_> {
    fn reject(
        &mut self,
        input: usize,
        line: u64,
        offset: u64,
        reason: String,
        item: Option<String>,
    ) {
        self.inputs[input].records_rejected += 1;
        if self.rejections.len() < self.max_rejections {
            self.rejections.push(RejectionReport {
                input,
                line,
                offset,
                reason,
                item,
            });
        }
    }

    async fn pace(&mut self, t: DateTime<Utc>) {
        if let (Pace::Speed { speed }, Some(prev)) = (self.pace, self.pace_cursor)
            && t > prev
            && let Ok(delta) = (t - prev).to_std()
        {
            tokio::time::sleep(delta.div_f64(speed)).await;
        }
        self.pace_cursor = Some(self.pace_cursor.map_or(t, |p| p.max(t)));
    }

    async fn advance_raw(&mut self, t: DateTime<Utc>) -> Result<(), ReplayError> {
        if t <= self.clock.now() {
            return Ok(());
        }
        if !self.workers.is_empty() {
            self.flush_and_drain().await?;
            self.settle_workers().await?;
        }
        self.idle_checks_before(t).await?;
        self.pace(t).await;
        self.clock.advance_to(t);
        Ok(())
    }

    fn idle_after(&self, source: &SourceId, last: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let idle = self.watermarks.policy(source).idle_timeout?;
        let idle = chrono::Duration::from_std(idle).unwrap_or(chrono::Duration::MAX);
        Some(
            last.checked_add_signed(idle)
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        )
    }

    fn exact_deadline(&self) -> Option<DateTime<Utc>> {
        self.pipeline
            .watermarks()
            .partitions()
            .filter(|(_, p)| p.open_gap.is_none())
            .filter_map(|(s, p)| self.idle_after(s, p.last_ingest_time))
            .min()
    }

    fn estimated_deadline(&self) -> Option<DateTime<Utc>> {
        let tracker = self.pipeline.watermarks();
        let mut best: Option<DateTime<Utc>> = None;
        let mut consider = |d: Option<DateTime<Utc>>| {
            if let Some(d) = d {
                best = Some(best.map_or(d, |b| b.min(d)));
            }
        };
        for (s, p) in tracker.partitions() {
            let pend = self.pending_last_ingest.get(s);
            if p.open_gap.is_some() && pend.is_none() {
                continue;
            }
            let last = pend.map_or(p.last_ingest_time, |l| (*l).max(p.last_ingest_time));
            consider(self.idle_after(s, last));
        }
        for (s, last) in &self.pending_last_ingest {
            if tracker.get(s).is_none() {
                consider(self.idle_after(s, *last));
            }
        }
        best
    }

    async fn idle_checks_before(&mut self, t: DateTime<Utc>) -> Result<(), ReplayError> {
        loop {
            let worker = self.worker_due().await;
            let gap = self.estimated_deadline();
            let earliest = match (gap, worker) {
                (Some(g), Some(w)) => g.min(w),
                (g, w) => match g.or(w) {
                    Some(x) => x,
                    None => return Ok(()),
                },
            };
            if earliest >= t {
                return Ok(());
            }
            if !self.pending.is_empty() {
                self.flush_and_drain().await?;
                continue;
            }
            match (self.exact_deadline(), worker) {
                (Some(g), w) if g < t && w.is_none_or(|w| g <= w) => self.check_idle_at(g).await?,
                (_, Some(w)) if w < t => self.visit_worker_due(w).await?,
                _ => return Ok(()),
            }
        }
    }

    async fn next_instant(&mut self, t: DateTime<Utc>) -> Result<(), ReplayError> {
        if !self.workers.is_empty() && self.pace_cursor.is_some_and(|c| t > c) {
            self.flush_and_drain().await?;
            self.settle_workers().await?;
        }
        Ok(())
    }

    async fn worker_due(&self) -> Option<DateTime<Utc>> {
        let mut best: Option<DateTime<Utc>> = None;
        for w in &self.workers {
            if let Some(d) = w.next_due().await {
                best = Some(best.map_or(d, |b| b.min(d)));
            }
        }
        best
    }

    async fn visit_worker_due(&mut self, d: DateTime<Utc>) -> Result<(), ReplayError> {
        for (i, w) in self.workers.iter().enumerate() {
            if w.next_due().await == Some(d) {
                self.worker_stats[i].wakeups += 1;
            }
        }
        self.pace(d).await;
        self.clock.advance_to(d);
        self.drain().await?;
        self.settle_workers().await?;
        if let Some(again) = self.worker_due().await
            && again <= self.clock.now()
        {
            return Err(ReplayError::Stalled(format!(
                "a worker still reports work due at {again} after being run at {}",
                self.clock.now()
            )));
        }
        Ok(())
    }

    async fn run_stops(
        &mut self,
        all_gaps: bool,
        until: Option<DateTime<Utc>>,
    ) -> Result<(), ReplayError> {
        for _ in 0..1_000_000 {
            let w = self.worker_due().await;
            let g = self.exact_deadline();
            let gap_next = match (g, w) {
                (Some(g), Some(w)) => g <= w,
                (Some(_), None) => all_gaps,
                _ => false,
            };
            let next = if gap_next { g } else { w };
            let Some(next) = next else {
                return Ok(());
            };
            if until.is_some_and(|u| next >= u) {
                return Ok(());
            }
            if gap_next {
                self.check_idle_at(next).await?;
            } else {
                self.visit_worker_due(next).await?;
            }
        }
        Err(ReplayError::Stalled(
            "workers kept reporting due times after the input".into(),
        ))
    }

    async fn settle_workers(&mut self) -> Result<(), ReplayError> {
        const MAX_STEPS: u64 = 1_000_000;
        let mut total = 0u64;
        loop {
            let mut any = false;
            for (i, w) in self.workers.iter().enumerate() {
                loop {
                    let step = w
                        .run_once()
                        .await
                        .map_err(|e| ReplayError::Worker(w.name().to_owned(), e))?;
                    if step == WorkerStep::Idle {
                        break;
                    }
                    any = true;
                    total += 1;
                    self.worker_stats[i].steps += 1;
                    if total > MAX_STEPS {
                        return Err(ReplayError::Stalled(format!(
                            "worker {} did not quiesce",
                            w.name()
                        )));
                    }
                }
            }
            if !any {
                return Ok(());
            }
        }
    }

    async fn complete(&mut self, horizon_ms: u64) -> Result<(), ReplayError> {
        let Some(g) = self
            .pipeline
            .watermarks()
            .partitions()
            .map(|(_, p)| p.last_ingest_time)
            .max()
        else {
            return self.run_stops(true, None).await;
        };
        let horizon = chrono::Duration::milliseconds(i64::try_from(horizon_ms).unwrap_or(i64::MAX));
        let target = g
            .checked_add_signed(horizon)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        self.run_stops(true, Some(target)).await?;
        if target > self.clock.now() {
            self.pace(target).await;
            self.clock.advance_to(target);
            self.drain().await?;
            self.settle_workers().await?;
        }
        self.run_stops(false, None).await
    }

    async fn check_idle_at(&mut self, d: DateTime<Utc>) -> Result<(), ReplayError> {
        self.pace(d).await;
        self.clock.advance_to(d);
        let before = self.metrics.snapshot();
        self.drain().await?;
        let after = self.metrics.snapshot();
        if after.data_gaps == before.data_gaps && after.idle_flushes == before.idle_flushes {
            return Err(ReplayError::Stalled(format!(
                "the idle check at {d} opened no data gap and flushed nothing"
            )));
        }
        self.settle_workers().await
    }

    async fn apply_outcome(
        &mut self,
        input: usize,
        line: u64,
        offset: u64,
        out: RecordOutcome,
    ) -> Result<(), ReplayError> {
        self.inputs[input].records_read += out.counters.records_received;
        for (location, reason) in out.rejected {
            let item =
                (!matches!(location, RecordLocation::File { .. })).then(|| location.to_string());
            self.reject(input, line, offset, reason, item);
        }
        let cap = self.max_rejections;
        if let Some(r) = &mut self.loop_report {
            r.foreign += out.counters.loop_foreign;
            r.unverified += out.counters.loop_unverified;
            for f in out.returned {
                r.returned += 1;
                if f.suppressed {
                    r.suppressed += 1;
                } else {
                    r.protected += 1;
                }
                if r.findings.len() < cap {
                    r.findings.push(ReturnedReport {
                        input,
                        line,
                        shape: serde_json::to_value(f.shape)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_default(),
                        finding_id: f.finding_id,
                        revision: f.revision,
                        external_ref: f.external_ref,
                        suppressed: f.suppressed,
                    });
                }
            }
        }
        for event in out.events {
            self.emit(input, event).await?;
        }
        Ok(())
    }

    async fn emit(&mut self, input: usize, event: Event) -> Result<(), ReplayError> {
        let lag = event.ingest_time - self.clock.now();
        let bound =
            chrono::Duration::from_std(self.manifest.pipeline_policy.future_skew(&event.source_id))
                .unwrap_or(chrono::Duration::MAX);
        if lag > bound {
            self.clock_lag.0 += 1;
            self.clock_lag.1 = self.clock_lag.1.max(lag);
        }
        let s = &mut self.span;
        let et = event.event_time;
        let it = event.ingest_time;
        s.first_event_time = Some(s.first_event_time.map_or(et, |x| x.min(et)));
        s.last_event_time = Some(s.last_event_time.map_or(et, |x| x.max(et)));
        s.first_ingest_time = Some(s.first_ingest_time.map_or(it, |x| x.min(it)));
        s.last_ingest_time = Some(s.last_ingest_time.map_or(it, |x| x.max(it)));
        self.inputs[input].events_emitted += 1;
        self.counts.events_emitted += 1;
        if self.raw {
            let e = self
                .pending_last_ingest
                .entry(event.source_id.clone())
                .or_insert(it);
            *e = (*e).max(it);
        }
        self.pending.push(event);
        if self.pending.len() >= self.publish_batch {
            self.flush_and_drain().await?;
        }
        Ok(())
    }

    async fn flush_and_drain(&mut self) -> Result<(), ReplayError> {
        let pending = std::mem::take(&mut self.pending);
        self.pending_last_ingest.clear();
        let mut groups: Vec<(SourceId, Option<Period>, Vec<Event>)> = Vec::new();
        for e in pending {
            let period = self.boundary.map(|b| b.period_of(&e));
            match groups.last_mut() {
                Some((s, p, v)) if *s == e.source_id && *p == period => v.push(e),
                _ => groups.push((e.source_id.clone(), period, vec![e])),
            }
        }
        for (source_id, period, events) in groups {
            let receipt = self
                .sink
                .accept(EventBatch {
                    source_id,
                    events,
                    position: None,
                })
                .await?;
            self.counts.events_published += receipt.accepted as u64;
            self.counts.duplicates_at_sink += receipt.duplicates as u64;
            match period {
                Some(Period::Calibration) => self.dup_calibration += receipt.duplicates as u64,
                Some(Period::Holdout) => self.dup_holdout += receipt.duplicates as u64,
                None => {}
            }
        }
        self.drain().await
    }

    async fn drain(&mut self) -> Result<(), ReplayError> {
        let limit = (self.counts.events_emitted + 16)
            .saturating_mul(u64::from(self.manifest.pipeline.max_deliver) + 2);
        let mut steps = 0u64;
        loop {
            let r = self.pipeline.step().await?;
            steps += 1;
            if r.fetched == 0 {
                if r.held > 0 {
                    return Err(ReplayError::Stalled(format!(
                        "{} message(s) held for stream order behind an outstanding older \
                         message that never settled",
                        r.held
                    )));
                }
                break;
            }
            if steps > limit {
                return Err(ReplayError::Stalled(format!(
                    "pipeline still fetching after {steps} steps"
                )));
            }
        }
        let m = self.metrics.snapshot();
        if m.consumer_lag > 0 {
            return Err(ReplayError::Stalled(format!(
                "{} message(s) left unsettled in the sandbox stream",
                m.consumer_lag
            )));
        }
        Ok(())
    }

    async fn report(mut self) -> Result<ReplayReport, ReplayError> {
        let mut warnings = Vec::new();
        if self.clock_lag.0 > 0 {
            let w = format!(
                "clock behind the events: {} event(s) were processed with the virtual clock more \
                 than their source's max_future_skew behind their ingest time (by up to {} s). \
                 Components that bound event times by the clock, such as detection's \
                 future-event bound, may have dropped them, so detections from this run are not \
                 comparable to the live run. Archives replayed with `recorded_clock: markers` \
                 do this; the default `ingest_time` does not.",
                self.clock_lag.0,
                self.clock_lag.1.num_seconds()
            );
            tracing::warn!("{w}");
            warnings.push(w);
        }
        let m = self.metrics.snapshot();
        if m.coverage_gap_events > 0 {
            let w = format!(
                "coverage gap: {} event(s) skipped a processor that exceeded its time budget \
                 (processor_time_budget / batch_time_budget, measured in real time), so this \
                 run's results depend on machine speed and are not comparable",
                m.coverage_gap_events
            );
            tracing::warn!("{w}");
            warnings.push(w);
        }
        let c = &mut self.counts;
        c.records_read = self.inputs.iter().map(|i| i.records_read).sum();
        c.records_rejected = self.inputs.iter().map(|i| i.records_rejected).sum();
        c.duplicates_in_pipeline = m.duplicates_skipped;
        c.duplicates_total = c.duplicates_at_sink + c.duplicates_in_pipeline;
        c.events_accepted = m.events_processed;
        c.late = m.late_events;
        c.corrections = m.corrections;
        c.data_gaps_opened = m.data_gaps;
        c.data_gaps_closed = m.data_gaps_closed;
        c.dead_lettered = m.dead_lettered;

        let periods = match self.boundary {
            None => None,
            Some(boundary) => {
                let mut conn = self.store.read().await?;
                let v = read_json(&mut conn, &self.tenant, TALLY_NAMESPACE, "periods")
                    .await?
                    .unwrap_or_else(|| json!({}));
                let mut calibration = period_counts(&v, "calibration");
                let mut holdout = period_counts(&v, "holdout");
                calibration.duplicates_at_sink = self.dup_calibration;
                holdout.duplicates_at_sink = self.dup_holdout;
                Some(PeriodSplit {
                    boundary,
                    calibration,
                    holdout,
                })
            }
        };

        let mut state_digests = BTreeMap::new();
        for ns in &self.manifest.digest_namespaces {
            state_digests.insert(
                ns.clone(),
                namespace_digest(&self.store, &self.tenant, ns).await?,
            );
        }
        let watermark_namespace = self.pipeline.watermark_namespace().to_owned();
        let watermark_digest =
            namespace_digest(&self.store, &self.tenant, &watermark_namespace).await?;
        self.span.clock_end = self.clock.now();

        Ok(ReplayReport {
            report_version: REPORT_VERSION,
            manifest_hash: self.manifest.hash(),
            tenant: self.tenant.to_string(),
            consumer: self.manifest.consumer.clone(),
            inputs: self.inputs,
            counts: self.counts,
            rejections: self.rejections,
            periods,
            pipeline_metrics: m,
            virtual_time: self.span,
            watermark_namespace,
            watermark_digest,
            state_digests,
            evaluation: None,
            warnings,
            loop_guard: self.loop_report,
            workers: (!self.worker_stats.is_empty()).then_some(self.worker_stats),
            nondeterministic: RunInfo {
                wall_clock_ms: 0,
                pace: self.pace,
            },
        })
    }
}
