//! Fixture-based contract tests for pack authors (spec 7 "fixture-based contract tests and replay
//! compatibility", 17.1).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sfd_contracts::{EntityRef, FindingId, Severity, SinkId, TenantId};
use sfd_intel::{IntelConfig, IntelStage};
use sfd_replay::{
    ClockPolicy, OtlpJsonInput, PinnedFile, ProcessorPin, RawFixtureInput, RecordedEventsInput,
    RecordingDeliveryWorker, ReplayInput, ReplayManifest, ReplayOptions, RunEnd, SandboxComponents,
    SandboxContext, SandboxWorker,
};
use sfd_state::{FindingFilter, FindingSort, Findings, Observations};

use crate::fixture::{Evaluation, FixtureFormat, Label};
use crate::pack::LoadedPack;
use crate::set::{DeploymentPolicy, PackSet};

/// Why a fixture could not be run (as opposed to failing its expectations).
#[derive(Debug, thiserror::Error)]
pub enum EvalError {
    #[error("no fixture {0:?}")]
    UnknownFixture(String),
    #[error("compile: {0}")]
    Compile(String),
    #[error("replay: {0}")]
    Replay(String),
    #[error("store: {0}")]
    Store(String),
    #[error("io: {0}")]
    Io(String),
}

/// Run settings.
#[derive(Debug, Clone)]
pub struct EvalOptions {
    pub publish_batch: usize,
    pub max_batch: usize,
    pub deliver: bool,
    pub investigation: Option<crate::triage::InvestigationSetup>,
    pub cross_pack_grants: crate::set::CrossPackGrants,
    pub withhold_grants_from_stage: bool,
    pub future_skew: crate::set::FutureSkewPolicy,
    pub rule_limits: sfd_rules::Limits,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            publish_batch: 256,
            max_batch: 256,
            deliver: true,
            investigation: None,
            cross_pack_grants: crate::set::CrossPackGrants::default(),
            withhold_grants_from_stage: false,
            future_skew: crate::set::FutureSkewPolicy::default(),
            rule_limits: sfd_rules::Limits::default(),
        }
    }
}

/// A finding as the evaluation sees it (latest revision).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FindingSummary {
    pub finding_id: FindingId,
    pub finding_type: String,
    pub pack_id: String,
    pub title: String,
    pub severity: Severity,
    pub entities: Vec<EntityRef>,
    pub first_observed_at: DateTime<Utc>,
    pub last_observed_at: DateTime<Utc>,
    pub dedupe_key: String,
    pub revision: u32,
    pub delivered_to: Vec<SinkId>,
}

/// One stored observation's window (see [`FixtureRun::observation_windows`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ObservationWindow {
    pub detector: String,
    pub signal: String,
    pub dedupe_key: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

/// The outcome of running one fixture.
#[derive(Debug, Clone, Serialize)]
pub struct FixtureRun {
    pub fixture: String,
    pub events: u64,
    pub findings: Vec<FindingSummary>,
    pub plugin_failures: Vec<String>,
    pub monitor_outcomes: Vec<MonitorOutcome>,
    pub observations_by_signal: BTreeMap<String, usize>,
    pub observation_windows: Vec<ObservationWindow>,
    pub finding_documents: Vec<sfd_contracts::Finding>,
    pub deliveries: Vec<Delivered>,
    pub evaluation: sfd_replay::EvaluationSection,
    pub investigation: Option<crate::triage::InvestigationRun>,
    pub foreign_observations_dropped: u64,
    #[serde(skip)]
    pub plugin_diagnostics: BTreeMap<String, serde_json::Value>,
}

#[derive(Default)]
struct Hosted {
    stage: Option<Arc<IntelStage>>,
    worker: Option<Arc<crate::triage::InvestigationWorker>>,
    provider: Option<Arc<crate::triage::ScriptedProvider>>,
    delivery: Option<Arc<RecordingDeliveryWorker>>,
}

/// One monitor composite observed during a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MonitorOutcome {
    pub composition: String,
    pub key: String,
    pub outcome: String,
    pub window_start: DateTime<Utc>,
}

/// The outcome of one evaluation.
#[derive(Debug, Clone, Serialize)]
pub struct EvaluationResult {
    pub evaluation: String,
    pub fixture: String,
    pub label: Label,
    pub passed: bool,
    pub failures: Vec<String>,
    pub findings: Vec<FindingSummary>,
    pub triage: Vec<crate::triage::TriageResult>,
}

/// One delivery received by a recording sink.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Delivered {
    pub sink: SinkId,
    pub finding_id: FindingId,
    pub event_type: String,
    pub revision: u32,
}

pub async fn run_fixture(
    pack: &LoadedPack,
    fixture_id: &str,
    opts: &EvalOptions,
) -> Result<FixtureRun, EvalError> {
    let sinks: BTreeSet<SinkId> = pack
        .plan()
        .recommended_routes
        .iter()
        .map(|r| r.sink.clone())
        .collect();
    let mut set = PackSet::new();
    set.insert(pack.clone())
        .map_err(|e| EvalError::Compile(e.to_string()))?;
    let enabled: BTreeSet<_> = [pack.id().clone()].into_iter().collect();
    run_fixture_in(
        &set,
        &enabled,
        &DeploymentPolicy::permissive(sinks),
        pack.id().as_str(),
        fixture_id,
        opts,
    )
    .await
}

pub async fn run_fixture_in(
    set: &PackSet,
    enabled: &BTreeSet<sfd_contracts::PackId>,
    deployment: &DeploymentPolicy,
    pack_id: &str,
    fixture_id: &str,
    opts: &EvalOptions,
) -> Result<FixtureRun, EvalError> {
    run_fixtures_in(set, enabled, deployment, &[(pack_id, fixture_id)], opts).await
}

pub async fn run_fixtures_in(
    set: &PackSet,
    enabled: &BTreeSet<sfd_contracts::PackId>,
    deployment: &DeploymentPolicy,
    fixtures: &[(&str, &str)],
    opts: &EvalOptions,
) -> Result<FixtureRun, EvalError> {
    let (run, sandbox) = run_fixtures_kept(set, enabled, deployment, fixtures, opts).await?;
    sandbox.close().await?;
    Ok(run)
}

/// The sandbox of a fixture run, kept open: **test support for evaluation**.
pub struct FixtureSandbox {
    run: sfd_replay::ReplayRun,
    tenant: TenantId,
    _dir: tempfile::TempDir,
}

impl std::fmt::Debug for FixtureSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixtureSandbox")
            .field("tenant", &self.tenant)
            .field("dir", &self.run.sandbox().path())
            .finish_non_exhaustive()
    }
}

impl FixtureSandbox {
    /// The sandbox's state store.
    pub fn store(&self) -> &sfd_state::Store {
        self.run.sandbox().store()
    }

    /// The replay's virtual clock (read-only), at the run's end.
    pub fn clock(&self) -> sfd_contracts::SharedClock {
        self.run.sandbox().shared_clock()
    }

    /// The fixture's tenant.
    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    /// The sandbox directory (removed with the sandbox).
    pub fn dir(&self) -> &std::path::Path {
        self.run.sandbox().path()
    }

    /// The replay report (with its evaluation section).
    pub fn report(&self) -> &sfd_replay::ReplayReport {
        &self.run.report
    }

    /// Closes the store and removes the sandbox.
    pub async fn close(self) -> Result<sfd_replay::ReplayReport, EvalError> {
        self.run
            .close()
            .await
            .map_err(|e| EvalError::Replay(e.to_string()))
    }
}

/// [`run_fixture`], keeping the sandbox open (see [`FixtureSandbox`]).
pub async fn run_fixture_kept(
    pack: &LoadedPack,
    fixture_id: &str,
    opts: &EvalOptions,
) -> Result<(FixtureRun, FixtureSandbox), EvalError> {
    let sinks: BTreeSet<SinkId> = pack
        .plan()
        .recommended_routes
        .iter()
        .map(|r| r.sink.clone())
        .collect();
    let mut set = PackSet::new();
    set.insert(pack.clone())
        .map_err(|e| EvalError::Compile(e.to_string()))?;
    let enabled: BTreeSet<_> = [pack.id().clone()].into_iter().collect();
    run_fixtures_kept(
        &set,
        &enabled,
        &DeploymentPolicy::permissive(sinks),
        &[(pack.id().as_str(), fixture_id)],
        opts,
    )
    .await
}

/// [`run_fixtures_in`], keeping the sandbox open (see [`FixtureSandbox`]).
pub async fn run_fixtures_kept(
    set: &PackSet,
    enabled: &BTreeSet<sfd_contracts::PackId>,
    deployment: &DeploymentPolicy,
    fixtures: &[(&str, &str)],
    opts: &EvalOptions,
) -> Result<(FixtureRun, FixtureSandbox), EvalError> {
    let mut fxs: Vec<(&LoadedPack, &crate::fixture::Fixture)> = Vec::new();
    for (pack_id, fixture_id) in fixtures {
        let pack = set
            .get(pack_id)
            .ok_or_else(|| EvalError::Compile(format!("pack {pack_id} is not loaded")))?;
        let fx = pack
            .fixtures()
            .get(*fixture_id)
            .ok_or_else(|| EvalError::UnknownFixture(fixture_id.to_string()))?;
        fxs.push((pack, fx));
    }
    let Some((pack, first_fx)) = fxs.first().copied() else {
        return Err(EvalError::UnknownFixture("no fixture given".into()));
    };
    let fixture_id = fixtures
        .iter()
        .map(|(p, f)| format!("{p}/{f}"))
        .collect::<Vec<_>>()
        .join("+");
    let fixture_id = if fixtures.len() == 1 {
        fixtures[0].1.to_string()
    } else {
        fixture_id
    };
    let fixture_id = fixture_id.as_str();
    let mut sources = BTreeSet::new();
    for (_, fx) in &fxs {
        let events = |f: &crate::fixture::Fixture| f.format == FixtureFormat::Events;
        if events(fx) != events(first_fx) || fx.tenant != first_fx.tenant {
            return Err(EvalError::Compile(
                "fixtures run together must share the tenant, and `events` fixtures cannot be mixed with raw or OTLP ones (replay drives the clock differently)".into(),
            ));
        }
        for i in &fx.inputs {
            if let Some(s) = &i.source_id
                && !sources.insert(s.clone())
            {
                return Err(EvalError::Compile(format!(
                    "source {s} is used by two of the fixtures"
                )));
            }
        }
    }
    let fx = first_fx;
    let sinks = deployment.sinks.clone();
    let mut kinds = BTreeSet::new();
    for p in set.iter().filter(|p| enabled.contains(p.id())) {
        kinds.extend(p.manifest().declared_kinds());
    }
    let compiled = set
        .compile_with(
            enabled,
            deployment,
            &kinds,
            &crate::set::CompileOptions {
                cross_pack_grants: opts.cross_pack_grants.clone(),
                future_skew: opts.future_skew.clone(),
                rule_limits: opts.rule_limits.clone(),
            },
        )
        .map_err(|e| EvalError::Compile(e.to_string()))?;
    let compiled = Arc::new(compiled);
    let dir = tempfile::Builder::new()
        .prefix("sfd-pack-eval-")
        .tempdir()
        .map_err(|e| EvalError::Io(e.to_string()))?;
    let mut inputs = Vec::new();
    let all_inputs: Vec<&crate::fixture::FixtureInput> =
        fxs.iter().flat_map(|(_, f)| f.inputs.iter()).collect();
    for (i, inp) in all_inputs.into_iter().enumerate() {
        let path = dir.path().join(format!("input-{i}.jsonl"));
        std::fs::write(&path, inp.content.as_bytes()).map_err(|e| EvalError::Io(e.to_string()))?;
        let pinned = PinnedFile::pin(&path).map_err(|e| EvalError::Io(e.to_string()))?;
        inputs.push(match (&inp.otlp_mapping, &inp.mapping) {
            (Some(m), _) => {
                let mut o = OtlpJsonInput::new(
                    inp.source_id.clone().expect("validated"),
                    pinned,
                    m.clone(),
                );
                o.default_classification = inp.default_classification;
                ReplayInput::OtlpJson(Box::new(o))
            }
            (None, Some(m)) => ReplayInput::RawFixture(Box::new(RawFixtureInput {
                source_id: inp.source_id.clone().expect("validated"),
                fixture: pinned,
                mapping: m.clone(),
                default_classification: inp.default_classification,
                ingest_delay_ms: None,
                max_line_bytes: 1024 * 1024,
            })),
            (None, None) => ReplayInput::RecordedEvents(RecordedEventsInput { archive: pinned }),
        });
    }
    let mut manifest = ReplayManifest::new(fx.tenant.clone(), inputs);
    manifest.label = format!("{}/{}", pack.id(), fixture_id);
    manifest.lateness = fx.lateness.clone();
    for (_, other) in fxs.iter().skip(1) {
        for i in &other.inputs {
            if let Some(s) = &i.source_id {
                manifest
                    .lateness
                    .per_source
                    .entry(s.clone())
                    .or_insert(other.lateness.default);
            }
        }
    }
    manifest.clock = ClockPolicy {
        ingest_delay_ms: fx.ingest_delay_ms.unwrap_or(1000),
        start: None,
        end: RunEnd::complete(),
    };
    manifest.pipeline.publish_batch = opts.publish_batch;
    manifest.pipeline.max_batch = opts.max_batch;
    manifest.processors = vec![ProcessorPin::new(
        sfd_intel::STAGE_NAME,
        pack.content_hash(),
    )];
    let sink_ids: Vec<SinkId> = sinks.iter().cloned().collect();
    let live_delivery = opts.investigation.is_some() && opts.deliver && !sink_ids.is_empty();
    if let Some(setup) = &opts.investigation {
        let version = crate::triage::setup_version(setup);
        if live_delivery {
            manifest.workers.push(ProcessorPin::new(
                crate::triage::DELIVERY_WORKER,
                "sfd-findings-delivery",
            ));
        }
        manifest.workers.push(ProcessorPin::new(
            crate::triage::INVESTIGATION_WORKER,
            version,
        ));
    }
    let hosted: Arc<std::sync::Mutex<Option<Hosted>>> = Arc::default();
    let slot = hosted.clone();
    let setup = opts.investigation.clone();
    let build_sinks = sink_ids.clone();
    let compiled_b = compiled.clone();
    let withhold_grants = opts.withhold_grants_from_stage;
    let mut run = sfd_replay::start_replay_hosting(
        &manifest,
        move |ctx: SandboxContext| async move {
            let mut workers: Vec<Arc<dyn SandboxWorker>> = Vec::new();
            let mut h = Hosted::default();
            let engine = match &setup {
                Some(s) => {
                    let host =
                        crate::triage::InvestigationHost::build(&ctx, &compiled_b, s).await?;
                    if live_delivery {
                        let d = Arc::new(RecordingDeliveryWorker::new(&ctx, &build_sinks)?);
                        workers.push(d.clone());
                        h.delivery = Some(d);
                    }
                    let w = Arc::new(crate::triage::InvestigationWorker::new(
                        &ctx,
                        host.orchestrator.clone(),
                    ));
                    workers.push(w.clone());
                    h.worker = Some(w);
                    h.provider = host.provider.clone();
                    host.engine
                }
                None => compiled_b.finding_engine(),
            };
            let stage = Arc::new(
                compiled_b
                    .register_with(
                        IntelStage::builder(IntelConfig::default()),
                        !withhold_grants,
                    )
                    .map_err(|e| e.to_string())?
                    .consumer(Arc::new(engine))
                    .build()
                    .map_err(|e| e.to_string())?,
            );
            h.stage = Some(stage.clone());
            *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(h);
            Ok(SandboxComponents {
                processors: vec![stage],
                workers,
            })
        },
        ReplayOptions {
            sandbox_parent: Some(dir.path().to_path_buf()),
            ..ReplayOptions::default()
        },
    )
    .await
    .map_err(|e| EvalError::Replay(e.to_string()))?;
    let hosted = hosted
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take()
        .ok_or_else(|| EvalError::Replay("the sandbox builder did not run".into()))?;
    let stage = hosted
        .stage
        .clone()
        .ok_or_else(|| EvalError::Replay("no stage".into()))?;

    let store = run.sandbox().store().clone();
    let tenant: TenantId = fx.tenant.clone();
    let plugin_diagnostics: BTreeMap<String, serde_json::Value> = stage
        .health(run.sandbox().now())
        .plugins
        .into_iter()
        .filter_map(|p| p.diagnostics.map(|d| (p.id.to_string(), d)))
        .collect();
    let mut plugin_failures = Vec::new();
    let snap = stage.metrics().snapshot();
    let foreign_observations_dropped: u64 = snap
        .correlators
        .values()
        .map(|c| c.foreign_observations_dropped)
        .sum();
    for (id, c) in snap.detectors.iter().chain(snap.correlators.iter()) {
        if c.failures > 0 || c.invalid_drafts > 0 || c.missed_inputs > 0 {
            plugin_failures.push(format!(
                "{id}: {} failed batches, {} invalid drafts, {} missed inputs",
                c.failures, c.invalid_drafts, c.missed_inputs
            ));
        }
    }

    let recorded = if let Some(d) = &hosted.delivery {
        d.deliveries()
    } else if opts.deliver && !sink_ids.is_empty() {
        run.deliver(&sink_ids)
            .await
            .map_err(|e| EvalError::Replay(e.to_string()))?
    } else {
        Vec::new()
    };
    let mut deliveries: Vec<Delivered> = recorded
        .iter()
        .map(|d| Delivered {
            sink: d.sink_id.clone(),
            finding_id: d.finding_id.clone(),
            event_type: d.event_type.clone(),
            revision: d.revision,
        })
        .collect();
    deliveries.sort();
    deliveries.dedup();
    let mut delivered: BTreeMap<FindingId, BTreeSet<SinkId>> = BTreeMap::new();
    for d in &deliveries {
        delivered
            .entry(d.finding_id.clone())
            .or_default()
            .insert(d.sink.clone());
    }
    let evaluation = run
        .attach_evaluation(recorded)
        .await
        .map_err(|e| EvalError::Replay(e.to_string()))?
        .clone();

    let mut findings = Vec::new();
    let mut documents: Vec<sfd_contracts::Finding> = Vec::new();
    {
        let mut conn = store
            .read()
            .await
            .map_err(|e| EvalError::Store(e.to_string()))?;
        let mut after = None;
        loop {
            let page = Findings::list(
                &mut conn,
                &tenant,
                &FindingFilter::default(),
                FindingSort::CreatedDesc,
                after.as_ref(),
                500,
            )
            .await
            .map_err(|e| EvalError::Store(e.to_string()))?;
            for f in page.items {
                documents.push(f.clone());
                findings.push(FindingSummary {
                    delivered_to: delivered
                        .get(&f.finding_id)
                        .map(|s| s.iter().cloned().collect())
                        .unwrap_or_default(),
                    finding_id: f.finding_id,
                    finding_type: f.finding_type.to_string(),
                    pack_id: f.pack_id.to_string(),
                    title: f.title,
                    severity: f.severity,
                    entities: f.entities,
                    first_observed_at: f.first_observed_at,
                    last_observed_at: f.last_observed_at,
                    dedupe_key: f.dedupe_key.to_string(),
                    revision: f.revision,
                });
            }
            match page.next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
    }
    let mut monitor_outcomes = Vec::new();
    let mut observations_by_signal: BTreeMap<String, usize> = BTreeMap::new();
    let mut observation_windows = Vec::new();
    let first = fxs.iter().filter_map(|(_, f)| f.first_event_time).min();
    let last = fxs.iter().filter_map(|(_, f)| f.last_event_time).max();
    if let (Some(first), Some(last)) = (first, last) {
        let mut conn = store
            .read()
            .await
            .map_err(|e| EvalError::Store(e.to_string()))?;
        let mut before = None;
        loop {
            let page = Observations::list(
                &mut conn,
                &tenant,
                first - chrono::Duration::days(1),
                last + chrono::Duration::days(2),
                before.as_ref(),
                500,
            )
            .await
            .map_err(|e| EvalError::Store(e.to_string()))?;
            for o in page.items {
                *observations_by_signal
                    .entry(o.signal_type.to_string())
                    .or_default() += 1;
                observation_windows.push(ObservationWindow {
                    detector: o.detector_id.to_string(),
                    signal: o.signal_type.to_string(),
                    dedupe_key: o.dedupe_key.to_string(),
                    start: o.window.start,
                    end: o.window.end,
                });
                if o.attributes.get("kind").and_then(|v| v.as_str()) == Some("monitor") {
                    monitor_outcomes.push(MonitorOutcome {
                        composition: o.detector_id.to_string(),
                        key: o
                            .attributes
                            .get("key")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        outcome: o
                            .attributes
                            .get("outcome")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        window_start: o.window.start,
                    });
                }
            }
            match page.next {
                Some(n) => before = Some(n),
                None => break,
            }
        }
    }
    monitor_outcomes.sort_by(|a, b| {
        (a.window_start, &a.composition, &a.key, &a.outcome).cmp(&(
            b.window_start,
            &b.composition,
            &b.key,
            &b.outcome,
        ))
    });
    documents.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
    let investigation = match &opts.investigation {
        Some(setup) => Some(
            crate::triage::InvestigationRun::collect(
                hosted.worker.as_deref(),
                setup,
                hosted.provider.as_deref(),
                &evaluation,
                run.report.workers.clone().unwrap_or_default(),
                &store,
                &tenant,
                &documents,
            )
            .await
            .map_err(EvalError::Store)?,
        ),
        None => None,
    };
    findings.sort_by(|a, b| {
        (a.first_observed_at, &a.dedupe_key, &a.finding_id).cmp(&(
            b.first_observed_at,
            &b.dedupe_key,
            &b.finding_id,
        ))
    });
    let events = run.report.counts.events_accepted;
    let sandbox = FixtureSandbox {
        run,
        tenant: tenant.clone(),
        _dir: dir,
    };
    let fixture_run = FixtureRun {
        fixture: fixture_id.to_string(),
        events,
        findings,
        plugin_failures,
        monitor_outcomes,
        observations_by_signal,
        observation_windows: {
            observation_windows.sort();
            observation_windows
        },
        finding_documents: documents,
        deliveries,
        evaluation,
        investigation,
        foreign_observations_dropped,
        plugin_diagnostics,
    };
    Ok((fixture_run, sandbox))
}

fn entity_matches(want: &Option<EntityRef>, f: &FindingSummary) -> bool {
    want.as_ref().is_none_or(|e| f.entities.contains(e))
}

/// Compares a run with an evaluation's expectations.
pub fn check(ev: &Evaluation, run: &FixtureRun) -> EvaluationResult {
    let mut failures = Vec::new();
    for p in &run.plugin_failures {
        failures.push(format!("plugin failure: {p}"));
    }
    let mut explained: BTreeSet<&FindingId> = BTreeSet::new();
    for (i, x) in ev.expect.findings.iter().enumerate() {
        let tol = x.tolerance.map_or(chrono::Duration::minutes(15), |d| {
            chrono::Duration::milliseconds(d.as_millis())
        });
        let candidates: Vec<&FindingSummary> = run
            .findings
            .iter()
            .filter(|f| f.finding_type == x.finding_type.as_str() && entity_matches(&x.entity, f))
            .collect();
        if candidates.len() != x.count {
            failures.push(format!(
                "expected finding #{i} ({}{}): {} finding(s) found, expected {}",
                x.finding_type,
                x.entity
                    .as_ref()
                    .map(|e| format!(" on {}:{}", e.entity_type, e.id))
                    .unwrap_or_default(),
                candidates.len(),
                x.count
            ));
        }
        for f in &candidates {
            explained.insert(&f.finding_id);
            if let Some(s) = x.severity
                && f.severity != s
            {
                failures.push(format!(
                    "finding {} ({}): severity {}, expected {s}",
                    f.finding_id, f.finding_type, f.severity
                ));
            }
            if let Some(at) = x.at
                && (f.first_observed_at - at).abs() > tol
            {
                failures.push(format!(
                    "finding {} ({}): first observed at {}, expected {at} ± {}s",
                    f.finding_id,
                    f.finding_type,
                    f.first_observed_at,
                    tol.num_seconds()
                ));
            }
            for s in &x.delivered_to {
                if !f.delivered_to.contains(s) {
                    failures.push(format!(
                        "finding {} ({}): not delivered to {s}",
                        f.finding_id, f.finding_type
                    ));
                }
            }
            if let Some(t) = &x.title_contains
                && !f.title.contains(t.as_str())
            {
                failures.push(format!(
                    "finding {}: title {:?} does not contain {t:?}",
                    f.finding_id, f.title
                ));
            }
        }
    }
    for (i, m) in ev.expect.must_not_fire.iter().enumerate() {
        for f in &run.findings {
            let type_ok = m
                .finding_type
                .as_ref()
                .is_none_or(|t| f.finding_type == t.as_str());
            if type_ok && entity_matches(&m.entity, f) {
                failures.push(format!(
                    "must_not_fire #{i} matched finding {} ({}: {})",
                    f.finding_id, f.finding_type, f.title
                ));
            }
        }
    }
    if !ev.expect.allow_other_findings {
        for f in &run.findings {
            if !explained.contains(&f.finding_id) {
                failures.push(format!(
                    "unexpected finding {} ({}, {}, entities {:?}, first observed {})",
                    f.finding_id,
                    f.finding_type,
                    f.severity,
                    f.entities
                        .iter()
                        .map(|e| format!("{}:{}", e.entity_type, e.id))
                        .collect::<Vec<_>>(),
                    f.first_observed_at
                ));
            }
        }
    }
    EvaluationResult {
        evaluation: ev.id.clone(),
        fixture: ev.fixture.clone(),
        label: ev.label,
        passed: failures.is_empty(),
        failures,
        findings: run.findings.clone(),
        triage: Vec::new(),
    }
}

pub async fn evaluate_pack(
    pack: &LoadedPack,
    opts: &EvalOptions,
) -> Result<Vec<EvaluationResult>, EvalError> {
    let mut runs: BTreeMap<String, FixtureRun> = BTreeMap::new();
    let mut out = Vec::new();
    for ev in pack.evaluations() {
        if !runs.contains_key(&ev.fixture) {
            let r = run_fixture(pack, &ev.fixture, opts).await?;
            runs.insert(ev.fixture.clone(), r);
        }
        let mut result = check(ev, &runs[&ev.fixture]);
        if let Some(inv) = &ev.investigation {
            result.triage = run_triage(pack, &ev.fixture, inv, opts).await?;
            for t in &result.triage {
                for f in &t.failures {
                    result
                        .failures
                        .push(format!("investigation {}: {f}", t.finding_type));
                }
            }
            result.passed = result.failures.is_empty();
        }
        out.push(result);
    }
    Ok(out)
}

pub async fn run_triage(
    pack: &LoadedPack,
    fixture: &str,
    inv: &crate::triage::ScriptedInvestigation,
    opts: &EvalOptions,
) -> Result<Vec<crate::triage::TriageResult>, EvalError> {
    let mut out = Vec::new();
    for case in &inv.cases {
        let o = EvalOptions {
            investigation: Some(case.setup(inv.escalation)),
            ..opts.clone()
        };
        let run = run_fixture(pack, fixture, &o).await?;
        out.push(crate::triage::check_case(case, &run));
    }
    Ok(out)
}
