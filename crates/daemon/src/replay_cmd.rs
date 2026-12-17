//! `sfd replay`: runs the configured detection pipeline over recorded input in an isolated sandbox,
//! and compares two replay reports.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use clap::{ArgGroup, Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::{ContentHash, SinkId, SourceId, TenantId};
use sfd_core::{EntityActivity, EventProcessor};
use sfd_replay::archive::{ArchiveLine, parse_line};
use sfd_replay::{
    CaptureInput, CaptureSourceConfig, ClockPolicy, DuplicateSuppressionSpec, LoopGuardSpec,
    PinnedFile, PipelinePolicySpec, PipelineSpec, ProcessorPin, RecordedEventsInput, ReplayInput,
    ReplayManifest, ReplayOptions, ReplayReport, RunEnd,
};

use crate::cli::{EXIT_CONFIG, EXIT_FAILURE, EXIT_OK, EXIT_USAGE, EXIT_WARNINGS, load_or_report};
use crate::config::{DaemonConfig, PIPELINE_CONSUMER, SourceTransport};
use crate::ops::EXIT_NOT_FOUND;
use crate::synthetic::{SkipSynthetic, SyntheticRule};

/// `kind` of a report written by `sfd replay run --out`.
pub const REPORT_KIND: &str = "sfd.replay.run";
/// Version of that report's shape.
pub const REPORT_FORMAT: u32 = 1;

#[derive(Debug, Subcommand)]
pub enum ReplayCommand {
    /// Replay recorded input through the configured pipeline in an isolated sandbox (no live
    /// state, no outputs, no model calls) and print a summary. Exit 6 when the replay reports
    /// warnings, unless --allow-warnings.
    Run(RunArgs),
    /// Compare two reports written by `replay run --out`: findings added, removed and
    /// changed, and count deltas. Exit 0 when they agree, 1 when they differ.
    Compare {
        /// The baseline report.
        a: PathBuf,
        /// The report compared with it.
        b: PathBuf,
    },
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("input")
        .required(true)
        .multiple(true)
        .args(["archive", "capture", "manifest"])
))]
pub struct RunArgs {
    /// The daemon configuration file (its packs, sources, outputs and pipeline settings).
    #[arg(long, short)]
    pub config: PathBuf,
    /// An sfd event archive (JSON lines of normalised events and idle-check markers);
    /// repeatable.
    #[arg(long)]
    pub archive: Vec<PathBuf>,
    /// A transport capture written by a syslog, Kafka or NATS source's `capture:` block (its
    /// rotated files `PATH.N` are included); converted with that configured source's settings.
    /// Repeatable.
    #[arg(long)]
    pub capture: Vec<PathBuf>,
    /// An sfd-replay manifest (JSON). Its inputs, clock and holdout boundary are used; the
    /// pipeline (consumer, lateness, pipeline settings, processors) is the configuration's.
    #[arg(long, conflicts_with_all = ["archive", "capture", "from", "to"])]
    pub manifest: Option<PathBuf>,
    /// Keep only input at or after this time (RFC 3339): archive events by event time
    /// (idle-check markers by their reading), capture messages by receive time.
    #[arg(long, value_parser = parse_time)]
    pub from: Option<DateTime<Utc>>,
    /// Keep only input before this time (RFC 3339), as `--from`.
    #[arg(long, value_parser = parse_time)]
    pub to: Option<DateTime<Utc>>,
    /// Write the full report (JSON) here.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// The deployment id whose own findings the loop guard recognises in `--capture` input
    /// (default: `runtime.deployment_id`; without either the guard is not applied).
    #[arg(long, value_parser = parse_deployment_id, conflicts_with = "manifest")]
    pub deployment_id: Option<String>,
    /// Exit 0 even when the replay reports warnings (conditions that make its results
    /// doubtful); without it such a run exits 6.
    #[arg(long)]
    pub allow_warnings: bool,
    /// Keep a copy of the sandbox's state store here (for offline analysis of a replay).
    #[arg(long, hide = true)]
    pub keep_state: Option<PathBuf>,
}

fn parse_deployment_id(s: &str) -> Result<String, String> {
    let n = s.chars().count();
    if (1..=128).contains(&n) && !s.chars().any(char::is_control) {
        Ok(s.to_owned())
    } else {
        Err("a deployment id is 1-128 characters, no control characters".into())
    }
}

fn parse_time(s: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| format!("not an RFC 3339 time: {e}"))
}

/// Runs one `sfd replay` command; returns the exit code.
pub async fn execute(command: ReplayCommand) -> u8 {
    match command {
        ReplayCommand::Run(args) => match run(&args).await {
            Ok(()) => EXIT_OK,
            Err(Fail(code, message)) => {
                if !message.is_empty() {
                    eprintln!("error: {message}");
                }
                code
            }
        },
        ReplayCommand::Compare { a, b } => compare(&a, &b),
    }
}

#[derive(Debug)]
struct Fail(u8, String);

fn fail(code: u8) -> impl Fn(String) -> Fail {
    move |m| Fail(code, m)
}

/// What `sfd replay run --out` writes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub kind: String,
    pub format: u32,
    pub config: ConfigInfo,
    pub input: InputInfo,
    pub summary: Summary,
    pub findings: Vec<FindingLine>,
    pub determinism_digest: String,
    pub notes: Vec<String>,
    #[serde(default)]
    pub advisories: Vec<String>,
    pub report: ReplayReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigInfo {
    pub path: PathBuf,
    pub tenant: String,
    pub packs: Vec<PackPin>,
    /// Output ids whose deliveries were recorded instead of sent.
    pub outputs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackPin {
    pub id: String,
    pub version: String,
    pub content_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputInfo {
    pub mode: String,
    pub paths: Vec<PathBuf>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub lines_filtered_out: u64,
}

/// The counts the summary prints and `compare` diffs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub records_read: u64,
    pub records_rejected: u64,
    pub events_emitted: u64,
    pub events_accepted: u64,
    pub late: u64,
    pub duplicates: u64,
    pub dead_lettered: u64,
    pub observations: u64,
    pub observations_by_detector: BTreeMap<String, u64>,
    pub findings: u64,
    pub findings_by_type: BTreeMap<String, u64>,
    pub findings_by_severity: BTreeMap<String, u64>,
    pub data_gaps_opened: u64,
    pub data_gaps_closed: u64,
    pub deliveries_recorded: u64,
    pub plugin_failures: Vec<String>,
}

/// One finding of a replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingLine {
    pub finding_type: String,
    pub dedupe_key: String,
    pub severity: String,
    pub pack_id: String,
    pub status: String,
    pub revisions: u32,
    pub entities: Vec<String>,
    pub first_observed_at: DateTime<Utc>,
    pub last_observed_at: DateTime<Utc>,
    pub finding_id: String,
}

fn name_of<T: Serialize>(v: &T) -> String {
    crate::config::setting_name(v)
}

/// Whether a running daemon holds `<data_dir>/sfd.lock`.
pub fn daemon_lock_held(data_dir: &Path) -> Result<bool, String> {
    let path = data_dir.join("sfd.lock");
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            Ok(false)
        }
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(format!("cannot probe the lock {}: {e}", path.display()))
        }
    }
}

fn absolute(p: &Path) -> PathBuf {
    std::path::absolute(p)
        .unwrap_or_else(|_| p.to_owned())
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect()
}

fn is_within(p: &Path, dir: &Path) -> bool {
    let real = |x: &Path| {
        let a = absolute(x);
        let mut existing = a.clone();
        let mut rest = Vec::new();
        while !existing.exists() {
            match (
                existing.file_name().map(|n| n.to_owned()),
                existing.parent(),
            ) {
                (Some(n), Some(parent)) => {
                    rest.push(n);
                    existing = parent.to_owned();
                }
                _ => return a,
            }
        }
        let mut out = existing.canonicalize().unwrap_or(existing);
        for n in rest.into_iter().rev() {
            out.push(n);
        }
        out
    };
    real(p).starts_with(real(dir))
}

async fn run(args: &RunArgs) -> Result<(), Fail> {
    if let (Some(f), Some(t)) = (args.from, args.to)
        && f >= t
    {
        return Err(Fail(EXIT_USAGE, "--from must be before --to".into()));
    }
    let loaded = load_or_report(&args.config).map_err(|code| Fail(code, String::new()))?;
    let c = &loaded.config;
    let data_dir = c.data_dir();
    match daemon_lock_held(&data_dir) {
        Ok(false) => {}
        Ok(true) => {
            return Err(Fail(
                EXIT_FAILURE,
                format!(
                    "an sfd daemon is running on the data directory {} (sfd.lock is held); \
                     replay refuses to run beside it. Stop the daemon, or replay with a copy \
                     of the configuration whose state.path points elsewhere",
                    data_dir.display()
                ),
            ));
        }
        Err(e) => return Err(Fail(EXIT_FAILURE, e)),
    }
    for (flag, path) in [("--out", &args.out), ("--keep-state", &args.keep_state)] {
        if let Some(out) = path
            && is_within(out, &data_dir)
        {
            return Err(Fail(
                EXIT_USAGE,
                format!(
                    "{flag} {} is inside the daemon's data directory {}; replay never writes there",
                    out.display(),
                    data_dir.display()
                ),
            ));
        }
    }
    for p in args
        .archive
        .iter()
        .chain(&args.capture)
        .chain(&args.manifest)
    {
        if !p.exists() {
            return Err(Fail(
                EXIT_NOT_FOUND,
                format!("no such input file: {}", p.display()),
            ));
        }
        open_regular(p).map_err(|e| Fail(EXIT_FAILURE, format!("input {}: {e}", p.display())))?;
    }
    let tenant = c.tenant().map_err(fail(EXIT_CONFIG))?;
    let packs = crate::packs::load_runtime(c);
    if !packs.errors.is_empty() {
        return Err(Fail(EXIT_CONFIG, packs.errors.join("; ")));
    }

    let scratch = tempfile::Builder::new()
        .prefix("sfd-replay-cli-")
        .tempdir()
        .map_err(|e| {
            Fail(
                EXIT_FAILURE,
                format!("cannot create a scratch directory: {e}"),
            )
        })?;
    if is_within(scratch.path(), &data_dir) {
        return Err(Fail(
            EXIT_FAILURE,
            format!(
                "the temporary directory {} is inside the daemon's data directory; set TMPDIR \
                 elsewhere",
                scratch.path().display()
            ),
        ));
    }
    let staging = scratch.path().join("inputs");
    std::fs::create_dir(&staging)
        .map_err(|e| Fail(EXIT_FAILURE, format!("{}: {e}", staging.display())))?;

    let mut notes = Vec::new();
    if !c.worker_detectors.is_empty() {
        notes.push(
            "worker detectors (`worker_detectors`) are not run: replay starts no external \
             process"
                .to_owned(),
        );
    }
    if c.inference.is_some() || c.investigations.is_some() {
        notes.push(
            "inference and investigations are not run: replay builds no model gateway, so \
             findings are never triaged or investigated"
                .to_owned(),
        );
    }
    let intel_version = intel_version(c, &packs);
    let (manifest, input_info) =
        if let Some(path) = &args.manifest {
            let m = manifest_input(c, &tenant, path, &intel_version, &mut notes)?;
            let info = InputInfo {
                mode: "manifest".into(),
                paths: vec![absolute(path)],
                from: None,
                to: None,
                lines_filtered_out: 0,
            };
            (m, info)
        } else {
            let mut inputs = Vec::new();
            let mut filtered = 0u64;
            for (i, p) in args.archive.iter().enumerate() {
                let (input, dropped) = stage_archive(p, &staging, i, args.from, args.to)?;
                filtered += dropped;
                inputs.push(input);
            }
            for (i, p) in args.capture.iter().enumerate() {
                let (input, dropped) = stage_capture(c, p, &staging, i, args.from, args.to)?;
                filtered += dropped;
                inputs.push(input);
            }
            let guarded: BTreeSet<SourceId> = inputs
                .iter()
                .filter_map(|i| i.source_id().cloned())
                .collect();
            let mut m = ReplayManifest::new(tenant.clone(), inputs).with_base_dir(&staging);
            m.label = "sfd replay run".into();
            m.clock = ClockPolicy {
                ingest_delay_ms: 1000,
                start: None,
                end: RunEnd::complete(),
            };
            apply_config(&mut m, c, &tenant, &intel_version);
            if !guarded.is_empty() {
                match args.deployment_id.as_ref().or(c.runtime.deployment_id.as_ref()) {
                Some(id) => {
                    m.loop_guard = Some(
                        LoopGuardSpec::new(id.clone())
                            .protecting(packs.protected_kinds.clone())
                            .for_sources(guarded),
                    );
                }
                None => notes.push(
                    "the loop guard is not applied to captures: the deployment id is stored in \
                     the live database, which replay never opens (give --deployment-id or set \
                     runtime.deployment_id to apply it)"
                        .to_owned(),
                ),
            }
            }
            let mode = match (args.archive.is_empty(), args.capture.is_empty()) {
                (false, true) => "archive",
                (true, false) => "capture",
                _ => "archive+capture",
            };
            let info = InputInfo {
                mode: mode.into(),
                paths: args
                    .archive
                    .iter()
                    .chain(&args.capture)
                    .map(|p| absolute(p))
                    .collect(),
                from: args.from,
                to: args.to,
                lines_filtered_out: filtered,
            };
            (m, info)
        };
    manifest
        .validate()
        .map_err(|e| Fail(EXIT_FAILURE, format!("replay manifest: {e}")))?;

    let admin_routing = c.routing_policy().map_err(fail(EXIT_CONFIG))?;
    let engine =
        crate::wiring::finding_engine(&packs, admin_routing, None).map_err(fail(EXIT_CONFIG))?;
    let stage = crate::wiring::intel_stage_with(c, &packs, Vec::new(), engine, true)
        .map_err(fail(EXIT_CONFIG))?;
    let sink_ids: Vec<SinkId> = c
        .outputs
        .iter()
        .filter(|o| o.enabled)
        .map(|o| o.id.clone())
        .collect();
    let processors: Vec<Arc<dyn EventProcessor>> = vec![
        Arc::new(SkipSynthetic(
            Arc::new(EntityActivity::new()),
            "entity-activity".into(),
        )),
        Arc::new(SkipSynthetic(
            Arc::new(sfd_core::OperationalContext::new(
                crate::wiring::context_sources(c),
            )),
            sfd_core::OperationalContext::NAME.into(),
        )),
        Arc::new(SkipSynthetic(stage.clone(), "intel".into())),
        Arc::new(SyntheticRule::new(&sink_ids)),
    ];
    let options = ReplayOptions {
        sandbox_parent: Some(scratch.path().to_path_buf()),
        ..ReplayOptions::default()
    };
    let mut run = sfd_replay::start_replay(&manifest, processors, options)
        .await
        .map_err(|e| Fail(EXIT_FAILURE, format!("replay failed: {e}")))?;
    let recorded = run
        .deliver(&sink_ids)
        .await
        .map_err(|e| Fail(EXIT_FAILURE, format!("recording deliveries: {e}")))?;
    run.attach_evaluation(recorded)
        .await
        .map_err(|e| Fail(EXIT_FAILURE, format!("reading the replay's results: {e}")))?;
    let closed = match &args.keep_state {
        Some(path) => run.close_keeping_state(path).await,
        None => run.close().await,
    };
    let report = closed.map_err(|e| Fail(EXIT_FAILURE, format!("closing the sandbox: {e}")))?;

    let snap = stage.metrics().snapshot();
    let mut plugin_failures = Vec::new();
    for (id, p) in snap.detectors.iter().chain(snap.correlators.iter()) {
        if p.failures > 0 || p.invalid_drafts > 0 || p.missed_inputs > 0 {
            plugin_failures.push(format!(
                "{id}: {} failed batches, {} invalid drafts, {} missed inputs",
                p.failures, p.invalid_drafts, p.missed_inputs
            ));
        }
    }
    let out = build_report(
        &loaded.path,
        &tenant,
        c,
        &packs,
        input_info,
        notes,
        plugin_failures,
        report,
    );
    print!("{}", render_summary(&out));
    let warnings = out.report.warnings.len();
    if let Some(path) = &args.out {
        let mut text = serde_json::to_string_pretty(&out)
            .map_err(|e| Fail(EXIT_FAILURE, format!("encoding the report: {e}")))?;
        text.push('\n');
        std::fs::write(path, text)
            .map_err(|e| Fail(EXIT_FAILURE, format!("writing {}: {e}", path.display())))?;
        println!("report written to {}", path.display());
    }
    drop(scratch);
    if warnings > 0 && !args.allow_warnings {
        return Err(Fail(
            EXIT_WARNINGS,
            format!(
                "the replay completed with {warnings} warning(s) (printed above): its results \
                 are doubtful; --allow-warnings accepts them"
            ),
        ));
    }
    Ok(())
}

fn intel_version(c: &DaemonConfig, packs: &crate::packs::LoadedPacks) -> String {
    let doc = c.to_document();
    let pins: Vec<_> = packs
        .enabled()
        .map(|p| json!([p.id, p.version, p.content_hash]))
        .collect();
    ContentHash::of_json(&json!({
        "packs": pins,
        "packs_config": doc.get("packs"),
        "pipeline": doc.get("pipeline"),
        "outputs": doc.get("outputs"),
    }))
    .to_string()
}

fn apply_config(m: &mut ReplayManifest, c: &DaemonConfig, tenant: &TenantId, intel_version: &str) {
    let pc = c.pipeline_config(tenant.clone());
    m.consumer = PIPELINE_CONSUMER.to_owned();
    m.lateness = c.watermarks();
    m.pipeline = PipelineSpec {
        max_batch: pc.max_batch,
        max_deliver: pc.max_deliver,
        dedupe_horizon_secs: pc.dedupe_horizon.as_secs(),
        stream_dedupe_window_secs: pc.events_stream.dedupe_window.as_secs().max(1),
        publish_batch: m.pipeline.publish_batch,
        expected_sources: pc.expected_sources.clone(),
        idle_flush_step_ms: u64::try_from(pc.idle_flush_step.as_millis()).unwrap_or(u64::MAX),
    };
    let ms = |d: std::time::Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    m.pipeline_policy = PipelinePolicySpec {
        max_future_skew_ms: ms(pc.max_future_skew),
        max_future_skew_per_source_ms: pc
            .max_future_skew_per_source
            .iter()
            .map(|(s, d)| (s.clone(), ms(*d)))
            .collect(),
        duplicate_suppression: match pc.duplicate_suppression {
            sfd_core::DuplicateSuppression::StreamPosition => {
                DuplicateSuppressionSpec::StreamPosition
            }
            sfd_core::DuplicateSuppression::PerEventIds => DuplicateSuppressionSpec::PerEventIds,
        },
        id_dedupe_default_secs: pc.id_dedupe_default.map(|d| d.as_secs()),
        id_dedupe_per_source_secs: pc
            .id_dedupe_per_source
            .iter()
            .map(|(s, d)| (s.clone(), d.as_secs()))
            .collect(),
    };
    m.processors = vec![
        ProcessorPin::new("entity-activity", "sfd-core"),
        ProcessorPin::new(sfd_core::OperationalContext::NAME, "sfd-core"),
        ProcessorPin::new("intel", intel_version),
        ProcessorPin::new("synthetic-check", "built-in"),
    ];
    m.digest_namespaces = vec![EntityActivity::NAMESPACE.to_owned()];
}

fn manifest_input(
    c: &DaemonConfig,
    tenant: &TenantId,
    path: &Path,
    intel_version: &str,
    notes: &mut Vec<String>,
) -> Result<ReplayManifest, Fail> {
    let bytes = read_bounded(path, MAX_MANIFEST_BYTES)
        .map_err(|e| Fail(EXIT_FAILURE, format!("manifest {}: {e}", path.display())))?;
    let mut m = ReplayManifest::from_json(&bytes)
        .map_err(|e| Fail(EXIT_FAILURE, format!("manifest {}: {e}", path.display())))?;
    if let Some(dir) = path.parent() {
        m = m.with_base_dir(dir);
    }
    for f in m.inputs.iter().flat_map(|i| i.files()) {
        let p = m.resolve(&f.path);
        check_input_file(&p, MAX_INPUT_LINE_BYTES).map_err(|e| {
            Fail(
                EXIT_FAILURE,
                format!("manifest {}: input {}: {e}", path.display(), p.display()),
            )
        })?;
    }
    for f in m.pinned_files.values() {
        let p = m.resolve(&f.path);
        open_regular(&p).map_err(|e| {
            Fail(
                EXIT_FAILURE,
                format!(
                    "manifest {}: pinned file {}: {e}",
                    path.display(),
                    p.display()
                ),
            )
        })?;
    }
    if &m.tenant != tenant {
        return Err(Fail(
            EXIT_FAILURE,
            format!(
                "manifest {} is for tenant {}, the configuration's tenant is {tenant}",
                path.display(),
                m.tenant
            ),
        ));
    }
    if !m.workers.is_empty() {
        return Err(Fail(
            EXIT_FAILURE,
            format!(
                "manifest {} pins hosted workers; `sfd replay run` hosts none (no deliveries, \
                 no investigations)",
                path.display()
            ),
        ));
    }
    let before = (
        m.consumer.clone(),
        m.lateness.clone(),
        m.pipeline.clone(),
        m.processors.clone(),
        m.pipeline_policy.clone(),
    );
    apply_config(&mut m, c, tenant, intel_version);
    if before.0 != m.consumer
        || before.1 != m.lateness
        || before.2 != m.pipeline
        || (!before.3.is_empty() && before.3 != m.processors)
        || before.4 != m.pipeline_policy
    {
        notes.push(
            "the manifest's consumer, lateness, pipeline settings and policy, and processors \
             were replaced \
             by the configuration's"
                .to_owned(),
        );
    }
    Ok(m)
}

fn in_window(t: DateTime<Utc>, from: Option<DateTime<Utc>>, to: Option<DateTime<Utc>>) -> bool {
    from.is_none_or(|f| t >= f) && to.is_none_or(|e| t < e)
}

fn stage_archive(
    src: &Path,
    staging: &Path,
    i: usize,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<(ReplayInput, u64), Fail> {
    let name = format!("archive-{i}.jsonl");
    let dest = staging.join(&name);
    let mut dropped = 0;
    if from.is_none() && to.is_none() {
        check_input_file(src, MAX_INPUT_LINE_BYTES)
            .map_err(|e| Fail(EXIT_FAILURE, format!("archive {}: {e}", src.display())))?;
        link(src, &dest)?;
    } else {
        let io = |e: std::io::Error| Fail(EXIT_FAILURE, format!("archive {}: {e}", src.display()));
        let mut reader = std::io::BufReader::new(open_regular(src).map_err(io)?);
        let mut w = std::io::BufWriter::new(std::fs::File::create(&dest).map_err(io)?);
        let mut line = Vec::new();
        while read_line_bounded(&mut reader, &mut line, MAX_INPUT_LINE_BYTES).map_err(io)? {
            let keep = match parse_line(line.strip_suffix(b"\r").unwrap_or(&line)) {
                Ok(ArchiveLine::Event(e)) => in_window(e.event_time, from, to),
                Ok(ArchiveLine::IdleCheck(t)) => in_window(t, from, to),
                Err(_) => true,
            };
            if keep {
                w.write_all(&line).map_err(io)?;
                w.write_all(b"\n").map_err(io)?;
            } else {
                dropped += 1;
            }
        }
        w.flush().map_err(io)?;
    }
    let mut pinned = PinnedFile::pin(&dest).map_err(|e| Fail(EXIT_FAILURE, e.to_string()))?;
    pinned.path = PathBuf::from(name);
    Ok((
        ReplayInput::RecordedEvents(RecordedEventsInput { archive: pinned }),
        dropped,
    ))
}

#[cfg(unix)]
fn link(src: &Path, dest: &Path) -> Result<(), Fail> {
    std::os::unix::fs::symlink(absolute(src), dest)
        .map_err(|e| Fail(EXIT_FAILURE, format!("staging {}: {e}", src.display())))
}

#[cfg(not(unix))]
fn link(src: &Path, dest: &Path) -> Result<(), Fail> {
    std::fs::copy(src, dest)
        .map(|_| ())
        .map_err(|e| Fail(EXIT_FAILURE, format!("staging {}: {e}", src.display())))
}

fn stage_capture(
    c: &DaemonConfig,
    src: &Path,
    staging: &Path,
    i: usize,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<(ReplayInput, u64), Fail> {
    let bad = |m: String| Fail(EXIT_FAILURE, format!("capture {}: {m}", src.display()));
    let header = {
        let f = open_regular(src).map_err(|e| bad(e.to_string()))?;
        let mut first = Vec::new();
        read_line_bounded(
            &mut std::io::BufReader::new(f),
            &mut first,
            MAX_HEADER_BYTES,
        )
        .map_err(|e| bad(format!("header: {e}")))?;
        serde_json::from_slice::<sfd_ingest::capture::CaptureHeader>(first.trim_ascii())
            .map_err(|e| bad(format!("not a capture file (header: {e})")))?
    };
    let source = c
        .sources
        .iter()
        .find(|s| s.id == header.source_id)
        .ok_or_else(|| {
            bad(format!(
                "recorded by source {:?}, which the configuration does not have",
                header.source_id
            ))
        })?;
    if !source.enabled {
        return Err(bad(format!(
            "recorded by source {:?}, which the configuration disables",
            source.id
        )));
    }
    let mut resolved = source.clone();
    crate::runtime::apply_future_skew(&mut resolved, &c.pipeline);
    let config = match resolved.transport {
        SourceTransport::Syslog(s) => CaptureSourceConfig::Syslog(s),
        SourceTransport::Kafka(k) => CaptureSourceConfig::Kafka(k),
        SourceTransport::Nats(n) => CaptureSourceConfig::Nats(n),
        other => {
            return Err(bad(format!(
                "source {:?} is a {} source; only syslog, kafka and nats sources record captures",
                source.id,
                other.type_name()
            )));
        }
    };
    let id = SourceId::new(source.id.clone()).map_err(|e| bad(e.to_string()))?;
    let base = format!("capture-{i}.jsonl");
    let src_name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut dropped = 0;
    for f in sfd_ingest::capture::capture_files(src) {
        let fname = f
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let suffix = fname.strip_prefix(&src_name).unwrap_or("");
        let dest = staging.join(format!("{base}{suffix}"));
        if from.is_none() && to.is_none() {
            check_input_file(&f, MAX_INPUT_LINE_BYTES)
                .map_err(|e| bad(format!("{}: {e}", f.display())))?;
            link(&f, &dest)?;
            continue;
        }
        let io = |e: std::io::Error| bad(format!("{}: {e}", f.display()));
        let mut reader = std::io::BufReader::new(open_regular(&f).map_err(io)?);
        let mut w = std::io::BufWriter::new(std::fs::File::create(&dest).map_err(io)?);
        let mut line = Vec::new();
        let mut n = 0usize;
        while read_line_bounded(&mut reader, &mut line, MAX_INPUT_LINE_BYTES).map_err(io)? {
            n += 1;
            let n = n - 1;
            let keep = n == 0
                || match serde_json::from_slice::<serde_json::Value>(&line) {
                    Ok(v) => v
                        .get("received_at")
                        .and_then(|t| t.as_str())
                        .and_then(|t| parse_time(t).ok())
                        .is_none_or(|t| in_window(t, from, to)),
                    Err(_) => true,
                };
            if keep {
                w.write_all(&line).map_err(io)?;
                w.write_all(b"\n").map_err(io)?;
            } else {
                dropped += 1;
            }
        }
        w.flush().map_err(io)?;
    }
    let mut input =
        CaptureInput::pin(id, staging.join(&base), config).map_err(|e| bad(e.to_string()))?;
    input.default_classification = resolved.default_classification.into();
    for p in input.rotated.iter_mut().chain([&mut input.capture]) {
        if let Some(n) = p.path.file_name() {
            p.path = PathBuf::from(n);
        }
    }
    Ok((ReplayInput::Capture(Box::new(input)), dropped))
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    config_path: &Path,
    tenant: &TenantId,
    c: &DaemonConfig,
    packs: &crate::packs::LoadedPacks,
    input: InputInfo,
    notes: Vec<String>,
    plugin_failures: Vec<String>,
    report: ReplayReport,
) -> RunReport {
    let eval = report.evaluation.clone().unwrap_or_default();
    let mut findings: Vec<FindingLine> = eval
        .findings
        .iter()
        .map(|f| FindingLine {
            finding_type: f.finding_type.clone(),
            dedupe_key: f.dedupe_key.clone(),
            severity: name_of(&f.severity),
            pack_id: f.pack_id.clone(),
            status: name_of(&f.status),
            revisions: f.revisions,
            entities: f
                .entities
                .iter()
                .map(|e| format!("{}:{}", e.entity_type, e.id))
                .collect(),
            first_observed_at: f.first_observed_at,
            last_observed_at: f.last_observed_at,
            finding_id: f.finding_id.to_string(),
        })
        .collect();
    findings.sort_by(|a, b| {
        (
            &a.finding_type,
            &a.dedupe_key,
            a.first_observed_at,
            &a.finding_id,
        )
            .cmp(&(
                &b.finding_type,
                &b.dedupe_key,
                b.first_observed_at,
                &b.finding_id,
            ))
    });
    let mut by_type = BTreeMap::new();
    let mut by_severity = BTreeMap::new();
    for f in &findings {
        *by_type.entry(f.finding_type.clone()).or_insert(0) += 1;
        *by_severity.entry(f.severity.clone()).or_insert(0) += 1;
    }
    let k = &report.counts;
    let summary = Summary {
        records_read: k.records_read,
        records_rejected: k.records_rejected,
        events_emitted: k.events_emitted,
        events_accepted: k.events_accepted,
        late: k.late,
        duplicates: k.duplicates_total,
        dead_lettered: k.dead_lettered,
        observations: eval.observations_by_detector.values().sum(),
        observations_by_detector: eval.observations_by_detector.clone(),
        findings: findings.len() as u64,
        findings_by_type: by_type,
        findings_by_severity: by_severity,
        data_gaps_opened: k.data_gaps_opened,
        data_gaps_closed: k.data_gaps_closed,
        deliveries_recorded: eval.deliveries.len() as u64,
        plugin_failures,
    };
    let mut advisories = Vec::new();
    let plugins = packs.detectors.len() + packs.correlators.len();
    if summary.events_accepted > 0 && summary.observations == 0 && plugins > 0 {
        advisories.push(format!(
            "{} events, no observations: check that the archive's kinds match the enabled packs",
            summary.events_accepted
        ));
    }
    RunReport {
        kind: REPORT_KIND.into(),
        format: REPORT_FORMAT,
        config: ConfigInfo {
            path: config_path.to_owned(),
            tenant: tenant.to_string(),
            packs: packs
                .enabled()
                .map(|p| PackPin {
                    id: p.id.clone(),
                    version: p.version.clone(),
                    content_hash: p.content_hash.clone(),
                })
                .collect(),
            outputs: c
                .outputs
                .iter()
                .filter(|o| o.enabled)
                .map(|o| o.id.to_string())
                .collect(),
        },
        input,
        summary,
        findings,
        determinism_digest: ContentHash::sha256(report.deterministic_json().as_bytes()).to_string(),
        notes,
        advisories,
        report,
    }
}

fn render_summary(r: &RunReport) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    let s = &r.summary;
    let _ = writeln!(
        o,
        "replay of {} input(s) ({}) with {} (tenant {})",
        r.input.paths.len(),
        r.input.mode,
        r.config.path.display(),
        r.config.tenant
    );
    let _ = writeln!(
        o,
        "packs: {}",
        if r.config.packs.is_empty() {
            "none".to_owned()
        } else {
            r.config
                .packs
                .iter()
                .map(|p| format!("{} {}", p.id, p.version))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    if r.input.from.is_some() || r.input.to.is_some() {
        let t = |x: Option<DateTime<Utc>>| x.map_or("-".to_owned(), |t| t.to_rfc3339());
        let _ = writeln!(
            o,
            "window: from {} to {} ({} line(s) left out)",
            t(r.input.from),
            t(r.input.to),
            r.input.lines_filtered_out
        );
    }
    for w in &r.report.warnings {
        let _ = writeln!(o, "WARNING: {w}");
    }
    for a in &r.advisories {
        let _ = writeln!(o, "warning: {a}");
    }
    let _ = writeln!(
        o,
        "isolation: private scratch store (removed); outputs replaced by recording sinks; no \
         model calls; live data directory not opened"
    );
    let _ = writeln!(
        o,
        "events: {} read, {} accepted, {} late, {} duplicates, {} dead-lettered",
        s.records_read, s.events_accepted, s.late, s.duplicates, s.dead_lettered
    );
    let _ = writeln!(o, "rejections: {}", s.records_rejected);
    let _ = writeln!(
        o,
        "data gaps: {} opened, {} closed",
        s.data_gaps_opened, s.data_gaps_closed
    );
    let _ = writeln!(o, "observations: {}", s.observations);
    for (d, n) in &s.observations_by_detector {
        let _ = writeln!(o, "  {d}: {n}");
    }
    let _ = writeln!(o, "findings: {}", s.findings);
    if !s.findings_by_type.is_empty() {
        let _ = writeln!(o, "  by type:");
        for (t, n) in &s.findings_by_type {
            let _ = writeln!(o, "    {t}: {n}");
        }
        let _ = writeln!(o, "  by severity:");
        for (t, n) in &s.findings_by_severity {
            let _ = writeln!(o, "    {t}: {n}");
        }
        for f in &r.findings {
            let _ = writeln!(
                o,
                "  - {} {} [{}] {} rev {}",
                f.severity, f.finding_type, f.dedupe_key, f.status, f.revisions
            );
        }
    }
    let _ = writeln!(
        o,
        "deliveries recorded (not sent): {} to outputs [{}]",
        s.deliveries_recorded,
        r.config.outputs.join(", ")
    );
    if !s.plugin_failures.is_empty() {
        let _ = writeln!(o, "plugin failures:");
        for p in &s.plugin_failures {
            let _ = writeln!(o, "  {p}");
        }
    }
    for n in &r.notes {
        let _ = writeln!(o, "note: {n}");
    }
    let _ = writeln!(o, "determinism digest: {}", r.determinism_digest);
    o
}

/// The outcome of comparing two reports.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Comparison {
    pub added: Vec<FindingLine>,
    pub removed: Vec<FindingLine>,
    pub changed: Vec<(String, Vec<String>)>,
    pub count_deltas: Vec<(String, i128, i128)>,
    pub same_digest: bool,
}

impl Comparison {
    pub fn identical(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && self.count_deltas.is_empty()
    }
}

fn keyed(findings: &[FindingLine]) -> BTreeMap<(String, String, usize), &FindingLine> {
    let mut sorted: Vec<&FindingLine> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        (&a.finding_type, &a.dedupe_key, a.first_observed_at).cmp(&(
            &b.finding_type,
            &b.dedupe_key,
            b.first_observed_at,
        ))
    });
    let mut out = BTreeMap::new();
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for f in sorted {
        let n = seen
            .entry((f.finding_type.clone(), f.dedupe_key.clone()))
            .or_insert(0);
        out.insert((f.finding_type.clone(), f.dedupe_key.clone(), *n), f);
        *n += 1;
    }
    out
}

fn key_text(k: &(String, String, usize)) -> String {
    if k.2 == 0 {
        format!("{} [{}]", k.0, k.1)
    } else {
        format!("{} [{}] #{}", k.0, k.1, k.2 + 1)
    }
}

/// Compares report `b` with baseline `a`.
pub fn compare_reports(a: &RunReport, b: &RunReport) -> Comparison {
    let ka = keyed(&a.findings);
    let kb = keyed(&b.findings);
    let mut c = Comparison {
        same_digest: a.determinism_digest == b.determinism_digest,
        ..Comparison::default()
    };
    for (k, f) in &kb {
        if !ka.contains_key(k) {
            c.added.push((*f).clone());
        }
    }
    for (k, fa) in &ka {
        let Some(fb) = kb.get(k) else {
            c.removed.push((*fa).clone());
            continue;
        };
        let mut d = Vec::new();
        let mut diff = |what: &str, x: String, y: String| {
            if x != y {
                d.push(format!("{what} {x} -> {y}"));
            }
        };
        diff("severity", fa.severity.clone(), fb.severity.clone());
        diff("status", fa.status.clone(), fb.status.clone());
        diff("pack", fa.pack_id.clone(), fb.pack_id.clone());
        diff(
            "revisions",
            fa.revisions.to_string(),
            fb.revisions.to_string(),
        );
        diff("entities", fa.entities.join(","), fb.entities.join(","));
        diff(
            "first_observed_at",
            fa.first_observed_at.to_rfc3339(),
            fb.first_observed_at.to_rfc3339(),
        );
        diff(
            "last_observed_at",
            fa.last_observed_at.to_rfc3339(),
            fb.last_observed_at.to_rfc3339(),
        );
        if !d.is_empty() {
            c.changed.push((key_text(k), d));
        }
    }
    let counts = |s: &Summary| -> BTreeMap<String, i128> {
        let mut m: BTreeMap<String, i128> = [
            ("records_read", s.records_read),
            ("records_rejected", s.records_rejected),
            ("events_emitted", s.events_emitted),
            ("events_accepted", s.events_accepted),
            ("late", s.late),
            ("duplicates", s.duplicates),
            ("dead_lettered", s.dead_lettered),
            ("observations", s.observations),
            ("findings", s.findings),
            ("data_gaps_opened", s.data_gaps_opened),
            ("data_gaps_closed", s.data_gaps_closed),
            ("deliveries_recorded", s.deliveries_recorded),
            ("plugin_failures", s.plugin_failures.len() as u64),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), i128::from(v)))
        .collect();
        for (d, n) in &s.observations_by_detector {
            m.insert(format!("observations[{d}]"), i128::from(*n));
        }
        for (t, n) in &s.findings_by_type {
            m.insert(format!("findings[type={t}]"), i128::from(*n));
        }
        for (t, n) in &s.findings_by_severity {
            m.insert(format!("findings[severity={t}]"), i128::from(*n));
        }
        m
    };
    let (ca, cb) = (counts(&a.summary), counts(&b.summary));
    let names: BTreeSet<&String> = ca.keys().chain(cb.keys()).collect();
    for n in names {
        let (x, y) = (
            ca.get(n).copied().unwrap_or(0),
            cb.get(n).copied().unwrap_or(0),
        );
        if x != y {
            c.count_deltas.push((n.clone(), x, y));
        }
    }
    c
}

fn read_report(path: &Path) -> Result<RunReport, Fail> {
    let bytes = match read_bounded(path, MAX_REPORT_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Fail(
                EXIT_NOT_FOUND,
                format!("no such report: {}", path.display()),
            ));
        }
        Err(e) => return Err(Fail(EXIT_FAILURE, format!("{}: {e}", path.display()))),
    };
    let r: RunReport = serde_json::from_slice(&bytes).map_err(|e| {
        Fail(
            EXIT_FAILURE,
            format!(
                "{} is not a report written by `sfd replay run --out`: {e}",
                path.display()
            ),
        )
    })?;
    if r.kind != REPORT_KIND || r.format != REPORT_FORMAT {
        return Err(Fail(
            EXIT_FAILURE,
            format!(
                "{}: unsupported report {} version {} (expected {REPORT_KIND} version \
                 {REPORT_FORMAT})",
                path.display(),
                r.kind,
                r.format
            ),
        ));
    }
    Ok(r)
}

fn compare(a: &Path, b: &Path) -> u8 {
    let (ra, rb) = match (read_report(a), read_report(b)) {
        (Ok(x), Ok(y)) => (x, y),
        (Err(Fail(code, m)), _) | (_, Err(Fail(code, m))) => {
            eprintln!("error: {m}");
            return code;
        }
    };
    let c = compare_reports(&ra, &rb);
    print!("{}", render_comparison(a, b, &c));
    if c.identical() { EXIT_OK } else { EXIT_FAILURE }
}

fn render_comparison(a: &Path, b: &Path, c: &Comparison) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    let _ = writeln!(o, "A: {}", a.display());
    let _ = writeln!(o, "B: {}", b.display());
    let line = |f: &FindingLine| format!("{} {} [{}]", f.severity, f.finding_type, f.dedupe_key);
    let _ = writeln!(o, "findings added (in B only): {}", c.added.len());
    for f in &c.added {
        let _ = writeln!(o, "  + {}", line(f));
    }
    let _ = writeln!(o, "findings removed (in A only): {}", c.removed.len());
    for f in &c.removed {
        let _ = writeln!(o, "  - {}", line(f));
    }
    let _ = writeln!(o, "findings changed: {}", c.changed.len());
    for (k, d) in &c.changed {
        let _ = writeln!(o, "  ~ {k}: {}", d.join("; "));
    }
    let _ = writeln!(o, "count deltas (A -> B): {}", c.count_deltas.len());
    for (n, x, y) in &c.count_deltas {
        let _ = writeln!(o, "  {n}: {x} -> {y} ({:+})", y - x);
    }
    let _ = writeln!(
        o,
        "determinism digests: {}",
        if c.same_digest { "equal" } else { "differ" }
    );
    let _ = writeln!(
        o,
        "result: {}",
        if c.identical() {
            "identical"
        } else {
            "different"
        }
    );
    o
}

pub const MAX_INPUT_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// The largest replay manifest read.
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// The largest report `sfd replay compare` reads.
pub const MAX_REPORT_BYTES: u64 = 512 * 1024 * 1024;

fn open_regular(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file (devices, FIFOs, sockets and directories are refused)",
        ));
    }
    Ok(f)
}

fn read_line_bounded(r: &mut impl BufRead, buf: &mut Vec<u8>, max: usize) -> std::io::Result<bool> {
    buf.clear();
    let n = r.by_ref().take(max as u64 + 1).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(false);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    } else if buf.len() > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("a line is longer than {max} bytes"),
        ));
    }
    Ok(true)
}

fn check_input_file(path: &Path, max: usize) -> Result<(), String> {
    let mut f = open_regular(path).map_err(|e| e.to_string())?;
    let mut block = vec![0u8; 64 * 1024];
    let (mut run, mut line) = (0usize, 1u64);
    loop {
        let n = match f.read(&mut block) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        };
        let mut parts = block[..n].split(|b| *b == b'\n');
        if let Some(first) = parts.next() {
            run += first.len();
        }
        for p in parts {
            if run > max {
                break;
            }
            line += 1;
            run = p.len();
        }
        if run > max {
            return Err(format!("line {line} is longer than {max} bytes"));
        }
    }
}

fn read_bounded(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let f = open_regular(path)?;
    let mut bytes = Vec::new();
    f.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {max} bytes"),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod bounded_read_tests {
    use super::*;

    struct Endless(std::rc::Rc<std::cell::Cell<u64>>);

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(b'x');
            self.0.set(self.0.get() + buf.len() as u64);
            Ok(buf.len())
        }
    }

    #[test]
    fn an_overlong_line_is_refused_without_reading_it_all() {
        let read = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut r = std::io::BufReader::with_capacity(8192, Endless(read.clone()));
        let mut buf = Vec::new();
        let e = read_line_bounded(&mut r, &mut buf, 1 << 20).unwrap_err();
        assert!(e.to_string().contains("longer than"), "{e}");
        assert!(
            read.get() <= (1 << 20) + 8192 + 1,
            "{} bytes read",
            read.get()
        );
        let mut r = std::io::Cursor::new(b"ab\n\ncd".to_vec());
        let mut lines = Vec::new();
        while read_line_bounded(&mut r, &mut buf, 2).unwrap() {
            lines.push(String::from_utf8(buf.clone()).unwrap());
        }
        assert_eq!(lines, ["ab", "", "cd"]);
        let mut r = std::io::Cursor::new(b"abc\n".to_vec());
        assert!(read_line_bounded(&mut r, &mut buf, 2).is_err());
    }

    #[test]
    fn special_files_are_refused_and_line_lengths_checked() {
        let e = open_regular(Path::new("/dev/zero")).unwrap_err();
        assert!(e.to_string().contains("not a regular file"), "{e}");
        let dir = tempfile::tempdir().unwrap();
        assert!(open_regular(dir.path()).is_err());
        let f = dir.path().join("a.jsonl");
        std::fs::write(&f, format!("{}\nshort\n", "x".repeat(100_000))).unwrap();
        assert!(check_input_file(&f, 100_000).is_ok());
        let e = check_input_file(&f, 99_999).unwrap_err();
        assert!(e.contains("line 1 is longer than"), "{e}");
        std::fs::write(&f, format!("ok\n{}", "y".repeat(200_000))).unwrap();
        let e = check_input_file(&f, 150_000).unwrap_err();
        assert!(e.contains("line 2 is longer than"), "{e}");
        assert!(read_bounded(&f, 10).is_err());
        assert_eq!(read_bounded(&f, 1 << 20).unwrap().len(), 200_003);
    }
}
