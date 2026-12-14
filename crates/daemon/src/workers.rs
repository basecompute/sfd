//! Out-of-process worker detectors (spec 7 "isolated worker processes", 18.1 "the Python worker
//! path proven with one real detector"), hosted through `sfd_worker`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sfd_api::control::{ComponentHealth, ComponentState, MetricFamily, MetricKind, MetricSample};
use sfd_contracts::{DetectorId, EventKind, PackId, SignalType, SourceId};
use sfd_findings::policy::{AttributePredicate, FindingSpec, Matcher, Rule};
use sfd_findings::{FindingPolicy, PolicySet};
use sfd_plugins::{
    Detector, DetectorDescriptor, DetectorInput, ObservationDraft, PluginError, ScopedState,
};
use sfd_worker::{FailureCause, WorkerConfig, WorkerDetector, WorkerStatus, WorkerSupervisor};

use crate::config::DaemonConfig;
use crate::health::{HealthProblem, ProblemSeverity, prob_restricted};

/// Health problem kind of a worker detector that is not running as configured.
pub const PROBLEM_KIND: &str = "plugin.worker";
/// Prefix of the default findings pack of a `worker_detectors` entry: `worker-<detector id>`.
pub const DEFAULT_FINDINGS_PACK_PREFIX: &str = "worker-";

/// The pack id the findings of `b`'s rules carry: `findings_pack_id`, else `worker-<detector id>`.
pub fn findings_pack(b: &WorkerDetectorConfig) -> Result<PackId, String> {
    match &b.findings_pack_id {
        Some(p) => Ok(p.clone()),
        None => {
            PackId::new(format!("{DEFAULT_FINDINGS_PACK_PREFIX}{}", b.detector_id)).map_err(|e| {
                format!(
                    "detector id {} is too long for the default findings pack id \
                     {DEFAULT_FINDINGS_PACK_PREFIX}<detector id> ({e}); set findings_pack_id",
                    b.detector_id
                )
            })
        }
    }
}

fn findings_pack_name(b: &WorkerDetectorConfig) -> String {
    findings_pack(b).map_or_else(
        |_| format!("{DEFAULT_FINDINGS_PACK_PREFIX}{}", b.detector_id),
        |p| p.to_string(),
    )
}

pub fn findings_pack_conflicts(
    config: &DaemonConfig,
    packs: &crate::packs::LoadedPacks,
) -> Vec<String> {
    let installed: BTreeSet<&str> = packs
        .installed
        .iter()
        .map(|p| p.id.as_str())
        .chain(packs.not_loaded.iter().map(String::as_str))
        .collect();
    let mut out = Vec::new();
    for (i, b) in config.worker_detectors.iter().enumerate() {
        let Ok(pack) = findings_pack(b) else {
            continue;
        };
        if installed.contains(pack.as_str()) {
            out.push(format!(
                "worker_detectors[{i}].findings_pack_id: {pack} is the id of an installed pack \
                 (enabled or not); a deployment rule must not produce findings in a pack's name \
                 (finding identity is per pack): choose another id"
            ));
        }
    }
    out
}

/// The isolation statement (`config check`, README).
pub const ISOLATION: &str = "process isolation, NOT a sandbox: each worker runs as the \
daemon's OS user, with that user's file-system and network access; a crash, hang, memory \
blow-up (with rlimits) or output flood costs that detector's batch and a restart, never the \
pipeline; running the worker as a different user is not supported (the socket directory is \
0700 and the host refuses a peer with another uid): confine it with a same-uid wrapper \
(namespaces, seccomp, sandbox-exec, a container entry point as the command); kills reach the \
process group, descendants by parentage and recorded descendants; a fully detached \
descendant survives";

/// How the intelligence stage treats a worker's output.
pub const UNTRUSTED: &str = "worker output is untrusted: once one restricted event has been \
routed to a worker, everything it emits afterwards is labelled restricted and carries no \
excerpts; route restricted sources to a separate worker (`worker_detectors[].sources`) so the \
others keep their labels";

/// One `worker_detectors` entry: a worker detector used by the deployment without a pack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerDetectorConfig {
    /// The worker detector (must be listed in `workers:`).
    pub detector_id: DetectorId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_kinds: Vec<EventKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_pack_id: Option<PackId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<WorkerFindingRule>,
}

/// One finding rule of a `worker_detectors` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerFindingRule {
    pub id: String,
    pub signal: SignalType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<AttributePredicate>,
    pub finding: FindingSpec,
}

pub fn used_workers(config: &DaemonConfig) -> Vec<(&WorkerConfig, &WorkerDetectorConfig)> {
    config
        .worker_detectors
        .iter()
        .filter_map(|b| {
            config
                .workers
                .iter()
                .find(|w| w.detector_id == b.detector_id)
                .map(|w| (w, b))
        })
        .collect()
}

pub fn resolve_paths(workers: &mut [WorkerConfig], base: &Path) {
    let resolve = |p: &Path| -> PathBuf {
        if p.as_os_str().is_empty() || p.is_absolute() {
            return p.to_owned();
        }
        base.join(p)
            .components()
            .filter(|c| !matches!(c, std::path::Component::CurDir))
            .collect()
    };
    for w in workers {
        if w.command.components().count() > 1 {
            w.command = resolve(&w.command);
        }
        if let Some(d) = &w.working_dir {
            w.working_dir = Some(resolve(d));
        }
        if let Some(d) = &w.socket_parent {
            w.socket_parent = Some(resolve(d));
        }
    }
}

pub fn finding_policies(config: &DaemonConfig) -> Result<Vec<FindingPolicy>, String> {
    let mut by_pack: BTreeMap<PackId, Vec<Rule>> = BTreeMap::new();
    for (i, b) in config.worker_detectors.iter().enumerate() {
        let pack = findings_pack(b).map_err(|e| format!("worker_detectors[{i}]: {e}"))?;
        let rules = by_pack.entry(pack).or_default();
        for r in &b.rules {
            rules.push(Rule {
                id: r.id.clone(),
                matcher: Matcher {
                    signal_types: vec![r.signal.clone()],
                    detector_ids: vec![b.detector_id.clone()],
                    min_score: r.min_score,
                    attributes: r.attributes.clone(),
                    ..Matcher::default()
                },
                record_only: false,
                finding: Some(r.finding.clone()),
            });
        }
    }
    let mut out = Vec::new();
    for (pack_id, rules) in by_pack {
        if rules.is_empty() {
            continue;
        }
        let p = FindingPolicy {
            pack_id,
            recurrence: Default::default(),
            max_uncorroborated_confidence: sfd_contracts::ConfidenceLevel::Low,
            min_corroborating_join_confidence: 0.5,
            rules,
            default: Default::default(),
        };
        p.validate()
            .map_err(|e| format!("worker_detectors: finding rules: {e}"))?;
        out.push(p);
    }
    Ok(out)
}

pub fn merged_policies(config: &DaemonConfig, packs: &PolicySet) -> Result<PolicySet, String> {
    let mut all = finding_policies(config)?;
    if all.is_empty() {
        return Ok(packs.clone());
    }
    all.extend(packs.policies().iter().cloned());
    PolicySet::new(all).map_err(|e| format!("worker_detectors: {e}"))
}

/// Validation of `workers` and `worker_detectors` (part of `DaemonConfig::validate`; no I/O).
pub fn validate(config: &DaemonConfig, errs: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    for (i, w) in config.workers.iter().enumerate() {
        if let Err(e) = w.validate() {
            errs.push(format!("workers[{i}] ({}): {e}", w.detector_id));
        }
        if !seen.insert(w.detector_id.clone()) {
            errs.push(format!(
                "workers[{i}]: duplicate detector_id {}",
                w.detector_id
            ));
        }
    }
    let sources: BTreeSet<&str> = config.sources.iter().map(|s| s.id.as_str()).collect();
    let enabled_packs: BTreeSet<String> = config.enabled_packs().into_iter().collect();
    let mut bound = BTreeSet::new();
    for (i, b) in config.worker_detectors.iter().enumerate() {
        let at = format!("worker_detectors[{i}]");
        if !config
            .workers
            .iter()
            .any(|w| w.detector_id == b.detector_id)
        {
            errs.push(format!(
                "{at}: detector {} is not listed in `workers:` (the administrator's allowlist \
                 of worker commands)",
                b.detector_id
            ));
        }
        if !bound.insert(b.detector_id.clone()) {
            errs.push(format!(
                "{at}: detector {} is used by more than one entry",
                b.detector_id
            ));
        }
        for s in &b.sources {
            if !sources.contains(s.as_str()) {
                errs.push(format!("{at}.sources: no source {s:?} is configured"));
            } else if SourceId::new(s.clone()).is_err() {
                errs.push(format!("{at}.sources: {s:?} is not a valid source id"));
            }
        }
        if let Some(p) = &b.findings_pack_id
            && enabled_packs.contains(p.as_str())
        {
            errs.push(format!(
                "{at}.findings_pack_id: {p} is an enabled pack's id; a deployment rule must not \
                 produce findings in a pack's name"
            ));
        }
    }
    for (i, b) in config.worker_detectors.iter().enumerate() {
        if b.findings_pack_id.is_none()
            && let Ok(p) = findings_pack(b)
            && enabled_packs.contains(p.as_str())
        {
            errs.push(format!(
                "worker_detectors[{i}]: an enabled pack is called {p:?}, the default findings \
                 pack of this entry; set findings_pack_id"
            ));
        }
    }
    if let Err(e) = finding_policies(config) {
        errs.push(e);
    }
}

fn shell_word(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=+,@%".contains(c))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// The command line a worker runs (`config check`).
pub fn command_line(w: &WorkerConfig) -> String {
    std::iter::once(w.command.display().to_string())
        .chain(w.args.iter().cloned())
        .map(|a| shell_word(&a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The `config check` lines for `workers` / `worker_detectors` (empty when neither is set).
pub fn describe(config: &DaemonConfig) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    if config.workers.is_empty() && config.worker_detectors.is_empty() {
        return o;
    }
    let _ = writeln!(
        o,
        "  worker detectors (out-of-process, `workers:` allowlist): {ISOLATION}"
    );
    let _ = writeln!(o, "  {UNTRUSTED}");
    let available = config.available_kinds();
    for w in &config.workers {
        let binding = config
            .worker_detectors
            .iter()
            .find(|b| b.detector_id == w.detector_id);
        let _ = writeln!(
            o,
            "    - {}: {}{}",
            w.detector_id,
            command_line(w),
            if binding.is_some() {
                ""
            } else {
                " [allowlisted, NOT started: no worker_detectors entry uses it]"
            }
        );
        let _ = writeln!(
            o,
            "        working directory: {}",
            w.working_dir.as_ref().map_or_else(
                || "the worker's private socket directory (empty, 0700)".to_owned(),
                |d| d.display().to_string()
            )
        );
        let names: Vec<&str> = w.env.keys().map(String::as_str).collect();
        let _ = writeln!(
            o,
            "        environment (names only): {}; inherited from the daemon: {}; set by the \
             host: SFD_WORKER_SOCKET, SFD_WORKER_PROTOCOL, PYTHONHASHSEED=0 (and PATH, \
             PYTHONUTF8, PYTHONDONTWRITEBYTECODE, PYTHONUNBUFFERED unless set); nothing else \
             from the daemon's environment",
            if names.is_empty() {
                "none".to_owned()
            } else {
                names.join(", ")
            },
            if w.inherit_env.is_empty() {
                "none".to_owned()
            } else {
                w.inherit_env.join(", ")
            }
        );
        let mut rl = Vec::new();
        if let Some(c) = w.rlimits.cpu_seconds {
            rl.push(format!("cpu {c} s"));
        }
        if let Some(m) = w.rlimits.memory_bytes {
            rl.push(format!("address space {m} bytes"));
        }
        if let Some(n) = w.rlimits.open_files {
            rl.push(format!("open files {n}"));
        }
        rl.push(if w.rlimits.disable_core_dumps {
            "core dumps off".to_owned()
        } else {
            "core dumps ALLOWED".to_owned()
        });
        let _ = writeln!(
            o,
            "        bounds: call deadline {} ms, start {} ms, rlimits: {}",
            w.limits.call_timeout_ms,
            w.limits.start_timeout_ms,
            rl.join(", ")
        );
        if !w.command.is_absolute() {
            let _ = writeln!(
                o,
                "        WARNING: command {} is not an absolute path: it is looked up in the \
                 worker's own PATH (/usr/bin:/bin unless env sets PATH); give an absolute path",
                w.command.display()
            );
        }
        let Some(b) = binding else { continue };
        let kinds: Vec<&str> = b.event_kinds.iter().map(|k| k.as_str()).collect();
        let _ = writeln!(
            o,
            "        consumes: {} from {}",
            if kinds.is_empty() {
                "the kinds its descriptor declares (event_kinds not given)".to_owned()
            } else {
                kinds.join(", ")
            },
            if b.sources.is_empty() {
                "every source".to_owned()
            } else {
                format!("sources {}", b.sources.join(", "))
            }
        );
        let producible: BTreeSet<EventKind> = if b.sources.is_empty() {
            available.clone()
        } else {
            config
                .sources
                .iter()
                .filter(|s| s.enabled && b.sources.contains(&s.id))
                .flat_map(|s| DaemonConfig::source_kinds_given(s, &BTreeSet::new()))
                .collect()
        };
        for k in &b.event_kinds {
            if !producible.contains(k) {
                let _ = writeln!(
                    o,
                    "        WARNING: no enabled source it reads produces event kind {k}: the \
                     detector cannot see what it is for (coverage gap)"
                );
            }
        }
        let pack = findings_pack_name(b);
        if b.rules.is_empty() {
            let _ = writeln!(
                o,
                "        finding rules: none (its observations are recorded, no finding is \
                 raised)"
            );
        }
        for r in &b.rules {
            let _ = writeln!(
                o,
                "        rule {pack}/{}: signal {} -> finding {} (severity {})",
                r.id,
                r.signal,
                r.finding.finding_type,
                serde_json::to_string(&r.finding.severity).unwrap_or_default()
            );
        }
    }
    o
}

#[derive(Default)]
pub(crate) struct WorkerRegistry {
    running: tokio::sync::Mutex<BTreeMap<DetectorId, (WorkerConfig, WorkerSupervisor)>>,
}

impl WorkerRegistry {
    /// Phase one of a (re)configuration: the workers `config` uses.
    pub(crate) async fn acquire(
        &self,
        config: &DaemonConfig,
        packs: &crate::packs::LoadedPacks,
    ) -> WorkerSet {
        let used = used_workers(config);
        let registered = Registered::of(config, packs);
        let running = self.running.lock().await;
        let mut pending = Pending {
            started: Vec::new(),
            retire: running
                .iter()
                .filter(|(id, (cfg, sup))| {
                    !used.iter().any(|(w, _)| &w.detector_id == *id && *w == cfg)
                        || matches!(sup.status(), WorkerStatus::Stopped)
                })
                .map(|(id, _)| id.clone())
                .collect(),
        };
        let mut accepted = BTreeSet::new();
        let mut slots = Vec::new();
        for (w, binding) in used {
            let kept = running
                .get(&w.detector_id)
                .filter(|(cfg, sup)| cfg == w && !matches!(sup.status(), WorkerStatus::Stopped))
                .map(|(_, sup)| sup.clone());
            let (sup, fresh) = match kept {
                Some(sup) => {
                    tracing::info!(detector = %w.detector_id, pid = ?sup.pid(),
                        "worker configuration unchanged: keeping the running worker");
                    (sup, false)
                }
                None => match WorkerSupervisor::start(w.clone()).await {
                    Ok(sup) => {
                        tracing::info!(detector = %w.detector_id, pid = ?sup.pid(),
                            command = %w.command.display(), "worker detector process started");
                        (sup, true)
                    }
                    Err(e) => {
                        tracing::error!(detector = %w.detector_id, error = %e,
                            "worker detector could not start; the daemon runs without it \
                             (health: plugin.worker)");
                        slots.push(WorkerSlot {
                            worker: w.clone(),
                            binding: binding.clone(),
                            state: SlotState::NotStarted(e.to_string(), e.cause().as_str()),
                        });
                        continue;
                    }
                },
            };
            let state =
                match descriptor_conflict(&sup.descriptor().detector, &registered, &accepted) {
                    None => {
                        accepted.insert(w.detector_id.clone());
                        if fresh {
                            pending.started.push((w.clone(), sup.clone()));
                        }
                        SlotState::Running(sup)
                    }
                    Some(why) => {
                        tracing::error!(detector = %w.detector_id, conflict = %why,
                        "worker detector refused: its descriptor conflicts with the registered \
                         packs; the daemon runs without it (health: plugin.worker)");
                        if fresh {
                            sup.shutdown().await;
                        } else if !pending.retire.contains(&w.detector_id) {
                            pending.retire.push(w.detector_id.clone());
                        }
                        SlotState::NotStarted(
                            format!(
                                "refused after the handshake: {why}; its process was stopped \
                             (worker output: see the worker's health view)"
                            ),
                            FailureCause::Refused.as_str(),
                        )
                    }
                };
            slots.push(WorkerSlot {
                worker: w.clone(),
                binding: binding.clone(),
                state,
            });
        }
        WorkerSet {
            slots,
            pending: Some(pending),
        }
    }

    /// Phase two: the plan using `set` was built.
    pub(crate) async fn commit(&self, set: &mut WorkerSet) {
        let Some(mut p) = set.pending.take() else {
            return;
        };
        let mut running = self.running.lock().await;
        for id in std::mem::take(&mut p.retire) {
            if let Some((_, sup)) = running.remove(&id) {
                tracing::info!(detector = %id, "worker removed, changed or refused: shutting it down");
                sup.shutdown().await;
            }
        }
        for (w, sup) in std::mem::take(&mut p.started) {
            running.insert(w.detector_id.clone(), (w, sup));
        }
    }

    /// Shuts every worker down (SIGTERM, then SIGKILL after its `shutdown_grace_ms`), concurrently.
    pub(crate) async fn shutdown_all(&self) {
        let all: Vec<(DetectorId, WorkerSupervisor)> = {
            let mut running = self.running.lock().await;
            std::mem::take(&mut *running)
                .into_iter()
                .map(|(id, (_, sup))| (id, sup))
                .collect()
        };
        let mut tasks = tokio::task::JoinSet::new();
        for (id, sup) in all {
            tasks.spawn(async move {
                sup.shutdown().await;
                tracing::info!(detector = %id, "worker detector stopped");
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

enum SlotState {
    Running(WorkerSupervisor),
    NotStarted(String, &'static str),
}

struct WorkerSlot {
    worker: WorkerConfig,
    binding: WorkerDetectorConfig,
    state: SlotState,
}

/// The worker detectors of one runtime.
#[derive(Default)]
pub(crate) struct WorkerSet {
    slots: Vec<WorkerSlot>,
    pending: Option<Pending>,
}

struct Pending {
    started: Vec<(WorkerConfig, WorkerSupervisor)>,
    retire: Vec<DetectorId>,
}

impl Drop for WorkerSet {
    fn drop(&mut self) {
        let Some(p) = self.pending.take() else {
            return;
        };
        if p.started.is_empty() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        for (w, sup) in p.started {
            tracing::info!(detector = %w.detector_id,
                "the plan was not built: stopping the worker it started");
            handle.spawn(async move { sup.shutdown().await });
        }
    }
}

pub(crate) struct Registered {
    namespaces: BTreeSet<PackId>,
    ids: BTreeMap<DetectorId, PackId>,
}

impl Registered {
    pub(crate) fn of(config: &DaemonConfig, packs: &crate::packs::LoadedPacks) -> Self {
        let mut namespaces: BTreeSet<PackId> = config
            .enabled_packs()
            .into_iter()
            .filter_map(|p| PackId::new(p).ok())
            .collect();
        let mut ids = BTreeMap::new();
        for (pack, d) in &packs.detectors {
            namespaces.insert(pack.clone());
            ids.insert(d.descriptor().id.clone(), pack.clone());
        }
        for (pack, c) in &packs.correlators {
            namespaces.insert(pack.clone());
            ids.insert(c.descriptor().id.clone(), pack.clone());
        }
        Self { namespaces, ids }
    }
}

pub(crate) fn descriptor_conflict(
    d: &DetectorDescriptor,
    registered: &Registered,
    accepted: &BTreeSet<DetectorId>,
) -> Option<String> {
    if let Some(pack) = registered.ids.get(&d.id) {
        return Some(format!(
            "its detector id {} is already used by a detector or correlator of the pack {pack}",
            d.id
        ));
    }
    if accepted.contains(&d.id) {
        return Some(format!(
            "its detector id {} is already used by another worker",
            d.id
        ));
    }
    if d.version.trim().is_empty() {
        return Some("its descriptor has an empty version".to_owned());
    }
    for s in &d.signals {
        if let Some(pack) = registered.namespaces.iter().find(|p| {
            s.as_str()
                .strip_prefix(p.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
        }) {
            return Some(format!(
                "it declares signal {s}, in the namespace of the enabled pack {pack} (a worker \
                 detector is deployment-level and may not emit a pack's signals)"
            ));
        }
    }
    None
}

/// One worker detector as health reports it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WorkerView {
    pub detector_id: String,
    pub command: String,
    pub state: String,
    pub pid: Option<u32>,
    pub generation: Option<u64>,
    pub restarts: u64,
    pub calls: u64,
    pub failed_calls: u64,
    pub last_error: Option<String>,
    pub last_exit: Option<String>,
    pub start_error: Option<String>,
    pub last_failure_cause: Option<String>,
    pub failures_by_cause: BTreeMap<String, u64>,
    pub version: Option<String>,
    pub sdk: Option<String>,
    /// Event kinds it consumes: its descriptor's when running, `event_kinds` otherwise.
    pub event_kinds: Vec<String>,
    pub sources: Vec<String>,
    pub rules: Vec<String>,
    pub output_tail: Vec<String>,
}

impl WorkerSet {
    /// Whether any worker of the set is registered.
    pub(crate) fn has_running(&self) -> bool {
        self.slots
            .iter()
            .any(|s| matches!(s.state, SlotState::Running(_)))
    }

    pub(crate) fn refuse_all(&mut self, why: &str) {
        let Some(p) = self.pending.as_mut() else {
            return;
        };
        for s in &mut self.slots {
            if !matches!(s.state, SlotState::Running(_)) {
                continue;
            }
            let id = s.worker.detector_id.clone();
            if let Some(i) = p.started.iter().position(|(w, _)| w.detector_id == id) {
                let (_, sup) = p.started.remove(i);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move { sup.shutdown().await });
                }
            } else if !p.retire.contains(&id) {
                p.retire.push(id);
            }
            s.state = SlotState::NotStarted(
                format!(
                    "the intelligence stage refused the worker detectors ({why}); the daemon \
                     runs without them (worker output: see the worker's health view)"
                ),
                FailureCause::Refused.as_str(),
            );
        }
    }

    /// The detectors to register (deployment-level: no pack).
    pub(crate) fn detectors(&self) -> Vec<Arc<dyn Detector>> {
        self.slots
            .iter()
            .filter_map(|s| match &s.state {
                SlotState::Running(sup) => {
                    Some(Arc::new(HostedWorker::new(sup.clone(), &s.binding.sources))
                        as Arc<dyn Detector>)
                }
                SlotState::NotStarted(..) => None,
            })
            .collect()
    }

    /// Event kinds the worker detectors consume (the loop guard protects them).
    pub(crate) fn consumed_kinds(&self) -> Vec<EventKind> {
        let mut out = BTreeSet::new();
        for s in &self.slots {
            out.extend(s.binding.event_kinds.iter().cloned());
            if let SlotState::Running(sup) = &s.state {
                let d = &sup.descriptor().detector;
                out.extend(d.required_kinds.iter().chain(&d.optional_kinds).cloned());
            }
        }
        out.into_iter().collect()
    }

    /// Mismatches between the configuration and what the running workers declare.
    pub(crate) fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in &self.slots {
            let SlotState::Running(sup) = &s.state else {
                continue;
            };
            let d = &sup.descriptor().detector;
            let declared: BTreeSet<&EventKind> =
                d.required_kinds.iter().chain(&d.optional_kinds).collect();
            let configured: BTreeSet<&EventKind> = s.binding.event_kinds.iter().collect();
            if !configured.is_empty() && configured != declared {
                out.push(format!(
                    "worker detector {}: worker_detectors.event_kinds [{}] differ from the kinds \
                     the worker declares [{}] (the declaration decides what it receives)",
                    d.id,
                    join(configured.iter().map(|k| k.as_str())),
                    join(declared.iter().map(|k| k.as_str()))
                ));
            }
            for r in &s.binding.rules {
                if !d.signals.contains(&r.signal) {
                    out.push(format!(
                        "worker detector {}: rule {} names signal {}, which the worker does not \
                         declare ([{}]): the rule can never match",
                        d.id,
                        r.id,
                        r.signal,
                        join(d.signals.iter().map(|s| s.as_str()))
                    ));
                }
            }
        }
        out
    }

    fn rule_keys(b: &WorkerDetectorConfig) -> Vec<String> {
        let pack = findings_pack_name(b);
        b.rules.iter().map(|r| format!("{pack}/{}", r.id)).collect()
    }

    pub(crate) fn views(&self) -> Vec<WorkerView> {
        self.slots
            .iter()
            .map(|s| {
                let mut v = WorkerView {
                    detector_id: s.worker.detector_id.to_string(),
                    command: s.worker.command.display().to_string(),
                    state: "not_started".into(),
                    pid: None,
                    generation: None,
                    restarts: 0,
                    calls: 0,
                    failed_calls: 0,
                    last_error: None,
                    last_exit: None,
                    start_error: None,
                    last_failure_cause: None,
                    failures_by_cause: BTreeMap::new(),
                    version: None,
                    sdk: None,
                    event_kinds: s
                        .binding
                        .event_kinds
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    sources: s.binding.sources.clone(),
                    rules: Self::rule_keys(&s.binding),
                    output_tail: Vec::new(),
                };
                match &s.state {
                    SlotState::NotStarted(e, cause) => {
                        v.start_error = Some(e.clone());
                        v.last_failure_cause = Some((*cause).to_owned());
                    }
                    SlotState::Running(sup) => {
                        let h = sup.health();
                        let d = &sup.descriptor().detector;
                        v.event_kinds = d
                            .required_kinds
                            .iter()
                            .chain(&d.optional_kinds)
                            .map(ToString::to_string)
                            .collect();
                        v.version = Some(d.version.clone());
                        v.sdk = Some(h.sdk.clone());
                        match &h.status {
                            WorkerStatus::Ready { pid, generation } => {
                                v.state = "running".into();
                                v.pid = Some(*pid);
                                v.generation = Some(*generation);
                            }
                            WorkerStatus::Down { reason } => {
                                v.state = "restarting".into();
                                v.last_error = Some(reason.clone());
                            }
                            WorkerStatus::Stopped => v.state = "stopped".into(),
                        }
                        v.restarts = h.restarts;
                        v.calls = h.calls;
                        v.failed_calls = h.failed_calls;
                        v.last_error = v.last_error.take().or(h.last_error);
                        v.last_exit = h.last_exit;
                        v.output_tail = h.output_tail;
                        v.last_failure_cause = h.last_failure_cause.map(|c| c.as_str().to_owned());
                        v.failures_by_cause = h
                            .failures_by_cause
                            .iter()
                            .map(|(c, n)| (c.as_str().to_owned(), *n))
                            .collect();
                    }
                }
                v
            })
            .collect()
    }
}

/// `plugin.worker` problems of the given views.
pub(crate) fn problems_of(views: &[WorkerView]) -> Vec<HealthProblem> {
    let mut out = Vec::new();
    for v in views {
        let gap = format!(
            "event kinds [{}] from {} are not analysed by it{}",
            if v.event_kinds.is_empty() {
                "(not declared: set worker_detectors.event_kinds)".to_owned()
            } else {
                v.event_kinds.join(", ")
            },
            if v.sources.is_empty() {
                "every source".to_owned()
            } else {
                format!("sources {}", v.sources.join(", "))
            },
            if v.rules.is_empty() {
                String::new()
            } else {
                format!(" and its finding rules [{}] cannot run", v.rules.join(", "))
            }
        );
        match v.state.as_str() {
            "not_started" => {
                let err = v.start_error.as_deref().unwrap_or("unknown error");
                let output = if err.contains("output") {
                    String::new()
                } else {
                    "; worker output: none (the process did not run)".to_owned()
                };
                out.push(prob_restricted(
                    PROBLEM_KIND,
                    ProblemSeverity::Critical,
                    Some(v.detector_id.clone()),
                    format!(
                        "worker detector {} did not start [{}] and is not running: \
                         {err}{output}. Coverage gap: {gap}. Fix the worker (command, \
                         environment, SDK) and restart the daemon or re-apply the configuration",
                        v.detector_id,
                        v.last_failure_cause.as_deref().unwrap_or("unavailable")
                    ),
                ));
            }
            "restarting" => out.push(prob_restricted(
                PROBLEM_KIND,
                ProblemSeverity::Warning,
                Some(v.detector_id.clone()),
                format!(
                    "worker detector {} is down [{}] and restarting ({} restart(s) so far; last \
                     error: {}); until it is back, {gap} (its batches fail: missed coverage)",
                    v.detector_id,
                    v.last_failure_cause.as_deref().unwrap_or("crashed"),
                    v.restarts,
                    v.last_error.as_deref().unwrap_or("unknown reason"),
                ),
            )),
            _ => {}
        }
    }
    out
}

/// Health components (`worker:<detector id>`, kind `plugin_worker`).
pub(crate) fn components(views: &[WorkerView]) -> Vec<ComponentHealth> {
    views
        .iter()
        .map(|v| ComponentHealth {
            name: format!("worker:{}", v.detector_id),
            kind: "plugin_worker".into(),
            state: match v.state.as_str() {
                "running" => ComponentState::Running,
                "restarting" => ComponentState::Restarting,
                "stopped" => ComponentState::Stopped,
                _ => ComponentState::Failed,
            },
            message: Some(match (v.pid, v.generation) {
                (Some(pid), Some(g)) => format!("pid {pid}, generation {g}"),
                _ => v.state.clone(),
            }),
            last_error: v.start_error.clone().or_else(|| v.last_error.clone()),
            restarts: v.restarts,
        })
        .collect()
}

/// `/metrics` families of the worker detectors.
pub(crate) fn metric_families(views: &[WorkerView]) -> Vec<MetricFamily> {
    let family =
        |name: &str, help: &str, kind: MetricKind, f: fn(&WorkerView) -> f64| MetricFamily {
            name: name.to_owned(),
            help: help.to_owned(),
            kind,
            samples: views
                .iter()
                .map(|v| MetricSample {
                    labels: vec![("detector".to_owned(), v.detector_id.clone())],
                    value: f(v),
                })
                .collect(),
        };
    vec![
        family(
            "sfd_worker_up",
            "1 while the worker detector's process is running and handshaken.",
            MetricKind::Gauge,
            |v| f64::from(u8::from(v.state == "running")),
        ),
        family(
            "sfd_worker_restarts_total",
            "Worker process restarts since it was started.",
            MetricKind::Counter,
            |v| v.restarts as f64,
        ),
        family(
            "sfd_worker_calls_total",
            "Detector calls (batches) sent to the worker.",
            MetricKind::Counter,
            |v| v.calls as f64,
        ),
        MetricFamily {
            name: "sfd_worker_failed_calls_total".to_owned(),
            help: "Detector calls that failed, by fixed cause (timeout, crashed, protocol, \
                   refused, unavailable, limits, state, config)."
                .to_owned(),
            kind: MetricKind::Counter,
            samples: views
                .iter()
                .flat_map(|v| {
                    FailureCause::ALL.iter().map(move |c| MetricSample {
                        labels: vec![
                            ("detector".to_owned(), v.detector_id.clone()),
                            ("cause".to_owned(), c.as_str().to_owned()),
                        ],
                        value: v.failures_by_cause.get(c.as_str()).copied().unwrap_or(0) as f64,
                    })
                })
                .collect(),
        },
    ]
}

fn join<'a>(it: impl Iterator<Item = &'a str>) -> String {
    it.collect::<Vec<_>>().join(", ")
}

struct HostedWorker {
    inner: WorkerDetector,
    sources: Option<BTreeSet<SourceId>>,
}

impl HostedWorker {
    fn new(sup: WorkerSupervisor, sources: &[String]) -> Self {
        Self {
            inner: WorkerDetector::new(sup),
            sources: (!sources.is_empty()).then(|| {
                sources
                    .iter()
                    .filter_map(|s| SourceId::new(s.clone()).ok())
                    .collect()
            }),
        }
    }

    async fn call(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        self.inner.evaluate(input, state).await
    }
}

#[async_trait::async_trait]
impl Detector for HostedWorker {
    fn descriptor(&self) -> &DetectorDescriptor {
        self.inner.descriptor()
    }

    fn diagnostics(&self) -> Option<serde_json::Value> {
        self.inner.diagnostics()
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        let Some(sources) = &self.sources else {
            return self.call(input, state).await;
        };
        let events: Vec<_> = input
            .events
            .iter()
            .filter(|e| sources.contains(&e.event.source_id))
            .cloned()
            .collect();
        let gaps: Vec<_> = input
            .gaps
            .iter()
            .filter(|g| sources.contains(&g.source_id))
            .cloned()
            .collect();
        if events.is_empty() && gaps.is_empty() {
            return Ok(Vec::new());
        }
        let filtered = DetectorInput {
            tenant: input.tenant,
            events: &events,
            gaps: &gaps,
            clock: input.clock,
        };
        self.call(&filtered, state).await
    }
}

/// Bounded final shutdown of every worker within what is left of `deadline` (at least 1 s).
pub(crate) async fn shutdown_within(registry: &WorkerRegistry, deadline: tokio::time::Instant) {
    let grace = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .max(Duration::from_secs(1));
    if tokio::time::timeout(grace, registry.shutdown_all())
        .await
        .is_err()
    {
        tracing::warn!(
            "worker detectors did not stop within the drain period; they were sent SIGTERM \
             and are killed with their process group when their grace ends or the daemon exits \
             (their stdin lifeline closes)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_quote_what_a_shell_would_split() {
        let w = WorkerConfig::new(DetectorId::new("dns").unwrap(), "/opt/py/bin/python").args([
            "-m",
            "sfd_worker",
            "serve",
            "mod:Cls",
            "a b",
        ]);
        assert_eq!(
            command_line(&w),
            "/opt/py/bin/python -m sfd_worker serve mod:Cls 'a b'"
        );
    }

    #[test]
    fn a_failed_start_is_a_critical_problem_naming_the_gap() {
        let v = WorkerView {
            detector_id: "dns".into(),
            command: "/missing".into(),
            state: "not_started".into(),
            pid: None,
            generation: None,
            restarts: 0,
            calls: 0,
            failed_calls: 0,
            last_error: None,
            last_exit: None,
            start_error: Some("could not start the worker: /missing: No such file".into()),
            last_failure_cause: Some("unavailable".into()),
            failures_by_cause: BTreeMap::new(),
            version: None,
            sdk: None,
            event_kinds: vec!["dns.query".into()],
            sources: vec![],
            rules: vec!["deployment/dns-tunnel".into()],
            output_tail: vec![],
        };
        let p = problems_of(std::slice::from_ref(&v));
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].kind, PROBLEM_KIND);
        assert_eq!(p[0].severity, ProblemSeverity::Critical);
        assert_eq!(p[0].subject.as_deref(), Some("dns"));
        assert!(
            p[0].message.contains("/missing: No such file"),
            "{}",
            p[0].message
        );
        assert!(p[0].message.contains("dns.query"), "{}", p[0].message);
        assert!(
            p[0].message.contains("deployment/dns-tunnel"),
            "{}",
            p[0].message
        );
        assert!(p[0].message.contains("[unavailable]"), "{}", p[0].message);
        let m = metric_families(&[v]);
        assert_eq!(m[0].name, "sfd_worker_up");
        assert_eq!(m[0].samples[0].value, 0.0);
        let failed = m
            .iter()
            .find(|f| f.name == "sfd_worker_failed_calls_total")
            .unwrap();
        assert_eq!(
            failed.samples.len(),
            FailureCause::ALL.len(),
            "one series per cause"
        );
    }

    #[test]
    fn the_default_findings_pack_is_one_per_worker() {
        let c = crate::config::parse_str(
            r#"
runtime: {tenant: t1}
state: {provider: sqlite, path: /nonexistent/state.db}
stream: {provider: in-process}
workers:
  - {detector_id: dns, command: /usr/bin/python3}
  - {detector_id: tls, command: /usr/bin/python3}
worker_detectors:
  - detector_id: dns
    rules: [{id: r1, signal: a.b, finding: {type: x.y, title: t, summary: s}}]
  - detector_id: tls
    rules: [{id: r1, signal: c.d, finding: {type: x.y, title: t, summary: s}}]
"#,
        )
        .unwrap();
        let packs: Vec<String> = finding_policies(&c)
            .unwrap()
            .iter()
            .map(|p| p.pack_id.to_string())
            .collect();
        assert_eq!(packs, ["worker-dns", "worker-tls"]);
        assert_eq!(
            WorkerSet::rule_keys(&c.worker_detectors[0]),
            ["worker-dns/r1"]
        );
    }

    fn descriptor(id: &str, signals: &[&str]) -> DetectorDescriptor {
        DetectorDescriptor {
            id: DetectorId::new(id).unwrap(),
            version: "1".into(),
            required_kinds: vec![EventKind::new("dns.query").unwrap()],
            optional_kinds: vec![],
            signals: signals
                .iter()
                .map(|s| SignalType::new(*s).unwrap())
                .collect(),
        }
    }

    #[test]
    fn a_descriptor_conflicting_with_the_packs_is_refused() {
        let registered = Registered {
            namespaces: [PackId::new("network-security").unwrap()].into(),
            ids: [(
                DetectorId::new("dns-tunnel").unwrap(),
                PackId::new("network-security").unwrap(),
            )]
            .into(),
        };
        let none = BTreeSet::new();
        let ns = descriptor_conflict(
            &descriptor("w", &["network-security.forged"]),
            &registered,
            &none,
        )
        .expect("a signal in an enabled pack's namespace");
        assert!(ns.contains("network-security.forged"), "{ns}");
        let id = descriptor_conflict(&descriptor("dns-tunnel", &["w.x"]), &registered, &none)
            .expect("a pack detector's id");
        assert!(id.contains("network-security"), "{id}");
        let taken = [DetectorId::new("w").unwrap()].into();
        assert!(descriptor_conflict(&descriptor("w", &["w.x"]), &registered, &taken).is_some());
        assert_eq!(
            descriptor_conflict(
                &descriptor("w", &["network-securityx.y", "dns.tunnel.x"]),
                &registered,
                &none
            ),
            None
        );
    }

    fn rogue_python() -> Option<(PathBuf, PathBuf, PathBuf)> {
        let sdk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/python");
        let py = sdk.join(".venv/bin/python");
        let ok = py.exists()
            && std::process::Command::new(&py)
                .args(["-c", "import grpc, google.protobuf"])
                .output()
                .is_ok_and(|o| o.status.success());
        ok.then(|| {
            (
                py,
                sdk.join("tests/fixtures/rogue_worker.py"),
                sdk.join("src"),
            )
        })
    }

    fn rogue_config(py: &Path, script: &Path, src: &Path, marker: &str) -> DaemonConfig {
        crate::config::parse_str(&format!(
            r#"
runtime: {{tenant: t1}}
state: {{provider: sqlite, path: /nonexistent/state.db}}
stream: {{provider: in-process}}
workers:
  - detector_id: rogue
    command: {py}
    args: [{script}, ok, --marker, {marker}]
    env: {{PYTHONPATH: {src}}}
    limits: {{start_timeout_ms: 30000}}
worker_detectors:
  - {{detector_id: rogue, event_kinds: [dns.query]}}
"#,
            py = py.display(),
            script = script.display(),
            src = src.display(),
        ))
        .unwrap()
    }

    fn running_pid(set: &WorkerSet) -> Option<u32> {
        set.views().first().and_then(|v| v.pid)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_plan_leaves_the_running_workers_intact() {
        let Some((py, script, src)) = rogue_python() else {
            eprintln!(
                "SKIPPED a_failed_plan_leaves_the_running_workers_intact: no sdk/python/.venv"
            );
            return;
        };
        let registry = WorkerRegistry::default();
        let packs = crate::packs::LoadedPacks::default();
        let a = rogue_config(&py, &script, &src, "a");
        let mut first = registry.acquire(&a, &packs).await;
        registry.commit(&mut first).await;
        let old_pid =
            running_pid(&first).unwrap_or_else(|| panic!("worker A runs: {:?}", first.views()));
        let b = rogue_config(&py, &script, &src, "b");
        let failed = registry.acquire(&b, &packs).await;
        let new_pid = running_pid(&failed)
            .unwrap_or_else(|| panic!("worker B started: {:?}", failed.views()));
        assert_ne!(old_pid, new_pid);
        drop(failed);
        let alive =
            |pid: u32| nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_ok();
        async fn gone(pid: u32, what: &str) {
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            while nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_ok() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        gone(new_pid, "the uncommitted worker was not stopped").await;
        let running = registry.running.lock().await;
        let (cfg, sup) = running.get(&DetectorId::new("rogue").unwrap()).unwrap();
        assert_eq!(cfg, &a.workers[0], "the registry still holds worker A");
        assert!(
            matches!(sup.status(), WorkerStatus::Ready { pid, .. } if pid == old_pid),
            "worker A still runs: {:?}",
            sup.status()
        );
        drop(running);
        let mut second = registry.acquire(&b, &packs).await;
        registry.commit(&mut second).await;
        let b_pid =
            running_pid(&second).unwrap_or_else(|| panic!("worker B runs: {:?}", second.views()));
        gone(old_pid, "worker A was not shut down by the commit").await;
        assert!(alive(b_pid));
        drop((first, second));
        registry.shutdown_all().await;
    }
}
