use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use sfd_api::control::*;
use sfd_contracts::{Event, SharedClock, SourceId, TenantId};
use sfd_core::source::{AcceptReceipt, EventBatch, EventSink, SinkError, Source, SourceContext};
use sfd_findings::TokioTimer;
use sfd_ingest::{JsonlMode, JsonlSource};
use sfd_state::{
    AuditLog, ConfigRevisions, ConfigRollback, NewAuditRecord, NewConfigRevision, StateError, Store,
};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::config::{DaemonConfig, SourceConfig, SourceTransport};
use crate::health::{HealthSnapshot, HealthState};
use crate::runtime::RuntimeInfo;

/// Requests from the control plane to the supervisor.
pub(crate) enum Command {
    Reconfigure {
        config: DaemonConfig,
        revision: u64,
        reply: oneshot::Sender<Result<(), String>>,
    },
}

/// The daemon's control plane.
pub struct Control {
    store: Store,
    tenant: TenantId,
    clock: SharedClock,
    health: HealthState,
    deployment_id: String,
    host_config: DaemonConfig,
    base_dir: std::path::PathBuf,
    active: RwLock<Arc<RuntimeInfo>>,
    commands: mpsc::Sender<Command>,
    apply_lock: tokio::sync::Mutex<()>,
    health_tx: broadcast::Sender<HealthChange>,
    demo: bool,
    sink: sfd_core::source::SharedEventSink,
    pub(crate) synthetic_nudge: Arc<tokio::sync::Notify>,
    tap: crate::tap::TapSlot,
    egress_resolver: std::sync::OnceLock<Arc<dyn sfd_connectors::egress::DnsResolver>>,
}

impl Control {
    /// Sets the egress guard's DNS seam (once, at startup).
    pub(crate) fn set_egress_resolver(&self, r: Arc<dyn sfd_connectors::egress::DnsResolver>) {
        let _ = self.egress_resolver.set(r);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        store: Store,
        tenant: TenantId,
        clock: SharedClock,
        health: HealthState,
        deployment_id: String,
        host_config: DaemonConfig,
        base_dir: std::path::PathBuf,
        active: Arc<RuntimeInfo>,
        commands: mpsc::Sender<Command>,
        demo: bool,
        sink: sfd_core::source::SharedEventSink,
        tap: crate::tap::TapSlot,
    ) -> Self {
        let (health_tx, _) = broadcast::channel(64);
        Self {
            store,
            tenant,
            clock,
            health,
            deployment_id,
            host_config,
            base_dir,
            active: RwLock::new(active),
            commands,
            apply_lock: tokio::sync::Mutex::new(()),
            health_tx,
            demo,
            sink,
            synthetic_nudge: Arc::new(tokio::sync::Notify::new()),
            tap,
            egress_resolver: std::sync::OnceLock::new(),
        }
    }

    pub(crate) fn set_active(&self, info: Arc<RuntimeInfo>) {
        *self.active.write().unwrap_or_else(|e| e.into_inner()) = info;
    }

    pub(crate) fn active(&self) -> Arc<RuntimeInfo> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn health_sender(&self) -> broadcast::Sender<HealthChange> {
        self.health_tx.clone()
    }

    async fn current_revision(&self) -> Result<Option<(u64, Value)>, ControlError> {
        let mut conn = self.store.read().await.map_err(internal)?;
        Ok(ConfigRevisions::current(&mut conn, &self.tenant)
            .await
            .map_err(internal)?
            .map(|r| (r.summary.revision, r.document)))
    }

    async fn evaluate(&self, base: &Value, changes: &[ConfigChange]) -> Evaluation {
        let mut doc = base.clone();
        let mut issues = Vec::new();
        if changes.is_empty() || changes.len() > 50 {
            issues.push(issue("changes", "a proposal holds 1-50 changes"));
        }
        for (i, c) in changes.iter().enumerate() {
            if let Err(e) = apply_change(&mut doc, c) {
                issues.push(ValidationIssue {
                    level: IssueLevel::Error,
                    path: e.0,
                    message: format!("change #{i}: {}", e.1),
                });
            }
        }
        let mut e = self.evaluate_inner(doc, issues).await;
        e.diff = json_diff(base, &e.document);
        e
    }

    async fn evaluate_inner(&self, doc: Value, issues: Vec<ValidationIssue>) -> Evaluation {
        self.evaluate_inner_with(doc, issues, false).await
    }

    async fn evaluate_inner_with(
        &self,
        mut doc: Value,
        mut issues: Vec<ValidationIssue>,
        lenient_egress: bool,
    ) -> Evaluation {
        let mut config = None;
        // `secrets` (M13), `workers`, `worker_detectors` and `packs.directory` (K4) are file-only:
        // a revision written through the API (rollback included) cannot change them.
        match self.current_document().await {
            Ok((_, current)) => {
                for (path, what) in crate::file_only::api_changes(&doc, &current) {
                    issues.push(ValidationIssue {
                        level: IssueLevel::Error,
                        path: path.into(),
                        message: crate::file_only::message(what),
                    });
                }
            }
            Err(e) => issues.push(issue(
                "",
                &format!("cannot read the current revision to check file-only settings: {e}"),
            )),
        }
        if issues.is_empty() {
            match DaemonConfig::from_document(&doc) {
                Err(e) => issues.push(issue(&path_of(&e), &e)),
                Ok(mut c) => {
                    c.resolve_paths(&self.base_dir);
                    doc = c.to_document();
                    let errors = if lenient_egress {
                        c.validate_lenient_egress()
                    } else {
                        c.validate()
                    };
                    for e in errors {
                        issues.push(issue(&path_of(&e), &e));
                    }
                    if issues.is_empty() {
                        let packs = crate::packs::load_runtime(&c);
                        for e in &packs.errors {
                            issues.push(issue("packs", e));
                        }
                        for e in crate::workers::findings_pack_conflicts(&c, &packs) {
                            issues.push(issue("worker_detectors", &e));
                        }
                        for w in &packs.warnings {
                            issues.push(ValidationIssue {
                                level: IssueLevel::Warning,
                                path: "packs".into(),
                                message: w.clone(),
                            });
                        }
                        let secrets = crate::wiring::secret_resolver(&c);
                        for e in crate::wiring::check_signing_secrets(&c, &*secrets).await {
                            issues.push(issue("outputs", &e));
                        }
                        // Inference: the checks that contact the configured model servers
                        // (read-only capability requests), only when the block changed.
                        let changed = c.inference != self.active().config.inference;
                        if changed && let Ok(Some(a)) = crate::analysis::analysis_config(&c) {
                            let (errs, warns) = crate::analysis::validate_online(
                                &c,
                                &a,
                                &self.tenant,
                                &self.store,
                                &self.clock,
                            )
                            .await;
                            for e in errs {
                                issues.push(issue("inference", &e));
                            }
                            for w in warns {
                                issues.push(ValidationIssue {
                                    level: IssueLevel::Warning,
                                    path: "inference".into(),
                                    message: w,
                                });
                            }
                        }
                        config = Some((c, packs.install_coverage));
                    }
                }
            }
        }
        let active = self.active();
        let impact = match &config {
            Some((c, cov)) => coverage_impact(&active.config, &active.install_coverage, c, cov),
            None => CoverageImpact::default(),
        };
        let restart = config
            .as_ref()
            .map(|(c, _)| restart_sections(&self.host_config, c))
            .unwrap_or_default();
        Evaluation {
            valid: !issues.iter().any(|i| i.level == IssueLevel::Error),
            issues,
            diff: Vec::new(),
            impact,
            restart,
            config: config.map(|(c, _)| c),
            document: doc,
        }
    }

    fn push_source_sample(
        &self,
        s: &SourceConfig,
        max: usize,
        started: std::time::Instant,
    ) -> SourceTestResult {
        let Some(tap) = self.tap.get() else {
            return failed(started, "the live event view is not running");
        };
        if !s.live_view || !tap.config().enabled {
            return failed(
                started,
                "the live event view is disabled for this source (live_view), so no recent \
                 events can be shown",
            );
        }
        let filter = sfd_core::tap::TapFilter {
            sources: SourceId::new(s.id.clone()).into_iter().collect(),
            ..Default::default()
        };
        let limits = EventTailLimits {
            max_events_per_second: 0,
            max_bytes_per_second: 0,
            max_attribute_bytes: 4096,
        };
        let events = tap.recent(&filter, max).unwrap_or_default();
        let mut redacted = BTreeSet::new();
        let mut schema = BTreeMap::new();
        let sample: Vec<Value> = events
            .iter()
            .map(|e| {
                let mut t = crate::tap::tail_event(e, &limits);
                if !e
                    .classification
                    .permits(sfd_contracts::EffectiveClassification::Internal)
                {
                    t.attributes = Value::Null;
                    redacted.insert("attributes".to_owned());
                }
                if let Value::Object(m) = &t.attributes {
                    for (k, v) in m {
                        schema.insert(format!("attributes.{k}"), json_type(v).to_owned());
                    }
                }
                serde_json::to_value(t).unwrap_or(Value::Null)
            })
            .collect();
        let stats = tap
            .source_stats(self.clock.now())
            .into_iter()
            .find(|x| x.source_id.as_ref().is_some_and(|id| id.as_str() == s.id));
        SourceTestResult {
            ok: !sample.is_empty(),
            connected: true,
            message: if sample.is_empty() {
                format!(
                    "{} has received no events recently (it cannot be read on demand without \
                     consuming or disturbing its input): send it test data, then test again",
                    s.id
                )
            } else {
                format!(
                    "{} most recent events this source received ({} events in total since \
                     start)",
                    sample.len(),
                    stats.map_or(0, |x| x.events_total)
                )
            },
            duration_ms: started.elapsed().as_millis() as u64,
            sample,
            redacted_fields: redacted.into_iter().collect(),
            schema,
        }
    }

    pub(crate) fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) fn clock(&self) -> &SharedClock {
        &self.clock
    }

    /// The current revision and its document (`(None, {})` before the first).
    pub(crate) async fn current_document(&self) -> Result<(Option<u64>, Value), ControlError> {
        Ok(match self.current_revision().await? {
            Some((r, d)) => (Some(r), d),
            None => (None, json!({})),
        })
    }

    pub(crate) async fn apply_document(
        &self,
        document: Value,
        base: Option<u64>,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let _serial = self.apply_lock.lock().await;
        let (current_rev, base_doc) = self.current_document().await?;
        if base != current_rev {
            return Err(ControlError::Conflict {
                current: current_rev,
            });
        }
        let mut eval = self.evaluate_document(&document).await;
        eval.diff = json_diff(&base_doc, &eval.document);
        let report = self.report(current_rev, &eval);
        if !eval.valid {
            return Err(ControlError::Invalid(Box::new(report)));
        }
        self.commit_and_activate(CommitKind::New { base }, eval, report, author)
            .await
    }

    /// Runs [`crate::synthetic::sweep`] now, then every 5 s or when nudged, until `stop`.
    pub(crate) async fn synthetic_sweep_loop(
        self: Arc<Self>,
        stop: tokio_util::sync::CancellationToken,
    ) {
        loop {
            let sinks: Vec<sfd_contracts::SinkId> = {
                let a = self
                    .active
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                a.sink_descriptions.iter().map(|d| d.id.clone()).collect()
            };
            if let Err(e) = crate::synthetic::sweep(&self.store, &self.tenant, &sinks).await {
                tracing::debug!(error = %e, "synthetic check sweep");
            }
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = self.synthetic_nudge.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    }

    async fn synthetic_check(
        &self,
        request: &SyntheticCheckRequest,
        actor: &str,
    ) -> Result<SyntheticCheckResult, ControlError> {
        let active = self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let sources: Vec<&SourceConfig> = active
            .config
            .sources
            .iter()
            .filter(|s| s.enabled && s.is_event_source())
            .collect();
        if let Some(id) = &request.source_id
            && !sources.iter().any(|s| &s.id == id)
        {
            return Err(ControlError::NotFound {
                kind: "event source".into(),
                id: id.clone(),
            });
        }
        let marks: BTreeMap<String, sfd_core::PartitionWatermark> = match self.health.components() {
            Some(c) => {
                let mut conn = self.store.read().await.map_err(internal)?;
                match sfd_core::WatermarkTracker::load(
                    &mut conn,
                    &self.tenant,
                    c.watermarks.clone(),
                    c.watermark_namespace.clone(),
                )
                .await
                {
                    Ok(t) => t
                        .partitions()
                        .map(|(s, w)| (s.to_string(), w.clone()))
                        .collect(),
                    Err(e) => return Err(internal(e)),
                }
            }
            None => BTreeMap::new(),
        };
        let chosen = match &request.source_id {
            Some(id) => id.clone(),
            None => sources
                .iter()
                .filter_map(|s| marks.get(&s.id).map(|w| (s, w)))
                .filter(|(_, w)| w.open_gap.is_none())
                .max_by_key(|(_, w)| w.last_ingest_time)
                .map(|(s, _)| s.id.clone())
                .or_else(|| sources.first().map(|s| s.id.clone()))
                .ok_or_else(|| {
                    ControlError::Unavailable(
                        "no enabled event source: add a source before running the check".into(),
                    )
                })?,
        };
        let now = self.clock.now();
        let event_time = marks.get(&chosen).map_or(now, |w| w.max_event_time);
        let run_id = uuid::Uuid::now_v7().simple().to_string();
        let event = crate::synthetic::event(&self.tenant, &chosen, &run_id, event_time, now)
            .map_err(ControlError::Internal)?;
        let obs = crate::synthetic::observation(&self.tenant, &event, &run_id)
            .map_err(ControlError::Internal)?;
        let finding_id =
            crate::synthetic::finding_id(&self.tenant, &obs).map_err(ControlError::Internal)?;
        let outputs: Vec<String> = active
            .sink_descriptions
            .iter()
            .map(|d| d.id.to_string())
            .collect();
        let event_id = event.event_id.to_string();
        let source_id =
            SourceId::new(chosen.clone()).map_err(|e| ControlError::Internal(e.to_string()))?;
        self.sink
            .accept(sfd_core::source::EventBatch {
                source_id,
                events: vec![event],
                position: None,
            })
            .await
            .map_err(|e| {
                ControlError::Unavailable(format!("the event path refused the event: {e}"))
            })?;
        let mut tx = self
            .store
            .begin_write_as("daemon.control")
            .await
            .map_err(internal)?;
        AuditLog::append(
            &mut tx,
            &self.tenant,
            NewAuditRecord::new(
                actor,
                "diagnostics.synthetic_check",
                format!("finding/{finding_id}"),
                json!({"run_id": run_id, "source_id": chosen, "outputs": outputs}),
            ),
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        tracing::info!(run_id = %run_id, source_id = %chosen, finding_id = %finding_id, "synthetic check started");
        self.synthetic_nudge.notify_one();
        Ok(SyntheticCheckResult {
            run_id: run_id.clone(),
            source_id: chosen,
            event_id: Some(event_id),
            finding_id: Some(finding_id.to_string()),
            dedupe_key: crate::synthetic::dedupe_key(&run_id),
            outputs,
            message: Some(
                "the synthetic finding resolves itself once its deliveries complete (or after one hour)"
                    .into(),
            ),
        })
    }

    async fn evaluate_egress(
        &self,
        proposal: &EgressProposal,
    ) -> Result<(Evaluation, EgressValidation), ControlError> {
        let (rev, base) = self.current_document().await?;
        if proposal.base_revision != rev {
            return Err(ControlError::Conflict { current: rev });
        }
        let mut doc = base.clone();
        doc["runtime"]["network_mode"] = Value::from(proposal.network_mode.clone());
        doc["egress"] = json!({"allow": proposal.allow});
        let mut eval = self.evaluate_inner_with(doc, Vec::new(), true).await;
        eval.diff = json_diff(&base, &eval.document);
        let mut blocked = Vec::new();
        if let Some(c) = &eval.config {
            blocked = no_longer_allowed(c, self.egress_resolver.get().cloned()).await;
            // A Prometheus query source cannot run half-blocked: refusing it is an error (disable
            // it first).
            for b in &blocked {
                if b.transport == "prometheus" {
                    eval.issues.push(ValidationIssue {
                        level: IssueLevel::Error,
                        path: format!("sources[{}]", b.id),
                        message: format!(
                            "the proposed egress policy refuses {} ({}): disable the source first",
                            b.destination, b.reason
                        ),
                    });
                }
            }
            eval.valid = !eval.issues.iter().any(|i| i.level == IssueLevel::Error);
        }
        let report = self.report(rev, &eval);
        Ok((
            eval,
            EgressValidation {
                report,
                no_longer_allowed: blocked,
            },
        ))
    }

    /// Checks restoring `target` on top of `base` (which must be current), without changes.
    async fn evaluate_rollback(
        &self,
        target: u64,
        base: u64,
    ) -> Result<(Evaluation, ValidationReport), ControlError> {
        let current = self.current_revision().await?;
        let current_rev = current.as_ref().map(|c| c.0);
        if Some(base) != current_rev {
            return Err(ControlError::Conflict {
                current: current_rev,
            });
        }
        let target_doc = {
            let mut conn = self.store.read().await.map_err(internal)?;
            ConfigRevisions::get(&mut conn, &self.tenant, target)
                .await
                .map_err(internal)?
                .ok_or(ControlError::NotFound {
                    kind: "configuration revision".into(),
                    id: target.to_string(),
                })?
                .document
        };
        let base_doc = current.map(|c| c.1).unwrap_or_else(|| json!({}));
        let mut e = self.evaluate_document(&target_doc).await;
        e.diff = json_diff(&base_doc, &e.document);
        let report = self.report(current_rev, &e);
        Ok((e, report))
    }

    async fn evaluate_document(&self, doc: &Value) -> Evaluation {
        let mut e = self.evaluate_inner(doc.clone(), Vec::new()).await;
        e.diff = Vec::new();
        e
    }

    fn report(&self, base: Option<u64>, e: &Evaluation) -> ValidationReport {
        ValidationReport {
            valid: e.valid,
            base_revision: base,
            issues: e.issues.clone(),
            changes: e.diff.clone(),
            coverage_impact: e.impact.clone(),
            restart_required: !e.restart.is_empty(),
        }
    }

    async fn commit_and_activate(
        &self,
        commit: CommitKind,
        eval: Evaluation,
        report: ValidationReport,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let validator = crate::daemon::validate_document;
        let committed = match commit {
            CommitKind::New { base } => {
                let mut tx = self
                    .store
                    .begin_write_as("daemon.control")
                    .await
                    .map_err(internal)?;
                let r = ConfigRevisions::commit(
                    &mut tx,
                    &self.tenant,
                    NewConfigRevision {
                        base_revision: base,
                        document: eval.document.clone(),
                        author: author.actor.clone(),
                        comment: author.comment.clone(),
                    },
                    &validator,
                )
                .await;
                match r {
                    Ok(r) => {
                        tx.commit().await.map_err(internal)?;
                        r
                    }
                    Err(e) => return Err(commit_error(e)),
                }
            }
            CommitKind::Rollback { base, target } => {
                let mut tx = self
                    .store
                    .begin_write_as("daemon.control")
                    .await
                    .map_err(internal)?;
                let r = ConfigRevisions::rollback(
                    &mut tx,
                    &self.tenant,
                    ConfigRollback {
                        base_revision: base,
                        target_revision: target,
                        author: author.actor.clone(),
                        comment: author.comment.clone(),
                    },
                    &validator,
                )
                .await;
                match r {
                    Ok(r) => {
                        tx.commit().await.map_err(internal)?;
                        r
                    }
                    Err(e) => return Err(commit_error(e)),
                }
            }
        };
        let revision = committed.summary.revision;
        tracing::info!(revision, author = %author.actor, request_id = %author.request_id,
            "configuration revision committed through the API");
        if !eval.restart.is_empty() {
            return Ok(ApplyOutcome {
                revision,
                activation: Activation::RestartRequired,
                message: Some(format!(
                    "committed; takes effect at the next restart (changed: {})",
                    eval.restart.join(", ")
                )),
                report,
            });
        }
        let Some(config) = eval.config else {
            return Err(ControlError::Internal(
                "validated configuration missing".into(),
            ));
        };
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::Reconfigure {
                config,
                revision,
                reply,
            })
            .await
            .map_err(|_| ControlError::Unavailable("the daemon is shutting down".into()))?;
        match rx.await {
            Ok(Ok(())) => Ok(ApplyOutcome {
                revision,
                activation: Activation::Live,
                message: None,
                report,
            }),
            Ok(Err(m)) => Ok(ApplyOutcome {
                revision,
                activation: Activation::RestartRequired,
                message: Some(m),
                report,
            }),
            Err(_) => Err(ControlError::Unavailable(
                "the daemon stopped during activation".into(),
            )),
        }
    }
}

enum CommitKind {
    New { base: Option<u64> },
    Rollback { base: u64, target: u64 },
}

struct Evaluation {
    valid: bool,
    issues: Vec<ValidationIssue>,
    diff: Vec<ConfigDiffEntry>,
    impact: CoverageImpact,
    restart: Vec<String>,
    config: Option<DaemonConfig>,
    document: Value,
}

fn internal(e: impl std::fmt::Display) -> ControlError {
    ControlError::Internal(e.to_string())
}

fn commit_error(e: StateError) -> ControlError {
    match e {
        StateError::RevisionConflict { actual, .. } => ControlError::Conflict { current: actual },
        StateError::InvalidConfig(v) => ControlError::Invalid(Box::new(ValidationReport {
            valid: false,
            base_revision: None,
            issues: v.0.iter().map(|m| issue(&path_of(m), m)).collect(),
            changes: Vec::new(),
            coverage_impact: CoverageImpact::default(),
            restart_required: false,
        })),
        other => internal(other),
    }
}

fn issue(path: &str, message: &str) -> ValidationIssue {
    ValidationIssue {
        level: IssueLevel::Error,
        path: path.to_owned(),
        message: message.to_owned(),
    }
}

fn path_of(message: &str) -> String {
    let m = message.strip_prefix("at ").unwrap_or(message);
    let end = m.find([' ', ':']).unwrap_or(m.len());
    let p = &m[..end];
    if p.is_empty() || p.contains(char::is_whitespace) {
        String::new()
    } else {
        p.to_owned()
    }
}

fn apply_change(doc: &mut Value, change: &ConfigChange) -> Result<(), (String, String)> {
    fn list<'a>(doc: &'a mut Value, key: &str) -> &'a mut Vec<Value> {
        let obj = doc.as_object_mut().expect("document is an object");
        let v = obj.entry(key).or_insert_with(|| Value::Array(Vec::new()));
        if !v.is_array() {
            *v = Value::Array(Vec::new());
        }
        v.as_array_mut().expect("array")
    }
    fn find(items: &[Value], id: &str) -> Option<usize> {
        items
            .iter()
            .position(|x| x.get("id").and_then(Value::as_str) == Some(id))
    }
    fn def_id(def: &Value, key: &str) -> Result<String, (String, String)> {
        def.get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| (format!("{key}[].id"), "the definition needs an `id`".into()))
    }
    let monitor_msg = "manually authored monitors are not supported in this build; pack \
                       monitors are enabled with their pack (SetPack)";
    match change {
        ConfigChange::CreateSource { definition } | ConfigChange::CreateOutput { definition } => {
            let key = if matches!(change, ConfigChange::CreateSource { .. }) {
                "sources"
            } else {
                "outputs"
            };
            let id = def_id(definition, key)?;
            let items = list(doc, key);
            if find(items, &id).is_some() {
                return Err((format!("{key}[{id}]"), format!("{id:?} already exists")));
            }
            items.push(definition.clone());
        }
        ConfigChange::ReplaceSource { id, definition }
        | ConfigChange::ReplaceOutput { id, definition } => {
            let key = if matches!(change, ConfigChange::ReplaceSource { .. }) {
                "sources"
            } else {
                "outputs"
            };
            let mut def = definition.clone();
            match def.get("id").and_then(Value::as_str) {
                None => {
                    if let Some(o) = def.as_object_mut() {
                        o.insert("id".into(), Value::from(id.clone()));
                    }
                }
                Some(d) if d != id => {
                    return Err((
                        format!("{key}[{id}].id"),
                        format!("the definition's id {d:?} differs from {id:?}"),
                    ));
                }
                Some(_) => {}
            }
            let items = list(doc, key);
            let i = find(items, id).ok_or((format!("{key}[{id}]"), format!("no {id:?}")))?;
            items[i] = def;
        }
        ConfigChange::SetSourceEnabled { id, enabled }
        | ConfigChange::SetOutputEnabled { id, enabled } => {
            let key = if matches!(change, ConfigChange::SetSourceEnabled { .. }) {
                "sources"
            } else {
                "outputs"
            };
            let items = list(doc, key);
            let i = find(items, id).ok_or((format!("{key}[{id}]"), format!("no {id:?}")))?;
            if let Some(o) = items[i].as_object_mut() {
                o.insert("enabled".into(), Value::Bool(*enabled));
            }
        }
        ConfigChange::SetPack {
            id,
            enabled,
            config,
        } => {
            if config.is_some() {
                return Err((
                    format!("packs[{id}].config"),
                    "pack configuration is not supported in this build".into(),
                ));
            }
            let Some(enabled) = enabled else {
                return Ok(());
            };
            let packs = doc
                .as_object_mut()
                .expect("object")
                .get_mut("packs")
                .ok_or((
                    "packs".to_owned(),
                    "no packs section: configure `packs.directory` first".to_owned(),
                ))?;
            let list = packs
                .get_mut("enabled")
                .and_then(Value::as_array_mut)
                .ok_or((
                    "packs.enabled".to_owned(),
                    "malformed packs section".to_owned(),
                ))?;
            let present = find(list, id);
            match (enabled, present) {
                (true, None) => list.push(json!({"id": id})),
                (false, Some(i)) => {
                    list.remove(i);
                }
                _ => {}
            }
        }
        ConfigChange::CreateMonitor { .. } => {
            return Err(("monitors".into(), monitor_msg.into()));
        }
        ConfigChange::ReplaceMonitor { id, .. } | ConfigChange::SetMonitorEnabled { id, .. } => {
            return Err((format!("monitors[{id}]"), monitor_msg.into()));
        }
    }
    Ok(())
}

fn json_diff(a: &Value, b: &Value) -> Vec<ConfigDiffEntry> {
    fn esc(k: &str) -> String {
        k.replace('~', "~0").replace('/', "~1")
    }
    fn walk(p: &str, a: Option<&Value>, b: Option<&Value>, out: &mut Vec<ConfigDiffEntry>) {
        match (a, b) {
            (Some(Value::Object(x)), Some(Value::Object(y))) => {
                let keys: BTreeSet<&String> = x.keys().chain(y.keys()).collect();
                for k in keys {
                    walk(&format!("{p}/{}", esc(k)), x.get(k), y.get(k), out);
                }
            }
            (Some(Value::Array(x)), Some(Value::Array(y))) if x.len() == y.len() => {
                for i in 0..x.len() {
                    walk(&format!("{p}/{i}"), x.get(i), y.get(i), out);
                }
            }
            (Some(x), Some(y)) if x == y => {}
            (Some(x), Some(y)) => out.push(ConfigDiffEntry {
                path: p.to_owned(),
                op: DiffOp::Changed,
                before: Some(x.clone()),
                after: Some(y.clone()),
            }),
            (None, Some(y)) => out.push(ConfigDiffEntry {
                path: p.to_owned(),
                op: DiffOp::Added,
                before: None,
                after: Some(y.clone()),
            }),
            (Some(x), None) => out.push(ConfigDiffEntry {
                path: p.to_owned(),
                op: DiffOp::Removed,
                before: Some(x.clone()),
                after: None,
            }),
            (None, None) => {}
        }
    }
    let mut out = Vec::new();
    walk("", Some(a), Some(b), &mut out);
    out
}

/// Restart-only sections that differ between what the host runs and `new`.
pub(crate) fn restart_sections(host: &DaemonConfig, new: &DaemonConfig) -> Vec<String> {
    let mut out = Vec::new();
    let j = |v: &dyn erased::Ser| v.to();
    let pairs: [(&str, Value, Value); 7] = [
        ("state", j(&host.state), j(&new.state)),
        ("stream", j(&host.stream), j(&new.stream)),
        ("web", j(&host.web), j(&new.web)),
        (
            "runtime.tenant",
            j(&host.runtime.tenant),
            j(&new.runtime.tenant),
        ),
        (
            "runtime.deployment",
            j(&host.runtime.deployment),
            j(&new.runtime.deployment),
        ),
        (
            "runtime.deployment_id",
            j(&host.runtime.deployment_id),
            j(&new.runtime.deployment_id),
        ),
        (
            "runtime.health_log_interval",
            j(&host.runtime.health_log_interval),
            j(&new.runtime.health_log_interval),
        ),
    ];
    let excluded = |c: &DaemonConfig| -> Vec<String> {
        c.sources
            .iter()
            .filter(|s| !s.live_view)
            .map(|s| s.id.clone())
            .collect()
    };
    if host.live_view != new.live_view {
        out.push("live_view".to_owned());
    }
    if excluded(host) != excluded(new) {
        out.push("sources[*].live_view".to_owned());
    }
    if host.retention != new.retention {
        out.push("retention".to_owned());
    }
    if host.storage != new.storage {
        out.push("storage".to_owned());
    }
    for (name, a, b) in pairs {
        if a != b {
            out.push(name.to_owned());
        }
    }
    out
}

mod erased {
    pub trait Ser {
        fn to(&self) -> serde_json::Value;
    }
    impl<T: serde::Serialize> Ser for T {
        fn to(&self) -> serde_json::Value {
            serde_json::to_value(self).unwrap_or_default()
        }
    }
}

fn coverage_impact(
    old: &DaemonConfig,
    old_cov: &Value,
    new: &DaemonConfig,
    new_cov: &Value,
) -> CoverageImpact {
    let (a, b) = (old.available_kinds(), new.available_kinds());
    let runs = |cov: &Value| -> BTreeMap<String, bool> {
        let mut m = BTreeMap::new();
        for p in cov
            .get("packs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let pack = p.get("pack_id").and_then(Value::as_str).unwrap_or("");
            for c in p
                .get("components")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let id = c.get("component").and_then(Value::as_str).unwrap_or("");
                let ok = c.get("status").and_then(Value::as_str) != Some("cannot_run");
                m.insert(format!("{pack}/{id}"), ok);
            }
        }
        m
    };
    let (ra, rb) = (runs(old_cov), runs(new_cov));
    CoverageImpact {
        kinds_lost: a.difference(&b).map(|k| k.to_string()).collect(),
        kinds_gained: b.difference(&a).map(|k| k.to_string()).collect(),
        newly_blind: rb
            .iter()
            .filter(|(k, ok)| !**ok && ra.get(*k).copied().unwrap_or(true))
            .map(|(k, _)| k.clone())
            .collect(),
        newly_covered: rb
            .iter()
            .filter(|(k, ok)| **ok && !ra.get(*k).copied().unwrap_or(false))
            .map(|(k, _)| k.clone())
            .collect(),
    }
}

fn source_kinds(s: &SourceConfig) -> Vec<String> {
    DaemonConfig::source_kinds_given(s, &BTreeSet::new())
        .into_iter()
        .map(|k| k.to_string())
        .collect()
}

fn component_state(t: &crate::health::TaskState) -> ComponentState {
    use crate::health::TaskState as T;
    match t {
        T::Starting => ComponentState::Starting,
        T::Running => ComponentState::Running,
        T::Restarting { .. } => ComponentState::Restarting,
        T::Completed => ComponentState::Completed,
        T::Failed => ComponentState::Failed,
        T::Stopped => ComponentState::Stopped,
    }
}

fn overall(s: crate::health::OverallStatus) -> OverallStatus {
    use crate::health::OverallStatus as S;
    match s {
        S::Starting => OverallStatus::Starting,
        S::Healthy => OverallStatus::Healthy,
        S::Degraded => OverallStatus::Degraded,
        S::ShuttingDown => OverallStatus::ShuttingDown,
        S::Stopped => OverallStatus::Stopped,
        S::Failed => OverallStatus::Failed,
    }
}

/// The API's view of the daemon's health snapshot.
pub(crate) fn health_report(h: &HealthSnapshot, demo: bool) -> HealthReport {
    let mut components = vec![ComponentHealth {
        name: "pipeline".into(),
        kind: "pipeline".into(),
        state: component_state(&h.pipeline.state),
        message: None,
        last_error: h.pipeline.last_error.clone(),
        restarts: h.pipeline.restarts,
    }];
    components.push(ComponentHealth {
        name: "stream".into(),
        kind: "stream".into(),
        state: match h.stream.connected {
            Some(false) => ComponentState::Degraded,
            _ if h.fetch.consecutive_failures > 0 => ComponentState::Degraded,
            _ => ComponentState::Running,
        },
        message: Some(h.stream.provider.clone()),
        last_error: h.fetch.last_error.clone(),
        restarts: 0,
    });
    if let Some(c) = &h.stream.managed {
        components.push(ComponentHealth {
            name: "nats-server".into(),
            kind: "companion".into(),
            state: component_state(&c.state),
            message: c.last_exit.clone(),
            last_error: c.last_error.clone(),
            restarts: c.restarts,
        });
    }
    if let Some(d) = &h.delivery {
        let bad = d
            .sinks
            .iter()
            .any(|s| s.dead > 0 || !matches!(s.breaker, sfd_findings::BreakerState::Closed));
        components.push(ComponentHealth {
            name: "delivery".into(),
            kind: "worker".into(),
            state: if bad {
                ComponentState::Degraded
            } else {
                ComponentState::Running
            },
            message: None,
            last_error: d
                .sinks
                .iter()
                .filter_map(|s| {
                    s.last_error
                        .as_ref()
                        .map(|e| format!("{}: {}", s.sink_id, e.message))
                })
                .next(),
            restarts: 0,
        });
    }
    if let Some(i) = &h.intel {
        components.push(ComponentHealth {
            name: "intel".into(),
            kind: "intel".into(),
            state: if i.degraded {
                ComponentState::Degraded
            } else {
                ComponentState::Running
            },
            message: Some(format!("{} plugins", i.plugins.len())),
            last_error: None,
            restarts: 0,
        });
    }
    for s in &h.sources {
        components.push(ComponentHealth {
            name: format!("source:{}", s.id),
            kind: "source".into(),
            state: if s.failing {
                ComponentState::Degraded
            } else {
                component_state(&s.state)
            },
            message: None,
            last_error: s.last_error.clone(),
            restarts: s.restarts,
        });
    }
    components.extend(crate::workers::components(&h.workers));
    let mut detail = serde_json::to_value(h).unwrap_or(Value::Null);
    if demo && let Some(o) = detail.as_object_mut() {
        o.insert("demo".into(), Value::Bool(true));
        o.insert(
            "banner".into(),
            Value::from("DEMO DAEMON: seeded demo data, loopback only, not a real deployment"),
        );
    }
    HealthReport {
        status: overall(h.status),
        problems: h.problems.clone(),
        problem_details: h.problem_details.clone(),
        config_revision: h.config_revision,
        started_at: h.started_at,
        taken_at: h.taken_at,
        components,
        pipeline: PipelineStatus {
            events_processed: h.pipeline.metrics.events_processed,
            late_events: h.pipeline.metrics.late_events,
            dead_lettered: h.pipeline.metrics.dead_lettered,
            consumer_lag: h.pipeline.metrics.consumer_lag,
            open_data_gaps: h.pipeline.open_data_gaps,
            processing_failures: h.pipeline.metrics.processing_failures,
        },
        waiting_for_sources: h.waiting_for_sources.clone(),
        inference: None,
        detail: Some(detail),
    }
}

/// The health-change signature: status, problems and component states.
pub(crate) fn health_signature(
    r: &HealthReport,
) -> (OverallStatus, Vec<String>, BTreeMap<String, ComponentState>) {
    (
        r.status,
        r.problems.clone(),
        r.components
            .iter()
            .map(|c| (c.name.clone(), c.state))
            .collect(),
    )
}

fn redact_event(
    e: &Event,
    redacted: &mut BTreeSet<String>,
    schema: &mut BTreeMap<String, String>,
) -> Value {
    fn ty(v: &Value) -> &'static str {
        match v {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
    fn walk(
        p: &str,
        v: &mut Value,
        hide: bool,
        redacted: &mut BTreeSet<String>,
        schema: &mut BTreeMap<String, String>,
    ) {
        match v {
            Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    walk(&format!("{p}.{k}"), x, hide, redacted, schema);
                }
            }
            other => {
                schema.insert(p.to_owned(), ty(other).to_owned());
                if hide {
                    *other = Value::from("[redacted]");
                    redacted.insert(p.to_owned());
                }
            }
        }
    }
    let hide = !e
        .classification
        .permits(sfd_contracts::EffectiveClassification::Internal);
    let mut v = serde_json::to_value(e).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        if let Some(a) = o.get_mut("attributes") {
            walk("attributes", a, hide, redacted, schema);
        }
        if let Some(p) = o.get_mut("payload") {
            walk("payload", p, hide, redacted, schema);
        }
    }
    v
}

struct SampleSink {
    events: std::sync::Mutex<Vec<Event>>,
    max: usize,
    stop: tokio_util::sync::CancellationToken,
}

#[async_trait]
impl EventSink for SampleSink {
    async fn accept(&self, batch: EventBatch) -> Result<AcceptReceipt, SinkError> {
        let mut g = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let n = batch.events.len();
        for e in batch.events {
            if g.len() < self.max {
                g.push(e);
            }
        }
        if g.len() >= self.max {
            self.stop.cancel();
        }
        Ok(AcceptReceipt {
            accepted: n,
            duplicates: 0,
        })
    }
}

#[async_trait]
impl ControlPlane for Control {
    async fn health(&self) -> HealthReport {
        health_report(&self.health.snapshot(), self.demo)
    }

    async fn coverage(&self) -> Result<Option<CoverageView>, ControlError> {
        let h = self.health.snapshot();
        let active = self.active();
        let Some(cov) = h.coverage else {
            return Ok(None);
        };
        let mut by_kind: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for s in active.config.sources.iter().filter(|s| s.enabled) {
            for k in source_kinds(s) {
                by_kind.entry(k).or_default().push(s.id.clone());
            }
        }
        let kinds = cov
            .kinds
            .iter()
            .map(|k| KindCoverageView {
                kind: k.kind.to_string(),
                state: match k.state {
                    sfd_intel::KindState::Receiving => KindState::Receiving,
                    sfd_intel::KindState::Stale => KindState::Stale,
                    sfd_intel::KindState::Missing => KindState::Missing,
                },
                last_event_time: k.last_event_time,
                events: k.events,
                sources: by_kind.get(k.kind.as_str()).cloned().unwrap_or_default(),
            })
            .collect();
        let status = |s: sfd_intel::CoverageStatus| match s {
            sfd_intel::CoverageStatus::Full => CoverageStatus::Full,
            sfd_intel::CoverageStatus::Degraded => CoverageStatus::Degraded,
            sfd_intel::CoverageStatus::Blind => CoverageStatus::Blind,
            sfd_intel::CoverageStatus::Disabled => CoverageStatus::Disabled,
        };
        let mut plugins: Vec<PluginCoverageView> = cov
            .detectors
            .iter()
            .map(|d| PluginCoverageView {
                id: d.id.to_string(),
                kind: "detector".into(),
                pack_id: d.pack_id.as_ref().map(|p| p.to_string()),
                status: status(d.status),
                missing_required: d.missing_required.iter().map(|k| k.to_string()).collect(),
                stale_required: Vec::new(),
                missing_optional: d.missing_optional.iter().map(|k| k.to_string()).collect(),
                required_kinds: d.required.iter().map(|k| k.kind.to_string()).collect(),
                optional_kinds: d.optional.iter().map(|k| k.kind.to_string()).collect(),
            })
            .collect();
        plugins.extend(cov.correlators.iter().map(|c| PluginCoverageView {
            id: c.id.to_string(),
            kind: "correlator".into(),
            pack_id: c.pack_id.as_ref().map(|p| p.to_string()),
            status: status(c.status),
            missing_required: c.unproduced_signals.iter().map(|s| s.to_string()).collect(),
            stale_required: Vec::new(),
            missing_optional: Vec::new(),
            required_kinds: Vec::new(),
            optional_kinds: Vec::new(),
        }));
        let mut install_gaps = Vec::new();
        for p in active
            .install_coverage
            .get("packs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let pack = p
                .get("pack_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            for (key, required) in [
                ("missing_required_kinds", true),
                ("missing_optional_kinds", false),
            ] {
                for k in p.get(key).and_then(Value::as_array).into_iter().flatten() {
                    install_gaps.push(InstallGap {
                        pack_id: pack.clone(),
                        kind: k.as_str().unwrap_or("").to_owned(),
                        required,
                    });
                }
            }
        }
        Ok(Some(CoverageView {
            as_of: cov.as_of,
            stale_after_seconds: cov.stale_after_seconds,
            kinds,
            plugins,
            install_gaps,
        }))
    }

    async fn packs(&self) -> Result<Vec<PackView>, ControlError> {
        let active = self.active();
        let status = install_status_by_pack(&active.install_coverage);
        Ok(active
            .packs
            .iter()
            .map(|p| PackView {
                id: p.id.clone(),
                version: p.version.clone(),
                content_hash: p.content_hash.clone(),
                enabled: p.enabled,
                description: Some(p.description.clone()),
                required_kinds: p.required_kinds.clone(),
                optional_kinds: p.optional_kinds.clone(),
                coverage: if p.enabled {
                    status
                        .get(&p.id)
                        .copied()
                        .unwrap_or(CoverageStatus::Unknown)
                } else {
                    CoverageStatus::Disabled
                },
                monitors: p.monitors.iter().map(|m| m.id.clone()).collect(),
                config: None,
                display: p.display.clone(),
            })
            .collect())
    }

    async fn monitors(&self) -> Result<Vec<MonitorView>, ControlError> {
        let active = self.active();
        let comp = install_status_by_component(&active.install_coverage);
        Ok(active
            .packs
            .iter()
            .flat_map(|p| {
                let comp = &comp;
                p.monitors.iter().map(move |m| MonitorView {
                    id: m.id.clone(),
                    name: m.id.clone(),
                    description: m.description.clone(),
                    pack_id: Some(m.pack_id.clone()),
                    origin: MonitorOrigin::Pack,
                    version: m.version.clone(),
                    state: if p.enabled {
                        MonitorState::Active
                    } else {
                        MonitorState::Disabled
                    },
                    coverage: if p.enabled {
                        comp.get(&format!("{}/{}", m.pack_id, m.id))
                            .copied()
                            .unwrap_or(CoverageStatus::Unknown)
                    } else {
                        CoverageStatus::Disabled
                    },
                    plan: m.plan.clone(),
                    definition: m.definition.clone(),
                    last_evaluated_at: None,
                    last_error: None,
                })
            })
            .collect())
    }

    async fn sources(&self) -> Result<Vec<SourceView>, ControlError> {
        let active = self.active();
        let h = self.health.snapshot();
        Ok(active
            .config
            .sources
            .iter()
            .map(|s| {
                let live = h.sources.iter().find(|x| x.id == s.id);
                SourceView {
                    id: s.id.clone(),
                    source_type: s.transport.type_name().to_owned(),
                    mode: if s.is_event_source() {
                        SourceMode::Live
                    } else {
                        SourceMode::Federated
                    },
                    enabled: s.enabled,
                    state: if !s.enabled {
                        ComponentState::Disabled
                    } else {
                        live.map(|l| {
                            if l.failing {
                                ComponentState::Degraded
                            } else {
                                component_state(&l.state)
                            }
                        })
                        .unwrap_or(ComponentState::Unknown)
                    },
                    last_event_at: None,
                    events_per_second: None,
                    lag_seconds: None,
                    events_accepted: live.map_or(0, |l| l.metrics.events_accepted),
                    records_rejected: live.map_or(0, |l| l.metrics.records_rejected),
                    restarts: live.map_or(0, |l| l.restarts),
                    failing: live.is_some_and(|l| l.failing),
                    last_error: live.and_then(|l| l.last_error.clone()),
                    kinds: source_kinds(s),
                    classification: match &s.transport {
                        SourceTransport::Prometheus(v) => v
                            .get("classification")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned(),
                        _ => crate::config::setting_name(&s.default_classification),
                    },
                    config: serde_json::to_value(s).unwrap_or(Value::Null),
                    idle: live
                        .and_then(|l| l.watermark.as_ref())
                        .is_some_and(|w| w.idle),
                    idle_since: live
                        .and_then(|l| l.watermark.as_ref())
                        .filter(|w| w.idle)
                        .and_then(|w| w.idle_deadline),
                }
            })
            .collect())
    }

    async fn outputs(&self) -> Result<Vec<OutputView>, ControlError> {
        let active = self.active();
        let h = self.health.snapshot();
        Ok(active
            .config
            .outputs
            .iter()
            .map(|o| {
                let d = active.sink_descriptions.iter().find(|d| d.id == o.id);
                let live = h
                    .delivery
                    .as_ref()
                    .and_then(|w| w.sinks.iter().find(|s| s.sink_id == o.id));
                let description = match d {
                    Some(d) => output_description(d),
                    None => OutputDescription {
                        kind: o.kind.clone(),
                        destination: ["endpoint", "api_base"]
                            .iter()
                            .find_map(|k| o.definition.get(*k).and_then(Value::as_str))
                            .and_then(crate::config::url_origin)
                            .unwrap_or_default(),
                        address_class: "unknown".into(),
                        leaves_trust_boundary: false,
                        max_classification: "unknown".into(),
                        on_exceed: "unknown".into(),
                        signed: o.kind == "webhook",
                    },
                };
                OutputView {
                    id: o.id.to_string(),
                    enabled: o.enabled,
                    description,
                    state: if !o.enabled {
                        ComponentState::Disabled
                    } else if live.is_some_and(|l| l.dead > 0) {
                        ComponentState::Degraded
                    } else {
                        ComponentState::Running
                    },
                    breaker: match live.map(|l| l.breaker) {
                        Some(sfd_findings::BreakerState::Open { .. }) => BreakerState::Open,
                        Some(sfd_findings::BreakerState::HalfOpen) => BreakerState::HalfOpen,
                        _ => BreakerState::Closed,
                    },
                    pending: live.map_or(0, |l| l.pending),
                    dead: live.map_or(0, |l| l.dead),
                    delivered: live.map_or(0, |l| l.delivered),
                    oldest_pending_age_seconds: live.and_then(|l| l.oldest_pending_age_seconds),
                    last_success_at: live.and_then(|l| l.last_success_at),
                    last_error: live.and_then(|l| l.last_error.as_ref().map(|e| e.message.clone())),
                    routing: serde_json::to_value(&o.route).ok(),
                    config: serde_json::to_value(o).unwrap_or(Value::Null),
                }
            })
            .collect())
    }

    async fn validate(&self, proposal: &ConfigProposal) -> Result<ValidationReport, ControlError> {
        let current = self.current_revision().await?;
        let current_rev = current.as_ref().map(|c| c.0);
        if proposal.base_revision != current_rev {
            return Err(ControlError::Conflict {
                current: current_rev,
            });
        }
        let base = current.map(|c| c.1).unwrap_or_else(|| json!({}));
        let eval = self.evaluate(&base, &proposal.changes).await;
        Ok(self.report(current_rev, &eval))
    }

    async fn apply(
        &self,
        proposal: &ConfigProposal,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let _serial = self.apply_lock.lock().await;
        let current = self.current_revision().await?;
        let current_rev = current.as_ref().map(|c| c.0);
        if proposal.base_revision != current_rev {
            return Err(ControlError::Conflict {
                current: current_rev,
            });
        }
        let base = current.map(|c| c.1).unwrap_or_else(|| json!({}));
        let eval = self.evaluate(&base, &proposal.changes).await;
        let report = self.report(current_rev, &eval);
        if !eval.valid {
            return Err(ControlError::Invalid(Box::new(report)));
        }
        self.commit_and_activate(
            CommitKind::New {
                base: proposal.base_revision,
            },
            eval,
            report,
            author,
        )
        .await
    }

    async fn rollback(
        &self,
        target_revision: u64,
        base_revision: u64,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let _serial = self.apply_lock.lock().await;
        let (eval, report) = self
            .evaluate_rollback(target_revision, base_revision)
            .await?;
        if !eval.valid {
            return Err(ControlError::Invalid(Box::new(report)));
        }
        self.commit_and_activate(
            CommitKind::Rollback {
                base: base_revision,
                target: target_revision,
            },
            eval,
            report,
            author,
        )
        .await
    }

    async fn run_synthetic_check(
        &self,
        request: &SyntheticCheckRequest,
        actor: &str,
    ) -> Result<SyntheticCheckResult, ControlError> {
        self.synthetic_check(request, actor).await
    }

    async fn describe_proposed_outputs(
        &self,
        proposal: &ConfigProposal,
    ) -> Result<Vec<ProposedOutput>, ControlError> {
        // The proposed document, then each output it creates or changes built exactly as activation
        // would (through the egress guard; secrets are never resolved here).
        let (_, base) = self.current_document().await?;
        let eval = self.evaluate(&base, &proposal.changes).await;
        let Some(config) = eval.config else {
            return Ok(Vec::new());
        };
        let ids: BTreeSet<String> = proposal
            .changes
            .iter()
            .filter_map(|c| match c {
                ConfigChange::CreateOutput { definition } => definition
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                ConfigChange::ReplaceOutput { id, .. }
                | ConfigChange::SetOutputEnabled { id, .. } => Some(id.clone()),
                _ => None,
            })
            .collect();
        let egress = crate::wiring::egress_guard(&config).map_err(ControlError::Unavailable)?;
        let mut out = Vec::new();
        for o in config
            .outputs
            .iter()
            .filter(|o| ids.contains(o.id.as_str()))
        {
            let deps = sfd_connectors::SinkDeps {
                egress: egress.clone(),
                secrets: Arc::new(sfd_connectors::InMemorySecretResolver::new()),
            };
            if let Ok(sink) = sfd_connectors::OutputSink::from_value(o.definition.clone(), deps) {
                let d = crate::wiring::describe_sinks(&[Arc::new(sink)]);
                if let Some(d) = d.first() {
                    out.push(ProposedOutput {
                        id: o.id.to_string(),
                        description: output_description(d),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn external_links(&self) -> Result<Vec<ExternalLink>, ControlError> {
        Ok(self.active().config.web.links.clone())
    }

    fn event_tail_available(&self) -> bool {
        self.tap.get().is_some_and(|t| t.config().enabled)
    }

    async fn subscribe_event_tail(
        &self,
        filter: &EventTailFilter,
        limits: &EventTailLimits,
    ) -> Result<EventTailSubscription, ControlError> {
        crate::tap::subscribe(&self.tap, self.clock.clone(), filter, limits).map_err(tail_error)
    }

    async fn external_assertions(
        &self,
        finding_id: &str,
    ) -> Result<Vec<sfd_api::control::ExternalAssertion>, ControlError> {
        let mut conn = self.store.read().await.map_err(cerr)?;
        let page = sfd_state::AuditLog::list_desc(
            &mut conn,
            &self.tenant,
            &sfd_state::AuditFilter {
                action_prefix: Some("finding.e".into()),
                target: Some(format!("finding/{finding_id}")),
                ..Default::default()
            },
            None,
            1000,
        )
        .await
        .map_err(cerr)?;
        let mut out: Vec<_> = page.items.iter().filter_map(external_assertion).collect();
        out.reverse();
        Ok(out)
    }

    async fn pending_external_assertions(
        &self,
        finding_ids: &[String],
    ) -> Result<std::collections::BTreeMap<String, u32>, ControlError> {
        let mut out = std::collections::BTreeMap::new();
        for id in finding_ids.iter().take(500) {
            let n = self
                .external_assertions(id)
                .await?
                .iter()
                .filter(|a| is_pending_assertion(a))
                .count();
            if n > 0 {
                out.insert(id.clone(), n as u32);
            }
        }
        Ok(out)
    }

    async fn widening(
        &self,
        current: &Value,
        proposed: &Value,
    ) -> Result<Option<Vec<sfd_api::analysis::EgressWidening>>, ControlError> {
        Ok(Some(crate::widening::widening(current, proposed)))
    }

    async fn egress_policy(&self) -> Result<EgressPolicyView, ControlError> {
        let (revision, doc) = self.current_document().await?;
        Ok(EgressPolicyView {
            revision,
            network_mode: doc
                .pointer("/runtime/network_mode")
                .and_then(Value::as_str)
                .unwrap_or("local-only")
                .to_owned(),
            allow: doc
                .pointer("/egress/allow")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        })
    }

    async fn validate_egress(
        &self,
        proposal: &EgressProposal,
    ) -> Result<EgressValidation, ControlError> {
        Ok(self.evaluate_egress(proposal).await?.1)
    }

    async fn apply_egress(
        &self,
        proposal: &EgressProposal,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let _serial = self.apply_lock.lock().await;
        let (eval, v) = self.evaluate_egress(proposal).await?;
        if !eval.valid {
            return Err(ControlError::Invalid(Box::new(v.report)));
        }
        self.commit_and_activate(
            CommitKind::New {
                base: proposal.base_revision,
            },
            eval,
            v.report,
            author,
        )
        .await
    }

    async fn event_tail_snapshot(
        &self,
        filter: &EventTailFilter,
        limit: u32,
        limits: &EventTailLimits,
    ) -> Result<Vec<TailEvent>, ControlError> {
        crate::tap::snapshot(&self.tap, filter, limit, limits).map_err(tail_error)
    }

    async fn config_types(
        &self,
        kind: ConfigTypeKind,
    ) -> Result<Vec<ConfigTypeView>, ControlError> {
        Ok(crate::schema::config_types(kind))
    }

    async fn validate_rollback(
        &self,
        target_revision: u64,
        base_revision: u64,
    ) -> Result<ValidationReport, ControlError> {
        Ok(self
            .evaluate_rollback(target_revision, base_revision)
            .await?
            .1)
    }

    async fn test_source(
        &self,
        source_id: &str,
        request: &SourceTestRequest,
        actor: &str,
    ) -> Result<SourceTestResult, ControlError> {
        let active = self.active();
        let Some(s) = active.config.sources.iter().find(|s| s.id == source_id) else {
            return Err(ControlError::NotFound {
                kind: "source".into(),
                id: source_id.into(),
            });
        };
        let max = request.max_events.clamp(1, 50) as usize;
        let timeout = Duration::from_secs(u64::from(request.timeout_seconds.clamp(1, 30)));
        let started = std::time::Instant::now();
        let result = match &s.transport {
            // Push sources cannot be read on demand, and reading a Kafka topic or NATS stream for a
            // test would consume or disturb it: show what the source actually received.
            SourceTransport::Http(_)
            | SourceTransport::Otlp(_)
            | SourceTransport::Syslog(_)
            | SourceTransport::Kafka(_)
            | SourceTransport::Nats(_) => {
                // A push source cannot be read on demand: show the most recent normalised events it
                // actually received, from the live event view.
                self.push_source_sample(s, max, started)
            }
            SourceTransport::Prometheus(_) => {
                let Some(q) = active
                    .query_sources
                    .iter()
                    .find(|q| q.describe().id.as_str() == source_id)
                else {
                    return Err(ControlError::Unavailable(format!(
                        "source {source_id} is not running (disabled?)"
                    )));
                };
                match tokio::time::timeout(timeout, q.check_health()).await {
                    Ok(Ok(())) => {
                        use sfd_plugins::QueryProvider;
                        let caps = q.capabilities().await;
                        SourceTestResult {
                            ok: true,
                            connected: true,
                            message: format!(
                                "connected; {} query capabilities (federated source: no events)",
                                caps.len()
                            ),
                            duration_ms: started.elapsed().as_millis() as u64,
                            sample: caps
                                .iter()
                                .take(max)
                                .map(|c| json!({"capability": c.name.to_string()}))
                                .collect(),
                            redacted_fields: Vec::new(),
                            schema: BTreeMap::new(),
                        }
                    }
                    Ok(Err(e)) => failed(started, &e.to_string()),
                    Err(_) => failed(started, "timed out"),
                }
            }
            SourceTransport::Jsonl(c) => {
                let id = SourceId::new(s.id.clone()).map_err(internal)?;
                let mut cfg = c.clone();
                cfg.mode = JsonlMode::Bounded;
                match JsonlSource::new(id, cfg) {
                    Err(e) => failed(started, &e.to_string()),
                    Ok(src) => {
                        let stop = tokio_util::sync::CancellationToken::new();
                        let sink = Arc::new(SampleSink {
                            events: std::sync::Mutex::new(Vec::new()),
                            max,
                            stop: stop.clone(),
                        });
                        let ctx = SourceContext {
                            tenant_id: self.tenant.clone(),
                            clock: self.clock.clone(),
                            default_classification: s.default_classification.into(),
                            resume: Vec::new(),
                            shutdown: stop.clone(),
                        };
                        let run = Box::new(src).run(ctx, sink.clone());
                        let outcome = tokio::time::timeout(timeout, run).await;
                        stop.cancel();
                        let events = sink
                            .events
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        let mut redacted = BTreeSet::new();
                        let mut schema = BTreeMap::new();
                        let sample: Vec<Value> = events
                            .iter()
                            .map(|e| redact_event(e, &mut redacted, &mut schema))
                            .collect();
                        let (ok, message) = match outcome {
                            Ok(Ok(())) => (true, format!("read {} event(s)", sample.len())),
                            Ok(Err(e)) => (false, e.to_string()),
                            Err(_) if !sample.is_empty() => (
                                true,
                                format!("read {} event(s) before the timeout", sample.len()),
                            ),
                            Err(_) => (false, "timed out before any event was read".into()),
                        };
                        SourceTestResult {
                            ok,
                            connected: ok,
                            message,
                            duration_ms: started.elapsed().as_millis() as u64,
                            sample,
                            redacted_fields: redacted.into_iter().collect(),
                            schema,
                        }
                    }
                }
            }
        };
        let mut tx = self
            .store
            .begin_write_as("daemon.control")
            .await
            .map_err(internal)?;
        AuditLog::append(
            &mut tx,
            &self.tenant,
            NewAuditRecord::new(
                actor,
                "source.test",
                format!("source/{source_id}"),
                json!({"ok": result.ok, "events": result.sample.len()}),
            ),
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(result)
    }

    async fn test_output(
        &self,
        output_id: &str,
        actor: &str,
    ) -> Result<OutputTestResult, ControlError> {
        let active = self.active();
        let Some(sink) = active
            .sinks
            .iter()
            .find(|s| sfd_plugins::Sink::id(&***s).as_str() == output_id)
        else {
            return Err(ControlError::NotFound {
                kind: "output".into(),
                id: output_id.into(),
            });
        };
        let r = sfd_findings::send_test_delivery(
            &self.store,
            &self.tenant,
            &**sink,
            &self.deployment_id,
            &TokioTimer,
            Duration::from_secs(20),
            actor,
        )
        .await
        .map_err(internal)?;
        Ok(match r {
            sfd_findings::TestDeliveryOutcome::Delivered { receipt } => OutputTestResult {
                outcome: OutputTestOutcome::Delivered,
                retryable: None,
                message: receipt.detail,
                external_id: receipt.external_id,
                external_url: receipt.external_url,
            },
            sfd_findings::TestDeliveryOutcome::Failed { retryable, message } => OutputTestResult {
                outcome: OutputTestOutcome::Failed,
                retryable: Some(retryable),
                message: Some(message),
                external_id: None,
                external_url: None,
            },
            sfd_findings::TestDeliveryOutcome::TimedOut => OutputTestResult {
                outcome: OutputTestOutcome::TimedOut,
                retryable: Some(true),
                message: None,
                external_id: None,
                external_url: None,
            },
        })
    }

    async fn validate_monitor(
        &self,
        monitor_id: &str,
        definition: Option<&Value>,
    ) -> Result<MonitorValidation, ControlError> {
        if definition.is_some() {
            return Ok(MonitorValidation {
                valid: false,
                issues: vec![issue(
                    "monitors",
                    "manually authored monitors are not supported in this build; pack monitors \
                     are validated with their pack",
                )],
                plan: None,
                dependencies: Vec::new(),
            });
        }
        let active = self.active();
        let Some(m) = active.monitors.iter().find(|m| m.id == monitor_id) else {
            return Err(ControlError::NotFound {
                kind: "monitor".into(),
                id: monitor_id.into(),
            });
        };
        let available = active.config.available_kinds();
        let pack_enabled = active.packs.iter().any(|p| p.id == m.pack_id && p.enabled);
        let mut deps = vec![MonitorDependency {
            kind: "pack".into(),
            id: m.pack_id.clone(),
            satisfied: pack_enabled,
        }];
        deps.extend(m.requires.iter().map(|k| MonitorDependency {
            kind: "event_kind".into(),
            id: k.clone(),
            satisfied: available.iter().any(|a| a.as_str() == k),
        }));
        Ok(MonitorValidation {
            valid: true,
            issues: deps
                .iter()
                .filter(|d| !d.satisfied)
                .map(|d| ValidationIssue {
                    level: IssueLevel::Warning,
                    path: format!("monitors[{monitor_id}]"),
                    message: format!("{} {} is not available", d.kind, d.id),
                })
                .collect(),
            plan: Some(m.plan.clone()),
            dependencies: deps,
        })
    }

    fn routing(&self) -> sfd_findings::RoutingPolicy {
        self.active().routing.clone()
    }

    fn deployment_id(&self) -> Option<String> {
        Some(self.deployment_id.clone())
    }

    fn metrics(&self) -> Vec<MetricFamily> {
        metrics(&self.health.snapshot(), &self.active())
    }

    fn subscribe_health(&self) -> broadcast::Receiver<HealthChange> {
        self.health_tx.subscribe()
    }
}

fn failed(started: std::time::Instant, message: &str) -> SourceTestResult {
    SourceTestResult {
        ok: false,
        connected: false,
        message: message.chars().take(500).collect(),
        duration_ms: started.elapsed().as_millis() as u64,
        sample: Vec::new(),
        redacted_fields: Vec::new(),
        schema: BTreeMap::new(),
    }
}

fn map_status(s: &str) -> CoverageStatus {
    match s {
        "full" => CoverageStatus::Full,
        "degraded" => CoverageStatus::Degraded,
        "cannot_run" => CoverageStatus::Blind,
        _ => CoverageStatus::Unknown,
    }
}

fn install_status_by_pack(cov: &Value) -> BTreeMap<String, CoverageStatus> {
    cov.get("packs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some((
                p.get("pack_id")?.as_str()?.to_owned(),
                map_status(p.get("status")?.as_str()?),
            ))
        })
        .collect()
}

fn install_status_by_component(cov: &Value) -> BTreeMap<String, CoverageStatus> {
    let mut m = BTreeMap::new();
    for p in cov
        .get("packs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let pack = p.get("pack_id").and_then(Value::as_str).unwrap_or("");
        for c in p
            .get("components")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(id), Some(st)) = (
                c.get("component").and_then(Value::as_str),
                c.get("status").and_then(Value::as_str),
            ) {
                m.insert(format!("{pack}/{id}"), map_status(st));
            }
        }
    }
    m
}

fn fam(
    name: &str,
    help: &str,
    kind: MetricKind,
    samples: Vec<(Vec<(&str, String)>, f64)>,
) -> MetricFamily {
    MetricFamily {
        name: name.to_owned(),
        help: help.to_owned(),
        kind,
        samples: samples
            .into_iter()
            .map(|(l, v)| MetricSample {
                labels: l.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
                value: v,
            })
            .collect(),
    }
}

fn metrics(h: &HealthSnapshot, active: &RuntimeInfo) -> Vec<MetricFamily> {
    use MetricKind::{Counter, Gauge};
    let p = &h.pipeline.metrics;
    let mut out = Vec::new();
    let pipe = [
        (
            "sfd_pipeline_events_processed_total",
            "Events handed to processors.",
            Counter,
            p.events_processed,
        ),
        (
            "sfd_pipeline_duplicates_skipped_total",
            "Events skipped as already processed.",
            Counter,
            p.duplicates_skipped,
        ),
        (
            "sfd_pipeline_late_events_total",
            "Events behind their source's watermark.",
            Counter,
            p.late_events,
        ),
        (
            "sfd_pipeline_dead_lettered_total",
            "Messages dead-lettered.",
            Counter,
            p.dead_lettered,
        ),
        (
            "sfd_pipeline_processing_failures_total",
            "Batches rolled back.",
            Counter,
            p.processing_failures,
        ),
        (
            "sfd_pipeline_fetch_failures_total",
            "Failed fetches from the events stream.",
            Counter,
            p.fetch_failures,
        ),
        (
            "sfd_pipeline_sink_accepted_total",
            "Events stored in the events stream by sources.",
            Counter,
            p.sink_accepted,
        ),
        (
            "sfd_pipeline_sink_overloaded_total",
            "Batches refused because the stream was full.",
            Counter,
            p.sink_overloaded,
        ),
        (
            "sfd_pipeline_consumer_lag",
            "Messages waiting in the stream consumer.",
            Gauge,
            p.consumer_lag,
        ),
        (
            "sfd_pipeline_open_data_gaps",
            "Sources idle beyond their idle timeout.",
            Gauge,
            h.pipeline.open_data_gaps,
        ),
        (
            "sfd_pipeline_consumer_ack_pending",
            "Deliveries outstanding (fetched, not yet settled).",
            Gauge,
            p.consumer_ack_pending,
        ),
        (
            "sfd_pipeline_in_order_recoveries_total",
            "In-order recoveries that made outstanding deliveries redeliverable in stream order.",
            Counter,
            p.in_order_recoveries,
        ),
        (
            "sfd_pipeline_in_order_recovery_failures_total",
            "In-order recoveries that failed (JetStream needs nats-server 2.14+).",
            Counter,
            p.in_order_recovery_failures,
        ),
        (
            "sfd_pipeline_recovered_outstanding",
            "Deliveries the last in-order recovery found outstanding.",
            Gauge,
            p.recovered_outstanding,
        ),
        (
            "sfd_pipeline_idle_flushes_total",
            "All-idle low-watermark flushes committed.",
            Counter,
            p.idle_flushes,
        ),
        (
            "sfd_pipeline_held",
            "Messages held for stream order behind an older outstanding one.",
            Gauge,
            p.held,
        ),
        (
            "sfd_pipeline_held_oldest_ms",
            "Age of the oldest held message, milliseconds (0: none held).",
            Gauge,
            p.held_oldest_ms,
        ),
        (
            "sfd_pipeline_order_outstanding",
            "Deliveries outstanding in the order gate.",
            Gauge,
            p.order_outstanding,
        ),
        (
            "sfd_pipeline_idle_sources",
            "Sources treated as idle (they no longer hold the low watermark back).",
            Gauge,
            p.idle_sources,
        ),
        (
            "sfd_pipeline_watermark_sources",
            "Sources with watermark state.",
            Gauge,
            p.watermark_sources,
        ),
        (
            "sfd_pipeline_low_watermark_unix_ms",
            "The low watermark, Unix milliseconds (0: none yet).",
            Gauge,
            p.low_watermark_unix_ms,
        ),
        (
            "sfd_pipeline_future_events_total",
            "Processed events dated beyond ingest time plus the future-event bound.",
            Counter,
            p.future_events,
        ),
        (
            "sfd_pipeline_watermark_ahead_of_clock_ms",
            "How far the most advanced watermark is ahead of the clock, milliseconds.",
            Gauge,
            p.watermark_ahead_of_clock_ms,
        ),
        (
            "sfd_pipeline_processor_budget_exceeded_total",
            "Processor calls past their time budget (transaction rolled back).",
            Counter,
            p.processor_budget_exceeded,
        ),
        (
            "sfd_pipeline_sink_rejected_events_total",
            "Records the events stream could never store, skipped.",
            Counter,
            p.sink_rejected_events,
        ),
        (
            "sfd_pipeline_dedupe_position_resets_total",
            "Times the dedupe position was reset because the events stream was re-created.",
            Counter,
            p.dedupe_position_resets,
        ),
        (
            "sfd_pipeline_id_dedupe_rows_total",
            "Processed-id rows written by per-source id dedupe.",
            Counter,
            p.id_dedupe_rows,
        ),
        (
            "sfd_pipeline_coverage_gap_events_total",
            "Events skipped by a processor over its time budget (durable coverage gaps).",
            Counter,
            p.coverage_gap_events,
        ),
        (
            "sfd_pipeline_coverage_gap_skips_total",
            "Processor skips recorded as coverage gaps.",
            Counter,
            p.coverage_gap_skips,
        ),
        (
            "sfd_pipeline_processors_stuck",
            "Processors past their hard ceiling now.",
            Gauge,
            p.processors_stuck,
        ),
    ];
    for (n, help, k, v) in pipe {
        out.push(MetricFamily::single(n, help, k, v as f64));
    }
    if let Some(c) = h
        .investigations
        .as_ref()
        .and_then(|v| v.pointer("/metrics/counters"))
        .and_then(Value::as_object)
    {
        out.push(fam(
            "sfd_investigation_events_24h",
            "Investigation orchestrator counters over the last 24 hours, by counter name.",
            Gauge,
            c.iter()
                .filter_map(|(k, v)| {
                    Some((
                        vec![("counter", k.trim_start_matches("inv/").to_owned())],
                        v.as_f64()?,
                    ))
                })
                .collect(),
        ));
        let mut specialists = Vec::new();
        let mut tokens = Vec::new();
        let mut durations = Vec::new();
        for (k, v) in c {
            let Some(v) = v.as_f64() else { continue };
            let Some(rest) = k.trim_start_matches("inv/").strip_prefix("swarm/") else {
                continue;
            };
            let parts: Vec<&str> = rest.split('/').collect();
            match parts.as_slice() {
                ["specialist", role, status] => specialists.push((
                    vec![
                        ("role", (*role).to_owned()),
                        ("status", (*status).to_owned()),
                    ],
                    v,
                )),
                ["tokens", role, direction] => tokens.push((
                    vec![
                        ("role", (*role).to_owned()),
                        ("direction", (*direction).to_owned()),
                    ],
                    v,
                )),
                ["duration_ms", role] => durations.push((vec![("role", (*role).to_owned())], v)),
                ["lead", decision] => specialists.push((
                    vec![
                        ("role", "lead".to_owned()),
                        ("status", (*decision).to_owned()),
                    ],
                    v,
                )),
                _ => {}
            }
        }
        for (name, help, samples) in [
            (
                "sfd_investigation_swarm_specialists_24h",
                "Swarm specialist outcomes over the last 24 hours, by role and status (the lead by its decision).",
                specialists,
            ),
            (
                "sfd_investigation_swarm_tokens_24h",
                "Tokens used by swarm specialists over the last 24 hours, by role and direction.",
                tokens,
            ),
            (
                "sfd_investigation_swarm_duration_ms_24h",
                "Wall time of swarm specialists' calls over the last 24 hours in milliseconds, by role.",
                durations,
            ),
        ] {
            if !samples.is_empty() {
                out.push(fam(name, help, Gauge, samples));
            }
        }
    }
    if let Some(m) = &h.finding_engine {
        for (n, help, v) in [
            (
                "sfd_findings_future_refused_total",
                "Observations the finding engine refused: dated beyond the future bound.",
                m.future_refused,
            ),
            (
                "sfd_findings_stale_ignored_total",
                "Observations for a closed finding that were not newer than it.",
                m.stale_ignored,
            ),
            (
                "sfd_findings_observed_time_repairs_total",
                "Observed-time repair revisions the finding engine wrote.",
                m.observed_time_repairs,
            ),
            (
                "sfd_findings_dispositions_cleared_total",
                "Likely-benign dispositions the finding engine cleared (a later observation broke a rule, or the finding reopened).",
                m.dispositions_cleared,
            ),
        ] {
            out.push(MetricFamily::single(n, help, Counter, v as f64));
        }
    }
    if let Some(m) = &h.operational_context {
        for (n, help, v) in [
            (
                "sfd_context_change_records_stored_total",
                "Change records stored from ops.change events of sources trusted for context.",
                m.stored,
            ),
            (
                "sfd_context_change_records_replaced_total",
                "Change records replaced by a later event with the same change id.",
                m.replaced,
            ),
            (
                "sfd_context_change_events_ignored_untrusted_total",
                "ops.change events ignored because their source is not trusted for context.",
                m.ignored_untrusted_source,
            ),
            (
                "sfd_context_change_events_rejected_total",
                "ops.change events from a trusted source that are not a valid change record.",
                m.rejected_invalid,
            ),
            (
                "sfd_context_change_records_evicted_total",
                "Change records evicted to keep the tenant within its bound.",
                m.evicted,
            ),
        ] {
            out.push(MetricFamily::single(n, help, Counter, v as f64));
        }
    }
    for name in [
        "sfd_knowledge_lookups_total",
        "sfd_knowledge_loads_total",
        "sfd_knowledge_breaker_trips_total",
    ] {
        let samples: Vec<_> = h
            .knowledge
            .iter()
            .filter(|(n, ..)| n == name)
            .map(|(_, source, result, v)| {
                let mut labels = vec![("source".to_owned(), source.clone())];
                if !result.is_empty() {
                    labels.push(("result".to_owned(), result.clone()));
                }
                sfd_api::control::MetricSample {
                    labels,
                    value: *v as f64,
                }
            })
            .collect();
        if !samples.is_empty() {
            out.push(MetricFamily {
                name: name.to_owned(),
                help: match name {
                    "sfd_knowledge_lookups_total" => "Knowledge lookups by source and result (hit, miss, withheld, unavailable, rate_limited).",
                    "sfd_knowledge_loads_total" => "Knowledge dataset loads by source and result.",
                    _ => "Times a knowledge source's live-lookup breaker opened.",
                }
                .to_owned(),
                kind: Counter,
                samples,
            });
        }
    }
    if let Some(free) = h.disk_free_bytes {
        out.push(MetricFamily::single(
            "sfd_store_disk_free_bytes",
            "Free bytes on the data directory's volume.",
            Gauge,
            free as f64,
        ));
    }
    let src = |f: fn(&sfd_ingest::IngestMetricsSnapshot) -> u64| {
        h.sources
            .iter()
            .map(|s| (vec![("source", s.id.clone())], f(&s.metrics) as f64))
            .collect::<Vec<_>>()
    };
    out.push(fam(
        "sfd_source_records_received_total",
        "Input records seen.",
        Counter,
        src(|m| m.records_received),
    ));
    out.push(fam(
        "sfd_source_records_rejected_total",
        "Records that could not be normalised.",
        Counter,
        src(|m| m.records_rejected),
    ));
    out.push(fam(
        "sfd_source_events_accepted_total",
        "Events newly accepted.",
        Counter,
        src(|m| m.events_accepted),
    ));
    out.push(fam(
        "sfd_source_event_time_adjusted_total",
        "Events whose time was beyond the future-event bound and set to the ingest time.",
        Counter,
        src(|m| m.event_time_adjusted),
    ));
    out.push(fam(
        "sfd_source_push_requests_rejected_total",
        "Push requests refused (unauthenticated, malformed, too large).",
        Counter,
        src(|m| m.push_requests_rejected),
    ));
    out.push(fam(
        "sfd_source_push_retry_responses_total",
        "Push requests answered as overloaded (429/503).",
        Counter,
        src(|m| m.push_retry_responses),
    ));
    out.push(fam(
        "sfd_source_restarts_total",
        "Source restarts.",
        Counter,
        h.sources
            .iter()
            .map(|s| (vec![("source", s.id.clone())], s.restarts as f64))
            .collect(),
    ));
    let snap = active.stage.metrics().snapshot();
    let plug = |f: fn(&sfd_intel::PluginCountersSnapshot) -> u64| {
        snap.detectors
            .iter()
            .map(|(id, c)| (id, "detector", c))
            .chain(snap.correlators.iter().map(|(id, c)| (id, "correlator", c)))
            .map(|(id, kind, c)| {
                (
                    vec![
                        ("plugin", id.to_string()),
                        ("kind", kind.to_owned()),
                        (
                            "pack",
                            c.pack_id
                                .as_ref()
                                .map(|p| p.to_string())
                                .unwrap_or_default(),
                        ),
                    ],
                    f(c) as f64,
                )
            })
            .collect::<Vec<_>>()
    };
    out.push(fam(
        "sfd_intel_plugin_batches_total",
        "Batches a plugin ran.",
        Counter,
        plug(|c| c.batches_run),
    ));
    out.push(fam(
        "sfd_intel_plugin_observations_total",
        "New observations a plugin produced.",
        Counter,
        plug(|c| c.observations_new),
    ));
    out.push(fam(
        "sfd_intel_plugin_failures_total",
        "Failed plugin batches.",
        Counter,
        plug(|c| c.failures),
    ));
    for (name, help, f) in [
        (
            "sfd_intel_plugin_future_drafts_rejected_total",
            "Drafts refused: window beyond the clock plus the future bound.",
            (|c: &sfd_intel::PluginCountersSnapshot| c.future_drafts_rejected)
                as fn(&sfd_intel::PluginCountersSnapshot) -> u64,
        ),
        (
            "sfd_intel_plugin_drafts_dropped_total",
            "Drafts dropped beyond the draft or output budget.",
            |c| c.drafts_dropped,
        ),
        (
            "sfd_intel_plugin_timeouts_total",
            "Plugin calls over the stage's call ceiling (batch skipped, coverage gap).",
            |c| c.timeouts,
        ),
        (
            "sfd_intel_plugin_slow_calls_total",
            "Plugin calls over the slow-call threshold.",
            |c| c.slow_calls,
        ),
        (
            "sfd_intel_plugin_dedupe_keys_scoped_total",
            "Plugin dedupe keys prefixed with the plugin id.",
            |c| c.dedupe_keys_scoped,
        ),
        (
            "sfd_intel_plugin_future_events_withheld_total",
            "Events withheld from a plugin: dated beyond their source's future bound (gap).",
            |c| c.future_events_withheld,
        ),
        (
            "sfd_intel_plugin_state_discarded_total",
            "Plugin batches whose state writes were discarded (a draft refused or dropped).",
            |c| c.state_discarded,
        ),
        (
            "sfd_intel_plugin_deadline_skips_total",
            "Plugin batches skipped because the processor deadline was near (coverage gap).",
            |c| c.deadline_skips,
        ),
    ] {
        out.push(fam(name, help, Counter, plug(f)));
    }
    if let Some(i) = &h.intel {
        let mut samples = Vec::new();
        for p in &i.plugins {
            if let Some(by_kind) = p
                .diagnostics
                .as_ref()
                .and_then(|d| d.get("errors_by_kind"))
                .and_then(Value::as_object)
            {
                for (kind, n) in by_kind {
                    if let Some(n) = n.as_f64() {
                        samples.push((
                            vec![
                                ("detector", p.id.to_string()),
                                (
                                    "pack",
                                    p.pack_id
                                        .as_ref()
                                        .map(|x| x.to_string())
                                        .unwrap_or_default(),
                                ),
                                ("kind", kind.clone()),
                            ],
                            n,
                        ));
                    }
                }
            }
        }
        out.push(fam(
            "sfd_rules_errors_total",
            "Rule errors counted by rule detectors, by kind (cost budgets: rules skipped).",
            Counter,
            samples,
        ));
    }
    out.push(fam(
        "sfd_intel_plugin_missed_inputs_total",
        "Inputs a plugin permanently missed.",
        Counter,
        plug(|c| c.missed_inputs),
    ));
    if let Some(t) = &h.store {
        let per = |f: fn(&sfd_state::telemetry::OwnerSnapshot) -> f64| {
            t.writers
                .iter()
                .map(|o| (vec![("owner", o.owner.clone())], f(o)))
                .collect::<Vec<_>>()
        };
        out.push(fam(
            "sfd_store_write_transactions_total",
            "Write transactions by owner.",
            Counter,
            per(|o| o.count as f64),
        ));
        out.push(fam(
            "sfd_store_write_hold_seconds_total",
            "Time the writer was held, by owner.",
            Counter,
            per(|o| o.hold.total_us as f64 / 1e6),
        ));
        out.push(fam(
            "sfd_store_write_hold_seconds_max",
            "Longest writer hold, by owner.",
            Gauge,
            per(|o| o.hold.max_us as f64 / 1e6),
        ));
        out.push(fam(
            "sfd_store_write_hold_p99_seconds",
            "p99 writer hold (histogram bin bound), by owner.",
            Gauge,
            t.writers
                .iter()
                .map(|o| {
                    (
                        vec![("owner", o.owner.clone())],
                        crate::maintenance::p99_us(&t.histogram_bounds_us, &o.hold.histogram)
                            as f64
                            / 1e6,
                    )
                })
                .collect(),
        ));
        out.push(fam(
            "sfd_store_write_wait_seconds_total",
            "Time spent waiting for the writer, by owner.",
            Counter,
            per(|o| o.wait.total_us as f64 / 1e6),
        ));
        out.push(fam(
            "sfd_store_waiters",
            "Callers waiting for the writer or a reader.",
            Gauge,
            vec![
                (vec![("kind", "write".to_owned())], t.write_waiters as f64),
                (vec![("kind", "read".to_owned())], t.read_waiters as f64),
            ],
        ));
        out.push(fam(
            "sfd_store_wal_bytes",
            "Size of the write-ahead log.",
            Gauge,
            vec![(vec![], t.wal_bytes.unwrap_or(0) as f64)],
        ));
    }
    if let Some(d) = &h.delivery {
        let per = |f: fn(&sfd_findings::SinkHealth) -> f64| {
            d.sinks
                .iter()
                .map(|s| (vec![("sink", s.sink_id.to_string())], f(s)))
                .collect::<Vec<_>>()
        };
        out.push(fam(
            "sfd_delivery_pending",
            "Deliveries waiting.",
            Gauge,
            per(|s| s.pending as f64),
        ));
        out.push(fam(
            "sfd_delivery_dead",
            "Dead-lettered deliveries.",
            Gauge,
            per(|s| s.dead as f64),
        ));
        out.push(fam(
            "sfd_delivery_delivered",
            "Delivered deliveries.",
            Gauge,
            per(|s| s.delivered as f64),
        ));
        out.push(fam(
            "sfd_delivery_attempts_total",
            "Delivery attempts since start.",
            Counter,
            per(|s| s.counters.attempts as f64),
        ));
        out.push(fam(
            "sfd_delivery_retries_total",
            "Retried deliveries since start.",
            Counter,
            per(|s| s.counters.retries as f64),
        ));
        out.push(fam(
            "sfd_delivery_breaker_open",
            "1 while the sink's circuit breaker is not closed.",
            Gauge,
            per(|s| {
                f64::from(u8::from(!matches!(
                    s.breaker,
                    sfd_findings::BreakerState::Closed
                )))
            }),
        ));
    }
    out.extend(crate::state_care::metrics(h));
    if !h.workers.is_empty() {
        out.extend(crate::workers::metric_families(&h.workers));
    }
    out
}

fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn tail_error(e: crate::tap::TailError) -> ControlError {
    match e {
        crate::tap::TailError::Filter(m) => ControlError::Invalid(Box::new(ValidationReport {
            valid: false,
            base_revision: None,
            issues: vec![issue("filter", &m)],
            changes: Vec::new(),
            coverage_impact: CoverageImpact::default(),
            restart_required: false,
        })),
        crate::tap::TailError::Unavailable(m) => ControlError::Unavailable(m),
    }
}

fn output_description(d: &sfd_connectors::SinkDescription) -> OutputDescription {
    OutputDescription {
        kind: d.kind.to_owned(),
        destination: d.destination.clone(),
        address_class: d.address_class.as_str().to_owned(),
        leaves_trust_boundary: d.leaves_trust_boundary,
        max_classification: crate::config::setting_name(&d.max_classification),
        on_exceed: crate::config::setting_name(&d.on_exceed),
        signed: d.signed,
    }
}

async fn no_longer_allowed(
    c: &DaemonConfig,
    resolver: Option<Arc<dyn sfd_connectors::egress::DnsResolver>>,
) -> Vec<BlockedDestination> {
    let Ok(guard) = crate::wiring::egress_guard_with(c, resolver) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for o in c.outputs.iter().filter(|o| o.enabled) {
        if let crate::wiring::OutputCheck::EgressRefused(reason) =
            crate::wiring::check_output_resolved(
                o.id.as_str(),
                &o.definition,
                &guard,
                Arc::new(sfd_connectors::InMemorySecretResolver::new()),
            )
            .await
        {
            out.push(BlockedDestination {
                component: "output".into(),
                id: o.id.to_string(),
                destination: output_destination(&o.definition),
                transport: "http".into(),
                reason,
            });
        }
    }
    let mut check_url = |component: &str, id: &str, url: &str, transport: &str| {
        if let Err(e) = guard.check(url) {
            out.push(BlockedDestination {
                component: component.into(),
                id: id.into(),
                destination: crate::config::url_origin(url).unwrap_or_else(|| url.into()),
                transport: transport.into(),
                reason: e.to_string(),
            });
        }
    };
    for s in c.sources.iter().filter(|s| s.enabled) {
        if let SourceTransport::Prometheus(v) = &s.transport
            && let Some(u) = v.get("endpoint").and_then(Value::as_str)
        {
            check_url("source", &s.id, u, "prometheus");
        }
    }
    if let Some(Ok(inf)) = c
        .inference
        .as_ref()
        .map(|v| sfd_inference::InferenceConfig::from_value(v.clone()))
    {
        for chk in
            sfd_inference::InferenceGateway::check_provider_egress_resolved(&inf, &guard).await
        {
            if let sfd_inference::gateway::EgressVerdict::Refused { field, detail } = chk.verdict {
                let endpoint = inf
                    .providers
                    .get(&chk.provider)
                    .map(|p| p.endpoint.clone())
                    .unwrap_or_default();
                out.push(BlockedDestination {
                    component: "inference_provider".into(),
                    id: chk.provider.clone(),
                    destination: crate::config::url_origin(&endpoint).unwrap_or(endpoint),
                    transport: "http".into(),
                    reason: format!("{field}: {detail}"),
                });
            }
        }
    }
    for s in c.sources.iter().filter(|s| s.enabled) {
        let (targets, transport) = match &s.transport {
            SourceTransport::Kafka(k) => (
                k.bootstrap.clone(),
                sfd_connectors::egress::Transport::kafka(k.tls.is_some()),
            ),
            SourceTransport::Nats(n) => (
                n.servers.clone(),
                sfd_connectors::egress::Transport::nats(n.tls.is_some()),
            ),
            _ => continue,
        };
        for t in targets {
            if let Err(e) = crate::config::egress_check_host(&guard, &t, &transport) {
                out.push(BlockedDestination {
                    component: "source".into(),
                    id: s.id.clone(),
                    destination: t.clone(),
                    transport: s.transport.type_name().into(),
                    reason: e,
                });
            }
        }
    }
    out
}

fn output_destination(def: &Value) -> String {
    ["endpoint", "api_base", "webhook_url", "url"]
        .iter()
        .find_map(|k| def.get(*k).and_then(Value::as_str))
        .map(|u| crate::config::url_origin(u).unwrap_or_else(|| u.to_owned()))
        .unwrap_or_else(|| "(see the output's configuration)".into())
}

const HELD_FOR_OPERATOR: &str = "protected finding: an operator must confirm it";

fn is_pending_assertion(a: &sfd_api::control::ExternalAssertion) -> bool {
    !a.applied && a.reason.as_deref() == Some(HELD_FOR_OPERATOR)
}

fn refusal_text(code: &str) -> String {
    match code {
        "source_does_not_accept_external_status" => {
            "refused: the source does not accept external status".into()
        }
        "no_revision_named" => "refused: the echo names no finding revision".into(),
        "no_status_signature_from_the_delivering_output" => {
            "refused: unauthenticated (no status signature from the delivering output)".into()
        }
        "status_signature_invalid_or_stale" => {
            "refused: unauthenticated (status signature invalid or stale)".into()
        }
        "status_signature_replayed" => "refused: replayed status signature".into(),
        other => format!("refused: {other}"),
    }
}

fn external_assertion(r: &sfd_state::AuditRecord) -> Option<sfd_api::control::ExternalAssertion> {
    let d = &r.detail;
    let revision = d.get("revision").and_then(Value::as_u64).unwrap_or(0) as u32;
    let output = d
        .get("sink_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| r.actor.strip_prefix("sink:").map(str::to_owned))
        .unwrap_or_default();
    match r.action.as_str() {
        "finding.echo" => {
            let status = d.get("external_status").and_then(Value::as_str)?;
            let refused = d.get("external_status_refused").and_then(Value::as_str);
            if refused == Some("needs_operator_confirmation") {
                return None;
            }
            Some(sfd_api::control::ExternalAssertion {
                at: r.recorded_at,
                channel: d
                    .get("channel")
                    .and_then(Value::as_str)
                    .unwrap_or("returned_event")
                    .to_owned(),
                output,
                asserted_status: status.to_owned(),
                revision,
                applied: d.get("external_status_applied").and_then(Value::as_bool) == Some(true),
                reason: refused.map(refusal_text),
            })
        }
        "finding.external_status_unauthenticated" => Some(sfd_api::control::ExternalAssertion {
            at: r.recorded_at,
            channel: d
                .get("channel")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            output,
            asserted_status: d
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            revision,
            applied: false,
            reason: Some(format!(
                "refused: unauthenticated ({})",
                d.get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("no verified origin")
            )),
        }),
        "finding.external_assertion"
            if d.get("needs_operator_confirmation")
                .and_then(Value::as_bool)
                != Some(true) =>
        {
            None
        }
        "finding.external_assertion" | "finding.external_status_refused" => {
            Some(sfd_api::control::ExternalAssertion {
                at: r.recorded_at,
                channel: r.actor.clone(),
                output,
                asserted_status: d
                    .get("asserted_status")
                    .or_else(|| d.get("action"))
                    .and_then(Value::as_str)
                    .unwrap_or("resolved")
                    .to_owned(),
                revision,
                applied: false,
                reason: Some(HELD_FOR_OPERATOR.into()),
            })
        }
        _ => None,
    }
}

fn cerr(e: impl std::fmt::Display) -> ControlError {
    ControlError::Internal(e.to_string())
}
