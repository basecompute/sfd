use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sfd_connectors::query::QueryDeps;
use sfd_connectors::query::prometheus::PrometheusQueryProvider;
use sfd_connectors::{OutputSink, SecretResolver, SinkDeps, SinkDescription};
use sfd_contracts::{SharedClock, SourceId, TenantId};
use sfd_core::source::{SharedEventSink, Source, SourceContext, SourceError};
use sfd_core::{
    EntityActivity, EventPipeline, EventProcessor, PipelineConfig, PipelineMetrics,
    WatermarkTracker, load_resume_positions,
};
use sfd_findings::{DeliveryWorker, RoutingPolicy, TokioTimer};
use sfd_ingest::{
    HttpIngest, HttpSource, IngestMetrics, JsonlMode, JsonlSource, LoopGuard, LoopbackOnly,
    OtlpSource, PushContext, SharedAuthorizer,
};
use sfd_intel::IntelStage;
use sfd_plugins::Sink;
use sfd_state::Store;
use sfd_stream::EventStream;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::config::{
    DaemonConfig, PIPELINE_CONSUMER, PushAuthentication, SourceConfig, SourceTransport,
    SupervisorConfig,
};
use crate::daemon::DaemonError;
use crate::health::{Components, HealthState, TaskState};
use crate::packs::{LoadedPacks, MonitorInfo, PackSummary};
use crate::wiring;

/// What a runtime needs from the host.
pub(crate) struct Host {
    pub file_secrets: crate::sections::SecretsConfig,
    pub file_only: crate::file_only::FileOnly,
    pub tenant: TenantId,
    pub clock: SharedClock,
    pub store: Store,
    pub stream: Arc<dyn EventStream>,
    pub sink: SharedEventSink,
    pub metrics: Arc<PipelineMetrics>,
    pub health: HealthState,
    pub fatal: CancellationToken,
    pub in_process: bool,
    pub deployment_id: String,
    pub ingest_slot: crate::api::IngestSlot,
    pub token_authorizer: SharedAuthorizer,
    pub source_metrics: std::sync::Mutex<std::collections::BTreeMap<String, Arc<IngestMetrics>>>,
    pub reconcile_counters: Arc<crate::reconcile::ReconcileCounters>,
    pub tap: crate::tap::TapSlot,
    pub analysis: Arc<crate::analysis::AnalysisHost>,
    pub workers: Arc<crate::workers::WorkerRegistry>,
    pub abort_guard: Arc<crate::abort_guard::AbortGuard>,
}

impl Host {
    /// The metrics of source `id` (created on first use).
    pub(crate) fn metrics_for(&self, id: &str) -> Arc<IngestMetrics> {
        self.source_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id.to_owned())
            .or_insert_with(|| Arc::new(IngestMetrics::new()))
            .clone()
    }
}

impl Host {
    pub(crate) fn fail(&self, message: String) {
        tracing::error!(error = %message, "fatal error; shutting down");
        self.health.with(|i| {
            if i.fatal.is_none() {
                i.fatal = Some(message);
            }
        });
        self.fatal.cancel();
    }
}

/// The displayable state of the running runtime (for the control plane and health).
pub(crate) struct RuntimeInfo {
    pub config: DaemonConfig,
    pub revision: u64,
    pub sinks: Vec<Arc<OutputSink>>,
    pub sink_descriptions: Vec<SinkDescription>,
    pub query_sources: Vec<Arc<PrometheusQueryProvider>>,
    pub packs: Vec<PackSummary>,
    pub monitors: Vec<MonitorInfo>,
    pub install_coverage: serde_json::Value,
    pub routing: RoutingPolicy,
    pub stage: Arc<IntelStage>,
    pub gateway: Option<sfd_inference::InferenceGateway>,
    pub orchestrator: Option<sfd_investigation::Orchestrator>,
    pub knowledge: Option<sfd_knowledge::KnowledgeService>,
}

/// Everything the runtime's tasks share.
pub(crate) struct Rt {
    pub config: DaemonConfig,
    pub tenant: TenantId,
    pub clock: SharedClock,
    pub store: Store,
    pub stream: Arc<dyn EventStream>,
    pub sink: SharedEventSink,
    pub metrics: Arc<PipelineMetrics>,
    pub health: HealthState,
    pub pipeline_config: PipelineConfig,
    pub host: Arc<Host>,
    pub drain_deadline: OnceLock<Instant>,
    pub in_process: bool,
    pub final_stop: AtomicBool,
    pub stage: Arc<IntelStage>,
    pub token_authorizer: SharedAuthorizer,
    pub loop_guard: LoopGuard,
    pub sink_ids: Vec<sfd_contracts::SinkId>,
    pub source_deps: SourceDeps,
    pub tap: Arc<sfd_core::tap::EventTap>,
    pub ops_context: sfd_core::OperationalContext,
}

impl Rt {
    fn fail(&self, message: String) {
        self.host.fail(message);
    }
}

/// A built, not yet running runtime.
pub(crate) struct Plan {
    pub config: DaemonConfig,
    pub secrets: Arc<dyn SecretResolver>,
    pub sinks: Vec<Arc<OutputSink>>,
    pub sink_descriptions: Vec<SinkDescription>,
    pub sink_cancel: CancellationToken,
    pub query_sources: Vec<Arc<PrometheusQueryProvider>>,
    pub packs: LoadedPacks,
    pub routing: RoutingPolicy,
    pub stage: Arc<IntelStage>,
    pub finding_engine: Arc<sfd_findings::FindingEngine>,
    pub ops_context: sfd_core::OperationalContext,
    pub worker: Arc<DeliveryWorker>,
    pub first_sources: Vec<(SourceConfig, BuiltSource)>,
    pub api_ingest: Option<(SourceConfig, HttpIngest)>,
    pub loop_guard: LoopGuard,
    pub source_deps: SourceDeps,
    pub blocked_outputs: Vec<(sfd_contracts::SinkId, String)>,
    pub analysis: Option<crate::analysis::AnalysisConfig>,
    pub gateway: Option<sfd_inference::InferenceGateway>,
    pub orchestrator: Option<sfd_investigation::Orchestrator>,
    pub knowledge: Option<sfd_knowledge::KnowledgeService>,
    pub analysis_warnings: Vec<String>,
    pub inference_issues: Vec<sfd_inference::gateway::ActivationIssue>,
    pub unresolved_investigators: Vec<(String, String)>,
    pub workers: Arc<crate::workers::WorkerSet>,
}

/// What building a plan needs (available before the stream is connected).
pub(crate) struct BuildContext<'a> {
    pub store: &'a Store,
    pub tenant: &'a TenantId,
    pub clock: &'a SharedClock,
    pub deployment_id: &'a str,
    pub reconcile_counters: &'a Arc<crate::reconcile::ReconcileCounters>,
    pub analysis: &'a crate::analysis::AnalysisHost,
    pub revision: u64,
    pub file_secrets: &'a crate::sections::SecretsConfig,
    pub file_only: &'a crate::file_only::FileOnly,
    pub workers: &'a crate::workers::WorkerRegistry,
}

impl Plan {
    /// Builds every component of `config` without starting anything.
    pub(crate) async fn build(
        ctx: &BuildContext<'_>,
        mut config: DaemonConfig,
    ) -> Result<Plan, DaemonError> {
        config.secrets = ctx.file_secrets.clone();
        ctx.file_only.apply(&mut config);
        let errors = config.validate_lenient_egress();
        if !errors.is_empty() {
            return Err(DaemonError::Config(errors.join("; ")));
        }
        let secrets = wiring::secret_resolver(&config);
        let egress = wiring::egress_guard_with(&config, ctx.analysis.resolver.clone())
            .map_err(DaemonError::Config)?;
        let (secrets_for_sources, egress_for_sources) = (secrets.clone(), egress.clone());
        let data_dir = config.data_dir();
        let sink_cancel = CancellationToken::new();
        let deps = SinkDeps {
            egress: egress.clone(),
            secrets: secrets.clone(),
        };
        let (sinks, blocked_outputs) = wiring::build_sinks_blocking(&config, &deps, &sink_cancel)
            .await
            .map_err(DaemonError::Outputs)?;
        let missing = wiring::check_signing_secrets(&config, &*secrets).await;
        if !missing.is_empty() {
            return Err(DaemonError::Outputs(missing.join("; ")));
        }
        let query_sources = wiring::build_query_sources(
            &config,
            &QueryDeps {
                egress,
                secrets: secrets.clone(),
                clock: ctx.clock.clone(),
            },
            &sink_cancel,
        )
        .map_err(DaemonError::Config)?;
        let mut packs = crate::packs::load_runtime(&config);
        if !packs.errors.is_empty() {
            return Err(DaemonError::Packs(packs.errors.join("; ")));
        }
        // A worker rule's findings must not carry an installed pack's id.
        let conflicts = crate::workers::findings_pack_conflicts(&config, &packs);
        if !conflicts.is_empty() {
            return Err(DaemonError::Config(conflicts.join("; ")));
        }
        packs.policies = crate::workers::merged_policies(&config, &packs.policies)
            .map_err(DaemonError::Config)?;
        let mut workers = ctx.workers.acquire(&config, &packs).await;
        let admin_routing = config.routing_policy().map_err(DaemonError::Config)?;
        let routing = packs.routing.clone().unwrap_or(admin_routing.clone());
        let analysis = crate::analysis::analysis_config(&config)
            .map_err(|e| DaemonError::Config(e.join("; ")))?;
        let mut analysis_warnings: Vec<String> = Vec::new();
        let mut unresolved_investigators: Vec<(String, String)> = Vec::new();
        let (gateway, inference_issues) = ctx
            .analysis
            .gateway_for(
                &config,
                analysis.as_ref(),
                ctx.revision,
                ctx.tenant,
                ctx.store,
                ctx.clock,
            )
            .await
            .map_err(DaemonError::Config)?;
        let knowledge = crate::knowledge::service(&config, ctx.tenant, ctx.store, ctx.clock)
            .map_err(DaemonError::Config)?;
        crate::sections::apply_incident_settings(ctx.store, ctx.tenant, &config.incidents)
            .await
            .map_err(|e| DaemonError::Config(format!("incidents: {e}")))?;
        let orchestrator = match (&analysis, &gateway) {
            (Some(a), Some(gw)) => {
                let investigators = packs
                    .compiled
                    .as_ref()
                    .map(|c| c.investigators())
                    .unwrap_or_else(|| sfd_investigation::Investigators::new(Default::default()));
                unresolved_investigators =
                    crate::analysis::unresolved_investigators(a, &investigators);
                for (subject, m) in &unresolved_investigators {
                    tracing::error!(investigator = %subject, "{m}");
                }
                if let Some(c) = &packs.compiled {
                    let offer = crate::analysis::offer(a, &query_sources).await;
                    for f in c.investigation_fit(&offer) {
                        analysis_warnings.extend(f.problems);
                    }
                }
                Some(
                    crate::analysis::orchestrator(
                        ctx.analysis,
                        a,
                        &config,
                        ctx.revision,
                        ctx.tenant,
                        ctx.store,
                        ctx.clock,
                        gw.clone(),
                        routing.clone(),
                        &query_sources,
                        investigators,
                        knowledge.clone(),
                    )
                    .map_err(DaemonError::Config)?,
                )
            }
            _ => None,
        };
        let hook = orchestrator
            .as_ref()
            .filter(|_| analysis.as_ref().is_some_and(|a| a.investigations.enabled))
            .map(|o| o.hook() as Arc<dyn sfd_findings::FindingHook>);
        let engine =
            wiring::finding_engine(&packs, admin_routing, hook).map_err(DaemonError::Packs)?;
        let finding_engine = engine.clone();
        let stage = match wiring::intel_stage(&config, &packs, workers.detectors(), engine.clone())
        {
            Ok(stage) => stage,
            // Never fatal for a worker: one the descriptor check did not catch is left out.
            Err(e) if workers.has_running() => {
                tracing::error!(error = %e, "the intelligence stage refused the worker \
                    detectors; building it without them (health: plugin.worker)");
                workers.refuse_all(&e);
                wiring::intel_stage(&config, &packs, Vec::new(), engine)
                    .map_err(DaemonError::Packs)?
            }
            Err(e) => return Err(DaemonError::Packs(e)),
        };
        let worker = Arc::new(
            DeliveryWorker::new(
                ctx.store.clone(),
                ctx.tenant.clone(),
                sinks
                    .iter()
                    .map(|s| s.clone() as Arc<dyn Sink>)
                    .chain(blocked_outputs.iter().map(|(id, reason)| {
                        Arc::new(wiring::BlockedSink {
                            id: id.clone(),
                            reason: reason.clone(),
                        }) as Arc<dyn Sink>
                    }))
                    .collect(),
                wiring::worker_config(&config, ctx.deployment_id),
                Arc::new(TokioTimer),
            )
            .map_err(|e| DaemonError::Outputs(format!("delivery worker: {e}")))?,
        );
        let sink_descriptions = wiring::describe_sinks(&sinks);
        let reconciler = Arc::new(
            crate::reconcile::Reconciler::new(
                ctx.store.clone(),
                ctx.tenant.clone(),
                routing.clone(),
                ctx.reconcile_counters.clone(),
            )
            .accepting_status_from(
                config
                    .sources
                    .iter()
                    .filter(|s| s.accept_external_status)
                    .map(|s| s.id.clone()),
            )
            .with_status_auth(crate::reconcile::StatusAuth {
                secrets: secrets.clone(),
                clock: ctx.clock.clone(),
                signing: config
                    .outputs
                    .iter()
                    .map(|o| {
                        let refs = o
                            .definition
                            .get("signing_secrets")
                            .and_then(serde_json::Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(serde_json::Value::as_str)
                            .filter_map(|r| sfd_connectors::SecretRef::parse(r).ok())
                            .collect();
                        (o.id.to_string(), refs)
                    })
                    .collect(),
            }),
        );
        let loop_guard = LoopGuard::new(ctx.deployment_id)
            .protect_kinds(
                packs
                    .protected_kinds
                    .iter()
                    .cloned()
                    // Worker detectors' kinds reach detection even with a (forged) marker.
                    .chain(workers.consumed_kinds()),
            )
            .with_reconciliation(reconciler)
            .with_external_refs(Arc::new(crate::reconcile::ExternalRefs::new(
                ctx.store.clone(),
                config.outputs.iter().map(|o| o.id.clone()).collect(),
            )));
        let pipeline_settings = config.pipeline.clone();
        ctx.workers.commit(&mut workers).await;
        let workers = Arc::new(workers);
        let config_context_sources = wiring::context_sources(&config);
        Ok(Plan {
            config,
            secrets,
            sinks,
            sink_descriptions,
            sink_cancel,
            query_sources,
            packs,
            routing,
            stage,
            finding_engine,
            ops_context: sfd_core::OperationalContext::new(config_context_sources),
            worker,
            first_sources: Vec::new(),
            api_ingest: None,
            loop_guard,
            blocked_outputs,
            source_deps: SourceDeps {
                secrets: secrets_for_sources,
                egress: egress_for_sources,
                data_dir,
                pipeline: pipeline_settings,
            },
            analysis,
            gateway,
            orchestrator,
            knowledge,
            analysis_warnings,
            inference_issues,
            unresolved_investigators,
            workers,
        })
    }

    pub(crate) async fn bind_sources(&mut self, host: &Host) -> Result<(), DaemonError> {
        let (tenant, clock, sink, token_authorizer) = (
            &host.tenant,
            &host.clock,
            &host.sink,
            &host.token_authorizer,
        );
        let config = &self.config;
        let mut first_sources = Vec::new();
        let mut api_ingest = None;
        {
            for s in config
                .sources
                .iter()
                .filter(|s| s.enabled && s.is_event_source())
            {
                if s.api_listener {
                    let mut s = s.clone();
                    apply_future_skew(&mut s, &config.pipeline);
                    let SourceTransport::Http(c) = &s.transport else {
                        continue;
                    };
                    let source_id = SourceId::new(s.id.clone())
                        .map_err(|e| DaemonError::Config(e.to_string()))?;
                    let push = PushContext {
                        tenant_id: tenant.clone(),
                        source_id,
                        clock: clock.clone(),
                        default_classification: s.default_classification.into(),
                        sink: sink.clone(),
                        authorizer: token_authorizer.clone(),
                        metrics: host.metrics_for(&s.id),
                    };
                    let ingest = HttpIngest::new(push, c.clone())
                        .map_err(|e| DaemonError::Source {
                            id: s.id.clone(),
                            message: e.to_string(),
                        })?
                        .with_loop_guard(self.loop_guard.clone());
                    api_ingest = Some((s.clone(), ingest));
                    continue;
                }
                match build_source(
                    s,
                    token_authorizer,
                    &self.loop_guard,
                    host.metrics_for(&s.id),
                    &self.source_deps,
                )
                .await
                {
                    Ok(b) => first_sources.push((s.clone(), b)),
                    Err(e) => {
                        return Err(DaemonError::Source {
                            id: s.id.clone(),
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
        self.first_sources = first_sources;
        self.api_ingest = api_ingest;
        Ok(())
    }

    /// Starts the pipeline, the delivery worker and the sources.
    pub(crate) async fn start(self, host: Arc<Host>, revision: u64) -> Runtime {
        let config = self.config;
        let health = host.health.clone();
        health.reset_runtime();
        health.with(|i| i.config_revision = Some(revision));
        for d in &self.sink_descriptions {
            tracing::info!(sink = %d.id, kind = d.kind, destination = %d.destination,
                address_class = ?d.address_class, leaves_trust_boundary = d.leaves_trust_boundary,
                max_classification = ?d.max_classification, "output configured");
        }
        for p in self.packs.enabled() {
            tracing::info!(pack = %p.id, version = %p.version, content_hash = %p.content_hash,
                "pack enabled");
        }
        for s in config
            .sources
            .iter()
            .filter(|s| s.enabled && s.is_event_source() && !s.expected)
        {
            tracing::warn!(source_id = %s.id, "source is not expected (`expected: false`): \
                correlation windows will not wait for its first event");
        }
        health.set_components(Components {
            store: host.store.clone(),
            tenant: host.tenant.clone(),
            stage: self.stage.clone(),
            finding_engine: Some(self.finding_engine.clone()),
            ops_context: Some(self.ops_context.counters()),
            knowledge: self.knowledge.clone(),
            worker: self.worker.clone(),
            packs: self.packs.installed.clone(),
            required_kinds: self.packs.required_kinds.clone(),
            sinks: self.sink_descriptions.clone(),
            deployment_id: host.deployment_id.clone(),
            watermarks: Arc::new(config.watermarks()),
            watermark_namespace: WatermarkTracker::namespace_for(PIPELINE_CONSUMER),
            expected_sources: config
                .sources
                .iter()
                .filter(|s| s.expected && s.enabled && s.is_event_source())
                .map(|s| s.id.clone())
                .collect(),
            warnings: self
                .packs
                .warnings
                .iter()
                .chain(&self.analysis_warnings)
                .cloned()
                .chain(self.workers.warnings())
                .collect(),
            gateway: self.gateway.clone(),
            orchestrator: self.orchestrator.clone(),
            tap: host.tap.get(),
            blocked_outputs: self.blocked_outputs.clone(),
            held_alert_after: config.pipeline.held_alert_after.get(),
            inference_issues: self.inference_issues.clone(),
            unresolved_investigators: self.unresolved_investigators.clone(),
            workers: self.workers.clone(),
        });
        let rt = Arc::new(Rt {
            config: config.clone(),
            tenant: host.tenant.clone(),
            clock: host.clock.clone(),
            store: host.store.clone(),
            stream: host.stream.clone(),
            sink: host.sink.clone(),
            metrics: host.metrics.clone(),
            health: health.clone(),
            pipeline_config: {
                let mut pc = config.pipeline_config(host.tenant.clone());
                host.abort_guard
                    .set_abort(pc.hard_ceiling_action == sfd_core::HardCeilingAction::Abort);
                pc.hard_ceiling_action = sfd_core::HardCeilingAction::Report;
                pc
            },
            host: host.clone(),
            drain_deadline: OnceLock::new(),
            in_process: host.in_process,
            final_stop: AtomicBool::new(false),
            stage: self.stage.clone(),
            token_authorizer: host.token_authorizer.clone(),
            loop_guard: self.loop_guard.clone(),
            sink_ids: self
                .sinks
                .iter()
                .map(|s| sfd_plugins::Sink::id(&**s).clone())
                .chain(self.blocked_outputs.iter().map(|(id, _)| id.clone()))
                .collect(),
            source_deps: self.source_deps.clone(),
            tap: host
                .tap
                .get()
                .expect("the daemon creates the live view's tap at startup"),
            ops_context: self.ops_context.clone(),
        });

        let pipeline_stop = CancellationToken::new();
        let pipeline_task = tokio::spawn(pipeline_task(rt.clone(), pipeline_stop.clone()));
        let delivery_stop = CancellationToken::new();
        let delivery_task = tokio::spawn(delivery_task(
            rt.clone(),
            self.worker.clone(),
            delivery_stop.clone(),
        ));
        let sources_stop = CancellationToken::new();
        if let Some(k) = self.knowledge.clone() {
            tokio::spawn(crate::knowledge::run(k, sources_stop.clone()));
        }
        let mut source_tasks = Vec::new();
        for (cfg, built) in self.first_sources {
            health.register_source(&cfg.id, cfg.transport.type_name());
            tracing::info!(source_id = %cfg.id, transport = %cfg.transport.describe(),
                classification = ?cfg.default_classification, "starting source");
            let id = cfg.id.clone();
            let task = tokio::spawn(source_task(
                rt.clone(),
                cfg,
                Some(built),
                sources_stop.clone(),
            ));
            source_tasks.push((id, task));
        }
        if let Some((cfg, ingest)) = self.api_ingest {
            health.register_source(&cfg.id, "http");
            let m = ingest.metrics();
            health.source(&cfg.id, |s| {
                s.state = TaskState::Running;
                s.current = Some(m.clone());
            });
            tracing::info!(source_id = %cfg.id, "source served on the API listener: POST /v1/events");
            host.ingest_slot.set(Some(ingest.router()));
        }
        for q in &self.query_sources {
            let id = q.describe().id.to_string();
            health.register_source(&id, "prometheus");
            let r = tokio::time::timeout(Duration::from_secs(5), q.check_health()).await;
            health.source(&id, |s| match r {
                Ok(Ok(())) => s.state = TaskState::Running,
                Ok(Err(e)) => {
                    s.state = TaskState::Failed;
                    s.last_error = Some(e.to_string());
                }
                Err(_) => {
                    s.state = TaskState::Failed;
                    s.last_error = Some("health check timed out".into());
                }
            });
        }
        let info = Arc::new(RuntimeInfo {
            config,
            revision,
            sinks: self.sinks,
            sink_descriptions: self.sink_descriptions,
            query_sources: self.query_sources,
            monitors: self
                .packs
                .installed
                .iter()
                .flat_map(|p| p.monitors.clone())
                .collect(),
            packs: self.packs.installed,
            install_coverage: self.packs.install_coverage,
            routing: self.routing,
            stage: self.stage,
            gateway: self.gateway.clone(),
            orchestrator: self.orchestrator.clone(),
            knowledge: self.knowledge.clone(),
        });
        let investigation_pool = match (&self.orchestrator, &self.analysis) {
            (Some(o), Some(a)) if a.investigations.enabled => {
                let workers = a.investigations.max_concurrent.max(1);
                tracing::info!(workers, "investigation workers started");
                Some(sfd_investigation::worker::WorkerPool::spawn(
                    o.clone(),
                    sfd_investigation::worker::PoolOptions {
                        workers,
                        ..Default::default()
                    },
                    "sfd-investigations",
                ))
            }
            _ => None,
        };
        Runtime {
            investigation_pool,
            info,
            rt,
            sources_stop,
            source_tasks,
            pipeline_stop,
            pipeline_task,
            delivery_stop,
            delivery_task,
            sink_cancel: self.sink_cancel,
        }
    }
}

/// A running runtime.
pub(crate) struct Runtime {
    pub info: Arc<RuntimeInfo>,
    rt: Arc<Rt>,
    sources_stop: CancellationToken,
    source_tasks: Vec<(String, JoinHandle<()>)>,
    pipeline_stop: CancellationToken,
    pipeline_task: JoinHandle<()>,
    delivery_stop: CancellationToken,
    delivery_task: JoinHandle<()>,
    sink_cancel: CancellationToken,
    investigation_pool: Option<sfd_investigation::worker::WorkerPool>,
}

/// How a runtime stopped.
#[derive(Debug, Clone, Default)]
pub(crate) struct StopOutcome {
    pub aborted_sources: Vec<String>,
    pub pipeline_aborted: bool,
    pub delivery_aborted: bool,
}

impl Runtime {
    pub(crate) fn cancel_sinks(&self) {
        self.sink_cancel.cancel();
    }

    pub(crate) async fn stop(self, drain: Duration, final_stop: bool) -> StopOutcome {
        let started = Instant::now();
        let deadline = started + drain;
        let rt = self.rt;
        let _ = rt.drain_deadline.set(deadline);
        rt.final_stop.store(final_stop, Ordering::SeqCst);
        let health = rt.health.clone();
        let mut out = StopOutcome::default();

        rt.host.ingest_slot.set(None);
        self.sources_stop.cancel();
        for (id, mut task) in self.source_tasks {
            if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
                tracing::warn!(source_id = %id, "source did not stop within the drain period; aborted");
                health.source(&id, |s| s.state = TaskState::Stopped);
                out.aborted_sources.push(id);
            }
        }

        self.pipeline_stop.cancel();
        let mut pipeline_task = self.pipeline_task;
        if tokio::time::timeout_at(deadline, &mut pipeline_task)
            .await
            .is_err()
        {
            pipeline_task.abort();
            let _ = pipeline_task.await;
            tracing::warn!(
                "pipeline did not stop within the drain period; aborted (uncommitted work is redelivered)"
            );
            health.with(|i| i.pipeline.state = TaskState::Stopped);
            out.pipeline_aborted = true;
        }

        if let Some(pool) = self.investigation_pool {
            let grace = deadline
                .saturating_duration_since(Instant::now())
                .clamp(Duration::from_millis(200), Duration::from_secs(10));
            if tokio::time::timeout(grace, pool.shutdown()).await.is_err() {
                tracing::warn!(
                    "investigation workers did not stop in time; in-flight steps abandoned with their leases held"
                );
            }
        }

        self.delivery_stop.cancel();
        let delivery_deadline = (Instant::now()
            + rt.config
                .runtime
                .shutdown_drain
                .get()
                .min(Duration::from_secs(5)))
        .min(deadline)
            + Duration::from_secs(1);
        let mut delivery_task = self.delivery_task;
        if tokio::time::timeout_at(delivery_deadline, &mut delivery_task)
            .await
            .is_err()
        {
            self.sink_cancel.cancel();
            delivery_task.abort();
            let _ = delivery_task.await;
            tracing::warn!(
                "delivery worker did not stop in time; in-flight deliveries abandoned (redelivered after lease expiry)"
            );
            out.delivery_aborted = true;
        } else {
            self.sink_cancel.cancel();
        }
        if final_stop {
            crate::workers::shutdown_within(&rt.host.workers, deadline).await;
        }
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "runtime stopped"
        );
        out
    }

    pub(crate) fn rt_in_process(&self) -> bool {
        self.rt.in_process
    }
}

struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Exponential backoff: `initial * 2^(n-1)`, capped.
pub(crate) fn backoff(initial: Duration, max: Duration, n: u32) -> Duration {
    let factor = 1u32
        .checked_shl(n.saturating_sub(1).min(31))
        .unwrap_or(u32::MAX);
    initial.saturating_mul(factor).min(max)
}

pub(crate) fn panic_message(e: tokio::task::JoinError) -> String {
    if e.is_panic() {
        let p = e.into_panic();
        if let Some(s) = p.downcast_ref::<&str>() {
            format!("panicked: {s}")
        } else if let Some(s) = p.downcast_ref::<String>() {
            format!("panicked: {s}")
        } else {
            "panicked".to_owned()
        }
    } else {
        "task cancelled".to_owned()
    }
}

/// A constructed source and its metrics.
pub(crate) struct BuiltSource {
    source: Box<dyn Source>,
    metrics: Arc<IngestMetrics>,
    transport: Option<Arc<sfd_ingest::health::SourceHealth>>,
}

#[derive(Clone)]
pub(crate) struct SourceDeps {
    pub secrets: Arc<dyn SecretResolver>,
    pub egress: Arc<sfd_connectors::EgressGuard>,
    pub data_dir: std::path::PathBuf,
    pub pipeline: crate::config::PipelineSettings,
}

pub(crate) fn apply_future_skew(s: &mut SourceConfig, p: &crate::config::PipelineSettings) {
    let secs = s.future_skew(p).as_secs();
    for l in s.transport.record_limits_mut() {
        l.max_future_skew_secs = secs;
    }
}

async fn build_source(
    cfg: &SourceConfig,
    token_authorizer: &SharedAuthorizer,
    guard: &LoopGuard,
    metrics: Arc<IngestMetrics>,
    deps: &SourceDeps,
) -> Result<BuiltSource, SourceError> {
    let mut resolved = cfg.clone();
    if let Some(c) = resolved.transport.capture_mut() {
        c.path = deps.data_dir.join(&c.path);
        if let Some(parent) = c.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    apply_future_skew(&mut resolved, &deps.pipeline);
    let cfg = &resolved;
    let secrets = &deps.secrets;
    let approver = |tls: bool| -> Arc<dyn sfd_ingest::netpolicy::ConnectionApprover> {
        Arc::new(EgressApprover {
            guard: deps.egress.clone(),
            tls,
        })
    };
    let id = SourceId::new(cfg.id.clone()).map_err(|e| SourceError::Config(e.to_string()))?;
    // Push sources authenticate with service tokens only when configured to; otherwise the ingest
    // crate keeps them on loopback.
    let authorizer: SharedAuthorizer = match cfg.authentication {
        PushAuthentication::ServiceToken => token_authorizer.clone(),
        PushAuthentication::None => Arc::new(LoopbackOnly),
    };
    Ok(match &cfg.transport {
        SourceTransport::Jsonl(c) => {
            let s = JsonlSource::new(id, c.clone())?
                .with_metrics(metrics)
                .with_loop_guard(guard.clone());
            BuiltSource {
                metrics: s.metrics(),
                transport: None,
                source: Box::new(s),
            }
        }
        SourceTransport::Http(c) => {
            let s = HttpSource::bind(id, c.clone(), authorizer)?
                .with_metrics(metrics)
                .with_loop_guard(guard.clone());
            BuiltSource {
                metrics: s.metrics(),
                transport: None,
                source: Box::new(s),
            }
        }
        SourceTransport::Otlp(c) => {
            let s = OtlpSource::bind(id, c.clone(), authorizer)?
                .with_metrics(metrics)
                .with_loop_guard(guard.clone());
            BuiltSource {
                metrics: s.metrics(),
                transport: None,
                source: Box::new(s),
            }
        }
        SourceTransport::Syslog(c) => {
            let s =
                sfd_ingest::syslog::SyslogSource::bind(id, c.clone(), None, Some(secrets.clone()))
                    .await?
                    .with_metrics(metrics)
                    .with_loop_guard(guard.clone());
            BuiltSource {
                metrics: s.metrics(),
                transport: Some(s.health()),
                source: Box::new(s),
            }
        }
        SourceTransport::Kafka(c) => {
            let s = sfd_ingest::kafka::KafkaSource::new(
                id,
                c.clone(),
                approver(c.tls.is_some()),
                Some(secrets.clone()),
            )?
            .with_metrics(metrics)
            .with_loop_guard(guard.clone());
            BuiltSource {
                metrics: s.metrics(),
                transport: Some(s.health()),
                source: Box::new(s),
            }
        }
        SourceTransport::Nats(c) => {
            let s = sfd_ingest::nats::NatsSource::new(
                id,
                c.clone(),
                approver(c.tls.is_some() || c.servers.iter().any(|u| u.starts_with("tls://"))),
                Some(secrets.clone()),
            )?
            .with_metrics(metrics)
            .with_loop_guard(guard.clone());
            BuiltSource {
                metrics: s.metrics(),
                transport: Some(s.health()),
                source: Box::new(s),
            }
        }
        SourceTransport::Prometheus(_) => {
            return Err(SourceError::Config(
                "a federated query source produces no events".into(),
            ));
        }
    })
}

pub(crate) struct EgressApprover {
    pub guard: Arc<sfd_connectors::EgressGuard>,
    pub tls: bool,
}

#[async_trait::async_trait]
impl sfd_ingest::netpolicy::ConnectionApprover for EgressApprover {
    async fn approve(
        &self,
        r: &sfd_ingest::netpolicy::ConnectRequest<'_>,
    ) -> Result<Vec<std::net::SocketAddr>, sfd_ingest::netpolicy::ConnectDenied> {
        let transport = match r.purpose {
            sfd_ingest::netpolicy::ConnectPurpose::KafkaBroker => {
                sfd_connectors::egress::Transport::kafka(self.tls)
            }
            sfd_ingest::netpolicy::ConnectPurpose::NatsServer => {
                sfd_connectors::egress::Transport::nats(self.tls)
            }
        };
        let target = format!("{}:{}", r.host, r.port);
        self.guard
            .authorize_host(r.host, r.port, &transport)
            .await
            .map(|a| a.addrs)
            .map_err(|e| sfd_ingest::netpolicy::ConnectDenied {
                target,
                retryable: e.reason.is_retryable(),
                reason: format!(
                    "{e} (allowlist the broker or server in egress.allow, with its transport and \
                     port)"
                ),
            })
    }
}

enum RunOutcome {
    Stopped,
    Completed,
    Permanent(String),
    Failed(String),
}

async fn run_source_once(
    shared: &Rt,
    cfg: &SourceConfig,
    built: Option<BuiltSource>,
    stop: &CancellationToken,
) -> RunOutcome {
    let built = match built {
        Some(b) => b,
        None => match build_source(
            cfg,
            &shared.token_authorizer,
            &shared.loop_guard,
            shared.host.metrics_for(&cfg.id),
            &shared.source_deps,
        )
        .await
        {
            Ok(b) => b,
            Err(SourceError::Config(m)) => return RunOutcome::Permanent(m),
            Err(e) => return RunOutcome::Failed(e.to_string()),
        },
    };
    let id = match SourceId::new(cfg.id.clone()) {
        Ok(id) => id,
        Err(e) => return RunOutcome::Permanent(e.to_string()),
    };
    let resume = match load_resume_positions(&shared.store, &shared.tenant, &id).await {
        Ok(r) => r,
        Err(e) => return RunOutcome::Failed(format!("loading resume positions: {e}")),
    };
    let ctx = SourceContext {
        tenant_id: shared.tenant.clone(),
        clock: shared.clock.clone(),
        default_classification: cfg.default_classification.into(),
        resume,
        shutdown: stop.child_token(),
    };
    shared.health.source(&cfg.id, |s| {
        s.current = Some(built.metrics.clone());
        s.transport = built.transport.clone();
        s.state = TaskState::Running;
    });
    let task = AbortOnDrop(tokio::spawn(built.source.run(ctx, shared.sink.clone())));
    let result = join_abort_on_drop(task).await;
    match result {
        Ok(Ok(())) if stop.is_cancelled() => RunOutcome::Stopped,
        Ok(Ok(())) => match &cfg.transport {
            SourceTransport::Jsonl(c) if c.mode == JsonlMode::Bounded => RunOutcome::Completed,
            _ => RunOutcome::Failed("source stopped unexpectedly".to_owned()),
        },
        Ok(Err(SourceError::Config(m))) => RunOutcome::Permanent(m),
        Ok(Err(e)) => RunOutcome::Failed(e.to_string()),
        Err(e) => RunOutcome::Failed(panic_message(e)),
    }
}

async fn source_task(
    shared: Arc<Rt>,
    cfg: SourceConfig,
    mut first: Option<BuiltSource>,
    stop: CancellationToken,
) {
    let sv: &SupervisorConfig = &shared.config.runtime.supervisor;
    let (initial, max) = (sv.source_restart_initial.get(), sv.source_restart_max.get());
    loop {
        if stop.is_cancelled() {
            shared
                .health
                .source(&cfg.id, |s| s.state = TaskState::Stopped);
            return;
        }
        let started = Instant::now();
        let outcome = run_source_once(&shared, &cfg, first.take(), &stop).await;
        let message = match outcome {
            RunOutcome::Stopped => {
                shared
                    .health
                    .source(&cfg.id, |s| s.state = TaskState::Stopped);
                tracing::info!(source_id = %cfg.id, "source stopped");
                return;
            }
            RunOutcome::Completed => {
                shared
                    .health
                    .source(&cfg.id, |s| s.state = TaskState::Completed);
                tracing::info!(source_id = %cfg.id, "source reached the end of its input");
                return;
            }
            RunOutcome::Permanent(m) => {
                tracing::error!(source_id = %cfg.id, error = %m,
                    "source configuration error; the source will not be restarted");
                shared.health.source(&cfg.id, |s| {
                    s.state = TaskState::Failed;
                    s.last_error = Some(m);
                });
                return;
            }
            RunOutcome::Failed(m) => m,
        };
        if stop.is_cancelled() {
            shared
                .health
                .source(&cfg.id, |s| s.state = TaskState::Stopped);
            return;
        }
        let ran_stably = started.elapsed() >= max;
        let (failures, failing) = shared
            .health
            .source(&cfg.id, |s| {
                if ran_stably {
                    s.consecutive_failures = 0;
                }
                s.consecutive_failures += 1;
                s.restarts += 1;
                s.failing = s.consecutive_failures >= sv.source_failing_after;
                s.last_error = Some(message.clone());
                (s.consecutive_failures, s.failing)
            })
            .unwrap_or((1, false));
        let delay = backoff(initial, max, failures);
        shared.health.source(&cfg.id, |s| {
            s.state = TaskState::Restarting {
                retry_in_ms: delay.as_millis() as u64,
            }
        });
        if failing {
            tracing::error!(source_id = %cfg.id, error = %message, consecutive_failures = failures,
                retry_in_ms = delay.as_millis() as u64, "source is failing repeatedly");
        } else {
            tracing::warn!(source_id = %cfg.id, error = %message, consecutive_failures = failures,
                retry_in_ms = delay.as_millis() as u64, "source failed; restarting");
        }
        tokio::select! {
            _ = stop.cancelled() => {
                shared.health.source(&cfg.id, |s| s.state = TaskState::Stopped);
                return;
            }
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

async fn pipeline_task(shared: Arc<Rt>, stop: CancellationToken) {
    let max_restarts = shared.config.runtime.supervisor.pipeline_max_restarts;
    let stable_after = Duration::from_secs(60);
    loop {
        let started = Instant::now();
        let processors: Vec<Arc<dyn EventProcessor>> = vec![
            Arc::new(crate::synthetic::SkipSynthetic(
                Arc::new(EntityActivity::new()),
                "entity-activity".into(),
            )),
            Arc::new(crate::synthetic::SkipSynthetic(
                Arc::new(shared.ops_context.clone()),
                sfd_core::OperationalContext::NAME.into(),
            )),
            Arc::new(crate::synthetic::SkipSynthetic(
                shared.stage.clone(),
                "intel".into(),
            )),
            Arc::new(crate::synthetic::SyntheticRule::new(&shared.sink_ids)),
        ];
        let built = tokio::select! {
            _ = stop.cancelled() => {
                shared.health.with(|i| i.pipeline.state = TaskState::Stopped);
                return;
            }
            r = EventPipeline::new(
                shared.pipeline_config.clone(),
                shared.stream.clone(),
                shared.store.clone(),
                shared.clock.clone(),
                processors,
                shared.metrics.clone(),
            ) => r,
        };
        let error = match built {
            Err(e) => format!("cannot start: {e}"),
            Ok(mut pipeline) => {
                // The live event view, after the commit (never inside the transaction).
                pipeline.add_commit_observer(shared.tap.clone());
                shared
                    .health
                    .with(|i| i.pipeline.state = TaskState::Running);
                let run_stop = stop.clone();
                let task = AbortOnDrop(tokio::spawn(async move {
                    let r = pipeline.run(run_stop).await;
                    (pipeline, r)
                }));
                match join_abort_on_drop(task).await {
                    Ok((mut pipeline, Ok(()))) if stop.is_cancelled() => {
                        if shared.in_process && shared.final_stop.load(Ordering::SeqCst) {
                            drain_in_process(&shared, &mut pipeline).await;
                        }
                        shared
                            .health
                            .with(|i| i.pipeline.state = TaskState::Stopped);
                        tracing::info!("pipeline stopped");
                        return;
                    }
                    Ok((_, Ok(()))) => "stopped unexpectedly".to_owned(),
                    Ok((_, Err(e))) => e.to_string(),
                    Err(e) => panic_message(e),
                }
            }
        };
        if stop.is_cancelled() {
            shared
                .health
                .with(|i| i.pipeline.state = TaskState::Stopped);
            return;
        }
        let failures = shared.health.with(|i| {
            if started.elapsed() >= stable_after {
                i.pipeline.consecutive_failures = 0;
            }
            i.pipeline.consecutive_failures += 1;
            i.pipeline.restarts += 1;
            i.pipeline.last_error = Some(error.clone());
            i.pipeline.consecutive_failures
        });
        if failures > max_restarts {
            shared.health.with(|i| i.pipeline.state = TaskState::Failed);
            shared.fail(format!(
                "pipeline failed {failures} times in a row (supervisor.pipeline_max_restarts = \
                 {max_restarts}); last error: {error}"
            ));
            return;
        }
        let delay = backoff(Duration::from_secs(1), Duration::from_secs(30), failures);
        tracing::error!(error = %error, consecutive_failures = failures,
            retry_in_ms = delay.as_millis() as u64, "pipeline failed; restarting");
        shared.health.with(|i| {
            i.pipeline.state = TaskState::Restarting {
                retry_in_ms: delay.as_millis() as u64,
            }
        });
        tokio::select! {
            _ = stop.cancelled() => {
                shared.health.with(|i| i.pipeline.state = TaskState::Stopped);
                return;
            }
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

async fn join_abort_on_drop<T>(mut task: AbortOnDrop<T>) -> Result<T, tokio::task::JoinError> {
    (&mut task.0).await
}

async fn drain_in_process(shared: &Rt, pipeline: &mut EventPipeline) {
    let deadline = shared
        .drain_deadline
        .get()
        .copied()
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(1));
    match tokio::time::timeout_at(deadline, pipeline.run_until_idle(usize::MAX)).await {
        Ok(Ok(r)) => tracing::info!(processed = r.processed, "in-process backlog drained"),
        Ok(Err(e)) => tracing::warn!(error = %e, "draining the in-process backlog failed"),
        Err(_) => tracing::warn!("drain period ended before the in-process backlog was processed"),
    }
}

async fn delivery_task(shared: Arc<Rt>, worker: Arc<DeliveryWorker>, stop: CancellationToken) {
    if shared.sink_ids.is_empty() {
        tracing::info!("no outputs configured: findings are stored, nothing is delivered");
        stop.cancelled().await;
        return;
    }
    let max_restarts = shared.config.runtime.supervisor.pipeline_max_restarts;
    let mut failures: u32 = 0;
    loop {
        let started = Instant::now();
        let task = AbortOnDrop(tokio::spawn(worker.clone().run(stop.clone())));
        let error = match join_abort_on_drop(task).await {
            Ok(()) if stop.is_cancelled() => {
                tracing::info!("delivery worker stopped");
                return;
            }
            Ok(()) => "stopped unexpectedly".to_owned(),
            Err(e) => panic_message(e),
        };
        if started.elapsed() >= Duration::from_secs(60) {
            failures = 0;
        }
        failures += 1;
        if failures > max_restarts {
            shared.fail(format!(
                "delivery worker failed {failures} times in a row; last error: {error}"
            ));
            return;
        }
        let delay = backoff(Duration::from_secs(1), Duration::from_secs(30), failures);
        tracing::error!(error = %error, consecutive_failures = failures,
            retry_in_ms = delay.as_millis() as u64, "delivery worker failed; restarting");
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(delay) => {}
        }
    }
}
