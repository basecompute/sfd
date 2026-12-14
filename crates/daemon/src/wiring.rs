use std::sync::Arc;

use sfd_plugins::Sink;
use std::time::Duration;

use sfd_connectors::egress::SystemResolver;
use sfd_connectors::query::QueryDeps;
use sfd_connectors::query::prometheus::PrometheusQueryProvider;
use sfd_connectors::{
    EgressGuard, OutputSink, SecretRef, SecretResolver, SinkDeps, SinkDescription,
};
use sfd_contracts::TenantId;
use sfd_findings::{BackoffPolicy, FindingEngine, RoutingPolicy, WorkerConfig};
use sfd_intel::{IntelConfig, IntelStage};
use sfd_state::{KvExpect, KvState, StateError, Store};
use tokio_util::sync::CancellationToken;

use crate::config::{DaemonConfig, SourceTransport};
use crate::packs::LoadedPacks;

/// KvState namespace of the daemon's own durable settings.
pub const DAEMON_NAMESPACE: &str = "sfd.daemon/v1";
const DEPLOYMENT_ID_KEY: &str = "deployment_id";

pub fn secret_resolver(config: &DaemonConfig) -> Arc<dyn SecretResolver> {
    match config.secrets.build() {
        Ok(r) => Arc::new(r),
        Err(_) => Arc::new(sfd_connectors::secret::BoundSecretResolver::new(
            Arc::new(sfd_connectors::InMemorySecretResolver::new()),
            Default::default(),
        )),
    }
}

/// `scheme://host:port` of a URL, as secret grants name destinations.
pub fn grant_origin(url: &str) -> Option<String> {
    let o = crate::config::url_origin(url)?;
    sfd_connectors::egress::normalize_origin(&o).ok()
}

/// The egress guard of `egress` under `runtime.network_mode`, resolving with the system DNS.
pub fn egress_guard(config: &DaemonConfig) -> Result<Arc<EgressGuard>, String> {
    egress_guard_with(config, None)
}

pub fn egress_guard_with(
    config: &DaemonConfig,
    resolver: Option<Arc<dyn sfd_connectors::egress::DnsResolver>>,
) -> Result<Arc<EgressGuard>, String> {
    Ok(Arc::new(EgressGuard::new(
        config.egress_policy()?,
        resolver.unwrap_or_else(|| Arc::new(SystemResolver)),
    )))
}

/// Builds every enabled output (validation and the egress check of its destination).
pub fn build_sinks(
    config: &DaemonConfig,
    deps: &SinkDeps,
    cancel: &CancellationToken,
) -> Result<Vec<Arc<OutputSink>>, String> {
    config
        .outputs
        .iter()
        .filter(|o| o.enabled)
        .map(|o| {
            OutputSink::from_value(o.definition.clone(), deps.clone())
                .map(|s| Arc::new(s.with_cancellation(cancel.clone())))
                .map_err(|e| {
                    format!(
                        "output {:?}: {e}. If the destination was refused, allowlist it under \
                         `egress.allow` (a public address also needs runtime.network_mode: \
                         external)",
                        o.id.as_str()
                    )
                })
        })
        .collect()
}

/// The outcome of building one output under an egress guard.
pub enum OutputCheck {
    Ready(Box<OutputSink>),
    EgressRefused(String),
    Invalid(String),
}

pub fn check_output(
    definition: &serde_json::Value,
    guard: &Arc<EgressGuard>,
    secrets: Arc<dyn SecretResolver>,
) -> OutputCheck {
    let deps = SinkDeps {
        egress: guard.clone(),
        secrets,
    };
    match OutputSink::from_value(definition.clone(), deps) {
        Ok(s) => OutputCheck::Ready(Box::new(s)),
        Err(e) if is_egress_refusal(&e.message) => OutputCheck::EgressRefused(e.to_string()),
        Err(e) => OutputCheck::Invalid(e.to_string()),
    }
}

pub async fn check_output_resolved(
    id: &str,
    definition: &serde_json::Value,
    guard: &Arc<EgressGuard>,
    secrets: Arc<dyn SecretResolver>,
) -> OutputCheck {
    let sink = match check_output(definition, guard, secrets) {
        OutputCheck::Ready(s) => s,
        other => return other,
    };
    let destination = sink.describe().destination;
    if let Ok(dest) = guard.check(&destination)
        && let Err(d) = guard.resolve(&dest).await
        && !d.reason.is_retryable()
    {
        return OutputCheck::EgressRefused(format!("outputs[{id}].endpoint: {d}"));
    }
    OutputCheck::Ready(sink)
}

fn is_egress_refusal(message: &str) -> bool {
    message.starts_with("egress to ") || message.contains("plaintext")
}

#[allow(clippy::type_complexity)]
pub async fn build_sinks_blocking(
    config: &DaemonConfig,
    deps: &SinkDeps,
    cancel: &CancellationToken,
) -> Result<(Vec<Arc<OutputSink>>, Vec<(sfd_contracts::SinkId, String)>), String> {
    let mut sinks = Vec::new();
    let mut blocked = Vec::new();
    for o in config.outputs.iter().filter(|o| o.enabled) {
        match check_output_resolved(
            o.id.as_str(),
            &o.definition,
            &deps.egress,
            deps.secrets.clone(),
        )
        .await
        {
            OutputCheck::Ready(s) => sinks.push(Arc::new(s.with_cancellation(cancel.clone()))),
            OutputCheck::EgressRefused(e) => {
                tracing::warn!(output = %o.id, error = %e,
                    "output blocked by the egress policy: every delivery fails closed");
                blocked.push((o.id.clone(), e));
            }
            OutputCheck::Invalid(e) => return Err(format!("output {:?}: {e}", o.id.as_str())),
        }
    }
    Ok((sinks, blocked))
}

pub struct BlockedSink {
    pub id: sfd_contracts::SinkId,
    pub reason: String,
}

#[async_trait::async_trait]
impl Sink for BlockedSink {
    fn id(&self) -> &sfd_contracts::SinkId {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "blocked"
    }

    async fn deliver(
        &self,
        _request: &sfd_plugins::DeliveryRequest,
    ) -> Result<sfd_plugins::DeliveryReceipt, sfd_plugins::SinkError> {
        Err(sfd_plugins::SinkError::Permanent(format!(
            "egress denied: {}",
            self.reason
        )))
    }
}

/// Builds every enabled federated query source.
pub fn build_query_sources(
    config: &DaemonConfig,
    deps: &QueryDeps,
    cancel: &CancellationToken,
) -> Result<Vec<Arc<PrometheusQueryProvider>>, String> {
    config
        .sources
        .iter()
        .filter(|s| s.enabled)
        .filter_map(|s| match &s.transport {
            SourceTransport::Prometheus(v) => Some((s, v)),
            _ => None,
        })
        .map(|(s, v)| {
            PrometheusQueryProvider::from_value(v.clone(), deps.clone())
                .map(|p| Arc::new(p.with_cancellation(cancel.clone())))
                .map_err(|e| format!("source {:?}: {e}", s.id))
        })
        .collect()
}

pub async fn check_signing_secrets(
    config: &DaemonConfig,
    resolver: &dyn SecretResolver,
) -> Vec<String> {
    let mut problems = Vec::new();
    for o in config.outputs.iter().filter(|o| o.enabled) {
        for r in o.secret_refs() {
            let Ok(r) = SecretRef::parse(&r) else {
                continue;
            };
            let destination = o
                .definition
                .get("endpoint")
                .or_else(|| o.definition.get("api_base"))
                .and_then(serde_json::Value::as_str)
                .and_then(grant_origin);
            let use_ = sfd_connectors::secret::SecretUse::new("output", o.id.as_str(), destination);
            if let Err(e) = resolver.resolve_for(&r, &use_).await {
                problems.push(format!("output {:?}: {e}", o.id.as_str()));
            }
        }
    }
    problems
}

/// Secret-free descriptions of the sinks.
pub fn describe_sinks(sinks: &[Arc<OutputSink>]) -> Vec<SinkDescription> {
    sinks.iter().map(|s| s.describe()).collect()
}

pub async fn deployment_id(
    store: &Store,
    tenant: &TenantId,
    config: &DaemonConfig,
) -> Result<String, StateError> {
    if let Some(id) = &config.runtime.deployment_id {
        return Ok(id.clone());
    }
    {
        let mut conn = store.read().await?;
        if let Some(e) =
            KvState::get(&mut conn, tenant, DAEMON_NAMESPACE, DEPLOYMENT_ID_KEY).await?
        {
            return Ok(String::from_utf8_lossy(&e.value).into_owned());
        }
    }
    let id = format!("sfd-{}", uuid::Uuid::now_v7().simple());
    let mut tx = store.begin_write_as("daemon.startup").await?;
    let stored = match KvState::get(&mut tx, tenant, DAEMON_NAMESPACE, DEPLOYMENT_ID_KEY).await? {
        Some(e) => String::from_utf8_lossy(&e.value).into_owned(),
        None => {
            KvState::put(
                &mut tx,
                tenant,
                DAEMON_NAMESPACE,
                DEPLOYMENT_ID_KEY,
                id.as_bytes(),
                KvExpect::Absent,
            )
            .await?;
            id
        }
    };
    tx.commit().await?;
    Ok(stored)
}

/// Reads the stored deployment id without creating one.
pub async fn stored_deployment_id(
    store: &Store,
    tenant: &TenantId,
    config: &DaemonConfig,
) -> Result<Option<String>, StateError> {
    if let Some(id) = &config.runtime.deployment_id {
        return Ok(Some(id.clone()));
    }
    let mut conn = store.read().await?;
    Ok(
        KvState::get(&mut conn, tenant, DAEMON_NAMESPACE, DEPLOYMENT_ID_KEY)
            .await?
            .map(|e| String::from_utf8_lossy(&e.value).into_owned()),
    )
}

pub fn finding_engine(
    packs: &LoadedPacks,
    admin_routing: RoutingPolicy,
    hook: Option<Arc<dyn sfd_findings::FindingHook>>,
) -> Result<Arc<FindingEngine>, String> {
    let routing = packs.routing.clone().unwrap_or(admin_routing);
    let engine_config = sfd_findings::EngineConfig {
        max_future_skew: Some(packs.finding_future_skew)
            .filter(|d| !d.is_zero())
            .and_then(|d| chrono::Duration::from_std(d).ok())
            .unwrap_or(chrono::Duration::minutes(5)),
        max_future_skew_per_source: packs.source_future_skew.clone(),
        ..sfd_findings::EngineConfig::default()
    };
    let mut engine = FindingEngine::new(packs.policies.clone(), routing).with_config(engine_config);
    if let Some(h) = hook {
        engine = engine.with_hook(h);
    }
    Ok(Arc::new(engine))
}

pub fn intel_stage(
    config: &DaemonConfig,
    packs: &LoadedPacks,
    deployment_detectors: Vec<Arc<dyn sfd_plugins::Detector>>,
    engine: Arc<FindingEngine>,
) -> Result<Arc<IntelStage>, String> {
    intel_stage_with(config, packs, deployment_detectors, engine, false)
}

pub fn intel_stage_with(
    config: &DaemonConfig,
    packs: &LoadedPacks,
    deployment_detectors: Vec<Arc<dyn sfd_plugins::Detector>>,
    engine: Arc<FindingEngine>,
    deterministic: bool,
) -> Result<Arc<IntelStage>, String> {
    let mut ic = IntelConfig::default();
    ic.evidence.source_retention = chrono::Duration::from_std(config.stream.events.max_age.get())
        .unwrap_or(chrono::Duration::days(7));
    let wt = &config.workers_timing;
    if deterministic {
        ic.out_of_process_timing = sfd_intel::PluginTiming::NONE;
        ic.timed_stage_budget = sfd_intel::TimedStageBudget(None);
    } else {
        ic.out_of_process_timing = sfd_intel::PluginTiming {
            call_ceiling: Some(wt.call_ceiling.get()),
            slow_call: Some(wt.slow_call.get()),
            slow_calls_to_trip: wt.slow_calls_to_trip,
            busy_per_minute: Some(wt.busy_per_minute.get()),
        };
        ic.timed_stage_budget = sfd_intel::TimedStageBudget(Some(wt.stage_budget.get()));
    }
    let mut b = IntelStage::builder(ic).max_future_skew(
        chrono::Duration::from_std(config.pipeline.future_skew().get())
            .unwrap_or(chrono::Duration::minutes(5)),
    );
    for (source, skew) in &packs.source_future_skew {
        b = b.source_future_skew(source.clone(), *skew);
    }
    for (pack, d) in &packs.detectors {
        b = b.detector_for_pack(pack.clone(), d.clone());
    }
    for d in deployment_detectors {
        b = b.detector_out_of_process(d);
    }
    for (pack, c) in &packs.correlators {
        let grants = packs
            .correlator_grants
            .get(&(pack.clone(), c.descriptor().id.clone()))
            .cloned()
            .unwrap_or_default();
        b = b.correlator_for_pack_with_grants(pack.clone(), c.clone(), grants);
    }
    b.consumer(engine)
        .build()
        .map(Arc::new)
        .map_err(|e| format!("intelligence stage: {e}"))
}

/// The delivery worker's configuration.
pub fn worker_config(config: &DaemonConfig, deployment_id: &str) -> WorkerConfig {
    let d = &config.delivery;
    let worker_id = format!(
        "sfd-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7().simple()
    );
    let mut wc = WorkerConfig::new(worker_id, deployment_id);
    wc.call_timeout = d.call_timeout.get();
    wc.lease = chrono::Duration::from_std(d.call_timeout.get() + Duration::from_secs(60))
        .unwrap_or(chrono::Duration::minutes(2));
    wc.max_in_flight_per_sink = d.max_in_flight_per_sink;
    wc.idle_poll = d.idle_poll.get();
    wc.shutdown_grace = config
        .runtime
        .shutdown_drain
        .get()
        .min(Duration::from_secs(5));
    wc.backoff = BackoffPolicy {
        base: d.base_backoff.get(),
        max_delay: d.max_backoff.get(),
        max_attempts: d.max_attempts,
        ..BackoffPolicy::default()
    };
    let cooldown = chrono::Duration::from_std(d.breaker_cooldown.get())
        .unwrap_or(chrono::Duration::seconds(60));
    wc.breaker = sfd_findings::BreakerConfig {
        failure_threshold: d.breaker_failures,
        cooldown,
        max_cooldown: cooldown.max(chrono::Duration::minutes(15)),
    };
    wc
}

pub fn context_sources(config: &DaemonConfig) -> Vec<sfd_contracts::SourceId> {
    config
        .sources
        .iter()
        .filter(|s| s.enabled && s.trusted_for_context && s.is_event_source())
        .filter_map(|s| sfd_contracts::SourceId::new(s.id.clone()).ok())
        .collect()
}
