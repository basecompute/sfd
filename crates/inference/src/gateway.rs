//! The inference gateway: the one entry point for governed model calls.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_connectors::egress::{AddressClass, EgressGuard};
use sfd_connectors::{ConfigError, SecretResolver};
use sfd_contracts::escalation::BudgetReservation;
use sfd_contracts::{
    AttemptId, Classification, ConfigRevision, IdempotencyKey, ModelRef, PackId, ProviderId,
    SharedClock, TenantId, TrustZone, UsdMicros,
};
use sfd_state::Store;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::adapters::{self, transport::require_tls};
use crate::budget::{
    BudgetError, BudgetLedger, BudgetLimits, Monotonic, Price, RecoverySummary, ReserveSpec,
    ScopeBudget, Settlement, TokenBucket, TokenEstimator, ZonedScopeBudget, usd_to_micros,
};
use crate::capability::{Capability, ModelCapabilities};
use crate::config::{InferenceConfig, ProviderConfig, endpoint_base};
use crate::content::{ContentPart, PartSource};
use crate::embedding::{EmbeddingNamespace, Embeddings, Reranked};
use crate::grant::RoleAccess;
use crate::policy::{
    EffectivePolicy, GateDestination, PartAction, PolicyDecision, gate_embed, gate_generate,
    gate_rerank,
};
use crate::provider::{
    ApprovedGenerate, CallContext, Charge, Generation, HealthReport, InferenceProvider,
    ProviderError, ProviderGeneration, ReportedUsage, RouteTarget,
};
use crate::request::{EmbedRequest, GenerateRequest, Priority, RerankRequest};
use crate::routing::{
    ActiveConfig, CapState, HealthBoard, Ineligible, PinnedRoutes, ProviderEntry, ProviderHealth,
    ResolvedRole, revalidate,
};
use crate::scheduler::{AcquireError, QueueRejection, Scheduler, SchedulerSnapshot};
use crate::usage::{AttemptOutcome, CallKind, UsageRecord, UsageStore};

/// What the gateway needs from the runtime.
#[derive(Clone)]
pub struct GatewayDeps {
    pub tenant: TenantId,
    pub store: Store,
    pub clock: SharedClock,
    pub egress: Arc<EgressGuard>,
    pub secrets: Arc<dyn SecretResolver>,
    pub monotonic: Arc<dyn Monotonic>,
}

#[derive(Debug, Clone)]
pub struct CallOptions {
    pub tenant: TenantId,
    pub role: String,
    pub pack: Option<PackId>,
    pub priority: Priority,
    pub pinned: Option<PinnedRoutes>,
    pub scope_budget: Option<ScopeBudget>,
    pub scope_budgets: Vec<ZonedScopeBudget>,
    pub idempotency_key: Option<IdempotencyKey>,
    pub cancel: CancellationToken,
    pub grant: Option<crate::grant::EscalationGrant>,
}

impl CallOptions {
    pub fn new(tenant: TenantId, role: impl Into<String>, priority: Priority) -> Self {
        Self {
            tenant,
            role: role.into(),
            pack: None,
            priority,
            pinned: None,
            scope_budget: None,
            scope_budgets: Vec::new(),
            idempotency_key: None,
            cancel: CancellationToken::new(),
            grant: None,
        }
    }
}

/// A completed call.
#[derive(Debug, Clone)]
pub struct Completion<T> {
    pub output: T,
    pub attempts: Vec<UsageRecord>,
    pub config_revision: ConfigRevision,
    pub queue_time: Duration,
}

/// Why a call did not complete.
#[derive(Debug, Clone, thiserror::Error)]
pub enum InferenceFailure {
    #[error("invalid call: {0}")]
    InvalidCall(String),
    #[error("no role {role:?} is configured")]
    UnknownRole { role: String },
    #[error(transparent)]
    QueueRejected(QueueRejection),
    #[error("no eligible route for role {role:?} ({} routes considered)", .attempts.len())]
    NoEligibleRoute {
        role: String,
        attempts: Vec<UsageRecord>,
    },
    #[error("all routes failed for role {role:?} ({} attempts)", .attempts.len())]
    AllRoutesFailed {
        role: String,
        attempts: Vec<UsageRecord>,
    },
    #[error("the call was cancelled")]
    Cancelled { attempts: Vec<UsageRecord> },
}

impl InferenceFailure {
    pub fn attempts(&self) -> &[UsageRecord] {
        match self {
            Self::NoEligibleRoute { attempts, .. }
            | Self::AllRoutesFailed { attempts, .. }
            | Self::Cancelled { attempts } => attempts,
            _ => &[],
        }
    }
}

/// Activation failed; the previous revision stays active.
#[derive(Debug, Clone, thiserror::Error)]
#[error("configuration rejected: {}", .errors.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; "))]
pub struct ActivationError {
    pub errors: Vec<ConfigError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteStatus {
    pub role: String,
    pub index: usize,
    pub provider: String,
    pub model: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<ModelCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivationReport {
    pub revision: ConfigRevision,
    pub warnings: Vec<String>,
    pub routes: Vec<RouteStatus>,
    #[serde(default)]
    pub issues: Vec<ActivationIssue>,
}

/// One activation warning, typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationIssue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub kind: ActivationIssueKind,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationIssueKind {
    EgressFailClosed,
    ResolutionDeferred,
    RestartRequired,
}

impl ActivationReport {
    fn push(&mut self, issue: ActivationIssue) {
        self.warnings.push(match &issue.provider {
            Some(p) => match issue.kind {
                ActivationIssueKind::EgressFailClosed => format!(
                    "inference.providers[{p}]: fails closed under the egress policy: {}",
                    issue.detail
                ),
                _ => format!("inference.providers[{p}]: {}", issue.detail),
            },
            None => issue.detail.clone(),
        });
        self.issues.push(issue);
    }
}

/// The budget limits in force (see [`InferenceGateway::set_hosted_tenant_day_limit`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveLimits {
    pub max_request: Option<UsdMicros>,
    pub hosted_per_tenant_day: Option<UsdMicros>,
    pub hosted_per_tenant_day_from_config: Option<UsdMicros>,
    pub hosted_per_tenant_day_external: Option<UsdMicros>,
}

/// A provider as the API may show it: configuration without secrets, capabilities, health.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderView {
    pub id: String,
    pub kind: String,
    pub endpoint: String,
    pub trust_zone: TrustZone,
    pub enabled: bool,
    pub revoked: bool,
    /// The reference name only; never a value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    pub priced_models: Vec<String>,
    pub health: ProviderHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_denied: Option<String>,
    /// Generation is streamed (SSE) rather than buffered.
    pub streaming: bool,
    pub idempotency: IdempotencySupport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_note: Option<String>,
    pub models: BTreeMap<String, CapabilityStatus>,
}

/// Observed idempotency-key enforcement of a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IdempotencySupport {
    Honoured,
    CorrelationOnly,
}

/// A model's capability record as the API shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilityStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<ModelCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified: Option<String>,
}

/// Result of a connectivity and capability test (synthetic inputs only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderTestReport {
    pub provider: String,
    pub egress: Result<String, String>,
    pub health: Result<String, String>,
    pub models: BTreeMap<String, Result<ModelCapabilities, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<Result<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency: Option<IdempotencySupport>,
    #[serde(default)]
    pub credential: CredentialUse,
}

/// What a provider test did with the configured credential reference.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "use", rename_all = "snake_case")]
pub enum CredentialUse {
    #[default]
    NotConfigured,
    ActiveBinding,
    Confirmed,
    Withheld {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CredentialMode {
    ActiveOnly,
    Confirmed,
}

pub(crate) struct Inner {
    pub(crate) deps: GatewayDeps,
    pub(crate) hooks: Hooks,
    pub(crate) active: RwLock<Arc<ActiveConfig>>,
    pub(crate) revoked: RwLock<BTreeSet<String>>,
    pub(crate) health: HealthBoard,
    pub(crate) scheduler: Scheduler,
    pub(crate) external_hosted_day: RwLock<Option<UsdMicros>>,
    pub(crate) ledger: BudgetLedger,
    pub(crate) usage: UsageStore,
    pub(crate) idempotency_salt: String,
    pub(crate) idempotency_observed: RwLock<BTreeSet<String>>,
    pub(crate) egress: RwLock<Arc<EgressGuard>>,
    pub(crate) inflight: std::sync::Mutex<HashMap<u64, Inflight>>,
    pub(crate) next_inflight: std::sync::atomic::AtomicU64,
    pub(crate) grant_key: Arc<crate::grant::IssuerKey>,
    pub(crate) grant_issuer_taken: std::sync::atomic::AtomicBool,
}

pub(crate) struct Inflight {
    provider: String,
    cancel: CancellationToken,
    egress_revoked: Arc<std::sync::atomic::AtomicBool>,
}

/// Deregisters an in-flight attempt when dropped.
pub(crate) struct InflightGuard {
    inner: Arc<Inner>,
    id: u64,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.inner
            .inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.id);
    }
}

#[derive(Clone)]
pub struct InferenceGateway {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for InferenceGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InferenceGateway")
            .field("revision", self.current().revision())
            .finish_non_exhaustive()
    }
}

/// Wraps a configured provider instance (e.g. in a record/replay provider).
pub type ProviderWrapper =
    Arc<dyn Fn(Arc<dyn InferenceProvider>) -> Arc<dyn InferenceProvider> + Send + Sync>;

#[derive(Default, Clone)]
pub(crate) struct Hooks {
    hosted_day: Option<UsdMicros>,
    egress_fail_closed: bool,
    overrides: HashMap<String, Arc<dyn InferenceProvider>>,
    wrappers: HashMap<String, ProviderWrapper>,
}

/// Builds a gateway; test and replay setups install or wrap provider instances by id.
pub struct GatewayBuilder {
    deps: GatewayDeps,
    hooks: Hooks,
}

impl GatewayBuilder {
    pub fn provider_override(mut self, id: &str, provider: Arc<dyn InferenceProvider>) -> Self {
        self.hooks.overrides.insert(id.to_owned(), provider);
        self
    }

    pub fn hosted_tenant_day_limit(mut self, limit: Option<UsdMicros>) -> Self {
        self.hooks.hosted_day = limit;
        self
    }

    pub fn egress_fail_closed(mut self, on: bool) -> Self {
        self.hooks.egress_fail_closed = on;
        self
    }

    pub fn wrap_provider(mut self, id: &str, wrapper: ProviderWrapper) -> Self {
        self.hooks.wrappers.insert(id.to_owned(), wrapper);
        self
    }

    pub async fn build(
        self,
        config: InferenceConfig,
        revision: ConfigRevision,
    ) -> Result<(InferenceGateway, ActivationReport), ActivationError> {
        let (active, report) = build_active(
            &self.deps,
            &self.hooks,
            config,
            revision,
            None,
            self.hooks.egress_fail_closed,
        )
        .await?;
        let scheduler = Scheduler::new(active.config.scheduling);
        let hosted_day = self.hooks.hosted_day;
        let idempotency_salt =
            load_or_create_salt(&self.deps)
                .await
                .map_err(|m| ActivationError {
                    errors: vec![cfg_err("inference", "", m)],
                })?;
        let egress_now = self.deps.egress.clone();
        let inner = Inner {
            ledger: BudgetLedger::new(self.deps.store.clone()),
            usage: UsageStore::new(self.deps.store.clone()),
            deps: self.deps,
            hooks: self.hooks,
            active: RwLock::new(Arc::new(active)),
            revoked: RwLock::new(BTreeSet::new()),
            health: HealthBoard::default(),
            scheduler,
            external_hosted_day: RwLock::new(hosted_day),
            idempotency_salt,
            idempotency_observed: RwLock::new(BTreeSet::new()),
            egress: RwLock::new(egress_now),
            inflight: std::sync::Mutex::new(HashMap::new()),
            next_inflight: std::sync::atomic::AtomicU64::new(0),
            grant_key: Arc::new(crate::grant::IssuerKey),
            grant_issuer_taken: std::sync::atomic::AtomicBool::new(false),
        };
        Ok((
            InferenceGateway {
                inner: Arc::new(inner),
            },
            report,
        ))
    }
}

async fn load_or_create_salt(deps: &GatewayDeps) -> Result<String, String> {
    const NS: &str = "inference.idempotency/v1";
    let mut tx = deps
        .store
        .begin_write_as("inference.idempotency")
        .await
        .map_err(|e| e.to_string())?;
    if let Some(e) = sfd_state::KvState::get(&mut tx, &deps.tenant, NS, "salt")
        .await
        .map_err(|e| e.to_string())?
    {
        tx.rollback().await.map_err(|e| e.to_string())?;
        return String::from_utf8(e.value).map_err(|e| e.to_string());
    }
    let salt = format!(
        "{}{}",
        AttemptId::generate(deps.clock.as_ref()),
        AttemptId::generate(deps.clock.as_ref())
    );
    sfd_state::KvState::put(
        &mut tx,
        &deps.tenant,
        NS,
        "salt",
        salt.as_bytes(),
        sfd_state::KvExpect::Absent,
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(salt)
}

fn cfg_err(
    section: impl Into<String>,
    field: impl Into<String>,
    m: impl Into<String>,
) -> ConfigError {
    ConfigError::new(section, field, m)
}

fn zone_matches(
    zone: TrustZone,
    class: AddressClass,
    network: sfd_connectors::NetworkMode,
) -> Result<(), String> {
    match zone {
        TrustZone::Local if class != AddressClass::Loopback => Err(format!(
            "declared trust_zone local, but the endpoint is a {class} address; a local provider must be on loopback"
        )),
        TrustZone::PrivateDatacentre if class == AddressClass::Public => Err(
            "declared trust_zone private-datacentre, but the endpoint is a public address; declare it external-hosted"
                .to_owned(),
        ),
        TrustZone::ExternalHosted if network != sfd_connectors::NetworkMode::External => Err(
            "an external-hosted provider needs runtime.network_mode: external".to_owned(),
        ),
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum EgressVerdict {
    Allowed,
    Refused {
        field: String,
        detail: String,
    },
    Deferred {
        detail: String,
    },
    /// A disabled provider is not checked (it is never eligible).
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderEgressCheck {
    pub provider: String,
    pub verdict: EgressVerdict,
}

const INVALID_ENDPOINT_FIELD: &str = "endpoint (invalid)";

fn static_egress(
    pc: &ProviderConfig,
    guard: &EgressGuard,
) -> Result<sfd_connectors::egress::Destination, (String, String)> {
    let url = endpoint_base(&pc.endpoint).map_err(|m| (INVALID_ENDPOINT_FIELD.to_owned(), m))?;
    let dest = guard
        .check_url(&url)
        .map_err(|d| ("endpoint".to_owned(), d.to_string()))?;
    zone_matches(pc.trust_zone(), dest.class, guard.policy().network_mode())
        .map_err(|m| ("trust_zone".to_owned(), m))?;
    require_tls(&dest).map_err(|m| ("endpoint".to_owned(), m))?;
    Ok(dest)
}

fn static_verdict(pc: &ProviderConfig, guard: &EgressGuard) -> EgressVerdict {
    if !pc.enabled {
        return EgressVerdict::NotChecked;
    }
    match static_egress(pc, guard) {
        Ok(_) => EgressVerdict::Allowed,
        Err((field, detail)) => EgressVerdict::Refused { field, detail },
    }
}

async fn provider_egress(pc: &ProviderConfig, guard: &EgressGuard, resolve: bool) -> EgressVerdict {
    if !pc.enabled {
        return EgressVerdict::NotChecked;
    }
    provider_egress_enabled(pc, guard, resolve).await
}

async fn provider_egress_enabled(
    pc: &ProviderConfig,
    guard: &EgressGuard,
    resolve: bool,
) -> EgressVerdict {
    let dest = match static_egress(pc, guard) {
        Ok(d) => d,
        Err((field, detail)) => return EgressVerdict::Refused { field, detail },
    };
    if !resolve {
        return EgressVerdict::Allowed;
    }
    match guard.resolve(&dest).await {
        Ok(_) => EgressVerdict::Allowed,
        Err(d) if d.reason.is_retryable() => EgressVerdict::Deferred {
            detail: d.to_string(),
        },
        Err(d) => EgressVerdict::Refused {
            field: "endpoint".to_owned(),
            detail: d.to_string(),
        },
    }
}

impl InferenceGateway {
    pub fn check_provider_egress(
        config: &InferenceConfig,
        guard: &EgressGuard,
    ) -> Vec<ProviderEgressCheck> {
        config
            .providers
            .iter()
            .map(|(id, pc)| ProviderEgressCheck {
                provider: id.clone(),
                verdict: static_verdict(pc, guard),
            })
            .collect()
    }

    pub async fn check_provider_egress_resolved(
        config: &InferenceConfig,
        guard: &EgressGuard,
    ) -> Vec<ProviderEgressCheck> {
        let mut out = Vec::new();
        for (id, pc) in &config.providers {
            out.push(ProviderEgressCheck {
                provider: id.clone(),
                verdict: provider_egress(pc, guard, true).await,
            });
        }
        out
    }
}

pub(crate) async fn build_active(
    deps: &GatewayDeps,
    hooks: &Hooks,
    config: InferenceConfig,
    revision: ConfigRevision,
    prior: Option<&ActiveConfig>,
    egress_fail_closed: bool,
) -> Result<(ActiveConfig, ActivationReport), ActivationError> {
    let mut errors = match config.validate() {
        Ok(()) => Vec::new(),
        Err(e) => e,
    };
    let mut issues: Vec<ActivationIssue> = Vec::new();
    let now = deps.monotonic.now();
    let mut providers = BTreeMap::new();
    for (id, pc) in &config.providers {
        let section = format!("inference.providers[{id}]");
        let Ok(pid) = ProviderId::new(id.clone()) else {
            continue;
        };
        let zone = pc.trust_zone();
        let mut instance = None;
        let mut egress_denied: Option<String> = None;
        // With `egress_fail_closed` (a run-time egress change), a provider the new policy refuses
        // is kept but fails closed instead of failing the activation.
        let mut egress_problem = |field: &str, m: String, issues: &mut Vec<ActivationIssue>| {
            if egress_fail_closed {
                if egress_denied.is_none() {
                    issues.push(ActivationIssue {
                        provider: Some(id.clone()),
                        kind: ActivationIssueKind::EgressFailClosed,
                        detail: m.clone(),
                    });
                }
                egress_denied.get_or_insert(m);
            } else {
                errors.push(cfg_err(&section, field, m));
            }
        };
        if pc.enabled {
            // The same decision `check_provider_egress_resolved` reports (one function, so a dry
            // run and the activation cannot disagree).
            let ok = match provider_egress(pc, &deps.egress, true).await {
                EgressVerdict::Allowed => true,
                EgressVerdict::Deferred { detail } => {
                    issues.push(ActivationIssue {
                        provider: Some(id.clone()),
                        kind: ActivationIssueKind::ResolutionDeferred,
                        detail,
                    });
                    true
                }
                EgressVerdict::Refused { field, detail } => {
                    if field != INVALID_ENDPOINT_FIELD {
                        egress_problem(&field, detail, &mut issues);
                    }
                    false
                }
                EgressVerdict::NotChecked => false,
            };
            if ok {
                instance = match hooks.overrides.get(id) {
                    Some(p) => Some(p.clone()),
                    None => match adapters::build(
                        pid.clone(),
                        pc,
                        &deps.egress,
                        deps.secrets.clone(),
                        deps.clock.clone(),
                    ) {
                        Ok(p) => Some(p),
                        Err(m) => {
                            errors.push(cfg_err(&section, "", m));
                            None
                        }
                    },
                };
                if let Some(w) = hooks.wrappers.get(id) {
                    instance = instance.map(|i| w(i));
                }
            }
        }
        providers.insert(
            id.clone(),
            Arc::new(ProviderEntry {
                id: pid,
                zone,
                instance,
                prices: pc
                    .pricing
                    .iter()
                    .map(|(m, p)| (m.clone(), Price::from_config(p)))
                    .collect(),
                concurrency: pc
                    .max_concurrency
                    .map(|n| Arc::new(tokio::sync::Semaphore::new(n as usize))),
                rate: pc.requests_per_second.map(|r| TokenBucket::new(r, now)),
                egress_denied,
                cfg: pc.clone(),
            }),
        );
    }
    let roles: BTreeMap<String, ResolvedRole> = config
        .roles
        .iter()
        .map(|(name, r)| {
            let mut role = ResolvedRole::from_config(name, r);
            role.access = config.role_access(name);
            (name.clone(), role)
        })
        .collect();
    let active = ActiveConfig {
        revision: revision.clone(),
        limits: BudgetLimits {
            max_request: config.budgets.max_request_cost_usd.map(usd_to_micros),
            hosted_per_tenant_day: config
                .budgets
                .max_hosted_cost_usd_per_tenant_day
                .map(usd_to_micros),
        },
        estimator: TokenEstimator::new(config.estimator),
        global_rate: config
            .budgets
            .requests_per_second
            .map(|r| TokenBucket::new(r, now)),
        providers,
        roles,
        caps: RwLock::new(HashMap::new()),
        config,
    };
    if let Some(prior) = prior {
        let prior_caps = prior.caps.read().unwrap_or_else(|p| p.into_inner()).clone();
        for ((p, m), st) in prior_caps {
            let same = matches!(
                (prior.providers.get(&p), active.providers.get(&p)),
                (Some(a), Some(b)) if a.cfg == b.cfg && b.instance.is_some()
            );
            if same && matches!(st, CapState::Known(_)) {
                active.set_capabilities(&p, &m, st);
            }
        }
    }
    let route_status = discover(&active, &mut errors).await;
    if !errors.is_empty() {
        return Err(ActivationError { errors });
    }
    let mut report = ActivationReport {
        revision,
        warnings: Vec::new(),
        routes: route_status,
        issues: Vec::new(),
    };
    for i in issues {
        report.push(i);
    }
    Ok((active, report))
}

/// Discovers capabilities of every enabled route and checks them against role requirements.
pub(crate) async fn discover(
    active: &ActiveConfig,
    errors: &mut Vec<ConfigError>,
) -> Vec<RouteStatus> {
    let mut out = Vec::new();
    for (name, role) in &active.roles {
        for (i, route) in role.routes.iter().enumerate() {
            let entry = active.providers.get(&route.provider);
            let enabled = entry.is_some_and(|e| e.enabled());
            let mut status = RouteStatus {
                role: name.clone(),
                index: i,
                provider: route.provider.clone(),
                model: route.model.clone(),
                enabled,
                capabilities: None,
                unverified: None,
            };
            if let Some(inst) = entry.and_then(|e| e.instance.clone()) {
                let state = match active.capabilities(&route.provider, &route.model) {
                    Some(s) => s,
                    None => {
                        let cancel = CancellationToken::new();
                        let s = match tokio::time::timeout(
                            Duration::from_secs(30),
                            inst.capabilities(&route.model, &cancel),
                        )
                        .await
                        {
                            Ok(Ok(c)) => CapState::Known(c),
                            Ok(Err(e)) => CapState::Unverified(e.to_string()),
                            Err(_) => CapState::Unverified("capability discovery timed out".into()),
                        };
                        active.set_capabilities(&route.provider, &route.model, s.clone());
                        s
                    }
                };
                match state {
                    CapState::Known(c) => {
                        let missing = c.missing(&role.requires);
                        let section = format!("inference.roles[{name}]");
                        let field = if i == 0 {
                            "primary".to_owned()
                        } else {
                            format!("fallback[{}]", i - 1)
                        };
                        if !missing.is_empty() {
                            errors.push(cfg_err(
                                &section,
                                &field,
                                format!(
                                    "{}/{} lacks required capabilities {missing:?}",
                                    route.provider, route.model
                                ),
                            ));
                        }
                        if let (Some(max), Some(ctx)) = (role.max_output_tokens, c.context_limit)
                            && u64::from(max) >= ctx
                        {
                            errors.push(cfg_err(
                                &section,
                                "max_output_tokens",
                                format!(
                                    "{max} output tokens do not fit {}/{}'s {ctx}-token context",
                                    route.provider, route.model
                                ),
                            ));
                        }
                        status.capabilities = Some(c);
                    }
                    CapState::Unverified(m) => status.unverified = Some(m),
                }
            }
            out.push(status);
        }
    }
    out
}

enum Op {
    Gen(GenerateRequest),
    Emb(EmbedRequest),
    Rer(RerankRequest),
}

enum Out {
    Gen(Generation),
    Emb(Embeddings),
    Rer(Reranked),
}

impl Op {
    fn kind(&self) -> CallKind {
        match self {
            Self::Gen(_) => CallKind::Generate,
            Self::Emb(_) => CallKind::Embed,
            Self::Rer(_) => CallKind::Rerank,
        }
    }

    fn required(&self) -> BTreeSet<Capability> {
        match self {
            Self::Gen(r) => r.required_capabilities(),
            Self::Emb(_) => BTreeSet::from([Capability::Embeddings]),
            Self::Rer(_) => BTreeSet::from([Capability::Reranking]),
        }
    }

    fn bytes_and_messages(&self) -> (usize, usize) {
        match self {
            Self::Gen(r) => (r.payload_bytes(), r.message_count()),
            Self::Emb(r) => (r.payload_bytes(), r.inputs.len()),
            Self::Rer(r) => (r.payload_bytes(), r.documents.len() + 1),
        }
    }

    fn max_output(&self) -> u64 {
        match self {
            Self::Gen(r) => u64::from(r.max_output_tokens),
            _ => 0,
        }
    }

    fn classification(&self) -> Classification {
        match self {
            Self::Gen(r) => r.classification(),
            Self::Emb(r) => r.classification(),
            Self::Rer(r) => r.classification(),
        }
    }
}

enum Approved {
    Gen(ApprovedGenerate),
    Emb(crate::provider::ApprovedEmbed),
    Rer(crate::provider::ApprovedRerank),
}

fn keeps_idempotency_key(e: &ProviderError) -> bool {
    matches!(
        e,
        ProviderError::Timeout(_)
            | ProviderError::Cancelled
            | ProviderError::Transport(_)
            | ProviderError::StreamIncomplete(_)
            | ProviderError::Connect(_)
            | ProviderError::EgressDenied(_)
            | ProviderError::LocalBusy { .. }
            | ProviderError::Credential(_)
    )
}

fn retry_same_route(e: &ProviderError) -> bool {
    matches!(
        e,
        ProviderError::Timeout(_)
            | ProviderError::Connect(_)
            | ProviderError::Transport(_)
            | ProviderError::Server { .. }
            | ProviderError::MalformedResponse(_)
            | ProviderError::InvalidStructuredOutput(_)
            | ProviderError::InvalidToolCall(_)
    )
}

fn sent_evidence(decision: &PolicyDecision) -> Vec<sfd_contracts::EvidenceId> {
    let mut out: Vec<_> = decision
        .parts
        .iter()
        .filter(|p| matches!(p.action, PartAction::Sent | PartAction::Projected { .. }))
        .filter_map(|p| p.evidence_id.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn validate_generation(
    req: &ApprovedGenerate,
    pg: &ProviderGeneration,
) -> Result<Option<Value>, ProviderError> {
    for c in &pg.tool_calls {
        let Some(t) = req.tools().iter().find(|t| t.name() == c.name()) else {
            return Err(ProviderError::InvalidToolCall(format!(
                "the model called undeclared tool {:?}",
                c.name().chars().take(64).collect::<String>()
            )));
        };
        t.check_arguments(c.arguments()).map_err(|v| {
            ProviderError::InvalidToolCall(format!("arguments for {:?} {v}", t.name()))
        })?;
    }
    let Some(schema) = req.output_schema() else {
        return Ok(None);
    };
    if pg.text.trim().is_empty() && !pg.tool_calls.is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(pg.text.trim()).map_err(|e| {
        ProviderError::InvalidStructuredOutput(format!(
            "the response is not JSON (line {}, column {})",
            e.line(),
            e.column()
        ))
    })?;
    schema
        .validate(&value)
        .map_err(|v| ProviderError::InvalidStructuredOutput(v.to_string()))?;
    Ok(Some(value))
}

impl InferenceGateway {
    pub fn builder(deps: GatewayDeps) -> GatewayBuilder {
        GatewayBuilder {
            deps,
            hooks: Hooks::default(),
        }
    }

    pub(crate) fn current(&self) -> Arc<ActiveConfig> {
        self.inner
            .active
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn revision(&self) -> ConfigRevision {
        self.current().revision.clone()
    }

    /// Validates and activates a new configuration revision.
    pub async fn activate(
        &self,
        config: InferenceConfig,
        revision: ConfigRevision,
    ) -> Result<ActivationReport, ActivationError> {
        let deps = self.deps_now();
        let prior = self.current();
        let (active, mut report) = build_active(
            &deps,
            &self.inner.hooks,
            config,
            revision,
            Some(&prior),
            false,
        )
        .await?;
        if active.config.scheduling != prior.config.scheduling {
            report.push(ActivationIssue {
                provider: None,
                kind: ActivationIssueKind::RestartRequired,
                detail: "inference.scheduling changes take effect on restart".into(),
            });
        }
        *self.inner.active.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(active);
        self.cancel_inflight_now_refused();
        Ok(report)
    }

    pub async fn activate_with_egress(
        &self,
        config: InferenceConfig,
        revision: ConfigRevision,
        egress: Arc<EgressGuard>,
    ) -> Result<ActivationReport, ActivationError> {
        let mut deps = self.inner.deps.clone();
        deps.egress = egress.clone();
        let prior = self.current();
        let (active, mut report) = build_active(
            &deps,
            &self.inner.hooks,
            config,
            revision,
            Some(&prior),
            true,
        )
        .await?;
        if active.config.scheduling != prior.config.scheduling {
            report.push(ActivationIssue {
                provider: None,
                kind: ActivationIssueKind::RestartRequired,
                detail: "inference.scheduling changes take effect on restart".into(),
            });
        }
        {
            let mut a = self.inner.active.write().unwrap_or_else(|p| p.into_inner());
            let mut e = self.inner.egress.write().unwrap_or_else(|p| p.into_inner());
            *a = Arc::new(active);
            *e = egress;
        }
        self.cancel_inflight_now_refused();
        Ok(report)
    }

    pub async fn set_egress(
        &self,
        egress: Arc<EgressGuard>,
        revision: ConfigRevision,
    ) -> Result<ActivationReport, ActivationError> {
        let config = self.current().config.clone();
        self.activate_with_egress(config, revision, egress).await
    }

    /// The egress guard in force.
    pub fn egress(&self) -> Arc<EgressGuard> {
        self.inner
            .egress
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The gateway's dependencies with the egress guard in force.
    pub(crate) fn deps_now(&self) -> GatewayDeps {
        let mut d = self.inner.deps.clone();
        d.egress = self.egress();
        d
    }

    fn cancel_inflight_now_refused(&self) {
        let active = self.current();
        let inflight = self
            .inner
            .inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for f in inflight.values() {
            let usable = active
                .providers
                .get(&f.provider)
                .is_some_and(|e| e.egress_denied.is_none() && e.enabled());
            if !usable {
                f.egress_revoked
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                f.cancel.cancel();
            }
        }
    }

    fn register_inflight(
        &self,
        provider: &str,
        cancel: CancellationToken,
    ) -> (InflightGuard, Arc<std::sync::atomic::AtomicBool>) {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let id = self
            .inner
            .next_inflight
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner
            .inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                id,
                Inflight {
                    provider: provider.to_owned(),
                    cancel,
                    egress_revoked: flag.clone(),
                },
            );
        (
            InflightGuard {
                inner: self.inner.clone(),
                id,
            },
            flag,
        )
    }

    pub fn set_hosted_tenant_day_limit(&self, limit: Option<UsdMicros>) {
        *self
            .inner
            .external_hosted_day
            .write()
            .unwrap_or_else(|p| p.into_inner()) = limit;
    }

    /// The limits a call made now (without a pinned revision) would be held to.
    pub fn effective_limits(&self) -> EffectiveLimits {
        let cur = self.current();
        let l = self.effective_limits_for(&cur, &cur);
        EffectiveLimits {
            max_request: l.max_request,
            hosted_per_tenant_day: l.hosted_per_tenant_day,
            hosted_per_tenant_day_from_config: cur.limits.hosted_per_tenant_day,
            hosted_per_tenant_day_external: *self
                .inner
                .external_hosted_day
                .read()
                .unwrap_or_else(|p| p.into_inner()),
        }
    }

    fn effective_limits_for(&self, pinned: &ActiveConfig, current: &ActiveConfig) -> BudgetLimits {
        let min = |a: Option<UsdMicros>, b: Option<UsdMicros>| match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, None) => x,
            (None, y) => y,
        };
        let external = *self
            .inner
            .external_hosted_day
            .read()
            .unwrap_or_else(|p| p.into_inner());
        BudgetLimits {
            max_request: min(pinned.limits.max_request, current.limits.max_request),
            hosted_per_tenant_day: min(
                min(
                    pinned.limits.hosted_per_tenant_day,
                    current.limits.hosted_per_tenant_day,
                ),
                external,
            ),
        }
    }

    /// Pins the current route set for a run.
    pub fn pin(&self) -> PinnedRoutes {
        PinnedRoutes(self.current())
    }

    /// Revokes a provider immediately: queued and pinned work can no longer use it.
    pub fn revoke(&self, provider: &ProviderId) {
        self.inner
            .revoked
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(provider.to_string());
    }

    pub fn unrevoke(&self, provider: &ProviderId) {
        self.inner
            .revoked
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(provider.as_str());
    }

    fn observe_idempotency(&self, provider: &str) {
        self.inner
            .idempotency_observed
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(provider.to_owned());
    }

    /// Whether `provider` has been seen enforcing idempotency keys.
    pub fn idempotency_honoured(&self, provider: &str) -> bool {
        self.inner
            .idempotency_observed
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains(provider)
    }

    pub(crate) fn is_revoked(&self, provider: &str) -> bool {
        self.inner
            .revoked
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains(provider)
    }

    pub fn usage(&self) -> &UsageStore {
        &self.inner.usage
    }

    pub fn ledger(&self) -> &BudgetLedger {
        &self.inner.ledger
    }

    pub fn scheduler_snapshot(&self) -> SchedulerSnapshot {
        self.inner.scheduler.snapshot()
    }

    /// Provider health, including whether the egress policy in force refuses the provider.
    pub fn health_snapshot(&self) -> BTreeMap<String, ProviderHealth> {
        let mut h = self.inner.health.snapshot();
        for (id, e) in &self.current().providers {
            if let Some(d) = &e.egress_denied {
                h.entry(id.clone()).or_default().egress_denied = Some(d.clone());
            }
        }
        h
    }

    /// Startup recovery of the budget ledger.
    pub fn take_grant_issuer(&self) -> Option<crate::grant::GrantIssuer> {
        if self
            .inner
            .grant_issuer_taken
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        Some(crate::grant::GrantIssuer {
            key: self.inner.grant_key.clone(),
        })
    }

    pub async fn recover(&self) -> Result<RecoverySummary, BudgetError> {
        self.inner.ledger.recover(&self.inner.deps.tenant).await
    }

    /// Providers with redacted configuration (credential reference names only).
    pub fn providers_view(&self) -> Vec<ProviderView> {
        let active = self.current();
        let health = self.inner.health.snapshot();
        active
            .providers
            .values()
            .map(|e| ProviderView {
                id: e.id.to_string(),
                kind: crate::provider::ProviderKind::from(e.cfg.kind)
                    .as_str()
                    .to_owned(),
                endpoint: e.cfg.endpoint.clone(),
                trust_zone: e.zone,
                enabled: e.enabled(),
                revoked: self.is_revoked(e.id.as_str()),
                credential_ref: e.cfg.credential_ref.as_ref().map(|r| r.to_string()),
                priced_models: e.prices.keys().cloned().collect(),
                health: {
                    let mut h = health.get(e.id.as_str()).cloned().unwrap_or_default();
                    h.egress_denied = e.egress_denied.clone();
                    h
                },
                egress_denied: e.egress_denied.clone(),
                streaming: e.cfg.stream() && e.cfg.kind != crate::config::ProviderType::Anthropic,
                idempotency: if self.idempotency_honoured(e.id.as_str()) {
                    IdempotencySupport::Honoured
                } else {
                    IdempotencySupport::CorrelationOnly
                },
                priority_note: (e.cfg.kind == crate::config::ProviderType::Superfluid).then(|| {
                    let q = e.cfg.qos.clone().unwrap_or_default();
                    let lanes = active
                        .caps
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .iter()
                        .filter(|((p, _), _)| p == e.id.as_str())
                        .find_map(|(_, s)| match s {
                            CapState::Known(c) => c.lanes,
                            CapState::Unverified(_) => None,
                        });
                    format!(
                        "x-superfluid-qos sent (urgent={}, interactive={}, background={}); the server \
                         orders admission by class and lets interactive work preempt lower classes \
                         only when all {} lanes are busy; with free lanes the class has no material \
                         effect",
                        q.urgent,
                        q.interactive,
                        q.background,
                        lanes.map_or("of its".to_owned(), |n| n.to_string())
                    )
                }),
                models: {
                    let mut names: BTreeSet<String> = e.cfg.models.keys().cloned().collect();
                    for r in active.roles.values() {
                        for rc in &r.routes {
                            if rc.provider == e.id.as_str() {
                                names.insert(rc.model.clone());
                            }
                        }
                    }
                    names
                        .into_iter()
                        .map(|m| {
                            let st = match active.capabilities(e.id.as_str(), &m) {
                                Some(CapState::Known(c)) => CapabilityStatus {
                                    capabilities: Some(c),
                                    unverified: None,
                                },
                                Some(CapState::Unverified(d)) => CapabilityStatus {
                                    capabilities: None,
                                    unverified: Some(d),
                                },
                                None => CapabilityStatus {
                                    capabilities: None,
                                    unverified: Some(if e.enabled() {
                                        "not discovered (no role uses it)".into()
                                    } else {
                                        "provider disabled".into()
                                    }),
                                },
                            };
                            (m, st)
                        })
                        .collect()
                },
            })
            .collect()
    }

    /// Re-runs capability discovery for every enabled route of the current revision.
    pub async fn refresh_capabilities(&self) -> Vec<RouteStatus> {
        let active = self.current();
        active
            .caps
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        let mut ignored = Vec::new();
        discover(&active, &mut ignored).await
    }

    pub async fn test_provider(&self, id: &str) -> Result<ProviderTestReport, InferenceFailure> {
        let active = self.current();
        let Some(entry) = active.providers.get(id).cloned() else {
            return Err(InferenceFailure::InvalidCall(format!(
                "unknown provider {id:?}"
            )));
        };
        self.test_with(
            id,
            &entry.cfg,
            entry.instance.clone(),
            CredentialMode::ActiveOnly,
        )
        .await
    }

    pub async fn test_provider_config(
        &self,
        id: &str,
        cfg: &ProviderConfig,
    ) -> Result<ProviderTestReport, InferenceFailure> {
        self.test_with(id, cfg, None, CredentialMode::ActiveOnly)
            .await
    }

    pub async fn test_provider_config_with_credential(
        &self,
        id: &str,
        cfg: &ProviderConfig,
    ) -> Result<ProviderTestReport, InferenceFailure> {
        self.test_with(id, cfg, None, CredentialMode::Confirmed)
            .await
    }

    fn credential_bound_in_active(&self, cfg: &ProviderConfig) -> bool {
        let (Some(r), Ok(url)) = (&cfg.credential_ref, endpoint_base(&cfg.endpoint)) else {
            return false;
        };
        self.current().config.providers.values().any(|p| {
            p.credential_ref.as_ref() == Some(r)
                && endpoint_base(&p.endpoint).ok() == Some(url.clone())
        })
    }

    async fn test_with(
        &self,
        id: &str,
        cfg: &ProviderConfig,
        existing: Option<Arc<dyn InferenceProvider>>,
        mode: CredentialMode,
    ) -> Result<ProviderTestReport, InferenceFailure> {
        let active = self.current();
        let pid = ProviderId::new(id.to_owned())
            .map_err(|e| InferenceFailure::InvalidCall(e.to_string()))?;
        let zone = cfg.trust_zone();
        let mut report = ProviderTestReport {
            provider: id.to_owned(),
            egress: Err("not checked".into()),
            health: Err("not checked".into()),
            models: BTreeMap::new(),
            generation: None,
            idempotency: None,
            credential: CredentialUse::NotConfigured,
        };
        let deps_now = self.deps_now();
        let deps = &deps_now;
        // The same egress decision activation makes; with a credential at stake, including name
        // resolution, so a secret is never resolved for a refused destination.
        let full_check = mode == CredentialMode::Confirmed && cfg.credential_ref.is_some();
        let verdict = provider_egress_enabled(cfg, &deps.egress, full_check).await;
        if let EgressVerdict::Refused { detail, .. } = &verdict {
            report.egress = Err(detail.clone());
            if cfg.credential_ref.is_some() {
                report.credential = CredentialUse::Withheld {
                    reason: "the destination failed the egress check".into(),
                };
            }
            return Ok(report);
        }
        let mut test_cfg = cfg.clone();
        if cfg.credential_ref.is_some() {
            report.credential = if existing.is_some() || self.credential_bound_in_active(cfg) {
                CredentialUse::ActiveBinding
            } else if mode == CredentialMode::Confirmed {
                match &verdict {
                    EgressVerdict::Allowed => CredentialUse::Confirmed,
                    _ => CredentialUse::Withheld {
                        reason: "the destination's addresses could not be checked now".into(),
                    },
                }
            } else {
                CredentialUse::Withheld {
                    reason: "the endpoint is not the one this credential is bound to in the \
                             active revision"
                        .into(),
                }
            };
            if matches!(report.credential, CredentialUse::Withheld { .. }) {
                test_cfg.credential_ref = None;
            }
        }
        let cfg = &test_cfg;
        let instance = match existing {
            Some(i) => Some(i),
            None => match self.inner.hooks.overrides.get(id) {
                Some(p) => Some(p.clone()),
                None => adapters::build(
                    pid.clone(),
                    cfg,
                    &deps.egress,
                    deps.secrets.clone(),
                    deps.clock.clone(),
                )
                .map_err(|m| report.egress = Err(m))
                .ok(),
            },
        };
        let Some(inst) = instance else {
            return Ok(report);
        };
        report.egress = Ok("endpoint allowed by the egress policy for its trust zone".into());
        let cancel = CancellationToken::new();
        report.health = match inst.health(&cancel).await {
            Ok(HealthReport { detail, .. }) => Ok(detail),
            Err(e) => Err(e.to_string()),
        };
        let mut models: BTreeSet<String> = cfg.models.keys().cloned().collect();
        for r in active.roles.values() {
            for rc in &r.routes {
                if rc.provider == id {
                    models.insert(rc.model.clone());
                }
            }
        }
        let mut gen_model = None;
        for m in models {
            let res = inst.capabilities(&m, &cancel).await;
            if let Ok(c) = &res
                && c.has(Capability::Generation)
                && gen_model.is_none()
            {
                gen_model = Some(m.clone());
            }
            report.models.insert(m, res.map_err(|e| e.to_string()));
        }
        if let Some(model) = gen_model {
            let synthetic = GenerateRequest::new(8)
                .user(vec![static_prompt(SYNTHETIC_PROMPT, "connectivity-test")]);
            let policy = EffectivePolicy::compose(&active.config.policies, &deps.tenant, None);
            let dest = GateDestination {
                target: RouteTarget {
                    provider: pid.clone(),
                    model,
                    trust_zone: zone,
                },
                enabled: cfg.enabled,
                revoked: self.is_revoked(id),
            };
            let (decision, approved) = gate_generate(
                &policy,
                deps.egress.policy().network_mode(),
                &dest,
                &synthetic,
            );
            let Some(req) = approved else {
                report.generation = Some(Err(format!(
                    "not sent: denied by the inference policy: {}",
                    decision
                        .deny_reason
                        .map_or_else(|| "denied".to_owned(), |d| d.to_string())
                )));
                return Ok(report);
            };
            let mut cx = CallContext::new(
                AttemptId::generate(deps.clock.as_ref()),
                Priority::Interactive,
                Duration::from_secs(60),
            );
            cx.idempotency_key = IdempotencyKey::new(format!(
                "sfd-test:{}",
                AttemptId::generate(deps.clock.as_ref())
            ))
            .ok();
            let first = inst.generate(&req, &cx).await;
            report.generation = Some(match &first {
                Ok(g) => Ok(format!(
                    "model {} answered ({} output tokens)",
                    g.model_reported.clone().unwrap_or_default(),
                    g.usage.map_or(0, |u| u.output_tokens)
                )),
                Err(e) => Err(e.to_string()),
            });
            if first.is_ok() {
                report.idempotency = Some(match inst.generate(&req, &cx).await {
                    Ok(g) if g.replayed => {
                        self.observe_idempotency(id);
                        IdempotencySupport::Honoured
                    }
                    _ => IdempotencySupport::CorrelationOnly,
                });
            }
        }
        Ok(report)
    }

    /// A governed generation.
    pub async fn generate(
        &self,
        opts: CallOptions,
        request: GenerateRequest,
    ) -> Result<Completion<Generation>, InferenceFailure> {
        let c = self.run(opts, Op::Gen(request)).await?;
        match c.output {
            Out::Gen(g) => Ok(Completion {
                output: g,
                attempts: c.attempts,
                config_revision: c.config_revision,
                queue_time: c.queue_time,
            }),
            _ => Err(InferenceFailure::InvalidCall(
                "internal: wrong output kind".into(),
            )),
        }
    }

    /// A governed embedding call.
    pub async fn embed(
        &self,
        opts: CallOptions,
        request: EmbedRequest,
    ) -> Result<Completion<Embeddings>, InferenceFailure> {
        let c = self.run(opts, Op::Emb(request)).await?;
        match c.output {
            Out::Emb(e) => Ok(Completion {
                output: e,
                attempts: c.attempts,
                config_revision: c.config_revision,
                queue_time: c.queue_time,
            }),
            _ => Err(InferenceFailure::InvalidCall(
                "internal: wrong output kind".into(),
            )),
        }
    }

    /// A governed rerank call.
    pub async fn rerank(
        &self,
        opts: CallOptions,
        request: RerankRequest,
    ) -> Result<Completion<Reranked>, InferenceFailure> {
        let c = self.run(opts, Op::Rer(request)).await?;
        match c.output {
            Out::Rer(r) => Ok(Completion {
                output: r,
                attempts: c.attempts,
                config_revision: c.config_revision,
                queue_time: c.queue_time,
            }),
            _ => Err(InferenceFailure::InvalidCall(
                "internal: wrong output kind".into(),
            )),
        }
    }

    async fn record(&self, rec: &UsageRecord) {
        if let Err(e) = self.inner.usage.append(rec).await {
            tracing::error!(attempt = %rec.attempt_id, error = %e, "inference usage record not stored");
        }
    }

    async fn run(
        &self,
        opts: CallOptions,
        mut op: Op,
    ) -> Result<Completion<Out>, InferenceFailure> {
        let deps = &self.inner.deps;
        if opts.tenant != deps.tenant {
            return Err(InferenceFailure::InvalidCall(format!(
                "tenant {} is not this deployment's tenant",
                opts.tenant
            )));
        }
        let current = self.current();
        let pinned = opts
            .pinned
            .as_ref()
            .map(|p| p.0.clone())
            .unwrap_or_else(|| current.clone());
        let Some(role) = pinned.role(&opts.role, opts.pack.as_ref()).cloned() else {
            return Err(InferenceFailure::UnknownRole { role: opts.role });
        };
        let gate_only = role.access == RoleAccess::GateOnly
            || current
                .role(&opts.role, opts.pack.as_ref())
                .is_some_and(|r| r.access == RoleAccess::GateOnly);
        let grant_ref = if gate_only {
            let Some(g) = &opts.grant else {
                return Err(InferenceFailure::InvalidCall(format!(
                    "role {:?} is gate-only: it needs an escalation grant",
                    role.name
                )));
            };
            Some(
                g.check(
                    &self.inner.grant_key,
                    &opts.tenant,
                    &role.name,
                    deps.clock.now(),
                )
                .map_err(|m| {
                    InferenceFailure::InvalidCall(format!("role {:?} is gate-only: {m}", role.name))
                })?,
            )
        } else {
            None
        };
        if let (Op::Gen(r), Some(max)) = (&mut op, role.max_output_tokens) {
            r.max_output_tokens = r.max_output_tokens.min(max).max(1);
        }

        let q_start = deps.monotonic.now();
        let _permit = match self
            .inner
            .scheduler
            .acquire(opts.priority, &opts.cancel)
            .await
        {
            Ok(p) => p,
            Err(AcquireError::Rejected(r)) => return Err(InferenceFailure::QueueRejected(r)),
            Err(AcquireError::Cancelled) => {
                return Err(InferenceFailure::Cancelled {
                    attempts: Vec::new(),
                });
            }
        };
        let queue_time = deps.monotonic.now().saturating_sub(q_start);
        let current = self.current();

        let policy = EffectivePolicy::most_restrictive(
            &EffectivePolicy::compose(&pinned.config.policies, &opts.tenant, opts.pack.as_ref()),
            &EffectivePolicy::compose(&current.config.policies, &opts.tenant, opts.pack.as_ref()),
        );
        let network = self.egress().policy().network_mode();
        let mut required = op.required();
        required.extend(role.requires.iter().copied());
        let (bytes, messages) = op.bytes_and_messages();
        let max_out = op.max_output();
        let mut attempts: Vec<UsageRecord> = Vec::new();
        let mut dispatched_any = false;

        let base = opts
            .idempotency_key
            .as_ref()
            .map(|k| k.as_str().to_owned())
            .unwrap_or_else(|| format!("sfd-call:{}", AttemptId::generate(deps.clock.as_ref())));
        let salt = self.inner.idempotency_salt.clone();
        let key_for = |epoch: u32| {
            IdempotencyKey::new(format!(
                "sfd:{}",
                sfd_contracts::canonical::sha256_hex(format!("{salt}\n{base}\n{epoch}").as_bytes())
            ))
            .ok()
        };
        let mut epoch: u32 = 0;
        let mut abort = false;
        for (ri, route) in role.routes.iter().enumerate() {
            if abort {
                break;
            }
            let mut retry = 0u32;
            loop {
                if opts.cancel.is_cancelled() {
                    return Err(InferenceFailure::Cancelled { attempts });
                }
                let Some(target) = pinned.target(route) else {
                    break;
                };
                let attempt_id = AttemptId::generate(deps.clock.as_ref());
                let mut rec = UsageRecord {
                    attempt_id: attempt_id.clone(),
                    tenant: opts.tenant.clone(),
                    at: deps.clock.now(),
                    config_revision: pinned.revision.clone(),
                    kind: op.kind(),
                    role: role.name.clone(),
                    pack: opts.pack.clone(),
                    target: target.clone(),
                    model_reported: None,
                    model_revision: None,
                    priority: opts.priority,
                    route_index: ri,
                    retry,
                    outcome: AttemptOutcome::Succeeded,
                    policy: None,
                    classification: op.classification(),
                    evidence_refs: Vec::new(),
                    evidence_refs_omitted: 0,
                    request_bytes: bytes,
                    input_tokens: None,
                    output_tokens: None,
                    reservation: None,
                    estimated_cost: None,
                    latency_ms: None,
                    queue_ms: queue_time.as_millis() as u64,
                    finish: None,
                    provider_request_id: None,
                    scope: opts.scope_budget.as_ref().map(|s| s.id.clone()),
                    replayed: false,
                    tokenized: false,
                    grant: grant_ref.clone(),
                };
                macro_rules! ineligible {
                    ($reason:expr) => {{
                        rec.outcome = AttemptOutcome::Ineligible { reason: $reason };
                        self.record(&rec).await;
                        attempts.push(rec);
                        break;
                    }};
                }

                let Some(entry) = pinned.providers.get(&route.provider).cloned() else {
                    ineligible!(Ineligible::UnknownProvider);
                };
                if let Err(r) = revalidate(&entry, &current, self.is_revoked(&route.provider)) {
                    ineligible!(r);
                }
                let Some(instance) = current
                    .providers
                    .get(&route.provider)
                    .and_then(|e| e.instance.clone())
                else {
                    ineligible!(Ineligible::ProviderDisabled);
                };
                let caps = match pinned.capabilities(&route.provider, &route.model) {
                    Some(CapState::Known(c)) => c,
                    Some(CapState::Unverified(d)) => {
                        ineligible!(Ineligible::CapabilitiesUnverified { detail: d })
                    }
                    None => ineligible!(Ineligible::CapabilitiesUnverified {
                        detail: "not discovered".into()
                    }),
                };
                rec.model_revision = caps.revision.clone();
                let missing = caps.missing(&required);
                if !missing.is_empty() {
                    ineligible!(Ineligible::CapabilityMismatch { missing });
                }
                let ctx_need = pinned.estimator.context_prompt_tokens(bytes, messages) + max_out;
                let mut exact_check: Option<u64> = None;
                if let Some(limit) = caps.context_limit
                    && ctx_need > limit
                {
                    if matches!(op, Op::Gen(_)) && instance.counts_tokens() {
                        exact_check = Some(limit);
                    } else {
                        ineligible!(Ineligible::ContextTooSmall {
                            needed: ctx_need,
                            limit
                        });
                    }
                }
                if let Some(limit) = caps.max_output_tokens
                    && max_out > limit
                {
                    ineligible!(Ineligible::OutputCapTooSmall {
                        requested: max_out,
                        limit
                    });
                }
                if let Err(r) = self.inner.health.check(&route.provider, deps.clock.now()) {
                    ineligible!(r);
                }
                let dest = GateDestination {
                    target: target.clone(),
                    enabled: entry.enabled(),
                    revoked: self.is_revoked(&route.provider),
                };
                let (decision, approved) = match &op {
                    Op::Gen(r) => {
                        let (d, a) = gate_generate(&policy, network, &dest, r);
                        (d, a.map(Approved::Gen))
                    }
                    Op::Emb(r) => {
                        let (d, a) = gate_embed(&policy, network, &dest, r);
                        (d, a.map(Approved::Emb))
                    }
                    Op::Rer(r) => {
                        let (d, a) = gate_rerank(&policy, network, &dest, r);
                        (d, a.map(Approved::Rer))
                    }
                };
                rec.classification = decision
                    .sent_classification
                    .unwrap_or(decision.input_classification);
                rec.evidence_refs = sent_evidence(&decision);
                rec.policy = Some(decision);
                let Some(approved) = approved else {
                    rec.outcome = AttemptOutcome::Denied;
                    self.record(&rec).await;
                    attempts.push(rec);
                    break;
                };
                let hosted = target.trust_zone == TrustZone::ExternalHosted;
                let price = entry.prices.get(&route.model).copied();
                let limits = self.effective_limits_for(&pinned, &current);
                let mut scopes: Vec<ScopeBudget> = opts.scope_budget.iter().cloned().collect();
                scopes.extend(
                    opts.scope_budgets
                        .iter()
                        .filter(|z| z.applies_to(target.trust_zone))
                        .map(|z| z.scope.clone()),
                );
                let governed = limits.max_request.is_some()
                    || !scopes.is_empty()
                    || (hosted && limits.hosted_per_tenant_day.is_some());
                if governed && hosted && price.is_none() {
                    ineligible!(Ineligible::UnpricedHostedModel);
                }
                let est_in = pinned.estimator.budget_prompt_tokens(bytes, messages);
                let amount = price.map_or(UsdMicros::ZERO, |p| p.cost(est_in, max_out));
                let reservation = match self
                    .inner
                    .ledger
                    .reserve(
                        &opts.tenant,
                        ReserveSpec {
                            id: attempt_id.to_string(),
                            scope: scopes.first().cloned(),
                            extra_scopes: scopes.iter().skip(1).cloned().collect(),
                            provider: target.provider.clone(),
                            model: target.model.clone(),
                            trust_zone: target.trust_zone,
                            max_input_tokens: est_in,
                            max_output_tokens: max_out,
                            amount,
                        },
                        limits,
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(BudgetError::Denied(denial)) => {
                        rec.outcome = AttemptOutcome::BudgetDenied { denial };
                        self.record(&rec).await;
                        attempts.push(rec);
                        break;
                    }
                    Err(e) => {
                        // A reservation that cannot be persisted fails the whole call before
                        // anything is sent: no further routes are tried.
                        abort = true;
                        ineligible!(Ineligible::BudgetUnavailable {
                            detail: e.to_string()
                        })
                    }
                };
                rec.reservation = Some(BudgetReservation {
                    max_input_tokens: est_in,
                    max_output_tokens: max_out,
                    estimated_cost: amount,
                });
                let release = |this: &Self, id: String| {
                    let ledger = this.inner.ledger.clone();
                    let tenant = opts.tenant.clone();
                    async move {
                        if let Err(e) = ledger.reconcile(&tenant, &id, Settlement::NotCharged).await
                        {
                            tracing::error!(reservation = %id, error = %e, "releasing reservation failed");
                        }
                    }
                };
                let now_m = deps.monotonic.now();
                let global_ok = pinned
                    .global_rate
                    .as_ref()
                    .is_none_or(|b| b.try_take(now_m));
                let provider_ok =
                    global_ok && entry.rate.as_ref().is_none_or(|b| b.try_take(now_m));
                if !provider_ok {
                    if global_ok && let Some(b) = &pinned.global_rate {
                        b.give_back();
                    }
                    release(self, reservation.id.clone()).await;
                    ineligible!(Ineligible::LocalRateLimit);
                }
                let _slot = match &entry.concurrency {
                    None => None,
                    Some(sem) => match sem.clone().try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(_) => {
                            release(self, reservation.id.clone()).await;
                            ineligible!(Ineligible::ProviderBusy);
                        }
                    },
                };
                if let Err(e) = self
                    .inner
                    .ledger
                    .mark_dispatched(&opts.tenant, &reservation.id)
                    .await
                {
                    release(self, reservation.id.clone()).await;
                    abort = true;
                    ineligible!(Ineligible::BudgetUnavailable {
                        detail: e.to_string()
                    });
                }
                let attempt_cancel = opts.cancel.child_token();
                let (inflight, egress_revoked) =
                    self.register_inflight(&route.provider, attempt_cancel.clone());
                let cx = CallContext {
                    attempt_id: attempt_id.clone(),
                    priority: opts.priority,
                    cancel: attempt_cancel,
                    timeout: role.timeout.unwrap_or(entry.cfg.timeout()),
                    idempotency_key: if entry.cfg.idempotency_keys() {
                        key_for(epoch)
                    } else {
                        None
                    },
                };
                if let (Some(limit), Approved::Gen(req)) = (exact_check, &approved) {
                    rec.tokenized = true;
                    let counted = tokio::select! {
                        biased;
                        _ = cx.cancel.cancelled() => None,
                        r = tokio::time::timeout(
                            Duration::from_secs(30),
                            instance.count_tokens(req, &cx),
                        ) => r.ok().and_then(Result::ok).flatten(),
                    };
                    let needed = match counted {
                        Some(n) => {
                            n + pinned
                                .estimator
                                .overhead_tokens(messages + req.tools().len())
                                + max_out
                        }
                        None => ctx_need,
                    };
                    if needed > limit || cx.cancel.is_cancelled() {
                        drop(inflight);
                        release(self, reservation.id.clone()).await;
                        if egress_revoked.load(std::sync::atomic::Ordering::SeqCst) {
                            ineligible!(Ineligible::EgressDenied {
                                detail: "egress revoked while counting tokens".into()
                            });
                        }
                        if opts.cancel.is_cancelled() {
                            self.record(&rec).await;
                            attempts.push(rec);
                            return Err(InferenceFailure::Cancelled { attempts });
                        }
                        ineligible!(Ineligible::ContextTooSmall { needed, limit });
                    }
                }
                dispatched_any = true;
                let started = deps.monotonic.now();
                let result: Result<
                    (Out, Option<ReportedUsage>),
                    (ProviderError, Option<ReportedUsage>),
                > = match approved {
                    Approved::Gen(req) => match instance.generate(&req, &cx).await {
                        Err(e) => {
                            let u = e.reported_usage();
                            Err((e, u))
                        }
                        Ok(pg) => {
                            let usage = pg.usage;
                            rec.replayed = pg.replayed;
                            rec.model_reported = pg.model_reported.clone();
                            rec.finish = Some(pg.finish.clone());
                            rec.provider_request_id = pg.provider_request_id.clone();
                            match validate_generation(&req, &pg) {
                                Err(e) => Err((e, usage)),
                                Ok(structured) => Ok((
                                    Out::Gen(Generation {
                                        attempt_id: attempt_id.clone(),
                                        target: target.clone(),
                                        model_reported: pg
                                            .model_reported
                                            .clone()
                                            .unwrap_or_else(|| target.model.clone()),
                                        model_revision: caps.revision.clone(),
                                        text: pg.text,
                                        structured,
                                        tool_calls: pg.tool_calls,
                                        finish: pg.finish,
                                        usage,
                                        estimated_cost: None,
                                        latency: Duration::ZERO,
                                        classification: req.classification(),
                                        provider_request_id: pg.provider_request_id,
                                        replayed: pg.replayed,
                                    }),
                                    usage,
                                )),
                            }
                        }
                    },
                    Approved::Emb(req) => match instance.embed(&req, &cx).await {
                        Err(e) => Err((e, None)),
                        Ok(pe) => {
                            rec.model_reported = pe.model_reported.clone();
                            let dims = pe.vectors.first().map_or(0, Vec::len);
                            if pe.vectors.len() != req.inputs().len()
                                || dims == 0
                                || pe.vectors.iter().any(|v| v.len() != dims)
                            {
                                Err((
                                    ProviderError::MalformedResponse(format!(
                                        "expected {} vectors of one non-zero dimension",
                                        req.inputs().len()
                                    )),
                                    pe.usage,
                                ))
                            } else {
                                let model = ModelRef {
                                    provider_id: target.provider.clone(),
                                    model: target.model.clone(),
                                    revision: caps.revision.clone(),
                                };
                                let reported = pe
                                    .model_reported
                                    .clone()
                                    .unwrap_or_else(|| target.model.clone());
                                let fp = rec
                                    .policy
                                    .as_ref()
                                    .map(|d| d.policy_fingerprint.clone())
                                    .unwrap_or_default();
                                Ok((
                                    Out::Emb(Embeddings {
                                        attempt_id: attempt_id.clone(),
                                        target: target.clone(),
                                        namespace: EmbeddingNamespace::derive(
                                            &model, &reported, dims,
                                        ),
                                        model,
                                        model_reported: reported,
                                        dims,
                                        vectors: pe.vectors,
                                        classification: req.classification(),
                                        policy_fingerprint: fp,
                                        usage: pe.usage,
                                        latency: Duration::ZERO,
                                    }),
                                    pe.usage,
                                ))
                            }
                        }
                    },
                    Approved::Rer(req) => match instance.rerank(&req, &cx).await {
                        Err(e) => Err((e, None)),
                        Ok(pr) => {
                            rec.model_reported = pr.model_reported.clone();
                            let n = req.documents().len();
                            let mut seen = BTreeSet::new();
                            if pr
                                .results
                                .iter()
                                .any(|r| r.index >= n || !seen.insert(r.index))
                            {
                                Err((
                                    ProviderError::MalformedResponse(
                                        "rerank result index out of range or repeated".into(),
                                    ),
                                    pr.usage,
                                ))
                            } else {
                                Ok((
                                    Out::Rer(Reranked {
                                        attempt_id: attempt_id.clone(),
                                        target: target.clone(),
                                        model_reported: pr
                                            .model_reported
                                            .clone()
                                            .unwrap_or_else(|| target.model.clone()),
                                        results: pr.results,
                                        classification: req.classification(),
                                        usage: pr.usage,
                                        latency: Duration::ZERO,
                                    }),
                                    pr.usage,
                                ))
                            }
                        }
                    },
                };
                // An attempt cancelled because a run-time egress change refused its destination
                // fails closed with a typed denial (not a caller cancellation).
                let result = match result {
                    Err((ProviderError::Cancelled, u))
                        if egress_revoked.load(std::sync::atomic::Ordering::SeqCst)
                            && !opts.cancel.is_cancelled() =>
                    {
                        Err((
                            ProviderError::EgressDenied(format!(
                                "{} is no longer allowed by the egress policy (changed while the \
                                 request was in flight); the request was cancelled",
                                route.provider
                            )),
                            u,
                        ))
                    }
                    other => other,
                };
                let latency = deps.monotonic.now().saturating_sub(started);
                rec.latency_ms = Some(latency.as_millis() as u64);
                let cost_of = |u: &ReportedUsage| {
                    price.map_or(UsdMicros::ZERO, |p| p.cost(u.input_tokens, u.output_tokens))
                };
                match result {
                    Ok((mut out, usage)) => {
                        let settlement = match (&usage, rec.replayed) {
                            (_, true) => Settlement::NotCharged,
                            (Some(u), false) => Settlement::Actual(cost_of(u)),
                            (None, false) => Settlement::Unknown,
                        };
                        let cost = match settlement {
                            Settlement::Actual(c) => c,
                            Settlement::NotCharged => UsdMicros::ZERO,
                            Settlement::Unknown => amount,
                        };
                        if rec.replayed {
                            self.observe_idempotency(&route.provider);
                        }
                        if let Err(e) = self
                            .inner
                            .ledger
                            .reconcile(&opts.tenant, &reservation.id, settlement)
                            .await
                        {
                            tracing::error!(reservation = %reservation.id, error = %e, "reconciliation failed; reservation stays held");
                        }
                        self.inner.health.success(&route.provider);
                        rec.input_tokens = usage.map(|u| u.input_tokens);
                        rec.output_tokens = usage.map(|u| u.output_tokens);
                        rec.estimated_cost = Some(cost);
                        rec.outcome = AttemptOutcome::Succeeded;
                        match &mut out {
                            Out::Gen(g) => {
                                g.latency = latency;
                                g.estimated_cost = Some(cost);
                            }
                            Out::Emb(e) => e.latency = latency,
                            Out::Rer(r) => r.latency = latency,
                        }
                        self.record(&rec).await;
                        attempts.push(rec);
                        return Ok(Completion {
                            output: out,
                            attempts,
                            config_revision: pinned.revision.clone(),
                            queue_time,
                        });
                    }
                    Err((err, usage)) => {
                        let charge = if egress_revoked.load(std::sync::atomic::Ordering::SeqCst) {
                            Charge::Unknown
                        } else {
                            err.charge()
                        };
                        let settlement = match (charge, &usage) {
                            (_, Some(u)) => Settlement::Actual(cost_of(u)),
                            (Charge::NotCharged, None) => Settlement::NotCharged,
                            (Charge::Unknown, None) => Settlement::Unknown,
                        };
                        rec.estimated_cost = Some(match settlement {
                            Settlement::Actual(c) => c,
                            Settlement::Unknown => amount,
                            Settlement::NotCharged => UsdMicros::ZERO,
                        });
                        if let Err(e) = self
                            .inner
                            .ledger
                            .reconcile(&opts.tenant, &reservation.id, settlement)
                            .await
                        {
                            tracing::error!(reservation = %reservation.id, error = %e, "reconciliation failed; reservation stays held");
                        }
                        rec.input_tokens = usage.map(|u| u.input_tokens);
                        rec.output_tokens = usage.map(|u| u.output_tokens);
                        if matches!(err, ProviderError::IdempotencyConflict) {
                            self.observe_idempotency(&route.provider);
                        }
                        let cancelled =
                            matches!(err, ProviderError::Cancelled) || opts.cancel.is_cancelled();
                        if cancelled {
                            rec.outcome = AttemptOutcome::Cancelled;
                            self.record(&rec).await;
                            attempts.push(rec);
                            return Err(InferenceFailure::Cancelled { attempts });
                        }
                        self.inner.health.failure(
                            &route.provider,
                            &err,
                            deps.clock.now(),
                            pinned.config.health.failure_threshold,
                            pinned.config.health.cooldown.0,
                        );
                        tracing::warn!(
                            provider = %route.provider, model = %route.model, attempt = %attempt_id,
                            error = %err, "inference attempt failed"
                        );
                        rec.outcome = AttemptOutcome::Failed {
                            error: err.kind(),
                            code: err.code(),
                        };
                        self.record(&rec).await;
                        attempts.push(rec);
                        if !keeps_idempotency_key(&err) {
                            epoch += 1;
                        }
                        if retry < role.retries_per_route && retry_same_route(&err) {
                            retry += 1;
                            continue;
                        }
                        break;
                    }
                }
            }
        }
        if dispatched_any {
            Err(InferenceFailure::AllRoutesFailed {
                role: role.name.clone(),
                attempts,
            })
        } else {
            Err(InferenceFailure::NoEligibleRoute {
                role: role.name.clone(),
                attempts,
            })
        }
    }
}

/// The only text the connectivity test ever sends.
pub const SYNTHETIC_PROMPT: &str = "Connectivity test. Reply with the single word: ok";

/// Convenience: a static, public pack prompt part.
pub fn static_prompt(text: &str, name: &str) -> ContentPart {
    ContentPart::text(
        text,
        Classification::Public,
        PartSource::static_prompt(name),
    )
}
