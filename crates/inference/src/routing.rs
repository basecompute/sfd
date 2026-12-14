//! The active, validated configuration (provider registry, roles, prices) identified by a
//! configuration revision; route eligibility; provider health.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{ConfigRevision, PackId, ProviderId, TrustZone};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::Semaphore;

use crate::budget::{BudgetDenial, BudgetLimits, Price, TokenBucket, TokenEstimator};
use crate::capability::{Capability, ModelCapabilities};
use crate::config::{InferenceConfig, ProviderConfig, RoleConfig, RouteConfig};
use crate::policy::DenyReason;
use crate::provider::{InferenceProvider, ProviderError, RouteTarget};

/// Why a route could not be used for a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Ineligible {
    #[error("no role {role:?} is configured")]
    UnknownRole { role: String },
    #[error("the provider is not configured in the current revision")]
    UnknownProvider,
    #[error("the provider is disabled")]
    ProviderDisabled,
    #[error("the egress policy in force refuses the provider's endpoint: {detail}")]
    EgressDenied { detail: String },
    #[error("the provider has been revoked")]
    ProviderRevoked,
    #[error("the provider's trust zone or endpoint changed since this run was pinned")]
    ProviderChanged,
    #[error("the model's capabilities could not be verified: {detail}")]
    CapabilitiesUnverified { detail: String },
    #[error("the model lacks required capabilities {missing:?}")]
    CapabilityMismatch { missing: Vec<Capability> },
    #[error("the request needs about {needed} tokens of context; the model has {limit}")]
    ContextTooSmall { needed: u64, limit: u64 },
    #[error("the request asks for {requested} output tokens; the model allows {limit}")]
    OutputCapTooSmall { requested: u64, limit: u64 },
    #[error("the provider is marked unhealthy until {until}")]
    Unhealthy { until: DateTime<Utc> },
    #[error("the provider asked to back off until {until}")]
    BackedOff { until: DateTime<Utc> },
    #[error("policy denied the request: {reason}")]
    PolicyDenied { reason: DenyReason },
    #[error("budget: {denial}")]
    Budget { denial: BudgetDenial },
    #[error("the budget ledger is unavailable: {detail}")]
    BudgetUnavailable { detail: String },
    #[error("the hosted model has no price entry and a cost budget governs this call")]
    UnpricedHostedModel,
    #[error("the local request-rate limit is exhausted")]
    LocalRateLimit,
    #[error("the provider's concurrency limit is reached")]
    ProviderBusy,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedRole {
    pub name: String,
    pub requires: BTreeSet<Capability>,
    pub routes: Vec<RouteConfig>,
    pub retries_per_route: u32,
    pub max_output_tokens: Option<u32>,
    pub timeout: Option<std::time::Duration>,
    pub access: crate::grant::RoleAccess,
}

impl ResolvedRole {
    pub(crate) fn from_config(name: &str, r: &RoleConfig) -> Self {
        Self {
            name: name.to_owned(),
            requires: r.requires.iter().copied().collect(),
            routes: std::iter::once(r.primary.clone())
                .chain(r.fallback.iter().cloned())
                .collect(),
            retries_per_route: r.retries_per_route,
            max_output_tokens: r.max_output_tokens,
            timeout: r.timeout.map(|d| d.0),
            access: crate::grant::RoleAccess::Open,
        }
    }
}

/// A capability record or why there is none.
#[derive(Debug, Clone, PartialEq)]
pub enum CapState {
    Known(ModelCapabilities),
    Unverified(String),
}

pub(crate) struct ProviderEntry {
    pub id: ProviderId,
    pub cfg: ProviderConfig,
    pub zone: TrustZone,
    /// `None` for disabled providers (never instantiated, never eligible).
    pub instance: Option<Arc<dyn InferenceProvider>>,
    pub prices: BTreeMap<String, Price>,
    pub concurrency: Option<Arc<Semaphore>>,
    pub rate: Option<TokenBucket>,
    pub egress_denied: Option<String>,
}

impl ProviderEntry {
    pub fn enabled(&self) -> bool {
        self.cfg.enabled && self.instance.is_some()
    }
}

/// One activated configuration revision.
pub struct ActiveConfig {
    pub(crate) revision: ConfigRevision,
    pub(crate) config: InferenceConfig,
    pub(crate) providers: BTreeMap<String, Arc<ProviderEntry>>,
    pub(crate) roles: BTreeMap<String, ResolvedRole>,
    pub(crate) caps: RwLock<HashMap<(String, String), CapState>>,
    pub(crate) limits: BudgetLimits,
    pub(crate) estimator: TokenEstimator,
    pub(crate) global_rate: Option<TokenBucket>,
}

impl std::fmt::Debug for ActiveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveConfig")
            .field("revision", &self.revision)
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .field("roles", &self.roles.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl ActiveConfig {
    pub fn revision(&self) -> &ConfigRevision {
        &self.revision
    }

    pub fn config(&self) -> &InferenceConfig {
        &self.config
    }

    /// Role lookup: `<pack>/<role>` first (an authorised pack-scoped mapping), then `<role>`.
    pub fn role(&self, role: &str, pack: Option<&PackId>) -> Option<&ResolvedRole> {
        if let Some(p) = pack
            && let Some(r) = self.roles.get(&format!("{p}/{role}"))
        {
            return Some(r);
        }
        self.roles.get(role)
    }

    pub fn capabilities(&self, provider: &str, model: &str) -> Option<CapState> {
        self.caps
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(provider.to_owned(), model.to_owned()))
            .cloned()
    }

    pub(crate) fn set_capabilities(&self, provider: &str, model: &str, c: CapState) {
        self.caps
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert((provider.to_owned(), model.to_owned()), c);
    }

    pub(crate) fn target(&self, route: &RouteConfig) -> Option<RouteTarget> {
        let e = self.providers.get(&route.provider)?;
        Some(RouteTarget {
            provider: e.id.clone(),
            model: route.model.clone(),
            trust_zone: e.zone,
        })
    }
}

/// A resolved route set pinned to a configuration revision.
#[derive(Clone)]
pub struct PinnedRoutes(pub(crate) Arc<ActiveConfig>);

impl std::fmt::Debug for PinnedRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PinnedRoutes")
            .field(&self.0.revision)
            .finish()
    }
}

impl PinnedRoutes {
    pub fn revision(&self) -> &ConfigRevision {
        &self.0.revision
    }

    /// The ordered routes of a role in this revision (primary first).
    pub fn routes(&self, role: &str, pack: Option<&PackId>) -> Option<Vec<RouteTarget>> {
        let r = self.0.role(role, pack)?;
        Some(r.routes.iter().filter_map(|rc| self.0.target(rc)).collect())
    }
}

/// Revalidates a pinned route's provider against the current configuration and revocations.
pub(crate) fn revalidate(
    pinned: &ProviderEntry,
    current: &ActiveConfig,
    revoked: bool,
) -> Result<(), Ineligible> {
    if revoked {
        return Err(Ineligible::ProviderRevoked);
    }
    let Some(now) = current.providers.get(pinned.id.as_str()) else {
        return Err(Ineligible::UnknownProvider);
    };
    if let Some(d) = &now.egress_denied {
        return Err(Ineligible::EgressDenied { detail: d.clone() });
    }
    if !now.enabled() || !pinned.enabled() {
        return Err(Ineligible::ProviderDisabled);
    }
    if now.zone != pinned.zone || now.cfg.endpoint != pinned.cfg.endpoint {
        return Err(Ineligible::ProviderChanged);
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderHealth {
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unhealthy_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_denied: Option<String>,
}

/// Provider health from call outcomes, on the injected clock.
#[derive(Debug, Default)]
pub struct HealthBoard {
    map: Mutex<HashMap<String, ProviderHealth>>,
}

impl HealthBoard {
    pub fn check(&self, provider: &str, now: DateTime<Utc>) -> Result<(), Ineligible> {
        let map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = map.get(provider) {
            if let Some(u) = h.backoff_until
                && u > now
            {
                return Err(Ineligible::BackedOff { until: u });
            }
            if let Some(u) = h.unhealthy_until
                && u > now
            {
                return Err(Ineligible::Unhealthy { until: u });
            }
        }
        Ok(())
    }

    pub fn success(&self, provider: &str) {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let h = map.entry(provider.to_owned()).or_default();
        h.consecutive_failures = 0;
        h.unhealthy_until = None;
    }

    pub fn failure(
        &self,
        provider: &str,
        err: &ProviderError,
        now: DateTime<Utc>,
        threshold: u32,
        cooldown: std::time::Duration,
    ) {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let h = map.entry(provider.to_owned()).or_default();
        h.last_error = Some(format!("{:?}", err.kind()));
        if let Some(ra) = err.retry_after()
            && let Ok(d) = chrono::Duration::from_std(ra)
        {
            h.backoff_until = Some(now + d);
        }
        if err.is_provider_fault() {
            h.consecutive_failures = h.consecutive_failures.saturating_add(1);
            if h.consecutive_failures >= threshold.max(1)
                && let Ok(d) = chrono::Duration::from_std(cooldown)
            {
                h.unhealthy_until = Some(now + d);
            }
        }
    }

    pub fn snapshot(&self) -> BTreeMap<String, ProviderHealth> {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}
