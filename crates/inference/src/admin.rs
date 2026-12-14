use serde::{Deserialize, Serialize};
use sfd_connectors::{ConfigError, NetworkMode, SecretRef};
use sfd_contracts::{ConfigRevision, EffectiveClassification, PackId, ProviderId, TenantId};
use std::collections::BTreeMap;

use crate::capability::Capability;
use crate::config::{
    InferenceConfig, ModelConfig, PolicyConfig, PriceConfig, ProviderConfig, RoleConfig,
    RouteConfig, TrustZoneConfig,
};
use crate::gateway::{
    EffectiveLimits, GatewayDeps, Hooks, InferenceGateway, ProviderView, RouteStatus, build_active,
};
use crate::policy::{EffectivePolicy, GateDestination, destination_check};
use crate::provider::RouteTarget;
use crate::routing::CapState;

/// One problem or warning, with the configuration path it concerns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigIssue {
    pub path: String,
    pub message: String,
}

impl From<&ConfigError> for ConfigIssue {
    fn from(e: &ConfigError) -> Self {
        Self {
            path: e.path(),
            message: e.message.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleCoverage {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
    pub eligible: BTreeMap<String, Vec<String>>,
}

/// The result of validating a proposed configuration without activating it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<ConfigIssue>,
    pub warnings: Vec<ConfigIssue>,
    pub routes: Vec<RouteStatus>,
    pub coverage: Vec<RoleCoverage>,
}

/// A role mapping as the API shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoleView {
    pub name: String,
    pub primary: RouteConfig,
    pub fallback: Vec<RouteConfig>,
    pub requires: Vec<Capability>,
    pub retries_per_route: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    pub routes: Vec<RouteStatus>,
    pub coverage: RoleCoverage,
    #[serde(default)]
    pub access: crate::grant::RoleAccess,
}

/// The active configuration (no secrets: credentials are references).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigView {
    pub revision: ConfigRevision,
    pub config: InferenceConfig,
    pub limits: EffectiveLimits,
    pub network_mode: NetworkMode,
}

/// `PATCH /v1/inference/providers/{id}` body: only the fields present change.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<TrustZoneConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<SecretRef>,
    #[serde(default)]
    pub clear_credential: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing: Option<BTreeMap<String, PriceConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<BTreeMap<String, ModelConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<u32>,
}

impl InferenceConfig {
    /// Adds or replaces a provider.
    pub fn with_provider(mut self, id: &str, provider: ProviderConfig) -> Self {
        self.providers.insert(id.to_owned(), provider);
        self
    }

    pub fn without_provider(mut self, id: &str) -> Self {
        self.providers.remove(id);
        self
    }

    /// Applies a patch to an existing provider.
    pub fn patch_provider(mut self, id: &str, patch: &ProviderPatch) -> Result<Self, ConfigError> {
        let Some(p) = self.providers.get_mut(id) else {
            return Err(ConfigError::new(
                format!("inference.providers[{id}]"),
                "",
                "no such provider",
            ));
        };
        if let Some(v) = patch.enabled {
            p.enabled = v;
        }
        if let Some(v) = &patch.endpoint {
            p.endpoint = v.clone();
        }
        if let Some(v) = patch.trust_zone {
            p.trust_zone = v;
        }
        if patch.clear_credential {
            p.credential_ref = None;
        }
        if let Some(v) = &patch.credential_ref {
            p.credential_ref = Some(v.clone());
        }
        if let Some(v) = &patch.pricing {
            p.pricing = v.clone();
        }
        if let Some(v) = &patch.models {
            p.models = v.clone();
        }
        if let Some(v) = patch.stream {
            p.stream = Some(v);
        }
        if let Some(v) = patch.max_concurrency {
            p.max_concurrency = Some(v);
        }
        Ok(self)
    }

    /// Adds or replaces a role mapping.
    pub fn with_role(mut self, id: &str, role: RoleConfig) -> Self {
        self.roles.insert(id.to_owned(), role);
        self
    }

    /// Adds or replaces a policy.
    pub fn with_policy(mut self, id: &str, policy: PolicyConfig) -> Self {
        self.policies.insert(id.to_owned(), policy);
        self
    }
}

const LEVELS: [EffectiveClassification; 4] = [
    EffectiveClassification::Public,
    EffectiveClassification::Internal,
    EffectiveClassification::Confidential,
    EffectiveClassification::Restricted,
];

fn level_name(l: EffectiveClassification) -> &'static str {
    match l {
        EffectiveClassification::Public => "public",
        EffectiveClassification::Internal => "internal",
        EffectiveClassification::Confidential => "confidential",
        EffectiveClassification::Restricted => "restricted",
    }
}

/// Coverage of every role: for each classification, the routes policy would let it reach.
pub fn coverage(
    config: &InferenceConfig,
    network: NetworkMode,
    tenant: &TenantId,
) -> Vec<RoleCoverage> {
    config
        .roles
        .iter()
        .map(|(name, role)| {
            let pack = name
                .split_once('/')
                .and_then(|(p, _)| PackId::new(p.to_owned()).ok());
            let policy = EffectivePolicy::compose(&config.policies, tenant, pack.as_ref());
            let mut eligible: BTreeMap<String, Vec<String>> = LEVELS
                .iter()
                .map(|l| (level_name(*l).to_owned(), Vec::new()))
                .collect();
            for rc in std::iter::once(&role.primary).chain(&role.fallback) {
                let Some(p) = config.providers.get(&rc.provider) else {
                    continue;
                };
                let Ok(pid) = ProviderId::new(rc.provider.clone()) else {
                    continue;
                };
                let dest = GateDestination {
                    target: RouteTarget {
                        provider: pid,
                        model: rc.model.clone(),
                        trust_zone: p.trust_zone(),
                    },
                    enabled: p.enabled,
                    revoked: false,
                };
                if destination_check(&policy, network, &dest).is_err() {
                    continue;
                }
                let ceiling = policy.ceilings.for_zone(p.trust_zone());
                for l in LEVELS {
                    if l <= ceiling
                        && let Some(v) = eligible.get_mut(level_name(l))
                    {
                        v.push(format!("{}/{}", rc.provider, rc.model));
                    }
                }
            }
            RoleCoverage {
                role: name.clone(),
                pack: pack.map(|p| p.to_string()),
                eligible,
            }
        })
        .collect()
}

fn coverage_warnings(cov: &[RoleCoverage]) -> Vec<ConfigIssue> {
    let mut out = Vec::new();
    for c in cov {
        let path = format!("inference.roles[{}]", c.role);
        if c.eligible.values().all(Vec::is_empty) {
            out.push(ConfigIssue {
                path,
                message: format!(
                    "role {} would have no eligible route for any data (disabled providers or \
                     policy)",
                    c.role
                ),
            });
            continue;
        }
        for l in LEVELS {
            if c.eligible[level_name(l)].is_empty() {
                out.push(ConfigIssue {
                    path: path.clone(),
                    message: format!(
                        "role {} would have no eligible route for {} data",
                        c.role,
                        level_name(l)
                    ),
                });
            }
        }
    }
    out
}

async fn validate_inner(
    deps: &GatewayDeps,
    hooks: &Hooks,
    config: &InferenceConfig,
) -> ValidationReport {
    let network = deps.egress.policy().network_mode();
    let cov = coverage(config, network, &deps.tenant);
    let mut warnings = coverage_warnings(&cov);
    let revision = ConfigRevision::new("proposed").expect("\"proposed\" is a valid revision");
    match build_active(deps, hooks, config.clone(), revision, None, false).await {
        Ok((_active, report)) => {
            warnings.extend(report.issues.iter().map(|i| ConfigIssue {
                path: i.provider.as_ref().map_or("inference".to_owned(), |p| {
                    format!("inference.providers[{p}]")
                }),
                message: i.detail.clone(),
            }));
            for r in &report.routes {
                if r.enabled
                    && let Some(u) = &r.unverified
                {
                    warnings.push(ConfigIssue {
                        path: format!("inference.roles[{}]", r.role),
                        message: format!(
                            "route {}/{} cannot be verified and stays ineligible until it is: {u}",
                            r.provider, r.model
                        ),
                    });
                }
            }
            ValidationReport {
                valid: true,
                errors: Vec::new(),
                warnings,
                routes: report.routes,
                coverage: cov,
            }
        }
        Err(e) => ValidationReport {
            valid: false,
            errors: e.errors.iter().map(ConfigIssue::from).collect(),
            warnings,
            routes: Vec::new(),
            coverage: cov,
        },
    }
}

pub async fn validate_config_with(
    deps: &GatewayDeps,
    config: &InferenceConfig,
) -> ValidationReport {
    validate_inner(deps, &Hooks::default(), config).await
}

impl InferenceGateway {
    /// Validates a proposed configuration without activating it (see the module docs).
    pub async fn validate_config(&self, config: &InferenceConfig) -> ValidationReport {
        let mut r = validate_inner(&self.deps_now(), &self.inner.hooks, config).await;
        if config.scheduling != self.current().config.scheduling {
            r.warnings.push(ConfigIssue {
                path: "inference.scheduling".into(),
                message: "scheduling changes take effect on restart".into(),
            });
        }
        r
    }

    /// The active revision and configuration.
    pub fn config_view(&self) -> ConfigView {
        let a = self.current();
        ConfigView {
            revision: a.revision.clone(),
            config: a.config.clone(),
            limits: self.effective_limits(),
            network_mode: self.egress().policy().network_mode(),
        }
    }

    pub fn provider_view(&self, id: &str) -> Option<ProviderView> {
        self.providers_view().into_iter().find(|p| p.id == id)
    }

    /// Every role mapping with its routes' status and coverage.
    pub fn roles_view(&self) -> Vec<RoleView> {
        let a = self.current();
        let network = self.egress().policy().network_mode();
        let cov = coverage(&a.config, network, &self.inner.deps.tenant);
        a.config
            .roles
            .iter()
            .map(|(name, rc)| {
                let routes = std::iter::once(&rc.primary)
                    .chain(&rc.fallback)
                    .enumerate()
                    .map(|(i, r)| {
                        let enabled = a.providers.get(&r.provider).is_some_and(|e| e.enabled());
                        let (capabilities, unverified) = match a.capabilities(&r.provider, &r.model)
                        {
                            Some(CapState::Known(c)) => (Some(c), None),
                            Some(CapState::Unverified(d)) => (None, Some(d)),
                            None => (None, (!enabled).then(|| "provider disabled".to_owned())),
                        };
                        RouteStatus {
                            role: name.clone(),
                            index: i,
                            provider: r.provider.clone(),
                            model: r.model.clone(),
                            enabled,
                            capabilities,
                            unverified,
                        }
                    })
                    .collect();
                RoleView {
                    name: name.clone(),
                    primary: rc.primary.clone(),
                    fallback: rc.fallback.clone(),
                    requires: rc.requires.clone(),
                    retries_per_route: rc.retries_per_route,
                    max_output_tokens: rc.max_output_tokens,
                    access: a.config.role_access(name),
                    routes,
                    coverage: cov.iter().find(|c| &c.role == name).cloned().unwrap_or(
                        RoleCoverage {
                            role: name.clone(),
                            pack: None,
                            eligible: BTreeMap::new(),
                        },
                    ),
                }
            })
            .collect()
    }

    pub fn role_view(&self, id: &str) -> Option<RoleView> {
        self.roles_view().into_iter().find(|r| r.name == id)
    }

    pub fn policies_view(&self) -> BTreeMap<String, PolicyConfig> {
        self.current().config.policies.clone()
    }

    pub fn policy_view(&self, id: &str) -> Option<PolicyConfig> {
        self.current().config.policies.get(id).cloned()
    }

    /// The policy composed for a tenant and pack, as the gate applies it.
    pub fn effective_policy(&self, tenant: &TenantId, pack: Option<&PackId>) -> EffectivePolicy {
        EffectivePolicy::compose(&self.current().config.policies, tenant, pack)
    }

    /// Server-side usage aggregation for `GET /v1/inference/usage`.
    pub async fn usage_aggregate(
        &self,
        q: &sfd_state::UsageAggregation,
    ) -> Result<sfd_state::UsageSummary, sfd_state::StateError> {
        self.inner.usage.aggregate(&self.inner.deps.tenant, q).await
    }

    /// One page of usage rows (filters, keyset pagination).
    pub async fn usage_page(
        &self,
        from: chrono::DateTime<chrono::Utc>,
        to: chrono::DateTime<chrono::Utc>,
        filter: &sfd_state::UsageFilter,
        after: Option<&sfd_state::UsageCursor>,
        limit: u32,
    ) -> Result<sfd_state::UsagePage, sfd_state::StateError> {
        self.inner
            .usage
            .page(&self.inner.deps.tenant, from, to, filter, after, limit)
            .await
    }
}
