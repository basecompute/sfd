//! [`PackSet`]: several packs, enabled or not, compiled together for the daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use sfd_contracts::{DetectorId, EventKind, PackId, Severity, SignalType, SinkId};
use sfd_findings::FindingEngine;
use sfd_findings::policy::{FindingPolicy, PolicySet};
use sfd_findings::routing::{RoutingPolicy, SinkRoute};
use sfd_plugins::{Correlator, Detector};

use crate::coverage::{self, CoverageReport};
use crate::error::{ErrorKind, PackError, PackErrors};
use crate::pack::LoadedPack;
use crate::plan::{PluginRole, PluginSpec};

/// How pack route recommendations are treated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PackRouteMode {
    Ignore,
    Allow {
        sinks: Option<BTreeSet<SinkId>>,
        min_severity_floor: Severity,
    },
}

/// The deployment's (administrator's) policy: authoritative over packs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeploymentPolicy {
    #[serde(skip)]
    pub finding_policies: Vec<FindingPolicy>,
    pub routes: Vec<SinkRoute>,
    pub sinks: BTreeSet<SinkId>,
    pub pack_routes: PackRouteMode,
}

impl DeploymentPolicy {
    pub fn permissive(sinks: impl IntoIterator<Item = SinkId>) -> Self {
        Self {
            finding_policies: Vec::new(),
            routes: Vec::new(),
            sinks: sinks.into_iter().collect(),
            pack_routes: PackRouteMode::Allow {
                sinks: None,
                min_severity_floor: Severity::Info,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteOutcome {
    Applied,
    Restricted,
    SupersededByAdministrator,
    SinkNotConfigured,
    NotPermitted,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RouteDecision {
    pub pack_id: PackId,
    pub sink: SinkId,
    pub recommended: SinkRoute,
    pub outcome: RouteOutcome,
}

/// Event kinds the enabled packs expect, with the packs that need them.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ExpectedKinds {
    pub required: BTreeMap<EventKind, Vec<PackId>>,
    pub optional: BTreeMap<EventKind, Vec<PackId>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FutureSkewPolicy {
    pub default: Option<sfd_detection::config::DurationSpec>,
    pub per_kind: BTreeMap<EventKind, sfd_detection::config::DurationSpec>,
}

/// Deployment inputs to [`PackSet::compile_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CompileOptions {
    pub cross_pack_grants: CrossPackGrants,
    pub future_skew: FutureSkewPolicy,
    pub rule_limits: sfd_rules::Limits,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CrossPackGrants {
    pub reads: BTreeMap<PackId, BTreeSet<SignalType>>,
}

impl CrossPackGrants {
    pub fn allows(&self, reader: &PackId, signal: &SignalType) -> bool {
        self.reads.get(reader).is_some_and(|s| s.contains(signal))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CrossPackSignal {
    pub signal: SignalType,
    pub consumer_pack: PackId,
    pub consumer: DetectorId,
    pub producer_packs: Vec<PackId>,
}

/// How a mandatory rule of an enabled pack is handled by the merged policies.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MandatoryRuleDisposition {
    pub pack_id: PackId,
    pub detector: DetectorId,
    pub rule: String,
    pub severity: Severity,
    pub decided_by: Option<String>,
    pub becomes_finding: bool,
}

/// What the daemon registers for the enabled packs.
#[derive(Debug, Clone, Serialize)]
pub struct CompiledSet {
    pub enabled: Vec<PackId>,
    pub plugins: Vec<PluginSpec>,
    #[serde(skip)]
    pub policies: PolicySet,
    pub pack_policies: Vec<FindingPolicy>,
    pub routing: RoutingPolicy,
    pub route_decisions: Vec<RouteDecision>,
    pub expected_kinds: ExpectedKinds,
    pub coverage: CoverageReport,
    pub cross_pack_signals: Vec<CrossPackSignal>,
    pub mandatory_rules: Vec<MandatoryRuleDisposition>,
    #[serde(skip)]
    pub investigator_grants: Vec<sfd_investigation::PackGrant>,
    pub investigators: Vec<crate::investigators::InvestigatorReport>,
    pub correlation_future_skew: Option<sfd_detection::config::DurationSpec>,
}

/// Detector and correlator instances, each with its pack.
pub type BuiltPlugins = (
    Vec<(PackId, Arc<dyn Detector>)>,
    Vec<(PackId, Arc<dyn Correlator>)>,
);

impl CompiledSet {
    /// Builds fresh plugin instances (every call builds new ones).
    pub fn build_plugins(&self) -> Result<BuiltPlugins, PackError> {
        let options = self.correlator_build_options();
        let mut ds = Vec::new();
        let mut cs = Vec::new();
        for p in &self.plugins {
            let err = |m: String| {
                PackError::new(ErrorKind::Invalid, format!("building {}: {m}", p.id))
                    .for_pack(p.pack_id.as_str())
            };
            match p.role {
                PluginRole::Detector => ds.push((
                    p.pack_id.clone(),
                    Arc::from(p.build_detector().map_err(err)?),
                )),
                PluginRole::Correlator => cs.push((
                    p.pack_id.clone(),
                    Arc::from(p.build_correlator_with(&options).map_err(err)?),
                )),
            }
        }
        Ok((ds, cs))
    }

    /// What every pack correlator is built with: the deployment's pipeline future bound.
    pub fn correlator_build_options(&self) -> sfd_correlation::BuildOptions {
        sfd_correlation::BuildOptions {
            max_future_skew: self
                .correlation_future_skew
                .map(|d| chrono::Duration::milliseconds(d.as_millis())),
        }
    }

    /// Registers every plugin with its pack id.
    pub fn register(
        &self,
        builder: sfd_intel::IntelStageBuilder,
    ) -> Result<sfd_intel::IntelStageBuilder, PackError> {
        self.register_with(builder, true)
    }

    pub fn register_with(
        &self,
        mut builder: sfd_intel::IntelStageBuilder,
        cross_pack_grants: bool,
    ) -> Result<sfd_intel::IntelStageBuilder, PackError> {
        let (ds, cs) = self.build_plugins()?;
        for (p, d) in ds {
            builder = builder.detector_for_pack(p, d);
        }
        for (p, c) in cs {
            let id = c.descriptor().id.clone();
            let grants: Vec<(SignalType, PackId)> = self
                .cross_pack_signals
                .iter()
                .filter(|g| cross_pack_grants && g.consumer_pack == p && g.consumer == id)
                .flat_map(|g| {
                    g.producer_packs
                        .iter()
                        .map(|pp| (g.signal.clone(), pp.clone()))
                })
                .collect();
            builder = if grants.is_empty() {
                builder.correlator_for_pack(p, c)
            } else {
                builder.correlator_for_pack_with_grants(p, c, grants)
            };
        }
        Ok(builder)
    }

    pub fn grant_evaluation_deployment(
        &self,
        c: &mut sfd_investigation::config::InvestigationsConfig,
    ) {
        for g in &self.investigator_grants {
            if let Some(p) = &g.pack {
                c.pack_scopes
                    .insert(p.to_string(), g.evidence_scopes.clone());
            }
        }
        for x in &self.cross_pack_signals {
            c.cross_pack_reads
                .reads
                .entry(x.consumer_pack.clone())
                .or_default()
                .insert(x.signal.clone());
        }
    }

    /// The investigation orchestrator's view of the enabled packs.
    pub fn investigators(&self) -> sfd_investigation::Investigators {
        sfd_investigation::Investigators::new(self.investigator_grants.clone())
    }

    pub fn investigation_fit(
        &self,
        offer: &crate::investigators::InvestigationOffer,
    ) -> Vec<crate::investigators::InvestigatorFit> {
        crate::investigators::investigation_fit(&self.investigators, offer)
    }

    /// A finding engine with the merged policies and the effective routing.
    pub fn finding_engine(&self) -> FindingEngine {
        FindingEngine::new(self.policies.clone(), self.routing.clone())
    }
}

/// The result of loading every pack in a directory.
#[derive(Debug)]
pub struct DirLoad {
    pub set: PackSet,
    pub failures: Vec<(String, PackErrors)>,
}

/// Several loaded packs.
#[derive(Debug, Clone, Default)]
pub struct PackSet {
    packs: BTreeMap<PackId, LoadedPack>,
}

impl PackSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a pack; a pack with the same id is a conflict (the set is unchanged).
    pub fn insert(&mut self, pack: LoadedPack) -> Result<(), PackError> {
        if let Some(existing) = self.packs.get(pack.id()) {
            return Err(PackError::new(
                ErrorKind::Conflict,
                format!(
                    "pack id {} is already loaded (content {}); the new copy has content {}",
                    pack.id(),
                    existing.content_hash(),
                    pack.content_hash()
                ),
            )
            .for_pack(pack.id().as_str()));
        }
        self.packs.insert(pack.id().clone(), pack);
        Ok(())
    }

    /// Loads every subdirectory of `dir` as a pack.
    pub fn load_dir(dir: impl AsRef<Path>) -> Result<DirLoad, PackError> {
        Self::load_dir_scoped(dir, crate::files::ReadScope::Full)
    }

    pub fn load_dir_runtime(dir: impl AsRef<Path>) -> Result<DirLoad, PackError> {
        Self::load_dir_scoped(dir, crate::files::ReadScope::Runtime)
    }

    pub fn load_dir_scoped(
        dir: impl AsRef<Path>,
        scope: crate::files::ReadScope,
    ) -> Result<DirLoad, PackError> {
        let dir = dir.as_ref();
        let entries = std::fs::read_dir(dir).map_err(|e| {
            PackError::new(ErrorKind::Io, format!("cannot list {}: {e}", dir.display()))
        })?;
        let mut names: Vec<String> = Vec::new();
        for e in entries.flatten() {
            let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            if meta.is_dir()
                && let Some(n) = e.file_name().to_str()
                && !n.starts_with('.')
            {
                names.push(n.to_string());
            }
        }
        names.sort();
        let mut loaded: Vec<(String, LoadedPack)> = Vec::new();
        let mut failures = Vec::new();
        for n in names {
            match LoadedPack::load_scoped(dir.join(&n), &crate::files::LoadLimits::default(), scope)
            {
                Ok(p) => loaded.push((n, p)),
                Err(e) => failures.push((n, e)),
            }
        }
        let mut count: BTreeMap<PackId, Vec<String>> = BTreeMap::new();
        for (n, p) in &loaded {
            count.entry(p.id().clone()).or_default().push(n.clone());
        }
        let mut set = PackSet::new();
        for (n, p) in loaded {
            let dirs = &count[p.id()];
            if dirs.len() > 1 {
                failures.push((
                    n,
                    PackError::new(
                        ErrorKind::Conflict,
                        format!(
                            "pack id {} is used by several directories: {}",
                            p.id(),
                            dirs.join(", ")
                        ),
                    )
                    .for_pack(p.id().as_str())
                    .into(),
                ));
                continue;
            }
            set.insert(p).expect("ids are unique here");
        }
        Ok(DirLoad { set, failures })
    }

    pub fn load_enabled_runtime(
        dir: impl AsRef<Path>,
        enabled: &BTreeSet<PackId>,
    ) -> Result<DirLoad, PackError> {
        let dir = dir.as_ref();
        if !dir.is_dir() {
            return Err(PackError::new(
                ErrorKind::Io,
                format!("{} is not a directory", dir.display()),
            ));
        }
        let mut set = PackSet::new();
        let mut failures = Vec::new();
        for id in enabled {
            let path = dir.join(id.as_str());
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => {}
                _ => {
                    failures.push((
                        id.to_string(),
                        PackError::new(
                            ErrorKind::Reference,
                            format!(
                                "enabled pack {id} is not installed (no directory {id} in {})",
                                dir.display()
                            ),
                        )
                        .for_pack(id.as_str())
                        .into(),
                    ));
                    continue;
                }
            }
            match LoadedPack::load_runtime(&path) {
                Ok(p) if p.id() == id => {
                    set.insert(p).expect("one directory per id");
                }
                Ok(p) => failures.push((
                    id.to_string(),
                    PackError::new(
                        ErrorKind::Conflict,
                        format!(
                            "directory {id} holds pack {}; a pack's directory must be named after its id",
                            p.id()
                        ),
                    )
                    .for_pack(id.as_str())
                    .into(),
                )),
                Err(e) => failures.push((id.to_string(), e)),
            }
        }
        Ok(DirLoad { set, failures })
    }

    pub fn get(&self, id: &str) -> Option<&LoadedPack> {
        self.packs.values().find(|p| p.id().as_str() == id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &LoadedPack> {
        self.packs.values()
    }

    pub fn ids(&self) -> Vec<PackId> {
        self.packs.keys().cloned().collect()
    }

    pub fn compile(
        &self,
        enabled: &BTreeSet<PackId>,
        deployment: &DeploymentPolicy,
        available_kinds: &BTreeSet<EventKind>,
    ) -> Result<CompiledSet, PackErrors> {
        self.compile_with_grants(
            enabled,
            deployment,
            available_kinds,
            &CrossPackGrants::default(),
        )
    }

    /// [`PackSet::compile`] with the deployment's cross-pack read grants (module docs).
    pub fn compile_with_grants(
        &self,
        enabled: &BTreeSet<PackId>,
        deployment: &DeploymentPolicy,
        available_kinds: &BTreeSet<EventKind>,
        grants: &CrossPackGrants,
    ) -> Result<CompiledSet, PackErrors> {
        self.compile_with(
            enabled,
            deployment,
            available_kinds,
            &CompileOptions {
                cross_pack_grants: grants.clone(),
                ..CompileOptions::default()
            },
        )
    }

    /// [`PackSet::compile`] with every deployment input ([`CompileOptions`]).
    pub fn compile_with(
        &self,
        enabled: &BTreeSet<PackId>,
        deployment: &DeploymentPolicy,
        available_kinds: &BTreeSet<EventKind>,
        options: &CompileOptions,
    ) -> Result<CompiledSet, PackErrors> {
        let grants = &options.cross_pack_grants;
        let mut errors = Vec::new();
        for id in enabled {
            if !self.packs.contains_key(id) {
                errors.push(PackError::new(
                    ErrorKind::Reference,
                    format!("enabled pack {id} is not loaded"),
                ));
            }
        }
        let packs: Vec<&LoadedPack> = self
            .packs
            .values()
            .filter(|p| enabled.contains(p.id()))
            .collect();

        let mut ids: BTreeMap<&DetectorId, &PackId> = BTreeMap::new();
        for p in &packs {
            for s in p.plan().detectors.iter().chain(&p.plan().correlators) {
                if let Some(prev) = ids.insert(&s.id, p.id()) {
                    errors.push(PackError::new(
                        ErrorKind::Conflict,
                        format!(
                            "plugin id {} is defined by packs {prev} and {}",
                            s.id,
                            p.id()
                        ),
                    ));
                }
            }
        }

        let mut producers: BTreeMap<&SignalType, BTreeSet<&PackId>> = BTreeMap::new();
        for p in &packs {
            for s in p.plan().detectors.iter().chain(&p.plan().correlators) {
                for sig in &s.output_signals {
                    producers.entry(sig).or_default().insert(p.id());
                }
            }
        }
        let mut cross = Vec::new();
        for p in &packs {
            for c in &p.plan().correlators {
                for sig in &c.input_signals {
                    let by = producers.get(sig).cloned().unwrap_or_default();
                    if by.len() > 1 {
                        errors.push(PackError::new(
                            ErrorKind::Conflict,
                            format!(
                                "signal {sig} consumed by {} is produced by several packs ({}); whose observations it joins would be ambiguous",
                                c.id,
                                by.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", ")
                            ),
                        ).for_pack(p.id().as_str()));
                    } else if let Some(other) = by.iter().next()
                        && *other != p.id()
                    {
                        if !grants.allows(p.id(), sig) {
                            errors.push(PackError::new(
                                ErrorKind::Reference,
                                format!(
                                    "{} reads {sig}, a signal of pack {other}: a cross-pack read needs the deployment's grant (`packs.cross_pack_reads: {{{}: [{sig}]}}`)",
                                    c.id,
                                    p.id()
                                ),
                            ).for_pack(p.id().as_str()));
                            continue;
                        }
                        cross.push(CrossPackSignal {
                            signal: sig.clone(),
                            consumer_pack: p.id().clone(),
                            consumer: c.id.clone(),
                            producer_packs: vec![(*other).clone()],
                        });
                    }
                }
            }
        }

        let pack_policies: Vec<FindingPolicy> = packs
            .iter()
            .map(|p| p.plan().finding_policy.clone())
            .collect();
        let mut all = deployment.finding_policies.clone();
        all.extend(pack_policies.iter().cloned());
        let policies = match PolicySet::new(all) {
            Ok(p) => Some(p),
            Err(e) => {
                errors.push(PackError::new(
                    ErrorKind::Invalid,
                    format!("finding policies: {e}"),
                ));
                None
            }
        };

        let (routing, route_decisions) = match merge_routing(&packs, deployment) {
            Ok(x) => x,
            Err(es) => {
                errors.extend(es);
                (RoutingPolicy::default(), Vec::new())
            }
        };

        if !errors.is_empty() {
            return Err(PackErrors(errors));
        }

        let mut expected = ExpectedKinds::default();
        for p in &packs {
            for k in &p.manifest().required_kinds {
                expected
                    .required
                    .entry(k.clone())
                    .or_default()
                    .push(p.id().clone());
            }
            for k in &p.manifest().optional_kinds {
                expected
                    .optional
                    .entry(k.clone())
                    .or_default()
                    .push(p.id().clone());
            }
        }
        let inputs: Vec<_> = packs.iter().map(|p| p.coverage_input()).collect();
        let coverage = coverage::compute(&inputs, available_kinds);
        let policies = policies.expect("no errors");
        let mut mandatory_rules = Vec::new();
        for p in &packs {
            for probe in &p.mandatory {
                let (decided_by, becomes_finding) = match policies.decide(&probe.observation) {
                    sfd_findings::policy::Decision::Finding(m) => (Some(m.key()), true),
                    sfd_findings::policy::Decision::RecordOnly(r) => (r.map(str::to_owned), false),
                };
                if !becomes_finding {
                    tracing::warn!(pack = %p.id(), rule = %probe.rule, "an administrator policy records a mandatory rule only");
                }
                mandatory_rules.push(MandatoryRuleDisposition {
                    pack_id: p.id().clone(),
                    detector: probe.detector.clone(),
                    rule: probe.rule.clone(),
                    severity: probe.severity,
                    decided_by,
                    becomes_finding,
                });
            }
        }
        let mut plugins = Vec::new();
        for p in &packs {
            plugins.extend(p.plan().detectors.iter().cloned());
        }
        let mut skew_errors = Vec::new();
        for spec in plugins.iter_mut() {
            if let Err(e) = apply_future_skew(spec, &options.future_skew) {
                skew_errors.push(e);
            }
            if let Err(e) = apply_rule_limits(spec, &options.rule_limits) {
                skew_errors.push(e);
            }
        }
        if !skew_errors.is_empty() {
            return Err(PackErrors(skew_errors));
        }
        for p in &packs {
            plugins.extend(p.plan().correlators.iter().cloned());
        }
        Ok(CompiledSet {
            enabled: packs.iter().map(|p| p.id().clone()).collect(),
            plugins,
            policies,
            pack_policies,
            routing,
            route_decisions,
            expected_kinds: expected,
            coverage,
            cross_pack_signals: cross,
            mandatory_rules,
            investigator_grants: packs
                .iter()
                .map(|p| p.investigation_grant().clone())
                .collect(),
            investigators: packs
                .iter()
                .flat_map(|p| p.plan().investigators.iter().cloned())
                .collect(),
            correlation_future_skew: options.future_skew.default,
        })
    }
}

fn merge_routing(
    packs: &[&LoadedPack],
    d: &DeploymentPolicy,
) -> Result<(RoutingPolicy, Vec<RouteDecision>), Vec<PackError>> {
    let admin: BTreeSet<&SinkId> = d.routes.iter().map(|r| &r.sink).collect();
    let mut decisions = Vec::new();
    let mut routes = d.routes.clone();
    for p in packs {
        for r in &p.plan().recommended_routes {
            let mut eff = r.clone();
            let outcome = if admin.contains(&r.sink) {
                RouteOutcome::SupersededByAdministrator
            } else if !d.sinks.contains(&r.sink) {
                RouteOutcome::SinkNotConfigured
            } else {
                match &d.pack_routes {
                    PackRouteMode::Ignore => RouteOutcome::NotPermitted,
                    PackRouteMode::Allow { sinks, .. }
                        if sinks.as_ref().is_some_and(|s| !s.contains(&r.sink)) =>
                    {
                        RouteOutcome::NotPermitted
                    }
                    PackRouteMode::Allow {
                        min_severity_floor, ..
                    } => {
                        if r.min_severity < *min_severity_floor {
                            eff.min_severity = *min_severity_floor;
                            RouteOutcome::Restricted
                        } else {
                            RouteOutcome::Applied
                        }
                    }
                }
            };
            if matches!(outcome, RouteOutcome::Applied | RouteOutcome::Restricted) {
                routes.push(eff);
            }
            decisions.push(RouteDecision {
                pack_id: p.id().clone(),
                sink: r.sink.clone(),
                recommended: r.clone(),
                outcome,
            });
        }
    }
    match RoutingPolicy::new(routes) {
        Ok(r) => Ok((r, decisions)),
        Err(e) => Err(vec![PackError::new(
            ErrorKind::Invalid,
            format!("routes: {e}"),
        )]),
    }
}

fn apply_future_skew(spec: &mut PluginSpec, policy: &FutureSkewPolicy) -> Result<(), PackError> {
    use sfd_detection::config::DurationSpec;
    use sfd_detection::engine::EngineConfig;
    if spec.factory == crate::plan::Factory::Rules {
        return apply_rules_future_skew(spec, policy);
    }
    if spec.factory != crate::plan::Factory::Detection {
        return Ok(());
    }
    let Some(eff) = spec.effective_config.as_object() else {
        return Ok(());
    };
    let Some(source_skew) = eff
        .get("source_skew")
        .and_then(|v| serde_json::from_value::<DurationSpec>(v.clone()).ok())
    else {
        return Ok(());
    };
    let kinds: Vec<&EventKind> = spec
        .required_kinds
        .iter()
        .chain(&spec.optional_kinds)
        .collect();
    let Some(deployment) = deployment_future_bound(policy, &kinds) else {
        return Ok(());
    };
    let written = spec
        .compiled_config
        .as_ref()
        .and_then(|c| c.get("max_future_skew"))
        .and_then(|v| serde_json::from_value::<DurationSpec>(v.clone()).ok());
    let effective = written.map_or(deployment, |w| w.min(deployment));
    let err = |m: String| {
        PackError::new(ErrorKind::Invalid, format!("detector {}: {m}", spec.id))
            .for_pack(spec.pack_id.as_str())
    };
    let ss = source_skew.as_millis();
    if ss > 0 && effective.as_millis() >= ss {
        return Err(err(format!(
            "the future-event bound {} (deployment {}{}) must be smaller than the detector's source_skew {}; lower `pipeline.max_future_skew` for its kinds or raise the detector's source_skew",
            effective,
            deployment,
            written.map(|w| format!(", pack {w}")).unwrap_or_default(),
            source_skew
        )));
    }
    if written.is_none() && effective.as_millis() == EngineConfig::default_max_future_skew(ss) {
        return Ok(());
    }
    if written == Some(effective) {
        return Ok(());
    }
    let mut compiled = spec
        .compiled_config
        .clone()
        .unwrap_or_else(|| spec.effective_config.clone());
    if let Some(o) = compiled.as_object_mut() {
        o.insert(
            "max_future_skew".into(),
            serde_json::to_value(effective).map_err(|e| err(e.to_string()))?,
        );
    }
    let resolved = sfd_detection::Registry::builtin()
        .resolve(&spec.type_name, &compiled)
        .map_err(|e| err(e.to_string()))?;
    spec.version = resolved.version;
    spec.config_hash = resolved.config_hash;
    if let Some(c) = resolved.config {
        spec.effective_config = c;
    }
    spec.compiled_config = Some(compiled);
    Ok(())
}

fn deployment_future_bound(
    policy: &FutureSkewPolicy,
    kinds: &[&EventKind],
) -> Option<sfd_detection::config::DurationSpec> {
    let per_kind = kinds
        .iter()
        .filter_map(|k| policy.per_kind.get(*k))
        .min()
        .copied();
    match (per_kind, policy.default) {
        (Some(k), Some(d)) => Some(k.min(d)),
        (Some(k), None) => Some(k.min(PIPELINE_DEFAULT_FUTURE_SKEW)),
        (None, d) => d,
    }
}

const PIPELINE_DEFAULT_FUTURE_SKEW: sfd_detection::config::DurationSpec =
    sfd_detection::config::DurationSpec::mins(5);

fn apply_rules_future_skew(
    spec: &mut PluginSpec,
    policy: &FutureSkewPolicy,
) -> Result<(), PackError> {
    use sfd_detection::config::DurationSpec;
    let default = DurationSpec::mins(15);
    let kinds: Vec<&EventKind> = spec
        .required_kinds
        .iter()
        .chain(&spec.optional_kinds)
        .collect();
    let deployment = deployment_future_bound(policy, &kinds).unwrap_or(default);
    let err = |m: String| {
        PackError::new(ErrorKind::Invalid, format!("rule set {}: {m}", spec.id))
            .for_pack(spec.pack_id.as_str())
    };
    let written = spec
        .effective_config
        .get("max_future_skew")
        .and_then(|v| serde_json::from_value::<DurationSpec>(v.clone()).ok());
    let effective = written.map_or(deployment, |w| w.min(deployment));
    if (written.is_none() && effective == default) || written == Some(effective) {
        return Ok(());
    }
    let mut cfg = spec.effective_config.clone();
    cfg["max_future_skew"] = serde_json::to_value(effective).map_err(|e| err(e.to_string()))?;
    let det = sfd_rules::build_rule_detector(&cfg).map_err(|e| err(e.to_string()))?;
    use sfd_plugins::Detector as _;
    spec.version = det.descriptor().version.clone();
    spec.config_hash = crate::ids::config_hash(&cfg);
    spec.effective_config = cfg;
    Ok(())
}

fn apply_rule_limits(spec: &mut PluginSpec, ceiling: &sfd_rules::Limits) -> Result<(), PackError> {
    if spec.factory != crate::plan::Factory::Rules {
        return Ok(());
    }
    let written: Option<sfd_rules::Limits> = spec
        .effective_config
        .get("limits")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    if written.is_none() && *ceiling == sfd_rules::Limits::default() {
        return Ok(());
    }
    let err = |m: String| {
        PackError::new(ErrorKind::Invalid, format!("rule set {}: {m}", spec.id))
            .for_pack(spec.pack_id.as_str())
    };
    let mut cfg = spec.effective_config.clone();
    cfg["deployment_limits"] = serde_json::to_value(ceiling).map_err(|e| err(e.to_string()))?;
    let det = sfd_rules::build_rule_detector(&cfg).map_err(|e| {
        let over = written
            .as_ref()
            .map(|w| w.exceeding(ceiling))
            .unwrap_or_default();
        err(format!(
            "does not load under the deployment's rule limits (a pack may lower its limits, never raise them above the deployment's{}): {e}",
            if over.is_empty() {
                String::new()
            } else {
                format!("; lowered: {}", over.join(", "))
            }
        ))
    })?;
    use sfd_plugins::Detector as _;
    spec.version = det.descriptor().version.clone();
    spec.config_hash = crate::ids::config_hash(&cfg);
    spec.effective_config = cfg;
    Ok(())
}
