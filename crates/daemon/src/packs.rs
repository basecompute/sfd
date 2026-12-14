//! Enabled intelligence packs, as the daemon consumes them through `sfd_packs`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::Serialize;
use sfd_contracts::{EventKind, PackId, SinkId};
use sfd_findings::{PolicySet, RoutingPolicy};
use sfd_packs::{DeploymentPolicy, PackRouteMode, PackSet, RouteDecision};
use sfd_plugins::{Correlator, Detector};

use crate::config::DaemonConfig;
use crate::sections::RecommendedRoutesMode;

/// One installed pack, for health, `packs list` and `config check`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PackSummary {
    pub id: String,
    pub version: String,
    pub content_hash: String,
    pub enabled: bool,
    pub required_kinds: Vec<String>,
    pub optional_kinds: Vec<String>,
    pub description: String,
    pub display: Option<serde_json::Value>,
    pub monitors: Vec<MonitorInfo>,
}

/// One compiled monitor of an installed pack.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MonitorInfo {
    pub id: String,
    pub pack_id: String,
    pub version: String,
    pub description: Option<String>,
    pub requires: Vec<String>,
    pub plan: serde_json::Value,
    pub definition: serde_json::Value,
}

/// What the enabled packs contribute to the runtime.
#[derive(Default)]
pub struct LoadedPacks {
    pub installed: Vec<PackSummary>,
    pub detectors: Vec<(PackId, Arc<dyn Detector>)>,
    pub correlators: Vec<(PackId, Arc<dyn Correlator>)>,
    #[allow(clippy::type_complexity)]
    pub correlator_grants:
        BTreeMap<(PackId, sfd_contracts::DetectorId), Vec<(sfd_contracts::SignalType, PackId)>>,
    pub future_skew_version_changes: Vec<String>,
    pub finding_future_skew: std::time::Duration,
    pub source_future_skew: std::collections::BTreeMap<sfd_contracts::SourceId, chrono::Duration>,
    pub policies: PolicySet,
    pub routing: Option<RoutingPolicy>,
    pub route_decisions: Vec<RouteDecision>,
    pub required_kinds: BTreeMap<PackId, Vec<EventKind>>,
    pub protected_kinds: std::collections::BTreeSet<EventKind>,
    pub compiled: Option<std::sync::Arc<sfd_packs::CompiledSet>>,
    pub install_coverage: serde_json::Value,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub requested_grants: BTreeMap<String, RequestedGrants>,
    pub not_loaded: Vec<String>,
}

/// The subdirectory names of `dir` (a listing only: nothing is opened).
pub fn installed_dir_names(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| !n.starts_with('.'))
        .collect();
    names.sort();
    names
}

/// The deployment grants an enabled pack's manifest requests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestedGrants {
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
}

impl LoadedPacks {
    pub fn enabled(&self) -> impl Iterator<Item = &PackSummary> {
        self.installed.iter().filter(|p| p.enabled)
    }
}

/// The administrator's side of pack compilation (see the module docs).
pub fn deployment_policy(config: &DaemonConfig) -> DeploymentPolicy {
    let sinks: BTreeSet<SinkId> = config
        .outputs
        .iter()
        .filter(|o| o.enabled)
        .map(|o| o.id.clone())
        .collect();
    let rr = config
        .packs
        .as_ref()
        .map(|p| p.recommended_routes.clone())
        .unwrap_or_default();
    let pack_routes = match rr.mode {
        RecommendedRoutesMode::Ignore => PackRouteMode::Ignore,
        RecommendedRoutesMode::Allow => PackRouteMode::Allow {
            sinks: rr
                .sinks
                .map(|s| s.into_iter().filter_map(|x| SinkId::new(x).ok()).collect()),
            min_severity_floor: rr.min_severity_floor,
        },
    };
    DeploymentPolicy {
        finding_policies: Vec::new(),
        routes: config
            .outputs
            .iter()
            .filter(|o| o.enabled)
            .map(|o| o.route.clone())
            .collect(),
        sinks,
        pack_routes,
    }
}

/// Loads the ENABLED packs as a running deployment needs it, then validates and compiles them.
pub fn load_runtime(config: &DaemonConfig) -> LoadedPacks {
    load_scoped(config, sfd_packs::files::ReadScope::Runtime)
}

pub fn load_full(config: &DaemonConfig) -> LoadedPacks {
    load_scoped(config, sfd_packs::files::ReadScope::Full)
}

/// Loads every installed pack with `scope`, then validates and compiles the enabled ones.
pub fn load_scoped(config: &DaemonConfig, scope: sfd_packs::files::ReadScope) -> LoadedPacks {
    let mut out = LoadedPacks {
        install_coverage: serde_json::Value::Null,
        finding_future_skew: config.pipeline.future_skew().get(),
        source_future_skew: config.source_future_skew(),
        ..LoadedPacks::default()
    };
    let Some(pc) = &config.packs else {
        return out;
    };
    let enabled_ids = config.enabled_packs();
    let enabled: BTreeSet<PackId> = enabled_ids
        .iter()
        .filter_map(|i| PackId::new(i.clone()).ok())
        .collect();
    let loaded = if scope == sfd_packs::files::ReadScope::Runtime {
        out.not_loaded = installed_dir_names(&pc.directory)
            .into_iter()
            .filter(|n| !enabled.iter().any(|e| e.as_str() == n))
            .collect();
        PackSet::load_enabled_runtime(&pc.directory, &enabled)
    } else {
        PackSet::load_dir_scoped(&pc.directory, scope)
    };
    let dir_load = match loaded {
        Ok(d) => d,
        Err(e) => {
            if enabled_ids.is_empty() {
                out.warnings.push(format!("packs: {e}"));
            } else {
                out.errors.push(format!("packs: {e}"));
            }
            return out;
        }
    };
    let not_installed = |errs: &sfd_packs::PackErrors| {
        errs.iter()
            .any(|e| e.to_string().contains("is not installed"))
    };
    for (dir, errs) in &dir_load.failures {
        if not_installed(errs) {
            continue;
        }
        let detail = errs
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        let msg = format!("pack directory {dir:?} failed to load: {detail}");
        if enabled_ids.iter().any(|id| id == dir) {
            out.errors.push(msg);
        } else {
            out.warnings.push(msg);
        }
    }
    for p in dir_load.set.iter() {
        let m = p.manifest();
        if enabled.contains(p.id()) {
            out.requested_grants.insert(
                p.id().to_string(),
                RequestedGrants {
                    roles: m
                        .capability_scopes("inference")
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                    scopes: m
                        .capability_scopes("evidence.query")
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                },
            );
        }
        out.installed.push(PackSummary {
            id: p.id().to_string(),
            version: m.version.to_string(),
            content_hash: p.content_hash().to_owned(),
            enabled: enabled.contains(p.id()),
            required_kinds: m.required_kinds.iter().map(|k| k.to_string()).collect(),
            optional_kinds: m.optional_kinds.iter().map(|k| k.to_string()).collect(),
            description: m.description.clone(),
            display: m
                .display
                .as_ref()
                .and_then(|d| serde_json::to_value(d).ok()),
            monitors: p
                .plan()
                .monitors
                .iter()
                .map(|mp| MonitorInfo {
                    id: mp.id.clone(),
                    pack_id: p.id().to_string(),
                    version: mp.version.clone(),
                    description: mp.description.clone(),
                    requires: mp.requires.iter().map(|k| k.to_string()).collect(),
                    plan: serde_json::to_value(mp).unwrap_or_default(),
                    definition: p
                        .files()
                        .get(&mp.file)
                        .and_then(|t| yaml_serde::from_str::<serde_json::Value>(t).ok())
                        .unwrap_or(serde_json::Value::Null),
                })
                .collect(),
        });
    }
    for id in &enabled_ids {
        let loaded = dir_load.set.get(id).is_some();
        let failed = dir_load
            .failures
            .iter()
            .any(|(d, e)| d == id && !not_installed(e));
        if !loaded && !failed {
            out.errors.push(format!(
                "pack {id:?} is enabled but not installed in {} (installed: {})",
                pc.directory.display(),
                {
                    let mut names: Vec<String> = out
                        .installed
                        .iter()
                        .map(|p| p.id.clone())
                        .chain(out.not_loaded.iter().cloned())
                        .collect();
                    names.sort();
                    if names.is_empty() {
                        "none".to_owned()
                    } else {
                        names.join(", ")
                    }
                }
            ));
        }
    }
    if !out.errors.is_empty() || enabled.is_empty() {
        return out;
    }
    let candidates: std::collections::BTreeSet<EventKind> = dir_load
        .set
        .iter()
        .flat_map(|p| {
            p.manifest()
                .required_kinds
                .iter()
                .chain(p.manifest().optional_kinds.iter())
                .cloned()
                .collect::<Vec<_>>()
        })
        .collect();
    let options = sfd_packs::CompileOptions {
        cross_pack_grants: pc.cross_pack_grants(),
        future_skew: config.detection_future_skew(),
        rule_limits: pc.effective_rule_limits(),
    };
    let kinds = config.available_kinds_given(&candidates);
    let compiled =
        match dir_load
            .set
            .compile_with(&enabled, &deployment_policy(config), &kinds, &options)
        {
            Ok(c) => c,
            Err(errs) => {
                // A bound the packs' detectors cannot take (not below a detector's source_skew) is
                // reported on the deployment setting.
                out.errors.extend(errs.iter().map(|e| {
                    let m = e.to_string();
                    if m.contains("max_future_skew") || m.contains("future_skew") {
                        format!("pipeline.max_future_skew: packs: {m}")
                    } else if m.contains("deployment's rule limits") {
                        format!("packs.rule_limits: packs: {m}")
                    } else {
                        format!("packs: {m}")
                    }
                }));
                return out;
            }
        };
    if options.future_skew != sfd_packs::FutureSkewPolicy::default()
        && let Ok(plain) = dir_load.set.compile_with(
            &enabled,
            &deployment_policy(config),
            &kinds,
            &sfd_packs::CompileOptions {
                cross_pack_grants: options.cross_pack_grants.clone(),
                future_skew: Default::default(),
                rule_limits: options.rule_limits.clone(),
            },
        )
        && let (Ok((a, _)), Ok((b, _))) = (compiled.build_plugins(), plain.build_plugins())
    {
        let before: BTreeMap<String, String> = b
            .iter()
            .map(|(_, d)| {
                (
                    d.descriptor().id.to_string(),
                    d.descriptor().version.clone(),
                )
            })
            .collect();
        for (pack, d) in &a {
            let id = d.descriptor().id.to_string();
            if before
                .get(&id)
                .is_some_and(|v| *v != d.descriptor().version)
            {
                out.future_skew_version_changes.push(format!("{pack}/{id}"));
            }
        }
    }
    for g in &compiled.cross_pack_signals {
        out.correlator_grants
            .entry((g.consumer_pack.clone(), g.consumer.clone()))
            .or_default()
            .extend(
                g.producer_packs
                    .iter()
                    .map(|pp| (g.signal.clone(), pp.clone())),
            );
    }
    match compiled.build_plugins() {
        Ok((ds, cs)) => {
            out.detectors = ds;
            out.correlators = cs;
        }
        Err(e) => {
            out.errors.push(format!("packs: {e}"));
            return out;
        }
    }
    for (kind, packs) in &compiled.expected_kinds.required {
        for p in packs {
            out.required_kinds
                .entry(p.clone())
                .or_default()
                .push(kind.clone());
        }
    }
    let enabled_packs: Vec<&sfd_packs::LoadedPack> = enabled
        .iter()
        .filter_map(|id| dir_load.set.get(id.as_str()))
        .collect();
    for s in config.sources.iter().filter(|s| s.enabled) {
        let mapping = match &s.transport {
            crate::config::SourceTransport::Otlp(c) => &c.mapping,
            crate::config::SourceTransport::Jsonl(c) => match &c.format {
                sfd_ingest::RecordFormat::OtlpJson(m) => m,
                _ => continue,
            },
            _ => continue,
        };
        if enabled_packs.is_empty() {
            continue;
        }
        let fits: Vec<_> = enabled_packs
            .iter()
            .map(|p| p.otlp_source_fit(mapping))
            .collect();
        if fits.iter().all(|f| f.feeds_none_required) {
            out.warnings.push(format!(
                "OTLP source {:?} produces none of the event kinds the enabled packs require \
                 ({}): its events reach no pack detector. Use `preset: packs` (or a pack's \
                 OTLP mapping) or kind rules in its mapping",
                s.id,
                fits.iter()
                    .map(|f| format!(
                        "{}: {}",
                        f.pack_id,
                        f.required_missing
                            .iter()
                            .map(|k| k.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
    }
    out.protected_kinds = compiled
        .expected_kinds
        .required
        .keys()
        .chain(compiled.expected_kinds.optional.keys())
        .cloned()
        .collect();
    out.install_coverage = serde_json::to_value(&compiled.coverage).unwrap_or_default();
    out.policies = compiled.policies.clone();
    out.compiled = Some(std::sync::Arc::new(compiled.clone()));
    out.routing = Some(compiled.routing.clone());
    out.route_decisions = compiled.route_decisions.clone();
    out
}

pub fn coverage_lines(report: &serde_json::Value) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(packs) = report.get("packs").and_then(|p| p.as_array()) else {
        return lines;
    };
    if let Some(k) = report.get("available_kinds").and_then(|k| k.as_array()) {
        lines.push(format!(
            "event kinds the configured sources can produce: {}",
            join(k)
        ));
    }
    for p in packs {
        let s = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or("?").to_owned();
        lines.push(format!("pack {}: {}", s("pack_id"), s("status")));
        let req = p
            .get("missing_required_kinds")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if !req.is_empty() {
            lines.push(format!("  missing required kinds: {}", join(&req)));
        }
        let opt = p
            .get("missing_optional_kinds")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if !opt.is_empty() {
            lines.push(format!("  missing optional kinds: {}", join(&opt)));
        }
        for c in p
            .get("components")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
        {
            let g = |k: &str| c.get(k).and_then(|v| v.as_str()).unwrap_or("?").to_owned();
            let missing = c
                .get("missing_required")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            lines.push(format!(
                "  {} {}: {}{}",
                g("kind"),
                g("component"),
                g("status"),
                if missing.is_empty() {
                    String::new()
                } else {
                    format!(" (missing {})", join(&missing))
                }
            ));
        }
    }
    lines
}

fn join(v: &[serde_json::Value]) -> String {
    v.iter()
        .map(|x| {
            x.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| x.to_string())
        })
        .collect::<Vec<_>>()
        .join(", ")
}
