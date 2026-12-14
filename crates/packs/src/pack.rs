//! [`LoadedPack`]: one pack read from disk (or memory), validated and compiled.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sfd_contracts::{DetectorId, EventKind, SignalType};

use crate::components::{Ctx, correlation_needs, load_correlations, load_detectors};
use crate::coverage::{self, CoverageReport, PackInput};
use crate::error::{ErrorKind, PackError, PackErrors};
use crate::files::{LoadLimits, PackFiles};
use crate::fixture::{Evaluation, Fixture, load_evaluations, load_fixtures, load_schemas};
use crate::ids::component_id;
use crate::manifest::{Manifest, ManifestDoc};
use crate::monitor::{MonitorDoc, compile as compile_monitor};
use crate::plan::{ComponentNeeds, PackPlan};
use crate::schema::EventSchema;
use crate::yaml::parse_typed;

/// A validated, compiled pack.
#[derive(Debug, Clone)]
pub struct LoadedPack {
    manifest: Manifest,
    files: PackFiles,
    hash: String,
    plan: PackPlan,
    pub(crate) needs: Vec<ComponentNeeds>,
    pub(crate) mandatory: Vec<crate::components::MandatoryProbe>,
    grant: sfd_investigation::PackGrant,
    fixtures: BTreeMap<String, Fixture>,
    evaluations: Vec<Evaluation>,
    schemas: BTreeMap<EventKind, EventSchema>,
    readme: String,
}

fn fail(pack: &str, errors: Vec<PackError>) -> PackErrors {
    PackErrors(errors.into_iter().map(|e| e.for_pack(pack)).collect())
}

impl LoadedPack {
    /// Reads, validates and compiles the pack in directory `root`.
    pub fn load(root: impl AsRef<Path>) -> Result<Self, PackErrors> {
        Self::load_with(root, &LoadLimits::default())
    }

    pub fn load_with(root: impl AsRef<Path>, limits: &LoadLimits) -> Result<Self, PackErrors> {
        Self::load_scoped(root, limits, crate::files::ReadScope::Full)
    }

    pub fn load_runtime(root: impl AsRef<Path>) -> Result<Self, PackErrors> {
        Self::load_scoped(
            root,
            &LoadLimits::default(),
            crate::files::ReadScope::Runtime,
        )
    }

    pub fn load_scoped(
        root: impl AsRef<Path>,
        limits: &LoadLimits,
        scope: crate::files::ReadScope,
    ) -> Result<Self, PackErrors> {
        let root = root.as_ref();
        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_string();
        let files = PackFiles::read_scoped(root, limits, scope).map_err(|e| fail(&name, e.0))?;
        Self::from_files(files)
    }

    /// Validates and compiles already-read files.
    pub fn from_files(files: PackFiles) -> Result<Self, PackErrors> {
        let name = files
            .root()
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_string();
        let text = files.get("manifest.yaml").unwrap_or_default();
        let doc: ManifestDoc =
            parse_typed("manifest.yaml", text).map_err(|e| fail(&name, vec![e]))?;
        let mut diag = crate::error::Diag::default();
        let manifest = crate::manifest::validate(doc, "manifest.yaml", &mut diag);
        let pack_name = manifest.as_ref().map_or(name.clone(), |m| m.id.to_string());
        diag.finish(&pack_name)?;
        let manifest = manifest.expect("validated");
        let pack = manifest.id.clone();
        let p = pack.as_str();
        let readme = match files.get("README.md") {
            Some(r) if !r.trim().is_empty() => r.to_string(),
            _ => {
                return Err(fail(
                    p,
                    vec![PackError::new(
                    ErrorKind::Path,
                    "a pack documents its coverage and data requirements in a non-empty README.md",
                )
                .in_file("README.md")],
                ));
            }
        };
        let ctx = Ctx {
            pack: &pack,
            manifest: &manifest,
            files: &files,
            registry: sfd_detection::Registry::builtin(),
        };
        let mut errors: Vec<PackError> = Vec::new();

        let (dets, e) = load_detectors(&ctx);
        errors.extend(e);
        let mut monitors = Vec::new();
        let mut monitor_ids = BTreeSet::new();
        for (file, text) in files.iter().filter(|(f, _)| f.starts_with("monitors/")) {
            if file.ends_with(".md") {
                continue;
            }
            if file.matches('/').count() != 1
                || !(file.ends_with(".yaml") || file.ends_with(".yml"))
            {
                errors.push(ctx.err(
                    ErrorKind::Path,
                    file,
                    "",
                    "monitors/ holds one YAML monitor per file",
                ));
                continue;
            }
            match parse_typed::<MonitorDoc>(file, text) {
                Ok(doc) => match compile_monitor(&ctx, file, doc, &dets.presets) {
                    Ok(m) => {
                        monitor_ids.insert(m.plan.id.clone());
                        monitors.push(m);
                    }
                    Err(es) => errors.extend(es),
                },
                Err(e) => errors.push(e.for_pack(p)),
            }
        }
        let (correlations, e) = load_correlations(&ctx);
        errors.extend(e);

        // The manifest's component lists must match the files exactly.
        let listed = |v: &Vec<String>| v.iter().cloned().collect::<BTreeSet<String>>();
        let c = &manifest.components;
        let checks: [(&str, BTreeSet<String>, BTreeSet<String>); 4] = [
            (
                "components.detectors",
                listed(&c.detectors),
                dets.components.clone(),
            ),
            (
                "components.detector_presets",
                listed(&c.detector_presets),
                dets.presets.keys().cloned().collect(),
            ),
            (
                "components.monitors",
                listed(&c.monitors),
                monitor_ids.clone(),
            ),
            (
                "components.correlations",
                listed(&c.correlations),
                correlations.iter().map(|c| c.id.clone()).collect(),
            ),
        ];
        for (list, want, have) in checks {
            for missing in want.difference(&have) {
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    "manifest.yaml",
                    list,
                    format!("component {missing:?} is listed but not defined (or failed to load)"),
                ));
            }
            for extra in have.difference(&want) {
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    "manifest.yaml",
                    list,
                    format!("component {extra:?} is defined but not listed in the manifest"),
                ));
            }
        }
        let (pfiles, e) = crate::policy::load(&ctx);
        errors.extend(e);
        let want: BTreeSet<String> = listed(&c.policies);
        for m in want.difference(&pfiles.stems) {
            errors.push(ctx.err(
                ErrorKind::Reference,
                "manifest.yaml",
                "components.policies",
                format!("policy {m:?} is listed but policies/{m}.yaml does not exist"),
            ));
        }
        for m in pfiles.stems.difference(&want) {
            errors.push(ctx.err(
                ErrorKind::Reference,
                "manifest.yaml",
                "components.policies",
                format!("policies/{m} exists but is not listed"),
            ));
        }
        let monitor_plans_view: Vec<crate::plan::MonitorPlan> =
            monitors.iter().map(|m| m.plan.clone()).collect();
        let (investigators, e) = crate::investigators::load(&ctx, &monitor_plans_view);
        errors.extend(e);
        if !errors.is_empty() {
            return Err(fail(p, errors));
        }

        let mut produced: BTreeMap<SignalType, String> = dets.produced.clone();
        for m in &monitors {
            for s in m
                .detectors
                .iter()
                .chain(std::iter::once(&m.join))
                .flat_map(|s| &s.output_signals)
            {
                produced
                    .entry(s.clone())
                    .or_insert_with(|| m.plan.id.clone());
            }
        }
        for c in &correlations {
            for s in &c.spec.output_signals {
                produced.entry(s.clone()).or_insert_with(|| c.id.clone());
            }
        }
        let own_ns = format!("{}.", manifest.id);
        for (s, by) in &produced {
            if !s.as_str().starts_with(&own_ns) {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    "",
                    "",
                    format!(
                        "{by} emits signal {s}, outside this pack's namespace `{own_ns}*`; a pack's signals are its own"
                    ),
                ));
            }
        }
        for s in &manifest.external_signals {
            let ns = s.as_str().split('.').next().unwrap_or("");
            if s.as_str().starts_with(&own_ns) || crate::ids::check_local_id(ns).is_err() {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    "manifest.yaml",
                    "external_signals",
                    format!(
                        "{s} must be another pack's signal (`<pack>.<...>`, not `{own_ns}*`); reading it needs the deployment's cross-pack read grant"
                    ),
                ));
            }
        }
        for s in &manifest.external_signals {
            if let Some(by) = produced.get(s) {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    "manifest.yaml",
                    "external_signals",
                    format!("{s} is produced by this pack ({by}), so it is not external"),
                ));
            }
        }
        for c in &correlations {
            for s in &c.spec.input_signals {
                if !produced.contains_key(s) && !manifest.external_signals.contains(s) {
                    errors.push(ctx.err(
                        ErrorKind::Reference,
                        &c.file,
                        "",
                        format!(
                            "input signal {s} is produced by no component of this pack and is not declared in the manifest's external_signals"
                        ),
                    ));
                }
            }
        }
        for (file, def) in investigators.defs.values() {
            let mut read: Vec<(&str, &SignalType)> = Vec::new();
            if let Some(e) = &def.packet.include_entity_observations {
                read.extend(
                    e.signals
                        .iter()
                        .map(|x| ("packet.include_entity_observations.signals", x)),
                );
            }
            for p in &def.recommend.escalate_when {
                read.extend(p.signals().iter().map(|x| ("recommend.escalate_when", x)));
            }
            if let Some((field, _)) = read.first()
                && !def.evidence.scopes.iter().any(|s| s == "sfd")
            {
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    file,
                    field,
                    format!(
                        "investigator {} reads stored observations, which needs evidence scope `sfd` (and `evidence.query: sfd` in the manifest)",
                        def.id
                    ),
                ));
            }
            for (field, sig) in read {
                if !produced.contains_key(sig) {
                    errors.push(ctx.err(
                        ErrorKind::Reference,
                        file,
                        field,
                        format!(
                            "investigator {} reads signal {sig}, which no component of this pack produces (an investigator reads only its own pack's signals)",
                            def.id
                        ),
                    ));
                }
            }
        }
        let all_correlators: Vec<sfd_plugins::CorrelatorDescriptor> = correlations
            .iter()
            .map(|c| &c.spec)
            .chain(monitors.iter().map(|m| &m.join))
            .map(|s| sfd_plugins::CorrelatorDescriptor {
                id: s.id.clone(),
                version: s.version.clone(),
                input_signals: s.input_signals.clone(),
                output_signals: s.output_signals.clone(),
                max_lookback: chrono::Duration::zero(),
            })
            .collect();
        if let Err(e) = sfd_correlation::evaluation_order(&all_correlators) {
            errors.push(ctx.err(
                ErrorKind::Conflict,
                "correlations",
                "",
                format!("signal graph: {e}"),
            ));
        }

        let mut local_ids: BTreeMap<String, DetectorId> = BTreeMap::new();
        for id in dets
            .components
            .iter()
            .chain(correlations.iter().map(|c| &c.id))
            .chain(monitor_ids.iter())
        {
            local_ids.insert(id.clone(), component_id(&pack, id));
        }
        let mut monitor_rules = Vec::new();
        let mut monitor_routes = Vec::new();
        for m in &monitors {
            monitor_rules.extend(m.rules.iter().cloned());
            monitor_routes.extend(m.routes.iter().cloned());
        }
        let produced_set: BTreeSet<SignalType> = produced
            .keys()
            .cloned()
            .chain(manifest.external_signals.iter().cloned())
            .collect();
        let (finding_policy, e) = crate::policy::merge_finding_policies(
            &ctx,
            &pfiles.finding,
            monitor_rules,
            &local_ids,
            &produced_set,
        );
        errors.extend(e);
        let (routes, e) = crate::policy::pack_routes(&ctx, &pfiles.routing, monitor_routes);
        errors.extend(e);
        let mut mandatory = Vec::new();
        if let Ok(own) = sfd_findings::PolicySet::new(vec![finding_policy.clone()]) {
            for spec in dets
                .specs
                .iter()
                .filter(|s| s.factory == crate::plan::Factory::Rules)
            {
                for probe in crate::components::mandatory_probes(spec) {
                    match own.decide(&probe.observation) {
                        sfd_findings::policy::Decision::Finding(_) => {}
                        sfd_findings::policy::Decision::RecordOnly(by) => errors.push(ctx.err(
                            ErrorKind::Invalid,
                            &spec.origin.file,
                            "rules",
                            format!(
                                "mandatory rule {} (severity {}) would only be recorded ({}); a mandatory rule must be turned into a finding by a rule of the pack's finding policy",
                                probe.rule,
                                probe.severity,
                                by.map_or("no policy rule matches it".to_string(), |r| format!("policy rule {r} records it only"))
                            ),
                        )),
                    }
                    mandatory.push(probe);
                }
            }
        }
        let emits = finding_policy.rules.iter().any(|r| r.finding.is_some());
        if emits && !manifest.has_capability("finding.emit") {
            errors.push(ctx.err(
                ErrorKind::Invalid,
                "manifest.yaml",
                "capabilities",
                "the pack's policies and monitors produce findings, so it must request `finding.emit`",
            ));
        }

        let (schemas, e) = load_schemas(&ctx);
        errors.extend(e);
        let (fixtures, e) = load_fixtures(&ctx, &schemas);
        errors.extend(e);
        let (evaluations, e) = load_evaluations(&ctx, &fixtures);
        errors.extend(e);
        if !errors.is_empty() {
            return Err(fail(p, errors));
        }

        let mut needs = dets.needs.clone();
        let mut detectors = dets.specs.clone();
        let mut correlators = Vec::new();
        let (grant, reports) =
            crate::investigators::grant_for(&pack, &manifest, &investigators, &monitor_plans_view);
        let mut monitor_plans = Vec::new();
        for m in monitors {
            needs.push(m.needs);
            detectors.extend(m.detectors);
            correlators.push(m.join);
            monitor_plans.push(m.plan);
        }
        for c in &correlations {
            needs.push(correlation_needs(c));
        }
        correlators.extend(correlations.into_iter().map(|c| c.spec));
        let hash = files.content_hash();
        let plan = PackPlan {
            pack_id: pack.clone(),
            pack_version: manifest.version.to_string(),
            content_hash: hash.clone(),
            runtime_contract: manifest.runtime_contract.to_string(),
            detectors,
            correlators,
            monitors: monitor_plans,
            finding_policy,
            recommended_routes: routes,
            capabilities: manifest.capabilities.clone(),
            external_signals: manifest.external_signals.iter().cloned().collect(),
            investigators: reports,
            sigma_rule_ids: dets.sigma_ids.clone(),
        };
        Ok(Self {
            manifest,
            files,
            hash,
            plan,
            needs,
            mandatory,
            grant,
            fixtures,
            evaluations,
            schemas,
            readme,
        })
    }

    pub fn id(&self) -> &sfd_contracts::PackId {
        &self.manifest.id
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The compiled, inspectable plan.
    pub fn plan(&self) -> &PackPlan {
        &self.plan
    }

    /// `sha256:<hex>` over the pack's files (see [`crate::files`]).
    pub fn content_hash(&self) -> &str {
        &self.hash
    }

    pub fn files(&self) -> &PackFiles {
        &self.files
    }

    pub fn investigation_grant(&self) -> &sfd_investigation::PackGrant {
        &self.grant
    }

    pub fn readme(&self) -> &str {
        &self.readme
    }

    pub fn fixtures(&self) -> &BTreeMap<String, Fixture> {
        &self.fixtures
    }

    pub fn evaluations(&self) -> &[Evaluation] {
        &self.evaluations
    }

    pub fn schemas(&self) -> &BTreeMap<EventKind, EventSchema> {
        &self.schemas
    }

    pub fn coverage(&self, available: &BTreeSet<EventKind>) -> CoverageReport {
        coverage::compute(&[self.coverage_input()], available)
    }

    /// Which of this pack's event kinds an OTLP source with `mapping` can produce.
    pub fn otlp_source_fit(
        &self,
        mapping: &sfd_ingest::OtlpMappingConfig,
    ) -> coverage::OtlpSourceFit {
        coverage::otlp_source_fit(
            &self.manifest.id,
            &self.manifest.required_kinds,
            &self.manifest.optional_kinds,
            &coverage::otlp_mapping_kinds(mapping),
        )
    }

    pub(crate) fn coverage_input(&self) -> PackInput<'_> {
        PackInput {
            pack_id: &self.manifest.id,
            required_kinds: &self.manifest.required_kinds,
            optional_kinds: &self.manifest.optional_kinds,
            components: &self.needs,
            attack: &self.manifest.attack,
        }
    }
}
