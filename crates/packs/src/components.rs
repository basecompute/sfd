//! `detectors/` and `correlations/`: detector instances, presets, CEL and Sigma rule sets, and
//! declarative correlations, compiled into [`PluginSpec`]s.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sfd_contracts::{EntityType, EventKind, PackId, SignalType};
use sfd_correlation::{CorrelationDefinition, Pattern};

use crate::coverage::{ComponentKind, NeedGroup, Needs};
use crate::error::{ErrorKind, PackError};
use crate::files::PackFiles;
use crate::ids::{check_local_id, component_id, component_signal, config_hash};
use crate::manifest::Manifest;
use crate::plan::{ComponentNeeds, Factory, PluginOrigin, PluginRole, PluginSpec};
use crate::yaml::{parse_typed, parse_value};

pub(crate) const NUMERIC_TYPES: &[&str] = &[
    "baseline-deviation",
    "threshold",
    "change-point",
    "stability",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DetectorDoc {
    #[allow(dead_code)]
    kind: String,
    id: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(rename = "type")]
    type_name: String,
    #[serde(default)]
    config: Map<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CelRulesDoc {
    #[allow(dead_code)]
    kind: String,
    id: String,
    version: Value,
    #[serde(default)]
    #[allow(dead_code)]
    description: Option<String>,
    rules: Vec<Value>,
    #[serde(default)]
    limits: Option<Value>,
    #[serde(default)]
    state_retention: Option<String>,
    #[serde(default)]
    max_future_skew: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigmaRulesDoc {
    #[allow(dead_code)]
    kind: String,
    id: String,
    version: Value,
    #[serde(default)]
    #[allow(dead_code)]
    description: Option<String>,
    rules: Vec<String>,
    mapping: Value,
    #[serde(default = "default_true")]
    require_all: bool,
    #[serde(default)]
    limits: Option<Value>,
    #[serde(default)]
    state_retention: Option<String>,
    #[serde(default)]
    max_future_skew: Option<String>,
}

/// A named preset.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Preset {
    pub id: String,
    pub file: String,
    pub type_name: String,
    pub config: Map<String, Value>,
    pub description: Option<String>,
}

/// Everything compiled from `detectors/`.
#[derive(Debug, Default)]
pub(crate) struct DetectorSet {
    pub presets: BTreeMap<String, Preset>,
    pub specs: Vec<PluginSpec>,
    pub needs: Vec<ComponentNeeds>,
    pub components: BTreeSet<String>,
    pub sigma_ids: Vec<String>,
    pub produced: BTreeMap<SignalType, String>,
}

pub(crate) struct Ctx<'a> {
    pub pack: &'a PackId,
    pub manifest: &'a Manifest,
    pub files: &'a PackFiles,
    pub registry: sfd_detection::Registry,
}

pub(crate) fn version_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) if n.is_u64() => Some(n.to_string()),
        _ => None,
    }
}

fn stem(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').map_or(name, |(s, _)| s)
}

impl Ctx<'_> {
    pub fn err(
        &self,
        kind: ErrorKind,
        file: &str,
        path: &str,
        msg: impl Into<String>,
    ) -> PackError {
        PackError::new(kind, msg)
            .in_file(file)
            .at(path)
            .for_pack(self.pack.as_str())
    }

    /// Resolves a type name or preset into (registry type, base config, written-as).
    pub fn resolve_type(
        &self,
        name: &str,
        presets: &BTreeMap<String, Preset>,
    ) -> Option<(String, Map<String, Value>)> {
        if self.registry.get(name).is_some() {
            return Some((name.to_string(), Map::new()));
        }
        presets
            .get(name)
            .map(|p| (p.type_name.clone(), p.config.clone()))
    }

    /// Applies the loader's windowed-detector defaults (`max_keys`).
    pub fn apply_resources(
        &self,
        cfg: &mut Map<String, Value>,
        file: &str,
        base: &str,
        errors: &mut Vec<PackError>,
    ) {
        if let Some(max) = self.manifest.resources.max_keys_per_detector {
            match cfg.get("max_keys").and_then(Value::as_u64) {
                Some(m) if m > max => errors.push(self.err(
                    ErrorKind::Invalid,
                    file,
                    &format!("{base}.max_keys"),
                    format!("{m} exceeds the pack's resources.max_keys_per_detector ({max})"),
                )),
                Some(_) => {}
                None => {
                    cfg.insert("max_keys".into(), json!(max));
                }
            }
        }
    }

    /// Checks entity types named in a windowed detector config are declared.
    pub fn check_config_entities(
        &self,
        cfg: &Map<String, Value>,
        file: &str,
        base: &str,
        errors: &mut Vec<PackError>,
    ) {
        let declared = self.manifest.entity_types();
        let mut check = |path: &str, v: Option<&Value>| {
            if let Some(t) = v.and_then(Value::as_str)
                && !declared.iter().any(|d| d.as_str() == t)
            {
                errors.push(self.err(
                    ErrorKind::Reference,
                    file,
                    &format!("{base}.{path}"),
                    format!("entity type {t:?} is not declared in the manifest's `entities`"),
                ));
            }
        };
        let key = cfg.get("key");
        check("key.entity", key.and_then(|k| k.get("entity")));
        check(
            "key.dimension.entity",
            key.and_then(|k| k.get("dimension"))
                .and_then(|d| d.get("entity")),
        );
        check(
            "value.entity",
            cfg.get("value").and_then(|v| v.get("entity")),
        );
    }

    pub fn check_kinds(
        &self,
        kinds: &[EventKind],
        file: &str,
        path: &str,
        errors: &mut Vec<PackError>,
    ) {
        let declared = self.manifest.declared_kinds();
        for k in kinds {
            if !declared.contains(k) {
                errors.push(self.err(
                    ErrorKind::Reference,
                    file,
                    path,
                    format!(
                        "event kind {k} is consumed but not declared in the manifest's requires/optional event kinds"
                    ),
                ));
            }
        }
    }

    /// Builds a windowed detector through the detection registry; returns the spec.
    #[allow(clippy::too_many_arguments)]
    pub fn detection_spec(
        &self,
        id: sfd_contracts::DetectorId,
        type_name: &str,
        cfg: Map<String, Value>,
        origin: PluginOrigin,
        file: &str,
        base: &str,
        errors: &mut Vec<PackError>,
    ) -> Option<PluginSpec> {
        let written = Value::Object(cfg);
        let fail = |errors: &mut Vec<PackError>, e: sfd_detection::ConfigError| {
            errors.push(self.err(
                ErrorKind::Invalid,
                file,
                &crate::yaml::join_path(base, &e.field),
                format!("rejected by detector type {type_name}: {}", e.message),
            ));
        };
        let resolved = match self.registry.resolve(type_name, &written) {
            Ok(r) => r,
            Err(e) => {
                fail(errors, e);
                return None;
            }
        };
        let effective = resolved.config.clone().unwrap_or_else(|| written.clone());
        match self.registry.create(type_name, id.clone(), &effective) {
            Ok(det) => {
                let d = det.descriptor();
                if d.version != resolved.version {
                    errors.push(self.err(
                        ErrorKind::Invalid,
                        file,
                        base,
                        format!(
                            "detector type {type_name}: built version {} differs from resolved version {}",
                            d.version, resolved.version
                        ),
                    ));
                    return None;
                }
                Some(PluginSpec {
                    id,
                    pack_id: self.pack.clone(),
                    role: PluginRole::Detector,
                    factory: Factory::Detection,
                    type_name: type_name.to_string(),
                    version: d.version.clone(),
                    config_hash: if resolved.config_hash.is_empty() {
                        config_hash(&effective)
                    } else {
                        resolved.config_hash.clone()
                    },
                    effective_config: effective,
                    compiled_config: Some(written),
                    origin,
                    required_kinds: d.required_kinds.clone(),
                    optional_kinds: d.optional_kinds.clone(),
                    input_signals: Vec::new(),
                    output_signals: d.signals.clone(),
                })
            }
            Err(e) => {
                fail(errors, e);
                None
            }
        }
    }
}

/// Parses and compiles `detectors/`.
pub(crate) fn load_detectors(ctx: &Ctx<'_>) -> (DetectorSet, Vec<PackError>) {
    let mut out = DetectorSet::default();
    let mut errors = Vec::new();
    let mut docs: Vec<(String, String, Value)> = Vec::new();
    let mut referenced_sigma: BTreeSet<String> = BTreeSet::new();

    for (file, text) in ctx.files.in_dir("detectors", &[".yaml", ".yml"]) {
        match parse_value(file, text) {
            Ok(v) => docs.push((file.to_string(), text.to_string(), v)),
            Err(e) => errors.push(e.for_pack(ctx.pack.as_str())),
        }
    }
    let kind_of = |v: &Value| v.get("kind").and_then(Value::as_str).map(str::to_owned);
    for (file, text, v) in &docs {
        if kind_of(v).as_deref() != Some("preset") {
            continue;
        }
        match parse_typed::<DetectorDoc>(file, text) {
            Ok(d) => {
                if !check_id(ctx, file, &d.id, &mut errors) {
                    continue;
                }
                if ctx.registry.get(&d.type_name).is_none() {
                    errors.push(ctx.err(
                        ErrorKind::Reference,
                        file,
                        "type",
                        format!(
                                "unknown detector type {:?}; available: {}",
                                d.type_name,
                                ctx.registry
                                    .types()
                                    .iter()
                                    .map(|t| t.name)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                    ));
                    continue;
                }
                out.presets.insert(
                    d.id.clone(),
                    Preset {
                        id: d.id,
                        file: file.clone(),
                        type_name: d.type_name,
                        config: d.config,
                        description: d.description,
                    },
                );
            }
            Err(e) => errors.push(e.for_pack(ctx.pack.as_str())),
        }
    }
    for (file, text, v) in &docs {
        match kind_of(v).as_deref() {
            Some("preset") => {}
            Some("detector") => match parse_typed::<DetectorDoc>(file, text) {
                Ok(d) => compile_instance(ctx, file, d, &mut out, &mut errors),
                Err(e) => errors.push(e.for_pack(ctx.pack.as_str())),
            },
            Some("cel-rules") => match parse_typed::<CelRulesDoc>(file, text) {
                Ok(d) => compile_cel(ctx, file, d, &mut out, &mut errors),
                Err(e) => errors.push(e.for_pack(ctx.pack.as_str())),
            },
            Some("sigma-rules") => match parse_typed::<SigmaRulesDoc>(file, text) {
                Ok(d) => {
                    for r in &d.rules {
                        referenced_sigma.insert(format!("detectors/{r}"));
                    }
                    compile_sigma(ctx, file, d, &mut out, &mut errors)
                }
                Err(e) => errors.push(e.for_pack(ctx.pack.as_str())),
            },
            Some(other) => errors.push(ctx.err(
                ErrorKind::Schema,
                file,
                "kind",
                format!(
                    "unknown kind {other:?}; expected detector, preset, cel-rules or sigma-rules"
                ),
            )),
            None => errors.push(ctx.err(
                ErrorKind::Schema,
                file,
                "kind",
                "missing field `kind` (detector, preset, cel-rules or sigma-rules)",
            )),
        }
    }
    // Every file in a subdirectory of detectors/ must be a referenced Sigma source; anything else
    // at the top level must be YAML.
    for (file, _) in ctx.files.iter() {
        let Some(rest) = file.strip_prefix("detectors/") else {
            continue;
        };
        if rest.contains('/') {
            if !referenced_sigma.contains(file) {
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    file,
                    "",
                    "file is not referenced by any sigma-rules document",
                ));
            }
        } else if !(rest.ends_with(".yaml") || rest.ends_with(".yml") || rest.ends_with(".md")) {
            errors.push(ctx.err(
                ErrorKind::Path,
                file,
                "",
                "detectors/ holds YAML documents (and Sigma sources in subdirectories)",
            ));
        }
    }
    (out, errors)
}

fn check_id(ctx: &Ctx<'_>, file: &str, id: &str, errors: &mut Vec<PackError>) -> bool {
    if let Err(e) = check_local_id(id) {
        errors.push(ctx.err(ErrorKind::Invalid, file, "id", e));
        return false;
    }
    if stem(file) != id {
        errors.push(ctx.err(
            ErrorKind::Invalid,
            file,
            "id",
            format!("id {id:?} must equal the file name stem {:?}", stem(file)),
        ));
        return false;
    }
    true
}

fn record_signals(out: &mut DetectorSet, spec: &PluginSpec, component: &str) {
    for s in &spec.output_signals {
        out.produced
            .entry(s.clone())
            .or_insert_with(|| component.to_string());
    }
}

fn compile_instance(
    ctx: &Ctx<'_>,
    file: &str,
    d: DetectorDoc,
    out: &mut DetectorSet,
    errors: &mut Vec<PackError>,
) {
    if !check_id(ctx, file, &d.id, errors) {
        return;
    }
    let Some((type_name, base)) = ctx.resolve_type(&d.type_name, &out.presets) else {
        errors.push(ctx.err(
            ErrorKind::Reference,
            file,
            "type",
            format!(
                "unknown detector type or preset {:?}; built-in types: {}",
                d.type_name,
                ctx.registry.types().iter().map(|t| t.name).collect::<Vec<_>>().join(", ")
            ),
        ));
        return;
    };
    let mut cfg = base;
    for (k, v) in d.config {
        cfg.insert(k, v);
    }
    if !cfg.contains_key("emit_signal") {
        match component_signal(ctx.pack, &d.id) {
            Ok(s) => {
                cfg.insert("emit_signal".into(), json!(s));
            }
            Err(e) => {
                errors.push(ctx.err(ErrorKind::Invalid, file, "id", e));
                return;
            }
        }
    }
    ctx.apply_resources(&mut cfg, file, "config", errors);
    ctx.check_config_entities(&cfg, file, "config", errors);
    let origin = PluginOrigin {
        component: d.id.clone(),
        file: file.to_string(),
        monitor_part: None,
    };
    let id = component_id(ctx.pack, &d.id);
    let Some(spec) = ctx.detection_spec(id, &type_name, cfg, origin, file, "config", errors) else {
        return;
    };
    ctx.check_kinds(&spec.required_kinds, file, "config", errors);
    out.needs.push(ComponentNeeds {
        component: d.id.clone(),
        kind: ComponentKind::Detector,
        plugins: vec![spec.id.clone()],
        produces: spec.output_signals.clone(),
        needs: Needs {
            required: vec![NeedGroup {
                label: "input".into(),
                kinds: spec.required_kinds.clone(),
                signals: Vec::new(),
            }],
            optional: Vec::new(),
            at_least: None,
        },
        notes: Vec::new(),
    });
    record_signals(out, &spec, &d.id);
    out.components.insert(d.id);
    out.specs.push(spec);
}

fn check_rule_entities(
    ctx: &Ctx<'_>,
    file: &str,
    i: usize,
    rule: &Map<String, Value>,
    errors: &mut Vec<PackError>,
) {
    let declared = ctx.manifest.entity_types();
    let ok = |t: &str| declared.iter().any(|d| d.as_str() == t);
    if let Some(a) = rule
        .get("evidence")
        .and_then(|e| e.get("entities"))
        .and_then(Value::as_array)
    {
        for t in a.iter().filter_map(Value::as_str) {
            if !ok(t) {
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    file,
                    &format!("rules[{i}].evidence.entities"),
                    format!("entity type {t:?} is not declared in the manifest's `entities`"),
                ));
            }
        }
    }
    if let Some(a) = rule
        .get("threshold")
        .and_then(|e| e.get("group_by"))
        .and_then(Value::as_array)
    {
        for t in a
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|f| f.strip_prefix("entity."))
        {
            if !ok(t) {
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    file,
                    &format!("rules[{i}].threshold.group_by"),
                    format!("entity type {t:?} is not declared in the manifest's `entities`"),
                ));
            }
        }
    }
}

fn rules_spec(
    ctx: &Ctx<'_>,
    file: &str,
    id: &str,
    cfg: Value,
    errors: &mut Vec<PackError>,
) -> Option<(PluginSpec, Vec<sfd_rules::RuleCoverage>)> {
    match sfd_rules::build_rule_detector(&cfg) {
        Ok(det) => {
            use sfd_plugins::Detector as _;
            let d = det.descriptor();
            let cov = det.rule_set().coverage();
            if let Some(rep) = det.sigma_report()
                && !rep.rejected.is_empty()
            {
                tracing::warn!(pack = %ctx.pack, file, rejected = rep.rejected.len(), "sigma rules rejected");
            }
            Some((
                PluginSpec {
                    id: d.id.clone(),
                    pack_id: ctx.pack.clone(),
                    role: PluginRole::Detector,
                    factory: Factory::Rules,
                    type_name: sfd_rules::CEL_RULES_TYPE.to_string(),
                    version: d.version.clone(),
                    config_hash: config_hash(&cfg),
                    effective_config: cfg,
                    compiled_config: None,
                    origin: PluginOrigin {
                        component: id.to_string(),
                        file: file.to_string(),
                        monitor_part: None,
                    },
                    required_kinds: d.required_kinds.clone(),
                    optional_kinds: d.optional_kinds.clone(),
                    input_signals: Vec::new(),
                    output_signals: d.signals.clone(),
                },
                cov,
            ))
        }
        Err(e) => {
            errors.push(ctx.err(
                ErrorKind::Invalid,
                file,
                "rules",
                format!("rejected by the rules engine: {e}"),
            ));
            None
        }
    }
}

fn rule_set_needs(id: &str, spec: &PluginSpec, cov: &[sfd_rules::RuleCoverage]) -> ComponentNeeds {
    let groups: Vec<NeedGroup> = cov
        .iter()
        .map(|r| NeedGroup {
            label: format!("rule {}", r.id),
            kinds: r.kinds.clone(),
            signals: Vec::new(),
        })
        .collect();
    let notes = cov
        .iter()
        .filter(|r| !r.attack.is_empty())
        .map(|r| format!("rule {} documents ATT&CK {}", r.id, r.attack.join(", ")))
        .collect();
    ComponentNeeds {
        component: id.to_string(),
        kind: ComponentKind::RuleSet,
        plugins: vec![spec.id.clone()],
        produces: spec.output_signals.clone(),
        needs: Needs {
            required: Vec::new(),
            optional: Vec::new(),
            at_least: Some((1, groups)),
        },
        notes,
    }
}

fn compile_cel(
    ctx: &Ctx<'_>,
    file: &str,
    d: CelRulesDoc,
    out: &mut DetectorSet,
    errors: &mut Vec<PackError>,
) {
    if !check_id(ctx, file, &d.id, errors) {
        return;
    }
    let Some(version) = version_text(&d.version) else {
        errors.push(ctx.err(
            ErrorKind::Schema,
            file,
            "version",
            "expected a string or a non-negative integer",
        ));
        return;
    };
    let plugin = component_id(ctx.pack, &d.id);
    let before = errors.len();
    let mut rules = Vec::new();
    for (i, r) in d.rules.into_iter().enumerate() {
        let Value::Object(m) = r else {
            errors.push(ctx.err(
                ErrorKind::Schema,
                file,
                &format!("rules[{i}]"),
                "a rule is a map",
            ));
            continue;
        };
        if let Some(kinds) = m.get("kinds").and_then(Value::as_array) {
            let ks: Vec<EventKind> = kinds
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|k| EventKind::new(k).ok())
                .collect();
            ctx.check_kinds(&ks, file, &format!("rules[{i}].kinds"), errors);
        }
        check_rule_entities(ctx, file, i, &m, errors);
        rules.push(Value::Object(m));
    }
    if errors.len() > before {
        return;
    }
    let mut cfg = json!({"id": plugin, "version": version, "rules": rules});
    if let Some(l) = d.limits {
        cfg["limits"] = l;
    }
    if let Some(r) = d.state_retention {
        cfg["state_retention"] = json!(r);
    }
    if let Some(f) = d.max_future_skew {
        cfg["max_future_skew"] = json!(f);
    }
    if let Some((spec, cov)) = rules_spec(ctx, file, &d.id, cfg, errors) {
        out.needs.push(rule_set_needs(&d.id, &spec, &cov));
        record_signals(out, &spec, &d.id);
        out.components.insert(d.id);
        out.specs.push(spec);
    }
}

fn compile_sigma(
    ctx: &Ctx<'_>,
    file: &str,
    d: SigmaRulesDoc,
    out: &mut DetectorSet,
    errors: &mut Vec<PackError>,
) {
    if !check_id(ctx, file, &d.id, errors) {
        return;
    }
    let Some(version) = version_text(&d.version) else {
        errors.push(ctx.err(
            ErrorKind::Schema,
            file,
            "version",
            "expected a string or a non-negative integer",
        ));
        return;
    };
    let mut sources = Vec::new();
    for (i, r) in d.rules.iter().enumerate() {
        match ctx.files.resolve_document("detectors", r) {
            Ok((full, text)) => {
                match parse_value(&full, text) {
                    Ok(v) => match v.get("id").and_then(Value::as_str) {
                        Some(sid) => out.sigma_ids.push(sid.to_string()),
                        None => errors.push(ctx.err(
                            ErrorKind::Invalid,
                            &full,
                            "id",
                            "a Sigma rule needs an `id`",
                        )),
                    },
                    Err(e) => errors.push(e.for_pack(ctx.pack.as_str())),
                }
                sources.push(json!(text));
            }
            Err(e) => errors.push(ctx.err(ErrorKind::Path, file, &format!("rules[{i}]"), e)),
        }
    }
    if sources.is_empty() {
        errors.push(ctx.err(
            ErrorKind::Invalid,
            file,
            "rules",
            "list at least one Sigma rule file",
        ));
        return;
    }
    // Entities and kinds named by the mapping must be declared.
    if let Some(ls) = d.mapping.get("logsources").and_then(Value::as_array) {
        for (i, l) in ls.iter().enumerate() {
            if let Some(kinds) = l.get("kinds").and_then(Value::as_array) {
                let ks: Vec<EventKind> = kinds
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(|k| EventKind::new(k).ok())
                    .collect();
                ctx.check_kinds(&ks, file, &format!("mapping.logsources[{i}].kinds"), errors);
            }
            if let Some(es) = l.get("entities").and_then(Value::as_array) {
                let declared = ctx.manifest.entity_types();
                for t in es.iter().filter_map(Value::as_str) {
                    if !declared.iter().any(|d| d.as_str() == t) {
                        errors.push(ctx.err(
                            ErrorKind::Reference,
                            file,
                            &format!("mapping.logsources[{i}].entities"),
                            format!(
                                "entity type {t:?} is not declared in the manifest's `entities`"
                            ),
                        ));
                    }
                }
            }
        }
    }
    let plugin = component_id(ctx.pack, &d.id);
    let mut cfg = json!({
        "id": plugin,
        "version": version,
        "rules": [],
        "sigma": {"rules": sources, "mapping": d.mapping, "require_all": d.require_all},
    });
    if let Some(l) = d.limits {
        cfg["limits"] = l;
    }
    if let Some(r) = d.state_retention {
        cfg["state_retention"] = json!(r);
    }
    if let Some(f) = d.max_future_skew {
        cfg["max_future_skew"] = json!(f);
    }
    if let Some((spec, cov)) = rules_spec(ctx, file, &d.id, cfg, errors) {
        out.needs.push(rule_set_needs(&d.id, &spec, &cov));
        record_signals(out, &spec, &d.id);
        out.components.insert(d.id);
        out.specs.push(spec);
    }
}

/// A parsed correlation, before signal validation.
pub(crate) struct LoadedCorrelation {
    pub id: String,
    pub file: String,
    pub def: CorrelationDefinition,
    pub spec: PluginSpec,
}

pub(crate) fn load_correlations(ctx: &Ctx<'_>) -> (Vec<LoadedCorrelation>, Vec<PackError>) {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for (file, text) in ctx
        .files
        .iter()
        .filter(|(p, _)| p.starts_with("correlations/"))
    {
        if file.matches('/').count() != 1 || !(file.ends_with(".yaml") || file.ends_with(".yml")) {
            if !file.ends_with(".md") {
                errors.push(ctx.err(
                    ErrorKind::Path,
                    file,
                    "",
                    "correlations/ holds one YAML definition per file",
                ));
            }
            continue;
        }
        let mut def: CorrelationDefinition = match parse_typed(file, text) {
            Ok(d) => d,
            Err(e) => {
                errors.push(e.for_pack(ctx.pack.as_str()));
                continue;
            }
        };
        let local = def.id.as_str().to_string();
        if !check_id(ctx, file, &local, &mut errors) {
            continue;
        }
        let declared = ctx.manifest.entity_types();
        let mut types: Vec<(String, &EntityType)> =
            vec![("subject.entity_type".into(), &def.subject.entity_type)];
        match &def.pattern {
            Pattern::Sequence { steps, .. } => {
                for (i, s) in steps.iter().enumerate() {
                    for t in &s.entity_types {
                        types.push((format!("pattern.steps[{i}].entity_types"), t));
                    }
                }
            }
            Pattern::CoOccurrence { slots, .. } => {
                for (i, s) in slots.iter().enumerate() {
                    for t in &s.entity_types {
                        types.push((format!("pattern.slots[{i}].entity_types"), t));
                    }
                }
            }
        }
        for (i, l) in def.links.iter().enumerate() {
            for t in &l.between {
                types.push((format!("links[{i}].between"), t));
            }
        }
        let mut bad = false;
        for (path, t) in types {
            if !declared.contains(t) {
                bad = true;
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    file,
                    &path,
                    format!("entity type {t} is not declared in the manifest's `entities`"),
                ));
            }
        }
        if bad {
            continue;
        }
        def.id = component_id(ctx.pack, &local);
        let cfg = match serde_json::to_value(&def) {
            Ok(v) => v,
            Err(e) => {
                errors.push(ctx.err(ErrorKind::Invalid, file, "", e.to_string()));
                continue;
            }
        };
        match sfd_correlation::build_correlator_with(
            sfd_correlation::DECLARATIVE,
            &cfg,
            &sfd_correlation::BuildOptions::default(),
        ) {
            Ok(c) => {
                let d = c.descriptor();
                let spec = PluginSpec {
                    id: d.id.clone(),
                    pack_id: ctx.pack.clone(),
                    role: PluginRole::Correlator,
                    factory: Factory::Correlation,
                    type_name: sfd_correlation::DECLARATIVE.to_string(),
                    version: d.version.clone(),
                    config_hash: config_hash(&cfg),
                    effective_config: cfg,
                    compiled_config: None,
                    origin: PluginOrigin {
                        component: local.clone(),
                        file: file.to_string(),
                        monitor_part: None,
                    },
                    required_kinds: Vec::new(),
                    optional_kinds: Vec::new(),
                    input_signals: d.input_signals.clone(),
                    output_signals: d.output_signals.clone(),
                };
                out.push(LoadedCorrelation {
                    id: local,
                    file: file.to_string(),
                    def,
                    spec,
                });
            }
            Err(e) => errors.push(ctx.err(
                ErrorKind::Invalid,
                file,
                "",
                format!("rejected by the correlation engine: {e}"),
            )),
        }
    }
    (out, errors)
}

/// The coverage needs of a correlation.
pub(crate) fn correlation_needs(c: &LoadedCorrelation) -> ComponentNeeds {
    let group = |label: String, signals: &[SignalType]| NeedGroup {
        label,
        kinds: Vec::new(),
        signals: signals.to_vec(),
    };
    let mut needs = Needs::default();
    match &c.def.pattern {
        Pattern::Sequence { steps, .. } => {
            for s in steps {
                let g = group(format!("step {}", s.name), &s.signals);
                if s.optional {
                    needs.optional.push(g);
                } else {
                    needs.required.push(g);
                }
            }
        }
        Pattern::CoOccurrence {
            slots, min_matches, ..
        } => {
            let mut any = Vec::new();
            for s in slots {
                let g = group(format!("slot {}", s.name), &s.signals);
                if s.required {
                    needs.required.push(g);
                } else {
                    any.push(g);
                }
            }
            let required = slots.iter().filter(|s| s.required).count();
            needs.at_least = Some((min_matches.saturating_sub(required), any));
        }
    }
    for l in &c.def.links {
        let signals = match &l.via {
            sfd_correlation::LinkVia::CoMention { signals }
            | sfd_correlation::LinkVia::SharedAttribute { signals, .. }
            | sfd_correlation::LinkVia::AttributeRef { signals, .. } => signals,
        };
        needs
            .optional
            .push(group(format!("link {}", l.name), signals));
    }
    for r in &c.def.context.rules {
        needs
            .optional
            .push(group(format!("context {}", r.name), &r.signals));
    }
    ComponentNeeds {
        component: c.id.clone(),
        kind: ComponentKind::Correlation,
        plugins: vec![c.spec.id.clone()],
        produces: c.spec.output_signals.clone(),
        needs,
        notes: Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MandatoryProbe {
    pub detector: sfd_contracts::DetectorId,
    pub rule: String,
    pub severity: sfd_contracts::Severity,
    pub observation: sfd_contracts::Observation,
}

pub(crate) fn mandatory_probes(spec: &PluginSpec) -> Vec<MandatoryProbe> {
    let Ok(det) = sfd_rules::build_rule_detector(&spec.effective_config) else {
        return Vec::new();
    };
    let tenant = sfd_contracts::TenantId::new("probe").expect("valid");
    det.rule_set()
        .rules()
        .iter()
        .filter(|r| r.mandatory)
        .map(|r| {
            let mut attributes = sfd_contracts::Attributes::new();
            attributes.insert("rule_id".into(), json!(r.id));
            attributes.insert("rule_version".into(), json!(r.version));
            attributes.insert("detection_tier".into(), json!("L0"));
            attributes.insert(sfd_plugins::detect::ATTR_MANDATORY.into(), json!(true));
            let origin = match &r.origin {
                sfd_rules::RuleOrigin::Native => "native",
                sfd_rules::RuleOrigin::Sigma { .. } => "sigma",
            };
            attributes.insert("rule_origin".into(), json!(origin));
            let window = sfd_contracts::TimeRange {
                start: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
                end: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            };
            let dedupe =
                sfd_contracts::DedupeKey::new(format!("{}:{}", spec.id, r.id)).expect("valid key");
            let observation = sfd_contracts::Observation {
                schema_version: sfd_contracts::SchemaVersion::CURRENT,
                observation_id: sfd_contracts::ObservationId::derive(
                    &tenant,
                    &spec.id,
                    &spec.version,
                    &dedupe,
                    &window,
                )
                .expect("valid id"),
                tenant_id: tenant.clone(),
                detector_id: spec.id.clone(),
                detector_version: spec.version.clone(),
                window,
                entities: Vec::new(),
                signal_type: r.signal.clone(),
                score: 1.0,
                score_calibrated: false,
                evidence_refs: Vec::new(),
                dedupe_key: dedupe,
                created_at: window.start,
                observation_refs: Vec::new(),
                join_confidence: None,
                expected_value: None,
                observed_value: None,
                threshold: None,
                severity: Some(r.severity),
                pack_id: Some(spec.pack_id.clone()),
                classification: sfd_contracts::Classification::Unknown,
                attributes,
            };
            MandatoryProbe {
                detector: spec.id.clone(),
                rule: r.id.clone(),
                severity: r.severity,
                observation,
            }
        })
        .collect()
}
