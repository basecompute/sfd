//! Manually authored monitor definitions and their compiler.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sfd_contracts::{EntityType, EventKind, Severity, SinkId};
use sfd_detection::DurationSpec;
use sfd_findings::policy::{FindingPolicy, Rule};
use sfd_findings::routing::SinkRoute;
use sfd_plugins::FindingEventType;

use crate::components::{Ctx, NUMERIC_TYPES, Preset, version_text};
use crate::coverage::{ComponentKind, NeedGroup, Needs};
use crate::error::{ErrorKind, PackError};
use crate::ids::{
    check_local_id, monitor_condition_id, monitor_condition_signal, monitor_join_id,
    monitor_signal, monitor_trigger_id, monitor_trigger_signal,
};
use crate::monitor_join::{ConditionRef, MONITOR_JOIN_TYPE, MonitorJoin, MonitorJoinConfig};
use crate::plan::{
    ComponentNeeds, ConditionPlan, Factory, InvestigationPlan, MonitorOutcomePlan, MonitorPlan,
    PluginOrigin, PluginRole, PluginSpec,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorDoc {
    pub id: String,
    pub version: Value,
    #[serde(default)]
    pub description: Option<String>,
    pub scope: Scope,
    pub requires: Vec<EventKind>,
    pub trigger: Map<String, Value>,
    #[serde(default)]
    pub conditions: Vec<Map<String, Value>>,
    #[serde(default)]
    pub investigate: Option<Investigate>,
    pub route: Route,
    #[serde(default)]
    pub finding: Option<MonitorFinding>,
    #[serde(default)]
    pub evaluation: Option<Evaluation>,
    #[serde(default)]
    pub attack: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub entity_type: EntityType,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Investigate {
    pub workflow: String,
    #[serde(default)]
    pub evidence: Vec<EventKind>,
    #[serde(default)]
    pub model_role: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub severity: Severity,
    pub sinks: Vec<SinkId>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorFinding {
    #[serde(rename = "type", default)]
    pub finding_type: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub hypothesis: Option<String>,
    #[serde(default)]
    pub recommended_actions: Vec<String>,
    #[serde(default)]
    pub benign_disposition: Option<sfd_findings::BenignEligibility>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    #[serde(default)]
    pub condition_wait: Option<DurationSpec>,
}

/// What compiling one monitor yields.
pub(crate) struct CompiledMonitor {
    pub plan: MonitorPlan,
    pub detectors: Vec<PluginSpec>,
    pub join: PluginSpec,
    pub rules: Vec<Rule>,
    pub routes: Vec<SinkRoute>,
    pub needs: ComponentNeeds,
}

fn take_str(m: &mut Map<String, Value>, k: &str) -> Option<Result<String, ()>> {
    m.remove(k).map(|v| v.as_str().map(str::to_owned).ok_or(()))
}

fn rule_id(monitor: &str, suffix: &str) -> String {
    let full = format!("{monitor}--{suffix}");
    if full.len() <= 64 {
        return full;
    }
    let h = crate::ids::config_hash(&json!(full));
    format!("{}-{}", &full[..64 - 9], &h[..8])
}

fn duration_of(cfg: &Map<String, Value>, k: &str) -> Result<Option<DurationSpec>, String> {
    match cfg.get(k) {
        None => Ok(None),
        Some(v) => serde_json::from_value::<DurationSpec>(v.clone())
            .map(Some)
            .map_err(|e| e.to_string()),
    }
}

/// Compiles one monitor.
pub(crate) fn compile(
    ctx: &Ctx<'_>,
    file: &str,
    doc: MonitorDoc,
    presets: &std::collections::BTreeMap<String, Preset>,
) -> Result<CompiledMonitor, Vec<PackError>> {
    let mut errors: Vec<PackError> = Vec::new();
    let e = |kind, path: &str, msg: String| ctx.err(kind, file, path, msg);
    let pack = ctx.pack;
    if let Err(m) = check_local_id(&doc.id) {
        return Err(vec![e(ErrorKind::Invalid, "id", m)]);
    }
    let stem = file.rsplit('/').next().unwrap_or(file);
    let stem = stem.rsplit_once('.').map_or(stem, |(s, _)| s);
    if stem != doc.id {
        return Err(vec![e(
            ErrorKind::Invalid,
            "id",
            format!("id {:?} must equal the file name stem {stem:?}", doc.id),
        )]);
    }
    let Some(version) = version_text(&doc.version) else {
        return Err(vec![e(
            ErrorKind::Schema,
            "version",
            "expected a string or a non-negative integer".into(),
        )]);
    };
    let mid = doc.id.clone();
    let scope = doc.scope.entity_type.clone();
    if !ctx.manifest.entity_types().contains(&scope) {
        errors.push(e(
            ErrorKind::Reference,
            "scope.entity_type",
            format!("entity type {scope} is not declared in the manifest's `entities`"),
        ));
    }
    if let Some(d) = &doc.description
        && let Err(m) = crate::manifest::check_text(d, crate::manifest::MAX_TEXT_CHARS)
    {
        errors.push(e(ErrorKind::Invalid, "description", m));
    }
    for (i, t) in doc.attack.iter().enumerate() {
        if !crate::manifest::valid_attack_id(t) {
            errors.push(e(
                ErrorKind::Invalid,
                &format!("attack[{i}]"),
                format!("{t:?} is not an ATT&CK technique id"),
            ));
        }
    }
    let mut notes = Vec::new();

    let mut trig = doc.trigger.clone();
    let written = match take_str(&mut trig, "detector") {
        Some(Ok(s)) => s,
        Some(Err(())) => {
            return Err(vec![e(
                ErrorKind::Schema,
                "trigger.detector",
                "expected a string".into(),
            )]);
        }
        None => {
            return Err(vec![e(
                ErrorKind::Schema,
                "trigger.detector",
                "missing field `detector`".into(),
            )]);
        }
    };
    let Some((ttype, base)) = ctx.resolve_type(&written, presets) else {
        return Err(vec![e(
            ErrorKind::Reference,
            "trigger.detector",
            format!("unknown detector type or preset {written:?}"),
        )]);
    };
    if ctx.registry.get(&ttype).is_some_and(|t| t.condition) {
        errors.push(e(
            ErrorKind::Invalid,
            "trigger.detector",
            format!("{written:?} is a condition type; a trigger must be a detector"),
        ));
    }
    if presets.contains_key(&written) {
        notes.push(format!(
            "trigger: preset {written} expanded to type {ttype}"
        ));
    }
    let mut tcfg = base;
    for (k, v) in trig {
        tcfg.insert(k, v);
    }
    let key = json!({"entity": scope});
    match tcfg.get("key") {
        None => {
            tcfg.insert("key".into(), key.clone());
            notes.push(format!(
                "trigger: key set to {{entity: {scope}}} from scope"
            ));
        }
        Some(k) if k.get("entity").and_then(Value::as_str) == Some(scope.as_str()) => {}
        Some(_) => errors.push(e(
            ErrorKind::Invalid,
            "trigger.key",
            format!("the trigger key must be keyed by the scope entity type {scope}"),
        )),
    }
    let key = tcfg.get("key").cloned().unwrap_or(key);
    if tcfg.contains_key("emit_signal") {
        errors.push(e(
            ErrorKind::Invalid,
            "trigger.emit_signal",
            "is generated by the monitor compiler".into(),
        ));
    }
    let tsig = match monitor_trigger_signal(pack, &mid) {
        Ok(s) => s,
        Err(m) => return Err(vec![e(ErrorKind::Invalid, "id", m)]),
    };
    tcfg.insert("emit_signal".into(), json!(tsig));
    if NUMERIC_TYPES.contains(&ttype.as_str())
        && tcfg.contains_key("signal")
        && !tcfg.contains_key("field")
        && !tcfg.contains_key("aggregate")
    {
        tcfg.insert("field".into(), json!("value"));
        tcfg.insert("aggregate".into(), json!("mean"));
        notes.push("trigger: metric signal: field `value`, aggregate `mean`".into());
    }
    ctx.apply_resources(&mut tcfg, file, "trigger", &mut errors);
    ctx.check_config_entities(&tcfg, file, "trigger", &mut errors);
    let window = match duration_of(&tcfg, "window") {
        Ok(Some(w)) => w,
        Ok(None) => {
            errors.push(e(
                ErrorKind::Invalid,
                "trigger.window",
                "a monitor trigger needs a `window`".into(),
            ));
            return Err(errors);
        }
        Err(m) => {
            errors.push(e(ErrorKind::Invalid, "trigger.window", m));
            return Err(errors);
        }
    };
    let hop = match duration_of(&tcfg, "hop") {
        Ok(h) => h.unwrap_or(window),
        Err(m) => {
            errors.push(e(ErrorKind::Invalid, "trigger.hop", m));
            return Err(errors);
        }
    };
    let trigger_id = monitor_trigger_id(pack, &mid);
    let trigger = ctx.detection_spec(
        trigger_id.clone(),
        &ttype,
        tcfg,
        PluginOrigin {
            component: mid.clone(),
            file: file.to_string(),
            monitor_part: Some("trigger".into()),
        },
        file,
        "trigger",
        &mut errors,
    );

    let mut cond_specs = Vec::new();
    let mut cond_plans = Vec::new();
    let mut cond_refs = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for (i, c) in doc.conditions.iter().enumerate() {
        let at = format!("conditions[{i}]");
        let mut c = c.clone();
        let written = match take_str(&mut c, "detector") {
            Some(Ok(s)) => s,
            _ => {
                errors.push(e(
                    ErrorKind::Schema,
                    &format!("{at}.detector"),
                    "missing or not a string".into(),
                ));
                continue;
            }
        };
        let name = match take_str(&mut c, "name") {
            Some(Ok(n)) => n,
            Some(Err(())) => {
                errors.push(e(
                    ErrorKind::Schema,
                    &format!("{at}.name"),
                    "expected a string".into(),
                ));
                continue;
            }
            None => written.clone(),
        };
        if let Err(m) = check_local_id(&name) {
            errors.push(e(ErrorKind::Invalid, &format!("{at}.name"), m));
            continue;
        }
        if !names.insert(name.clone()) {
            errors.push(e(
                ErrorKind::Conflict,
                &format!("{at}.name"),
                format!("condition name {name:?} is used twice; set distinct `name`s"),
            ));
            continue;
        }
        let Some((ctype, base)) = ctx.resolve_type(&written, presets) else {
            errors.push(e(
                ErrorKind::Reference,
                &format!("{at}.detector"),
                format!("unknown condition type or preset {written:?}"),
            ));
            continue;
        };
        if !ctx.registry.get(&ctype).is_some_and(|t| t.condition) {
            errors.push(e(
                ErrorKind::Invalid,
                &format!("{at}.detector"),
                format!("{written:?} resolves to {ctype:?}, which is not a condition type"),
            ));
            continue;
        }
        let mut ccfg = base;
        for (k, v) in c {
            ccfg.insert(k, v);
        }
        for (k, want) in [
            ("key", Some(key.clone())),
            ("window", Some(json!(window.to_string()))),
            ("hop", (hop != window).then(|| json!(hop.to_string()))),
        ] {
            match (ccfg.get(k), &want) {
                (None, Some(w)) => {
                    ccfg.insert(k.into(), w.clone());
                }
                (None, None) => {}
                (Some(v), _) => {
                    let same = match k {
                        "key" => Some(v) == want.as_ref(),
                        _ => {
                            let got = serde_json::from_value::<DurationSpec>(v.clone()).ok();
                            let w = if k == "hop" { hop } else { window };
                            got == Some(w)
                        }
                    };
                    if !same {
                        errors.push(e(
                            ErrorKind::Invalid,
                            &format!("{at}.{k}"),
                            format!(
                                "a condition must use the trigger's {k} (it is set by the compiler)"
                            ),
                        ));
                    }
                }
            }
        }
        match ccfg.get("emit").and_then(Value::as_str) {
            None | Some("every_window") => {
                ccfg.insert("emit".into(), json!("every_window"));
            }
            Some(_) => errors.push(e(
                ErrorKind::Invalid,
                &format!("{at}.emit"),
                "monitor conditions must emit every window".into(),
            )),
        }
        if ccfg.contains_key("emit_signal") {
            errors.push(e(
                ErrorKind::Invalid,
                &format!("{at}.emit_signal"),
                "is generated by the monitor compiler".into(),
            ));
        }
        let csig = match monitor_condition_signal(pack, &mid, &name) {
            Ok(s) => s,
            Err(m) => {
                errors.push(e(ErrorKind::Invalid, &format!("{at}.name"), m));
                continue;
            }
        };
        ccfg.insert("emit_signal".into(), json!(csig));
        if ccfg.contains_key("signal")
            && !ccfg.contains_key("field")
            && !ccfg.contains_key("aggregate")
        {
            ccfg.insert("field".into(), json!("value"));
            ccfg.insert("aggregate".into(), json!("mean"));
            notes.push(format!(
                "condition {name}: metric signal: field `value`, aggregate `mean`"
            ));
        }
        if presets.contains_key(&written) {
            notes.push(format!(
                "condition {name}: preset {written} expanded to type {ctype}"
            ));
        }
        notes.push(format!(
            "condition {name}: key, window and hop aligned with the trigger"
        ));
        ctx.apply_resources(&mut ccfg, file, &at, &mut errors);
        let cid = monitor_condition_id(pack, &mid, &name);
        if let Some(spec) = ctx.detection_spec(
            cid.clone(),
            &ctype,
            ccfg,
            PluginOrigin {
                component: mid.clone(),
                file: file.to_string(),
                monitor_part: Some(format!("condition:{name}")),
            },
            file,
            &at,
            &mut errors,
        ) {
            cond_refs.push(ConditionRef {
                name: name.clone(),
                detector: cid.clone(),
                signal: csig.clone(),
            });
            cond_plans.push(ConditionPlan {
                name,
                written_as: written,
                detector: cid,
                signal: csig,
            });
            cond_specs.push(spec);
        }
    }
    let Some(trigger) = trigger else {
        return Err(errors);
    };

    let consumed: std::collections::BTreeSet<EventKind> = trigger
        .required_kinds
        .iter()
        .chain(cond_specs.iter().flat_map(|c| c.required_kinds.iter()))
        .cloned()
        .collect();
    let declared: std::collections::BTreeSet<EventKind> = doc.requires.iter().cloned().collect();
    for k in consumed.difference(&declared) {
        errors.push(e(
            ErrorKind::Invalid,
            "requires",
            format!("the monitor consumes {k} but does not list it in `requires`"),
        ));
    }
    for k in declared.difference(&consumed) {
        errors.push(e(
            ErrorKind::Invalid,
            "requires",
            format!("{k} is listed in `requires` but no trigger or condition consumes it"),
        ));
    }
    ctx.check_kinds(&doc.requires, file, "requires", &mut errors);

    let investigation = doc.investigate.as_ref().map(|inv| {
        if check_local_id(&inv.workflow).is_err() {
            errors.push(e(ErrorKind::Invalid, "investigate.workflow", format!("{:?} is not a valid workflow id", inv.workflow)));
        }
        if let Some(role) = &inv.model_role
            && role.starts_with(sfd_investigation::investigator::RESERVED_ROLE_PREFIX)
        {
            errors.push(e(
                ErrorKind::Invalid,
                "investigate.model_role",
                format!(
                    "model role {role:?} is reserved: roles starting with {:?} belong to the deployment's escalation stages",
                    sfd_investigation::investigator::RESERVED_ROLE_PREFIX
                ),
            ));
        } else if let Some(role) = &inv.model_role
            && !ctx.manifest.capability_scopes("inference").contains(&role.as_str())
        {
            errors.push(e(
                ErrorKind::Reference,
                "investigate.model_role",
                format!("model role {role:?} needs the capability `inference: {role}` in the manifest"),
            ));
        }
        InvestigationPlan {
            status: "active",
            workflow: inv.workflow.clone(),
            evidence: inv.evidence.clone(),
            model_role: inv.model_role.clone(),
            note: "the monitor's findings are triaged by the pack investigator named by `workflow` (resolved at load), under `model_role` when given",
        }
    });

    let join_id = monitor_join_id(pack, &mid);
    let out_sig = match monitor_signal(pack, &mid) {
        Ok(s) => s,
        Err(m) => return Err(vec![e(ErrorKind::Invalid, "id", m)]),
    };
    let wait = doc
        .evaluation
        .as_ref()
        .and_then(|v| v.condition_wait)
        .unwrap_or(DurationSpec::millis(2 * window.as_millis()));
    let jcfg = MonitorJoinConfig {
        id: join_id.clone(),
        pack_id: pack.clone(),
        monitor_id: mid.clone(),
        monitor_version: version.clone(),
        entity_type: scope.clone(),
        trigger: trigger_id.clone(),
        trigger_signal: tsig.clone(),
        conditions: cond_refs,
        output_signal: out_sig.clone(),
        window_ms: window.as_millis(),
        hop_ms: hop.as_millis(),
        condition_wait_ms: wait.as_millis(),
        severity: doc.route.severity,
        max_pending: 4096,
    };
    let jvalue = serde_json::to_value(&jcfg).expect("serialisable");
    let join = match MonitorJoin::new(jcfg) {
        Ok(j) => {
            use sfd_plugins::Correlator as _;
            let d = j.descriptor();
            PluginSpec {
                id: join_id.clone(),
                pack_id: pack.clone(),
                role: PluginRole::Correlator,
                factory: Factory::MonitorJoin,
                type_name: MONITOR_JOIN_TYPE.to_string(),
                version: d.version.clone(),
                config_hash: crate::ids::config_hash(&jvalue),
                effective_config: jvalue,
                compiled_config: None,
                origin: PluginOrigin {
                    component: mid.clone(),
                    file: file.to_string(),
                    monitor_part: Some("composition".into()),
                },
                required_kinds: Vec::new(),
                optional_kinds: Vec::new(),
                input_signals: d.input_signals.clone(),
                output_signals: d.output_signals.clone(),
            }
        }
        Err(m) => {
            errors.push(e(ErrorKind::Invalid, "", m));
            return Err(errors);
        }
    };

    let f = doc.finding.clone().unwrap_or(MonitorFinding {
        finding_type: None,
        title: None,
        summary: None,
        hypothesis: None,
        recommended_actions: Vec::new(),
        benign_disposition: None,
    });
    let ftype = f
        .finding_type
        .clone()
        .unwrap_or_else(|| format!("{pack}.{mid}"));
    let title = f
        .title
        .clone()
        .unwrap_or_else(|| format!("Monitor {mid} fired for {{entity}}"));
    let summary = f.summary.clone().unwrap_or_else(|| {
        format!("Monitor {mid} (version {version}) fired for {{entity}}: trigger observed {{observed}}, expected {{expected}}; conditions held.")
    });
    let mk = |outcome: &str, title: String, summary: String| -> Result<Rule, String> {
        let mut finding = json!({
            "type": ftype,
            "title": title,
            "summary": summary,
            "severity": {"fixed": doc.route.severity},
            "confidence": "low",
            "recommended_actions": f.recommended_actions,
            "benign_disposition": f
                .benign_disposition
                .unwrap_or(sfd_findings::BenignEligibility::Eligible),
        });
        if let Some(h) = &f.hypothesis {
            finding["hypothesis"] = json!(h);
        }
        let rule = json!({
            "id": rule_id(&mid, outcome_rule_suffix(outcome)),
            "match": {
                "detector_ids": [join_id],
                "packs": [pack],
                "composite": true,
                "condition": false,
                "attributes": [{"path": "monitor.outcome", "equals": outcome}],
            },
            "finding": finding,
        });
        serde_json::from_value(rule).map_err(|e| e.to_string())
    };
    let mut rules = Vec::new();
    let unverified_title = format!("{title} (condition unverified)");
    let unverified_summary = format!(
        "Monitor {mid} (version {version}) fired for {{entity}}, but its conditions could not be verified (condition telemetry missing or incomplete); the trigger observed {{observed}}, expected {{expected}}."
    );
    for (outcome, t, s) in [
        ("fired", title.clone(), summary.clone()),
        ("condition_unverified", unverified_title, unverified_summary),
    ] {
        match mk(outcome, t, s) {
            Ok(r) => rules.push(r),
            Err(m) => errors.push(e(ErrorKind::Invalid, "finding", m)),
        }
    }
    let suppressed: Result<Rule, _> = serde_json::from_value(json!({
        "id": rule_id(&mid, "suppressed"),
        "match": {
            "detector_ids": [join_id],
            "packs": [pack],
            "composite": true,
            "condition": false,
            "attributes": [{"path": "monitor.outcome", "equals": "suppressed"}],
        },
        "record_only": true,
    }));
    match suppressed {
        Ok(r) => rules.push(r),
        Err(m) => errors.push(e(ErrorKind::Invalid, "", m.to_string())),
    }
    let probe = FindingPolicy {
        pack_id: pack.clone(),
        recurrence: Default::default(),
        max_uncorroborated_confidence: sfd_contracts::ConfidenceLevel::Low,
        min_corroborating_join_confidence: 0.5,
        rules: rules.clone(),
        default: Default::default(),
    };
    if let Err(m) = probe.validate() {
        errors.push(e(ErrorKind::Invalid, "finding", m.to_string()));
    }
    let ftype_parsed = sfd_contracts::FindingType::new(ftype.clone());
    if let Err(m) = &ftype_parsed {
        errors.push(e(ErrorKind::Invalid, "finding.type", m.to_string()));
    }
    let mut routes = Vec::new();
    let mut seen_sinks = std::collections::BTreeSet::new();
    for (i, s) in doc.route.sinks.iter().enumerate() {
        if !seen_sinks.insert(s.clone()) {
            errors.push(e(
                ErrorKind::Invalid,
                &format!("route.sinks[{i}]"),
                format!("sink {s} listed twice"),
            ));
            continue;
        }
        if let Ok(t) = &ftype_parsed {
            routes.push(SinkRoute {
                sink: s.clone(),
                min_severity: doc.route.severity,
                packs: vec![pack.clone()],
                types: vec![t.clone()],
                events: vec![
                    FindingEventType::Created,
                    FindingEventType::Updated,
                    FindingEventType::Resolved,
                ],
                deliver_preliminary: true,
                deliver_likely_benign: false,
            });
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    let outcomes = vec![
        MonitorOutcomePlan {
            outcome: "fired".into(),
            policy_rule: format!("{pack}/{}", rule_id(&mid, "fired")),
            finding_type: Some(ftype.clone()),
            severity: Some(doc.route.severity),
            record_only: false,
            explanation: "trigger fired and every condition held for the trigger's window".into(),
        },
        MonitorOutcomePlan {
            outcome: "condition_unverified".into(),
            policy_rule: format!("{pack}/{}", rule_id(&mid, "unverified")),
            finding_type: Some(ftype.clone()),
            severity: Some(doc.route.severity),
            record_only: false,
            explanation: "trigger fired but a condition could not be judged (missing or incomplete telemetry); fires marked, never assumed to hold".into(),
        },
        MonitorOutcomePlan {
            outcome: "suppressed".into(),
            policy_rule: format!("{pack}/{}", rule_id(&mid, "suppressed")),
            finding_type: None,
            severity: None,
            record_only: true,
            explanation: "trigger fired but a condition was violated (the deviation is explained); recorded as an observation only".into(),
        },
    ];

    let needs = ComponentNeeds {
        component: mid.clone(),
        kind: ComponentKind::Monitor,
        plugins: std::iter::once(trigger.id.clone())
            .chain(cond_specs.iter().map(|c| c.id.clone()))
            .chain(std::iter::once(join.id.clone()))
            .collect(),
        produces: vec![out_sig.clone()],
        needs: Needs {
            required: vec![NeedGroup {
                label: "trigger".into(),
                kinds: trigger.required_kinds.clone(),
                signals: Vec::new(),
            }],
            optional: cond_specs
                .iter()
                .zip(&cond_plans)
                .map(|(s, p)| NeedGroup {
                    label: format!(
                        "condition {} (missing: every firing is condition_unverified)",
                        p.name
                    ),
                    kinds: s.required_kinds.clone(),
                    signals: Vec::new(),
                })
                .collect(),
            at_least: None,
        },
        notes: investigation
            .as_ref()
            .map(|i| vec![format!("findings investigated by {}", i.workflow)])
            .unwrap_or_default(),
    };

    let plan = MonitorPlan {
        id: mid.clone(),
        version,
        file: file.to_string(),
        description: doc.description.clone(),
        scope_entity_type: scope.to_string(),
        requires: doc.requires.clone(),
        trigger: trigger.id.clone(),
        conditions: cond_plans,
        composition: join.id.clone(),
        output_signal: out_sig,
        window: window.to_string(),
        hop: hop.to_string(),
        condition_wait: wait.to_string(),
        outcomes,
        route_severity: doc.route.severity,
        route_sinks: doc.route.sinks.clone(),
        investigation,
        compiler_notes: notes,
    };
    let mut detectors = vec![trigger];
    detectors.extend(cond_specs);
    Ok(CompiledMonitor {
        plan,
        detectors,
        join,
        rules,
        routes,
        needs,
    })
}

fn outcome_rule_suffix(outcome: &str) -> &'static str {
    match outcome {
        "fired" => "fired",
        "condition_unverified" => "unverified",
        _ => "suppressed",
    }
}
