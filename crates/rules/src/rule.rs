//! Rule definitions (the serde format) and compiled rule sets.

use chrono::TimeDelta;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value as Json;
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sfd_contracts::{EntityType, EventKind, Severity, SignalType};
use std::collections::{BTreeSet, HashMap};

use crate::engine::{self, Condition, Engine};
use crate::error::{LoadError, Location, RuleError};
use crate::field::{FieldRef, Template, parse_duration};
use crate::limits::Limits;

/// One rule as written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    #[serde(deserialize_with = "string_or_number")]
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub kinds: Vec<String>,
    pub condition: String,
    pub severity: Severity,
    #[serde(default)]
    pub mandatory: bool,
    pub signal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedupe_key: Option<String>,
    #[serde(default)]
    pub evidence: EvidenceSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<ThresholdSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress_for: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entities: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdSpec {
    pub count: u32,
    pub window: String,
    #[serde(default)]
    pub group_by: Vec<String>,
    /// Count events with different values of this field instead of all events.
    #[serde(default)]
    pub distinct: Option<String>,
}

fn string_or_number<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    match Json::deserialize(d)? {
        Json::String(s) => Ok(s),
        Json::Number(n) => Ok(n.to_string()),
        other => Err(serde::de::Error::custom(format!(
            "expected a string or number, got {other}"
        ))),
    }
}

/// Where a compiled rule came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleOrigin {
    Native,
    Sigma { sigma_id: String, title: String },
}

/// A rule after validation and compilation.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub id: String,
    pub version: String,
    pub description: String,
    pub kinds: Vec<EventKind>,
    pub severity: Severity,
    pub mandatory: bool,
    pub signal: SignalType,
    pub attack: Vec<String>,
    pub origin: RuleOrigin,
    pub condition_source: String,
    pub(crate) condition: Condition,
    pub(crate) dedupe: Template,
    pub(crate) evidence_entities: Option<Vec<EntityType>>,
    pub(crate) evidence_fields: Vec<FieldRef>,
    pub(crate) threshold: Option<Threshold>,
    pub(crate) cooldown: Option<TimeDelta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Threshold {
    pub count: u32,
    pub window: TimeDelta,
    pub group_by: Vec<FieldRef>,
    pub distinct: Option<FieldRef>,
}

/// Coverage documentation for one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleCoverage {
    pub id: String,
    pub kinds: Vec<EventKind>,
    pub signal: SignalType,
    pub severity: Severity,
    pub mandatory: bool,
    pub attack: Vec<String>,
    pub origin: RuleOrigin,
}

/// A compiled, validated rule set with a dispatch index by event kind.
pub struct RuleSet {
    pub(crate) rules: Vec<CompiledRule>,
    by_kind: HashMap<EventKind, Vec<usize>>,
    pub(crate) engine: Engine,
    digest: String,
    pub(crate) limits: Limits,
}

impl std::fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleSet")
            .field("rules", &self.rules.len())
            .field("digest", &self.digest)
            .finish()
    }
}

const MAX_THRESHOLD_COUNT: u32 = 1_000_000;
const MAX_DISTINCT_COUNT: u32 = 10_000;

pub(crate) fn valid_rule_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-')
        })
}

pub(crate) fn valid_attack_id(t: &str) -> bool {
    let b = t.as_bytes();
    let digits = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    match b.len() {
        5 => b[0] == b'T' && digits(&b[1..]),
        9 => b[0] == b'T' && digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..]),
        _ => false,
    }
}

impl RuleSet {
    pub fn from_yaml(src: &str, limits: Limits) -> Result<RuleSet, LoadError> {
        let doc: Json = yaml_serde::from_str(src)
            .map_err(|e| LoadError::one(RuleError::set(format!("invalid YAML: {e}"))))?;
        let list = match doc {
            Json::Array(a) => a,
            Json::Object(mut m) => match m.remove("rules") {
                Some(Json::Array(a)) if m.is_empty() => a,
                _ => {
                    return Err(LoadError::one(RuleError::set(
                        "expected a list of rules or a map with only a `rules` list",
                    )));
                }
            },
            _ => {
                return Err(LoadError::one(RuleError::set(
                    "expected a list of rules or a map with a `rules` list",
                )));
            }
        };
        Self::from_values(list, limits)
    }

    /// Deserialises each rule separately, so that errors name the rule.
    pub fn from_values(values: Vec<Json>, limits: Limits) -> Result<RuleSet, LoadError> {
        let mut defs = Vec::with_capacity(values.len());
        let mut errors = Vec::new();
        for (i, v) in values.into_iter().enumerate() {
            let id = v.get("id").and_then(Json::as_str).map(str::to_owned);
            match serde_json::from_value::<RuleDef>(v) {
                Ok(d) => defs.push(d),
                Err(e) => errors.push(RuleError::rule(
                    i,
                    id.as_deref(),
                    Location::Rule,
                    e.to_string(),
                )),
            }
        }
        if !errors.is_empty() {
            return Err(LoadError { errors });
        }
        Self::compile(defs, limits)
    }

    /// Validates and compiles rules.
    pub fn compile(defs: Vec<RuleDef>, limits: Limits) -> Result<RuleSet, LoadError> {
        Self::compile_with_origin(
            defs.into_iter().map(|d| (d, RuleOrigin::Native)).collect(),
            limits,
        )
    }

    pub(crate) fn compile_with_origin(
        defs: Vec<(RuleDef, RuleOrigin)>,
        limits: Limits,
    ) -> Result<RuleSet, LoadError> {
        limits
            .validate()
            .map_err(|m| LoadError::one(RuleError::set(m)))?;
        if defs.len() > limits.max_rules {
            return Err(LoadError::one(RuleError::set(format!(
                "{} rules, more than the limit of {}",
                defs.len(),
                limits.max_rules
            ))));
        }
        let mut errors = Vec::new();
        let sources: Vec<String> = defs.iter().map(|(d, _)| d.condition.clone()).collect();
        let conditions = engine::compile_conditions(&sources, &limits)
            .map_err(|m| LoadError::one(RuleError::set(m)))?;

        let mut seen = BTreeSet::new();
        let mut rules = Vec::with_capacity(defs.len());
        let mut regexes = BTreeSet::new();
        for (i, ((def, origin), cond)) in defs.iter().zip(conditions).enumerate() {
            let rid = Some(def.id.as_str());
            if !seen.insert(def.id.clone()) {
                errors.push(RuleError::rule(i, rid, Location::Rule, "duplicate rule id"));
            }
            let cond = match cond {
                Ok(c) => Some(c),
                Err(errs) => {
                    for e in errs {
                        errors.push(RuleError::rule(
                            i,
                            rid,
                            Location::Condition {
                                line: e.line,
                                column: e.column,
                            },
                            e.message,
                        ));
                    }
                    None
                }
            };
            let before = errors.len();
            let rule = validate_rule(i, def, origin.clone(), &mut errors);
            if let (Some(mut rule), Some(cond)) = (rule, cond)
                && errors.len() == before
            {
                regexes.extend(cond.regexes.iter().cloned());
                rule.condition = cond;
                rules.push(rule);
            }
        }
        if !errors.is_empty() {
            return Err(LoadError { errors });
        }
        let regexes: Vec<String> = regexes.into_iter().collect();
        let engine =
            Engine::new(limits.clone(), &regexes).map_err(|m| LoadError::one(RuleError::set(m)))?;
        let mut by_kind: HashMap<EventKind, Vec<usize>> = HashMap::new();
        for (i, r) in rules.iter().enumerate() {
            for k in &r.kinds {
                let v = by_kind.entry(k.clone()).or_default();
                if v.last() != Some(&i) {
                    v.push(i);
                }
            }
        }
        let digest_input = Json::Array(
            defs.iter()
                .map(|(d, o)| {
                    serde_json::json!({
                        "rule": serde_json::to_value(d).unwrap_or(Json::Null),
                        "origin": serde_json::to_value(o).unwrap_or(Json::Null),
                    })
                })
                .chain(std::iter::once(
                    serde_json::to_value(&limits).unwrap_or(Json::Null),
                ))
                .collect(),
        );
        let digest = sha256_hex(canonical_json(&digest_input).as_bytes());
        Ok(RuleSet {
            rules,
            by_kind,
            engine,
            digest,
            limits,
        })
    }

    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Indices of the rules that apply to `kind`, in rule-set order.
    pub(crate) fn rules_for(&self, kind: &EventKind) -> &[usize] {
        self.by_kind.get(kind).map(Vec::as_slice).unwrap_or(&[])
    }

    /// All event kinds any rule applies to, sorted.
    pub fn kinds(&self) -> Vec<EventKind> {
        let mut k: Vec<EventKind> = self.by_kind.keys().cloned().collect();
        k.sort();
        k
    }

    /// All signal types any rule emits, sorted.
    pub fn signals(&self) -> Vec<SignalType> {
        let s: BTreeSet<SignalType> = self.rules.iter().map(|r| r.signal.clone()).collect();
        s.into_iter().collect()
    }

    pub fn coverage(&self) -> Vec<RuleCoverage> {
        self.rules
            .iter()
            .map(|r| RuleCoverage {
                id: r.id.clone(),
                kinds: r.kinds.clone(),
                signal: r.signal.clone(),
                severity: r.severity,
                mandatory: r.mandatory,
                attack: r.attack.clone(),
                origin: r.origin.clone(),
            })
            .collect()
    }
}

pub(crate) fn precheck(
    defs: &[(RuleDef, RuleOrigin)],
    limits: &Limits,
) -> Result<Vec<Vec<RuleError>>, String> {
    limits.validate()?;
    let sources: Vec<String> = defs.iter().map(|(d, _)| d.condition.clone()).collect();
    let conditions = engine::compile_conditions(&sources, limits)?;
    Ok(defs
        .iter()
        .zip(conditions)
        .enumerate()
        .map(|(i, ((def, origin), cond))| {
            let mut errors = Vec::new();
            if let Err(errs) = cond {
                for e in errs {
                    errors.push(RuleError::rule(
                        i,
                        Some(&def.id),
                        Location::Condition {
                            line: e.line,
                            column: e.column,
                        },
                        e.message,
                    ));
                }
            }
            validate_rule(i, def, origin.clone(), &mut errors);
            errors
        })
        .collect())
}

fn validate_rule(
    i: usize,
    def: &RuleDef,
    origin: RuleOrigin,
    errors: &mut Vec<RuleError>,
) -> Option<CompiledRule> {
    let rid = Some(def.id.as_str());
    let before = errors.len();
    let mut ferr = |field: &str, msg: String| errors.push(RuleError::field(i, rid, field, msg));

    if !valid_rule_id(&def.id) {
        ferr("id", "must match [a-z0-9][a-z0-9_.-]{0,127}".into());
    }
    if def.version.trim().is_empty()
        || def.version.len() > 64
        || def.version.chars().any(char::is_control)
    {
        ferr("version", "must be 1-64 printable characters".into());
    }
    let mut kinds = Vec::new();
    if def.kinds.is_empty() {
        ferr("kinds", "at least one event kind is required".into());
    }
    for (j, k) in def.kinds.iter().enumerate() {
        match EventKind::new(k.as_str()) {
            Ok(k) => {
                if !kinds.contains(&k) {
                    kinds.push(k);
                }
            }
            Err(e) => ferr(&format!("kinds[{j}]"), e.to_string()),
        }
    }
    let signal = match SignalType::new(def.signal.as_str()) {
        Ok(s) => Some(s),
        Err(e) => {
            ferr("signal", e.to_string());
            None
        }
    };
    let mut attack = Vec::new();
    for (j, t) in def.attack.iter().enumerate() {
        if valid_attack_id(t) {
            attack.push(t.clone());
        } else {
            ferr(
                &format!("attack[{j}]"),
                format!("`{t}` is not an ATT&CK technique id (T1234 or T1234.001)"),
            );
        }
    }
    let evidence_entities = match &def.evidence.entities {
        None => None,
        Some(types) => {
            let mut out = Vec::new();
            for (j, t) in types.iter().enumerate() {
                match EntityType::new(t.as_str()) {
                    Ok(t) => out.push(t),
                    Err(e) => ferr(&format!("evidence.entities[{j}]"), e.to_string()),
                }
            }
            Some(out)
        }
    };
    let mut evidence_fields = Vec::new();
    for (j, f) in def.evidence.fields.iter().enumerate() {
        match FieldRef::parse(f, false) {
            Ok(f) => {
                if !evidence_fields.contains(&f) {
                    evidence_fields.push(f);
                }
            }
            Err(m) => ferr(&format!("evidence.fields[{j}]"), m),
        }
    }
    let threshold = match &def.threshold {
        None => None,
        Some(t) => {
            if t.count == 0 || t.count > MAX_THRESHOLD_COUNT {
                ferr(
                    "threshold.count",
                    format!("must be between 1 and {MAX_THRESHOLD_COUNT}"),
                );
            }
            let window = match parse_duration(&t.window) {
                Ok(w) => Some(w),
                Err(m) => {
                    ferr("threshold.window", m);
                    None
                }
            };
            let mut group_by = Vec::new();
            for (j, g) in t.group_by.iter().enumerate() {
                match FieldRef::parse(g, false) {
                    Ok(FieldRef::EventId | FieldRef::EventTime) => ferr(
                        &format!("threshold.group_by[{j}]"),
                        "grouping by event_id or event_time would make every event its own group"
                            .into(),
                    ),
                    Ok(f) => {
                        if !group_by.contains(&f) {
                            group_by.push(f);
                        }
                    }
                    Err(m) => ferr(&format!("threshold.group_by[{j}]"), m),
                }
            }
            if t.distinct.is_some() && t.count > MAX_DISTINCT_COUNT {
                ferr(
                    "threshold.count",
                    format!("must be at most {MAX_DISTINCT_COUNT} with threshold.distinct"),
                );
            }
            let distinct = match t.distinct.as_deref().map(|d| FieldRef::parse(d, false)) {
                None => None,
                Some(Ok(
                    FieldRef::EventId
                    | FieldRef::EventTime
                    | FieldRef::RuleId
                    | FieldRef::DetectorId,
                )) => {
                    ferr(
                        "threshold.distinct",
                        "must be a field whose values repeat between events".into(),
                    );
                    None
                }
                Some(Ok(f)) => Some(f),
                Some(Err(m)) => {
                    ferr("threshold.distinct", m);
                    None
                }
            };
            window.map(|window| Threshold {
                count: t.count,
                window,
                group_by,
                distinct,
            })
        }
    };
    let cooldown = match &def.suppress_for {
        None => None,
        Some(s) => match parse_duration(s) {
            Ok(d) => Some(d),
            Err(m) => {
                ferr("suppress_for", m);
                None
            }
        },
    };
    let dedupe = match (&def.dedupe_key, &threshold) {
        (Some(t), _) => match Template::parse(t) {
            Ok(t) => Some(t),
            Err(m) => {
                ferr("dedupe_key", m);
                None
            }
        },
        (None, Some(th)) => Some(Template::from_fields(&th.group_by)),
        (None, None) => Some(Template::rule_and_entities(evidence_entities.clone())),
    };
    if let (Some(th), Some(t)) = (&threshold, &dedupe) {
        for f in t.fields() {
            if !matches!(f, FieldRef::RuleId | FieldRef::DetectorId) && !th.group_by.contains(f) {
                ferr(
                    "dedupe_key",
                    format!(
                        "`{f}` is not in threshold.group_by; a threshold rule's dedupe key may \
                         only use rule_id and group-by fields"
                    ),
                );
            }
        }
    }
    if errors.len() != before {
        return None;
    }
    Some(CompiledRule {
        id: def.id.clone(),
        version: def.version.clone(),
        description: def.description.clone(),
        kinds,
        severity: def.severity,
        mandatory: def.mandatory,
        signal: signal?,
        attack,
        origin,
        condition_source: def.condition.clone(),
        condition: Condition {
            expr: Default::default(),
            regexes: Vec::new(),
        },
        dedupe: dedupe?,
        evidence_entities,
        evidence_fields,
        threshold,
        cooldown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_formats() {
        assert!(valid_rule_id("ssh-brute-force"));
        assert!(valid_rule_id("sigma-0b1c2d3e-aaaa-bbbb-cccc-0123456789ab"));
        assert!(!valid_rule_id("Bad"));
        assert!(!valid_rule_id("-x"));
        assert!(!valid_rule_id("a/b"));
        assert!(valid_attack_id("T1110"));
        assert!(valid_attack_id("T1110.001"));
        assert!(!valid_attack_id("T111"));
        assert!(!valid_attack_id("t1110"));
        assert!(!valid_attack_id("T1110.1"));
    }
}
