//! Sigma rule translation, deliberately limited (spec 11.1, spec 24 "Rules" row).

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sfd_contracts::canonical::sha256_hex;
use sfd_contracts::{EntityType, EventKind, Severity, SignalType};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::field::FieldRef;
use crate::functions::{Cidr, Wildcard};
use crate::limits::Limits;
use crate::rule::{self, EvidenceSpec, RuleDef, RuleOrigin, valid_attack_id, valid_rule_id};

/// Default signal type of translated rules.
pub const DEFAULT_SIGNAL: &str = "security.sigma_match";
/// Largest Sigma rule source accepted, in bytes.
pub const MAX_SIGMA_SOURCE_BYTES: usize = 256 * 1024;

/// How Sigma logsources and fields map onto SFD events.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigmaMapping {
    #[serde(default = "default_signal")]
    pub signal: String,
    #[serde(default)]
    pub mandatory_at_or_above: Option<Severity>,
    pub logsources: Vec<LogsourceMapping>,
}

fn default_signal() -> String {
    DEFAULT_SIGNAL.to_owned()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogsourceMapping {
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    pub kinds: Vec<String>,
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub entities: Option<Vec<String>>,
    #[serde(default)]
    pub signal: Option<String>,
}

#[derive(Debug, Clone)]
struct Logsource {
    key: (Option<String>, Option<String>, Option<String>),
    kinds: Vec<String>,
    fields: BTreeMap<String, FieldRef>,
    entities: Option<Vec<String>>,
    signal: String,
}

fn validate_mapping(m: &SigmaMapping) -> Result<Vec<Logsource>, String> {
    SignalType::new(m.signal.as_str()).map_err(|e| format!("sigma mapping signal: {e}"))?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (i, ls) in m.logsources.iter().enumerate() {
        let at = format!("sigma mapping logsources[{i}]");
        let key = (ls.product.clone(), ls.category.clone(), ls.service.clone());
        if key == (None, None, None) {
            return Err(format!("{at}: needs product, category or service"));
        }
        if !seen.insert(key.clone()) {
            return Err(format!("{at}: duplicate logsource"));
        }
        if ls.kinds.is_empty() {
            return Err(format!("{at}: at least one kind is required"));
        }
        for k in &ls.kinds {
            EventKind::new(k.as_str()).map_err(|e| format!("{at}.kinds: {e}"))?;
        }
        let mut fields = BTreeMap::new();
        for (name, target) in &ls.fields {
            let f =
                FieldRef::parse(target, false).map_err(|e| format!("{at}.fields.{name}: {e}"))?;
            if f == FieldRef::EventTime {
                return Err(format!(
                    "{at}.fields.{name}: event_time cannot be a Sigma field target"
                ));
            }
            fields.insert(name.clone(), f);
        }
        if let Some(ents) = &ls.entities {
            for e in ents {
                EntityType::new(e.as_str()).map_err(|err| format!("{at}.entities: {err}"))?;
            }
        }
        let signal = ls.signal.clone().unwrap_or_else(|| m.signal.clone());
        SignalType::new(signal.as_str()).map_err(|e| format!("{at}.signal: {e}"))?;
        out.push(Logsource {
            key,
            kinds: ls.kinds.clone(),
            fields,
            entities: ls.entities.clone(),
            signal,
        });
    }
    Ok(out)
}

/// Why a Sigma rule was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum RejectReason {
    InvalidYaml {
        message: String,
    },
    TooLarge {
        bytes: usize,
    },
    NotADetectionRule {
        found: String,
    },
    MissingField {
        field: String,
    },
    InvalidField {
        field: String,
        message: String,
    },
    UnsupportedStatus {
        status: String,
    },
    UnmappedLogsource {
        product: Option<String>,
        category: Option<String>,
        service: Option<String>,
    },
    UnmappedField {
        field: String,
    },
    UnsupportedModifier {
        field: String,
        modifier: String,
    },
    UnsupportedValue {
        field: String,
        message: String,
    },
    KeywordSearch {
        selection: String,
    },
    Timeframe,
    Aggregation {
        condition: String,
    },
    UnsupportedConditionOperator {
        operator: String,
    },
    ConditionSyntax {
        message: String,
    },
    UnknownIdentifier {
        name: String,
    },
    PatternMatchesNothing {
        pattern: String,
    },
    TranslationRejected {
        message: String,
    },
    TranslationTooLarge {
        limit: usize,
    },
    DuplicateId {
        rule_id: String,
    },
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match serde_json::to_string(self) {
            Ok(s) => f.write_str(&s),
            Err(_) => write!(f, "{self:?}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AcceptedSigma {
    pub index: usize,
    pub sigma_id: String,
    pub title: String,
    pub rule_id: String,
    pub condition: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RejectedSigma {
    pub index: usize,
    pub sigma_id: Option<String>,
    pub title: Option<String>,
    pub reasons: Vec<RejectReason>,
}

/// The outcome of translating a batch of Sigma rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SigmaReport {
    pub accepted: Vec<AcceptedSigma>,
    pub rejected: Vec<RejectedSigma>,
}

/// Translates Sigma rules (one YAML document each).
pub fn translate(
    sources: &[String],
    mapping: &SigmaMapping,
    limits: &Limits,
) -> Result<(Vec<(RuleDef, RuleOrigin)>, SigmaReport), String> {
    let logsources = validate_mapping(mapping)?;
    let mut report = SigmaReport::default();
    let mut candidates: Vec<(usize, RuleDef, RuleOrigin)> = Vec::new();
    let mut ids = BTreeSet::new();
    for (i, src) in sources.iter().enumerate() {
        match translate_one(src, mapping, &logsources, limits) {
            Ok((def, origin)) => {
                if !ids.insert(def.id.clone()) {
                    let (sigma_id, title) = match &origin {
                        RuleOrigin::Sigma { sigma_id, title } => {
                            (Some(sigma_id.clone()), Some(title.clone()))
                        }
                        RuleOrigin::Native => (None, None),
                    };
                    report.rejected.push(RejectedSigma {
                        index: i,
                        sigma_id,
                        title,
                        reasons: vec![RejectReason::DuplicateId {
                            rule_id: def.id.clone(),
                        }],
                    });
                } else {
                    candidates.push((i, def, origin));
                }
            }
            Err(r) => report.rejected.push(RejectedSigma { index: i, ..r }),
        }
    }
    let pairs: Vec<(RuleDef, RuleOrigin)> = candidates
        .iter()
        .map(|(_, d, o)| (d.clone(), o.clone()))
        .collect();
    let checks = rule::precheck(&pairs, limits)?;
    let mut accepted = Vec::new();
    for ((i, def, origin), errs) in candidates.into_iter().zip(checks) {
        let RuleOrigin::Sigma { sigma_id, title } = &origin else {
            continue;
        };
        if errs.is_empty() {
            report.accepted.push(AcceptedSigma {
                index: i,
                sigma_id: sigma_id.clone(),
                title: title.clone(),
                rule_id: def.id.clone(),
                condition: def.condition.clone(),
            });
            accepted.push((def, origin));
        } else {
            report.rejected.push(RejectedSigma {
                index: i,
                sigma_id: Some(sigma_id.clone()),
                title: Some(title.clone()),
                reasons: errs
                    .into_iter()
                    .map(|e| RejectReason::TranslationRejected {
                        message: format!("{}: {}", e.location, e.message),
                    })
                    .collect(),
            });
        }
    }
    report.rejected.sort_by_key(|r| r.index);
    Ok((accepted, report))
}

type Rejection = RejectedSigma;

fn reject(sigma_id: Option<&str>, title: Option<&str>, reasons: Vec<RejectReason>) -> Rejection {
    RejectedSigma {
        index: 0,
        sigma_id: sigma_id.map(str::to_owned),
        title: title.map(str::to_owned),
        reasons,
    }
}

fn str_field<'a>(doc: &'a serde_json::Map<String, Json>, k: &str) -> Option<&'a str> {
    doc.get(k).and_then(Json::as_str)
}

fn translate_one(
    src: &str,
    mapping: &SigmaMapping,
    logsources: &[Logsource],
    limits: &Limits,
) -> Result<(RuleDef, RuleOrigin), Rejection> {
    render::start(limits.max_expression_bytes);
    if src.len() > MAX_SIGMA_SOURCE_BYTES {
        return Err(reject(
            None,
            None,
            vec![RejectReason::TooLarge { bytes: src.len() }],
        ));
    }
    let doc: Json = yaml_serde::from_str(src).map_err(|e| {
        let message: String = e.to_string().chars().take(300).collect();
        reject(None, None, vec![RejectReason::InvalidYaml { message }])
    })?;
    let Json::Object(doc) = doc else {
        return Err(reject(
            None,
            None,
            vec![RejectReason::InvalidYaml {
                message: "a Sigma rule must be a mapping".into(),
            }],
        ));
    };
    let sigma_id = str_field(&doc, "id");
    let title = str_field(&doc, "title");
    let rej = |reasons| reject(sigma_id, title, reasons);

    for k in ["correlation", "filter", "action"] {
        if doc.contains_key(k) {
            return Err(rej(vec![RejectReason::NotADetectionRule {
                found: k.into(),
            }]));
        }
    }
    let mut reasons = Vec::new();
    let Some(title) = title else {
        reasons.push(RejectReason::MissingField {
            field: "title".into(),
        });
        return Err(rej(reasons));
    };
    let rule_id = match sigma_id {
        None => {
            reasons.push(RejectReason::MissingField { field: "id".into() });
            None
        }
        Some(id) => {
            let rid = format!("sigma-{}", id.to_ascii_lowercase());
            if valid_rule_id(&rid) {
                Some(rid)
            } else {
                reasons.push(RejectReason::InvalidField {
                    field: "id".into(),
                    message: "must consist of [A-Za-z0-9_.-], at most 121 characters".into(),
                });
                None
            }
        }
    };
    let severity = match doc.get("level") {
        None => {
            reasons.push(RejectReason::MissingField {
                field: "level".into(),
            });
            None
        }
        Some(l) => match l.as_str() {
            Some("informational") => Some(Severity::Info),
            Some("low") => Some(Severity::Low),
            Some("medium") => Some(Severity::Medium),
            Some("high") => Some(Severity::High),
            Some("critical") => Some(Severity::Critical),
            _ => {
                reasons.push(RejectReason::InvalidField {
                    field: "level".into(),
                    message: format!("unknown level {l}"),
                });
                None
            }
        },
    };
    if let Some(s) = str_field(&doc, "status")
        && s == "unsupported"
    {
        reasons.push(RejectReason::UnsupportedStatus { status: s.into() });
    }
    let logsource = match doc.get("logsource") {
        Some(Json::Object(ls)) => {
            let get = |k: &str| ls.get(k).and_then(Json::as_str).map(str::to_owned);
            let key = (get("product"), get("category"), get("service"));
            match logsources.iter().find(|l| l.key == key) {
                Some(l) => Some(l),
                None => {
                    reasons.push(RejectReason::UnmappedLogsource {
                        product: key.0,
                        category: key.1,
                        service: key.2,
                    });
                    None
                }
            }
        }
        _ => {
            reasons.push(RejectReason::MissingField {
                field: "logsource".into(),
            });
            None
        }
    };
    let detection = match doc.get("detection") {
        Some(Json::Object(d)) => Some(d),
        _ => {
            reasons.push(RejectReason::MissingField {
                field: "detection".into(),
            });
            None
        }
    };
    let (Some(detection), Some(logsource)) = (detection, logsource) else {
        return Err(rej(reasons));
    };

    let mut used_fields: Vec<FieldRef> = Vec::new();
    let condition = translate_detection(
        detection,
        logsource,
        &mut used_fields,
        &mut reasons,
        limits.max_sigma_conditions,
    );
    if render::overflowed() {
        reasons.push(RejectReason::TranslationTooLarge {
            limit: limits.max_expression_bytes,
        });
        return Err(rej(reasons));
    }
    let (Some(condition), Some(rule_id), Some(severity)) = (condition, rule_id, severity) else {
        return Err(rej(reasons));
    };
    if !reasons.is_empty() {
        return Err(rej(reasons));
    }

    let mut attack = Vec::new();
    if let Some(Json::Array(tags)) = doc.get("tags") {
        for t in tags.iter().filter_map(Json::as_str) {
            if let Some(rest) = t.strip_prefix("attack.") {
                let tech = rest.to_ascii_uppercase();
                if valid_attack_id(&tech) && !attack.contains(&tech) {
                    attack.push(tech);
                }
            }
        }
    }
    let evidence_fields = used_fields
        .iter()
        .filter(|f| matches!(f, FieldRef::Attribute(_)))
        .map(ToString::to_string)
        .collect();
    let description = match str_field(&doc, "description") {
        Some(d) => format!("{title}: {d}"),
        None => title.to_owned(),
    };
    let def = RuleDef {
        id: rule_id,
        version: format!("sigma.{}", &sha256_hex(src.as_bytes())[..12]),
        description: description.chars().take(2000).collect(),
        kinds: logsource.kinds.clone(),
        condition,
        severity,
        mandatory: mapping.mandatory_at_or_above.is_some_and(|m| severity >= m),
        signal: logsource.signal.clone(),
        dedupe_key: None,
        evidence: EvidenceSpec {
            entities: logsource.entities.clone(),
            fields: evidence_fields,
        },
        attack,
        threshold: None,
        suppress_for: None,
    };
    let origin = RuleOrigin::Sigma {
        sigma_id: sigma_id.unwrap_or_default().to_owned(),
        title: title.to_owned(),
    };
    Ok((def, origin))
}

fn translate_detection(
    detection: &serde_json::Map<String, Json>,
    ls: &Logsource,
    used: &mut Vec<FieldRef>,
    reasons: &mut Vec<RejectReason>,
    max_conditions: usize,
) -> Option<String> {
    if detection.contains_key("timeframe") {
        reasons.push(RejectReason::Timeframe);
    }
    let conditions: Vec<String> = match detection.get("condition") {
        Some(Json::String(s)) => vec![s.clone()],
        Some(Json::Array(a)) if a.len() > max_conditions => {
            reasons.push(RejectReason::ConditionSyntax {
                message: format!(
                    "{} conditions, more than the limit of {max_conditions}",
                    a.len()
                ),
            });
            return None;
        }
        Some(Json::Array(a)) if !a.is_empty() => {
            let mut v = Vec::new();
            for c in a {
                match c.as_str() {
                    Some(s) => v.push(s.to_owned()),
                    None => {
                        reasons.push(RejectReason::ConditionSyntax {
                            message: "condition list items must be strings".into(),
                        });
                        return None;
                    }
                }
            }
            v
        }
        _ => {
            reasons.push(RejectReason::MissingField {
                field: "detection.condition".into(),
            });
            return None;
        }
    };
    let mut selections: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (name, body) in detection {
        if name == "condition" || name == "timeframe" {
            continue;
        }
        selections.insert(
            name.clone(),
            translate_selection(name, body, ls, used, reasons),
        );
        if render::overflowed() {
            return None;
        }
    }
    let mut parts = Vec::new();
    for c in &conditions {
        if render::overflowed() {
            return None;
        }
        match parse_condition(c) {
            Ok(ast) => match ast.render(&selections) {
                Ok(s) => parts.push(s),
                Err(r) => reasons.push(r),
            },
            Err(r) => reasons.push(r),
        }
    }
    if !reasons.is_empty() || parts.len() != conditions.len() {
        return None;
    }
    Some(if parts.len() == 1 {
        parts.pop().unwrap_or_default()
    } else {
        or_join(&parts)
    })
}

fn translate_selection(
    name: &str,
    body: &Json,
    ls: &Logsource,
    used: &mut Vec<FieldRef>,
    reasons: &mut Vec<RejectReason>,
) -> Option<String> {
    match body {
        Json::Object(m) => translate_map(name, m, ls, used, reasons),
        Json::Array(items) if !items.is_empty() && items.iter().all(Json::is_object) => {
            let mut alts = Vec::new();
            for it in items {
                if let Json::Object(m) = it {
                    alts.push(translate_map(name, m, ls, used, reasons)?);
                }
            }
            Some(or_join(&alts))
        }
        Json::Array(items) if items.iter().any(Json::is_object) => {
            reasons.push(RejectReason::UnsupportedValue {
                field: name.into(),
                message: "a selection list mixes maps and plain values".into(),
            });
            None
        }
        _ => {
            reasons.push(RejectReason::KeywordSearch {
                selection: name.into(),
            });
            None
        }
    }
}

mod render {
    use std::cell::Cell;

    thread_local! {
        static CAP: Cell<usize> = const { Cell::new(usize::MAX) };
        static OVERFLOW: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn start(cap: usize) {
        CAP.with(|c| c.set(cap));
        OVERFLOW.with(|o| o.set(false));
    }

    pub(super) fn cap() -> usize {
        CAP.with(Cell::get)
    }

    pub(super) fn overflow() {
        OVERFLOW.with(|o| o.set(true));
    }

    pub(super) fn overflowed() -> bool {
        OVERFLOW.with(Cell::get)
    }

    pub(super) fn join(parts: &[String], sep: &str) -> String {
        if parts.len() == 1 {
            return parts[0].clone();
        }
        let total = parts
            .iter()
            .map(String::len)
            .fold(2usize, usize::saturating_add)
            .saturating_add(sep.len().saturating_mul(parts.len().saturating_sub(1)));
        if overflowed() || total > cap() {
            overflow();
            return "false".into();
        }
        format!("({})", parts.join(sep))
    }
}

fn or_join(parts: &[String]) -> String {
    render::join(parts, " || ")
}

fn and_join(parts: &[String]) -> String {
    render::join(parts, " && ")
}

fn translate_map(
    selection: &str,
    m: &serde_json::Map<String, Json>,
    ls: &Logsource,
    used: &mut Vec<FieldRef>,
    reasons: &mut Vec<RejectReason>,
) -> Option<String> {
    if m.is_empty() {
        reasons.push(RejectReason::UnsupportedValue {
            field: selection.into(),
            message: "empty selection".into(),
        });
        return None;
    }
    let before = reasons.len();
    let mut parts = Vec::new();
    for (key, value) in m {
        if let Some(p) = translate_field(selection, key, value, ls, used, reasons) {
            parts.push(p);
        }
    }
    if reasons.len() != before {
        return None;
    }
    Some(and_join(&parts))
}

#[derive(Debug, Default)]
struct Mods {
    position: Option<&'static str>,
    all: bool,
    cased: bool,
    exists: bool,
    cidr: bool,
    cmp: Option<&'static str>,
}

fn translate_field(
    selection: &str,
    key: &str,
    value: &Json,
    ls: &Logsource,
    used: &mut Vec<FieldRef>,
    reasons: &mut Vec<RejectReason>,
) -> Option<String> {
    let mut segs = key.split('|');
    let field = segs.next().unwrap_or_default();
    if field.is_empty() {
        reasons.push(RejectReason::KeywordSearch {
            selection: selection.into(),
        });
        return None;
    }
    let mut mods = Mods::default();
    let mut ok = true;
    for m in segs {
        let mut bad = |reasons: &mut Vec<RejectReason>| {
            reasons.push(RejectReason::UnsupportedModifier {
                field: field.into(),
                modifier: m.into(),
            });
            ok = false;
        };
        match m {
            "contains" | "startswith" | "endswith" => {
                if mods.position.is_some() {
                    bad(reasons);
                } else {
                    mods.position = Some(match m {
                        "contains" => "contains",
                        "startswith" => "startswith",
                        _ => "endswith",
                    });
                }
            }
            "all" if !mods.all => mods.all = true,
            "cased" if !mods.cased => mods.cased = true,
            "exists" if !mods.exists => mods.exists = true,
            "cidr" if !mods.cidr => mods.cidr = true,
            "lt" | "lte" | "gt" | "gte" if mods.cmp.is_none() => {
                mods.cmp = Some(match m {
                    "lt" => "lt",
                    "lte" => "lte",
                    "gt" => "gt",
                    _ => "gte",
                });
            }
            _ => bad(reasons),
        }
    }
    if !ok {
        return None;
    }
    let special =
        usize::from(mods.exists) + usize::from(mods.cidr) + usize::from(mods.cmp.is_some());
    if special > 1
        || (special == 1 && (mods.position.is_some() || mods.cased))
        || (mods.exists && mods.all)
    {
        reasons.push(RejectReason::UnsupportedModifier {
            field: field.into(),
            modifier: key.split_once('|').map(|(_, m)| m).unwrap_or("").into(),
        });
        return None;
    }
    let Some(target) = ls.fields.get(field) else {
        reasons.push(RejectReason::UnmappedField {
            field: field.into(),
        });
        return None;
    };
    if !used.contains(target) {
        used.push(target.clone());
    }
    let fe = field_expr(target);

    let values: Vec<&Json> = match value {
        Json::Array(a) => a.iter().collect(),
        v => vec![v],
    };
    if values.is_empty() {
        reasons.push(RejectReason::UnsupportedValue {
            field: field.into(),
            message: "empty value list".into(),
        });
        return None;
    }
    let vbad = |reasons: &mut Vec<RejectReason>, msg: &str| {
        reasons.push(RejectReason::UnsupportedValue {
            field: field.into(),
            message: msg.into(),
        });
    };

    if mods.exists {
        return match value {
            Json::Bool(true) => Some(format!("{fe} != null")),
            Json::Bool(false) => Some(format!("{fe} == null")),
            _ => {
                vbad(reasons, "`exists` takes a single boolean");
                None
            }
        };
    }
    let mut terms = Vec::with_capacity(values.len());
    let mut terms_bytes = 0usize;
    for v in values {
        let term = if mods.cidr {
            match v.as_str().map(|s| (s, Cidr::parse(s))) {
                Some((s, Ok(_))) => format!("ip_in_cidr({fe}, {})", cel_str(s)),
                Some((_, Err(e))) => {
                    vbad(reasons, &e);
                    return None;
                }
                None => {
                    vbad(reasons, "`cidr` takes CIDR strings");
                    return None;
                }
            }
        } else if let Some(op) = mods.cmp {
            match v {
                Json::Number(n) if n.is_i64() || n.is_u64() => {
                    format!("sigma_cmp({fe}, '{op}', {n})")
                }
                Json::Number(n) if n.as_f64().is_some_and(f64::is_finite) => {
                    let f = n.as_f64().unwrap_or_default();
                    format!("sigma_cmp({fe}, '{op}', {f:?})")
                }
                _ => {
                    vbad(reasons, "comparison modifiers take numbers");
                    return None;
                }
            }
        } else {
            let text = match v {
                Json::String(s) => s.clone(),
                Json::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
                Json::Bool(b) => b.to_string(),
                Json::Null => {
                    if mods.position.is_some() || mods.cased {
                        vbad(reasons, "null cannot take string modifiers");
                        return None;
                    }
                    terms_bytes = terms_bytes.saturating_add(fe.len() + 12);
                    terms.push(format!("{fe} == null"));
                    continue;
                }
                Json::Number(_) => {
                    vbad(
                        reasons,
                        "floating-point values are not supported (text and numeric matching would differ)",
                    );
                    return None;
                }
                Json::Array(_) | Json::Object(_) => {
                    vbad(reasons, "nested lists or maps are not supported");
                    return None;
                }
            };
            let pattern = sigma_pattern(&text, mods.position);
            format!(
                "sigma_match({fe}, {}, {})",
                cel_str(&pattern),
                if mods.cased { "true" } else { "false" }
            )
        };
        terms_bytes = terms_bytes.saturating_add(term.len() + 4);
        terms.push(term);
        if terms_bytes > render::cap() {
            render::overflow();
            return None;
        }
    }
    Some(if mods.all {
        and_join(&terms)
    } else {
        or_join(&terms)
    })
}

fn field_expr(f: &FieldRef) -> String {
    match f {
        FieldRef::Attribute(path) => format!(
            "lookup(attributes, [{}])",
            path.iter()
                .map(|s| cel_str(s))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        FieldRef::Entity(t) => format!("lookup(entity_ids, [{}])", cel_str(t.as_str())),
        FieldRef::Kind => "kind".into(),
        FieldRef::SourceId => "source_id".into(),
        FieldRef::EventId => "event_id".into(),
        FieldRef::Classification => "classification".into(),
        FieldRef::RuleId | FieldRef::DetectorId | FieldRef::EventTime => "null".into(),
    }
}

/// A CEL single-quoted string literal.
pub(crate) fn cel_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

pub(crate) fn sigma_pattern(value: &str, position: Option<&str>) -> String {
    #[derive(PartialEq)]
    enum T {
        L(char),
        Star,
        One,
    }
    let mut toks = Vec::new();
    let chars: Vec<char> = value.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => match chars.get(i + 1) {
                Some(&c @ ('*' | '?' | '\\')) => {
                    toks.push(T::L(c));
                    i += 1;
                }
                _ => toks.push(T::L('\\')),
            },
            '*' => toks.push(T::Star),
            '?' => toks.push(T::One),
            c => toks.push(T::L(c)),
        }
        i += 1;
    }
    let lead = matches!(position, Some("contains" | "endswith"));
    let trail = matches!(position, Some("contains" | "startswith"));
    if lead && toks.first() != Some(&T::Star) {
        toks.insert(0, T::Star);
    }
    if trail && toks.last() != Some(&T::Star) {
        toks.push(T::Star);
    }
    let mut out = String::new();
    for t in toks {
        match t {
            T::Star => out.push('*'),
            T::One => out.push('?'),
            T::L(c) => {
                if matches!(c, '*' | '?' | '\\') {
                    out.push('\\');
                }
                out.push(c);
            }
        }
    }
    debug_assert_eq!(Wildcard::parse(&out, true).to_pattern(), out);
    out
}

#[derive(Debug, Clone, PartialEq)]
enum Cond {
    Ident(String),
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    OneOf(String),
    AllOf(String),
}

fn tokenize(s: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '(' | ')' | '|' => {
                if !cur.is_empty() {
                    toks.push(std::mem::take(&mut cur));
                }
                toks.push(c.to_string());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    toks.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    toks
}

const MAX_CONDITION_DEPTH: usize = 16;
const MAX_CONDITION_TOKENS: usize = 256;

fn parse_condition(s: &str) -> Result<Cond, RejectReason> {
    if s.contains('|') {
        return Err(RejectReason::Aggregation {
            condition: s.chars().take(200).collect(),
        });
    }
    let toks = tokenize(s);
    if toks.len() > MAX_CONDITION_TOKENS {
        return Err(syntax(format!(
            "condition has more than {MAX_CONDITION_TOKENS} tokens"
        )));
    }
    if toks.iter().any(|t| t == "near") {
        return Err(RejectReason::UnsupportedConditionOperator {
            operator: "near".into(),
        });
    }
    let mut p = CondParser { toks, pos: 0 };
    let c = p.or(0)?;
    if p.pos != p.toks.len() {
        return Err(RejectReason::ConditionSyntax {
            message: format!("unexpected `{}`", p.toks[p.pos]),
        });
    }
    Ok(c)
}

struct CondParser {
    toks: Vec<String>,
    pos: usize,
}

fn syntax(m: impl Into<String>) -> RejectReason {
    RejectReason::ConditionSyntax { message: m.into() }
}

impl CondParser {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }

    fn next(&mut self) -> Option<String> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn or(&mut self, depth: usize) -> Result<Cond, RejectReason> {
        let mut l = self.and(depth)?;
        while self.peek() == Some("or") {
            self.pos += 1;
            let r = self.and(depth)?;
            l = Cond::Or(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn and(&mut self, depth: usize) -> Result<Cond, RejectReason> {
        let mut l = self.not(depth)?;
        while self.peek() == Some("and") {
            self.pos += 1;
            let r = self.not(depth)?;
            l = Cond::And(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn not(&mut self, depth: usize) -> Result<Cond, RejectReason> {
        if self.peek() == Some("not") {
            self.pos += 1;
            if depth > MAX_CONDITION_DEPTH {
                return Err(syntax("condition nests too deeply"));
            }
            return Ok(Cond::Not(Box::new(self.not(depth + 1)?)));
        }
        self.atom(depth)
    }

    fn atom(&mut self, depth: usize) -> Result<Cond, RejectReason> {
        match self.next().as_deref() {
            None => Err(syntax("unexpected end of condition")),
            Some("(") => {
                if depth > MAX_CONDITION_DEPTH {
                    return Err(syntax("condition nests too deeply"));
                }
                let c = self.or(depth + 1)?;
                if self.next().as_deref() != Some(")") {
                    return Err(syntax("missing `)`"));
                }
                Ok(c)
            }
            Some(q @ ("1" | "all")) => {
                let q = q.to_owned();
                if self.next().as_deref() != Some("of") {
                    return Err(syntax(format!("expected `of` after `{q}`")));
                }
                let target = self
                    .next()
                    .filter(|t| !matches!(t.as_str(), "(" | ")" | "and" | "or" | "not"))
                    .ok_or_else(|| syntax(format!("expected a pattern after `{q} of`")))?;
                Ok(if q == "1" {
                    Cond::OneOf(target)
                } else {
                    Cond::AllOf(target)
                })
            }
            Some(t) if self.peek() == Some("of") => {
                Err(RejectReason::UnsupportedConditionOperator {
                    operator: format!("{t} of"),
                })
            }
            Some(t @ (")" | "and" | "or" | "of")) => Err(syntax(format!("unexpected `{t}`"))),
            Some(t) => Ok(Cond::Ident(t.to_owned())),
        }
    }
}

fn glob_names<'a>(
    pattern: &str,
    selections: &'a BTreeMap<String, Option<String>>,
) -> Vec<&'a String> {
    if pattern == "them" {
        return selections.keys().filter(|k| !k.starts_with('_')).collect();
    }
    let w = Wildcard::parse(&pattern.replace('?', "\\?"), true);
    selections.keys().filter(|k| w.matches(k)).collect()
}

impl Cond {
    fn render(&self, sel: &BTreeMap<String, Option<String>>) -> Result<String, RejectReason> {
        let one = |name: &str| -> Result<String, RejectReason> {
            match sel.get(name) {
                Some(Some(s)) => Ok(s.clone()),
                Some(None) => Ok("false".into()),
                None => Err(RejectReason::UnknownIdentifier { name: name.into() }),
            }
        };
        Ok(match self {
            Cond::Ident(n) => one(n)?,
            Cond::Not(c) => format!("!({})", c.render(sel)?),
            Cond::And(..) | Cond::Or(..) => {
                let is_and = matches!(self, Cond::And(..));
                let mut operands = Vec::new();
                let mut stack = vec![self];
                while let Some(c) = stack.pop() {
                    match (c, is_and) {
                        (Cond::And(a, b), true) | (Cond::Or(a, b), false) => {
                            stack.push(b);
                            stack.push(a);
                        }
                        (other, _) => operands.push(other.render(sel)?),
                    }
                }
                if is_and {
                    and_join(&operands)
                } else {
                    or_join(&operands)
                }
            }
            Cond::OneOf(p) | Cond::AllOf(p) => {
                let names = glob_names(p, sel);
                if names.is_empty() {
                    return Err(RejectReason::PatternMatchesNothing { pattern: p.clone() });
                }
                let parts = names
                    .into_iter()
                    .map(|n| one(n))
                    .collect::<Result<Vec<_>, _>>()?;
                if matches!(self, Cond::OneOf(_)) {
                    or_join(&parts)
                } else {
                    and_join(&parts)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert_eq!(sigma_pattern("cmd.exe", None), "cmd.exe");
        assert_eq!(sigma_pattern("cmd.exe", Some("contains")), "*cmd.exe*");
        assert_eq!(sigma_pattern("*cmd.exe", Some("contains")), "*cmd.exe*");
        assert_eq!(sigma_pattern(r"\cmd.exe", Some("endswith")), r"*\\cmd.exe");
        assert_eq!(
            sigma_pattern(r"C:\Windows\", Some("contains")),
            r"*C:\\Windows\\*"
        );
        assert_eq!(sigma_pattern(r"a\*b", None), r"a\*b");
        assert_eq!(sigma_pattern(r"a\\*", None), r"a\\*");
        assert_eq!(sigma_pattern("a?b", Some("startswith")), "a?b*");
    }

    #[test]
    fn cel_strings() {
        assert_eq!(cel_str(r"a'b\c"), r"'a\'b\\c'");
        assert_eq!(cel_str("x\ny\u{1}"), "'x\\ny\\u0001'");
    }

    #[test]
    fn conditions_parse() {
        assert!(matches!(
            parse_condition("a and not b or c"),
            Ok(Cond::Or(..))
        ));
        assert!(matches!(parse_condition("1 of sel*"), Ok(Cond::OneOf(_))));
        assert!(matches!(
            parse_condition("sel | count() > 5"),
            Err(RejectReason::Aggregation { .. })
        ));
        assert!(matches!(
            parse_condition("a near b"),
            Err(RejectReason::UnsupportedConditionOperator { .. })
        ));
        assert!(matches!(
            parse_condition("2 of sel*"),
            Err(RejectReason::UnsupportedConditionOperator { .. })
        ));
        assert!(matches!(
            parse_condition("(a and b"),
            Err(RejectReason::ConditionSyntax { .. })
        ));
        assert!(matches!(
            parse_condition("a b"),
            Err(RejectReason::ConditionSyntax { .. })
        ));
        let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        assert!(parse_condition(&deep).is_err());
    }
}
