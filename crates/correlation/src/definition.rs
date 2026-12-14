//! The declarative correlation definition (what packs ship in `correlations/`) and its load-time
//! validation into a [`CompiledDefinition`].

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sfd_contracts::{DetectorId, EntityType, Severity, SignalType};
use sfd_plugins::CorrelatorDescriptor;

use crate::duration::Span;
use crate::error::CorrelationError;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelationDefinition {
    pub id: DetectorId,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Signal type of the composite, e.g. `security.suspected_account_compromise`.
    pub output_signal: SignalType,
    pub subject: SubjectSpec,
    pub pattern: Pattern,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkRule>,
    #[serde(default)]
    pub context: ContextSpec,
    #[serde(default)]
    pub emit: EmitSpec,
    #[serde(default)]
    pub confidence: ConfidenceSpec,
    #[serde(default)]
    pub score: ScoreSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<SeveritySpec>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lookback: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectSpec {
    pub entity_type: EntityType,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Pattern {
    Sequence {
        within: Span,
        steps: Vec<SequenceStep>,
    },
    CoOccurrence {
        within: Span,
        min_matches: usize,
        #[serde(default)]
        distinct_by: DistinctBy,
        slots: Vec<Slot>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequenceStep {
    pub name: String,
    pub signals: Vec<SignalType>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entity_types: Vec<EntityType>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_gap: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_score: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub name: String,
    pub signals: Vec<SignalType>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entity_types: Vec<EntityType>,
    /// The slot must be among the matches.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_score: Option<f64>,
}

/// What must differ between the observations filling a co-occurrence's slots.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "DistinctByRepr", into = "DistinctByRepr")]
pub enum DistinctBy {
    #[default]
    None,
    Detector,
    Attribute(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum DistinctByRepr {
    Name(String),
    Attribute { attribute: String },
}

impl TryFrom<DistinctByRepr> for DistinctBy {
    type Error = String;
    fn try_from(r: DistinctByRepr) -> Result<Self, String> {
        match r {
            DistinctByRepr::Name(n) => match n.as_str() {
                "none" => Ok(DistinctBy::None),
                "detector" => Ok(DistinctBy::Detector),
                other => Err(format!(
                    "unknown distinct_by `{other}` (none, detector or {{attribute: <key>}})"
                )),
            },
            DistinctByRepr::Attribute { attribute } => Ok(DistinctBy::Attribute(attribute)),
        }
    }
}

impl From<DistinctBy> for DistinctByRepr {
    fn from(d: DistinctBy) -> Self {
        match d {
            DistinctBy::None => DistinctByRepr::Name("none".into()),
            DistinctBy::Detector => DistinctByRepr::Name("detector".into()),
            DistinctBy::Attribute(attribute) => DistinctByRepr::Attribute { attribute },
        }
    }
}

/// How an entity of another type (or an alias of the subject) is linked to the subject.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkRule {
    pub name: String,
    #[serde(default)]
    pub kind: LinkKind,
    pub between: [EntityType; 2],
    pub via: LinkVia,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strength: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_for: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_attribute: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    #[default]
    Relationship,
    Alias,
}

/// Written with a `type` tag: `{type: co_mention, signals: [...]}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum LinkVia {
    CoMention {
        signals: Vec<SignalType>,
    },
    SharedAttribute {
        signals: Vec<SignalType>,
        key: String,
    },
    AttributeRef {
        signals: Vec<SignalType>,
        key: String,
    },
}

/// Context that explains behaviour (maintenance, deployments).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSpec {
    #[serde(default)]
    pub rules: Vec<ContextRule>,
    #[serde(default = "default_context_score_factor")]
    pub score_factor: f64,
    #[serde(default = "default_context_severity")]
    pub max_severity: Severity,
}

impl Default for ContextSpec {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            score_factor: default_context_score_factor(),
            max_severity: default_context_severity(),
        }
    }
}

fn default_context_score_factor() -> f64 {
    0.25
}
fn default_context_severity() -> Severity {
    Severity::Info
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextRule {
    pub name: String,
    pub signals: Vec<SignalType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margin: Option<Span>,
    #[serde(default)]
    pub coverage: Coverage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    #[default]
    Contains,
    Overlaps,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmitSpec {
    #[serde(default)]
    pub mode: EmitMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_steps: Option<usize>,
    #[serde(default = "default_partial_factor")]
    pub partial_score_factor: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_after: Option<Span>,
}

impl Default for EmitSpec {
    fn default() -> Self {
        Self {
            mode: EmitMode::default(),
            min_steps: None,
            partial_score_factor: default_partial_factor(),
            refresh_after: None,
        }
    }
}

fn default_partial_factor() -> f64 {
    0.5
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmitMode {
    #[default]
    Complete,
    Partial,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfidenceSpec {
    #[serde(default = "default_min_conf")]
    pub min_join_confidence: f64,
    #[serde(default = "default_temporal_weight")]
    pub temporal_weight: f64,
}

impl Default for ConfidenceSpec {
    fn default() -> Self {
        Self {
            min_join_confidence: default_min_conf(),
            temporal_weight: default_temporal_weight(),
        }
    }
}

fn default_min_conf() -> f64 {
    0.5
}
fn default_temporal_weight() -> f64 {
    0.5
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreSpec {
    #[serde(default = "default_base_score")]
    pub base: f64,
    #[serde(default = "default_max_score")]
    pub max: f64,
    #[serde(default)]
    pub input_boost: f64,
}

impl Default for ScoreSpec {
    fn default() -> Self {
        Self {
            base: default_base_score(),
            max: default_max_score(),
            input_boost: 0.0,
        }
    }
}

fn default_base_score() -> f64 {
    0.5
}
fn default_max_score() -> f64 {
    1.0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeveritySpec {
    pub base: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<Severity>,
    /// Raise to the highest input severity (never above `max`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raise_from_inputs: bool,
}

/// Work and state bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "d4")]
    pub max_subjects_per_observation: usize,
    #[serde(default = "d8")]
    pub max_links_per_entity: usize,
    #[serde(default = "d4")]
    pub max_candidates_per_bucket: usize,
    #[serde(default = "d16")]
    pub max_candidates_per_step: usize,
    #[serde(default = "d256")]
    pub query_limit: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<Span>,
    #[serde(default = "d4")]
    pub max_incidents_per_subject: usize,
    #[serde(default = "d16")]
    pub max_attribute_entities: usize,
    #[serde(default = "d50k")]
    pub max_pending: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_subjects_per_observation: 4,
            max_links_per_entity: 8,
            max_candidates_per_bucket: 4,
            max_candidates_per_step: 16,
            query_limit: 256,
            bucket: None,
            max_incidents_per_subject: 4,
            max_attribute_entities: 16,
            max_pending: 50_000,
        }
    }
}

fn d4() -> usize {
    4
}
fn d8() -> usize {
    8
}
fn d16() -> usize {
    16
}
fn d256() -> usize {
    256
}
fn d50k() -> usize {
    50_000
}

impl CorrelationDefinition {
    pub fn from_json_str(text: &str) -> Result<Self, CorrelationError> {
        serde_json::from_str(text).map_err(|e| CorrelationError::Parse(e.to_string()))
    }

    pub fn from_json_value(value: &serde_json::Value) -> Result<Self, CorrelationError> {
        Self::deserialize(value).map_err(|e| CorrelationError::Parse(e.to_string()))
    }

    pub fn from_yaml_str(text: &str) -> Result<Self, CorrelationError> {
        yaml_serde::from_str(text).map_err(|e| CorrelationError::Parse(e.to_string()))
    }

    /// Validates and compiles the definition.
    pub fn compile(&self) -> Result<CompiledDefinition, CorrelationError> {
        CompiledDefinition::new(self.clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatternKind {
    Sequence,
    CoOccurrence,
}

/// A step or slot, normalised.
#[derive(Debug, Clone)]
pub(crate) struct CStep {
    pub name: String,
    pub signals: BTreeSet<SignalType>,
    pub entity_types: BTreeSet<EntityType>,
    pub required: bool,
    pub max_gap: Option<chrono::Duration>,
    pub weight: f64,
    pub min_score: Option<f64>,
}

#[derive(Debug, Clone)]
pub(crate) enum CVia {
    CoMention,
    SharedAttribute(String),
    AttributeRef(String),
}

#[derive(Debug, Clone)]
pub(crate) struct CLink {
    pub name: String,
    pub kind: LinkKind,
    pub a: EntityType,
    pub b: EntityType,
    pub via: CVia,
    pub signals: BTreeSet<SignalType>,
    pub strength: f64,
    pub valid_for: chrono::Duration,
    pub confidence_attribute: Option<String>,
}

impl CLink {
    /// The other endpoint type when `t` is one endpoint.
    pub fn other(&self, t: &EntityType) -> Option<&EntityType> {
        if &self.a == t {
            Some(&self.b)
        } else if &self.b == t {
            Some(&self.a)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CContext {
    pub name: String,
    pub signals: BTreeSet<SignalType>,
    pub margin: chrono::Duration,
    pub coverage: Coverage,
}

/// A validated definition, ready to execute.
#[derive(Debug, Clone)]
pub struct CompiledDefinition {
    pub(crate) source: CorrelationDefinition,
    pub(crate) descriptor: CorrelatorDescriptor,
    pub(crate) kind: PatternKind,
    pub(crate) within: chrono::Duration,
    pub(crate) steps: Vec<CStep>,
    pub(crate) min_matches: usize,
    pub(crate) distinct_by: DistinctBy,
    pub(crate) links: Vec<CLink>,
    pub(crate) context: Vec<CContext>,
    pub(crate) context_score_factor: f64,
    pub(crate) context_max_severity: Severity,
    pub(crate) partial: bool,
    pub(crate) partial_min_steps: usize,
    pub(crate) partial_score_factor: f64,
    pub(crate) refresh_after: chrono::Duration,
    pub(crate) bucket: chrono::Duration,
    pub(crate) max_valid_for: chrono::Duration,
    pub(crate) max_margin: chrono::Duration,
}

fn check_name(def: &str, field: &str, v: &str) -> Result<(), CorrelationError> {
    let ok = !v.is_empty()
        && v.len() <= 64
        && v.as_bytes()[0].is_ascii_lowercase()
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(CorrelationError::invalid(
            def,
            field,
            "must match ^[a-z][a-z0-9_]{0,63}$",
        ))
    }
}

fn check_unit(def: &str, field: &str, v: f64, open_zero: bool) -> Result<(), CorrelationError> {
    let ok = v.is_finite() && v <= 1.0 && if open_zero { v > 0.0 } else { v >= 0.0 };
    if ok {
        Ok(())
    } else {
        let range = if open_zero { "(0, 1]" } else { "[0, 1]" };
        Err(CorrelationError::invalid(
            def,
            field,
            format!("must be in {range}"),
        ))
    }
}

fn check_attr_key(def: &str, field: &str, v: &str) -> Result<(), CorrelationError> {
    if v.is_empty() || v.len() > 128 || v.chars().any(char::is_control) {
        return Err(CorrelationError::invalid(
            def,
            field,
            "must be 1-128 chars without control characters",
        ));
    }
    Ok(())
}

impl CompiledDefinition {
    pub fn new(def: CorrelationDefinition) -> Result<Self, CorrelationError> {
        let d = def.id.as_str().to_string();
        let d = d.as_str();
        if def.version.trim().is_empty() || def.version.trim() != def.version {
            return Err(CorrelationError::invalid(
                d,
                "version",
                "must be non-empty without surrounding whitespace",
            ));
        }
        let subject = def.subject.entity_type.clone();

        let (kind, within, raw_steps, min_matches, distinct_by) = match &def.pattern {
            Pattern::Sequence { within, steps } => {
                let s: Vec<CStep> = steps
                    .iter()
                    .map(|s| CStep {
                        name: s.name.clone(),
                        signals: s.signals.iter().cloned().collect(),
                        entity_types: s.entity_types.iter().cloned().collect(),
                        required: !s.optional,
                        max_gap: s.max_gap.map(Span::as_duration),
                        weight: s.weight.unwrap_or(1.0),
                        min_score: s.min_score,
                    })
                    .collect();
                let req = s.iter().filter(|s| s.required).count();
                (
                    PatternKind::Sequence,
                    within.as_duration(),
                    s,
                    req,
                    DistinctBy::None,
                )
            }
            Pattern::CoOccurrence {
                within,
                min_matches,
                distinct_by,
                slots,
            } => {
                let s: Vec<CStep> = slots
                    .iter()
                    .map(|s| CStep {
                        name: s.name.clone(),
                        signals: s.signals.iter().cloned().collect(),
                        entity_types: s.entity_types.iter().cloned().collect(),
                        required: s.required,
                        max_gap: None,
                        weight: s.weight.unwrap_or(1.0),
                        min_score: s.min_score,
                    })
                    .collect();
                (
                    PatternKind::CoOccurrence,
                    within.as_duration(),
                    s,
                    *min_matches,
                    distinct_by.clone(),
                )
            }
        };
        let mut steps = raw_steps;
        if steps.is_empty() || steps.len() > 16 {
            return Err(CorrelationError::invalid(
                d,
                "pattern",
                "must have 1-16 steps/slots",
            ));
        }
        let mut names = BTreeSet::new();
        let mut all_step_signals: BTreeSet<SignalType> = BTreeSet::new();
        for (i, s) in steps.iter_mut().enumerate() {
            let f = format!("pattern.steps[{i}]");
            check_name(d, &format!("{f}.name"), &s.name)?;
            if !names.insert(s.name.clone()) {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.name"),
                    "duplicate step name",
                ));
            }
            if s.signals.is_empty() {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.signals"),
                    "must not be empty",
                ));
            }
            for sig in &s.signals {
                if !all_step_signals.insert(sig.clone()) {
                    return Err(CorrelationError::invalid(
                        d,
                        format!("{f}.signals"),
                        format!(
                            "signal `{sig}` appears in more than one step; steps must have disjoint signals so one observation cannot fill two steps"
                        ),
                    ));
                }
            }
            if s.entity_types.is_empty() {
                s.entity_types.insert(subject.clone());
            }
            if !(s.weight.is_finite() && s.weight > 0.0 && s.weight <= 100.0) {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.weight"),
                    "must be in (0, 100]",
                ));
            }
            if let Some(m) = s.min_score
                && !m.is_finite()
            {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.min_score"),
                    "must be finite",
                ));
            }
        }
        if within <= chrono::Duration::zero() {
            return Err(CorrelationError::invalid(
                d,
                "pattern.within",
                "must be positive",
            ));
        }
        match kind {
            PatternKind::Sequence => {
                if min_matches == 0 {
                    return Err(CorrelationError::invalid(
                        d,
                        "pattern.steps",
                        "at least one step must be required",
                    ));
                }
                for (i, s) in steps.iter().enumerate() {
                    if let Some(g) = s.max_gap
                        && g > within
                    {
                        return Err(CorrelationError::invalid(
                            d,
                            format!("pattern.steps[{i}].max_gap"),
                            "must not exceed `within`",
                        ));
                    }
                }
            }
            PatternKind::CoOccurrence => {
                if min_matches == 0 || min_matches > steps.len() {
                    return Err(CorrelationError::invalid(
                        d,
                        "pattern.min_matches",
                        "must be in 1..=number of slots",
                    ));
                }
                if steps.iter().filter(|s| s.required).count() > min_matches {
                    return Err(CorrelationError::invalid(
                        d,
                        "pattern.min_matches",
                        "must be at least the number of required slots",
                    ));
                }
                if let DistinctBy::Attribute(k) = &distinct_by {
                    check_attr_key(d, "pattern.distinct_by.attribute", k)?;
                }
            }
        }

        let mut links = Vec::new();
        let mut link_names = BTreeSet::new();
        for (i, l) in def.links.iter().enumerate() {
            let f = format!("links[{i}]");
            check_name(d, &format!("{f}.name"), &l.name)?;
            if !link_names.insert(l.name.clone()) {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.name"),
                    "duplicate link name",
                ));
            }
            let [a, b] = l.between.clone();
            if a != subject && b != subject {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.between"),
                    format!("one side must be the subject type `{subject}` (links are single-hop)"),
                ));
            }
            match l.kind {
                LinkKind::Alias if a != b => {
                    return Err(CorrelationError::invalid(
                        d,
                        format!("{f}.between"),
                        "an alias links two entities of the subject type",
                    ));
                }
                LinkKind::Relationship if a == b => {
                    return Err(CorrelationError::invalid(
                        d,
                        format!("{f}.between"),
                        "a relationship links two different types; use kind: alias for same-type links",
                    ));
                }
                _ => {}
            }
            let (via, signals) = match &l.via {
                LinkVia::CoMention { signals } => (CVia::CoMention, signals),
                LinkVia::SharedAttribute { signals, key } => {
                    check_attr_key(d, &format!("{f}.via.shared_attribute.key"), key)?;
                    (CVia::SharedAttribute(key.clone()), signals)
                }
                LinkVia::AttributeRef { signals, key } => {
                    check_attr_key(d, &format!("{f}.via.attribute_ref.key"), key)?;
                    (CVia::AttributeRef(key.clone()), signals)
                }
            };
            if signals.is_empty() {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.via.signals"),
                    "must not be empty",
                ));
            }
            let strength = l.strength.unwrap_or(match l.kind {
                LinkKind::Relationship => 0.8,
                LinkKind::Alias => 0.6,
            });
            check_unit(d, &format!("{f}.strength"), strength, true)?;
            if let Some(k) = &l.confidence_attribute {
                check_attr_key(d, &format!("{f}.confidence_attribute"), k)?;
            }
            links.push(CLink {
                name: l.name.clone(),
                kind: l.kind,
                a,
                b,
                via,
                signals: signals.iter().cloned().collect(),
                strength,
                valid_for: l.valid_for.map(Span::as_duration).unwrap_or(within),
                confidence_attribute: l.confidence_attribute.clone(),
            });
        }
        for (i, s) in steps.iter().enumerate() {
            for t in &s.entity_types {
                let linked = t == &subject
                    || links
                        .iter()
                        .any(|l| l.kind == LinkKind::Relationship && l.other(&subject) == Some(t));
                if !linked {
                    return Err(CorrelationError::invalid(
                        d,
                        format!("pattern.steps[{i}].entity_types"),
                        format!(
                            "`{t}` is neither the subject type nor linked to it by a link rule"
                        ),
                    ));
                }
            }
        }

        let mut context = Vec::new();
        let mut ctx_names = BTreeSet::new();
        for (i, c) in def.context.rules.iter().enumerate() {
            let f = format!("context.rules[{i}]");
            check_name(d, &format!("{f}.name"), &c.name)?;
            if !ctx_names.insert(c.name.clone()) {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.name"),
                    "duplicate context rule name",
                ));
            }
            if c.signals.is_empty() {
                return Err(CorrelationError::invalid(
                    d,
                    format!("{f}.signals"),
                    "must not be empty",
                ));
            }
            for sig in &c.signals {
                if all_step_signals.contains(sig) {
                    return Err(CorrelationError::invalid(
                        d,
                        format!("{f}.signals"),
                        format!("`{sig}` is also a step signal; context must be distinct"),
                    ));
                }
            }
            context.push(CContext {
                name: c.name.clone(),
                signals: c.signals.iter().cloned().collect(),
                margin: c
                    .margin
                    .map(Span::as_duration)
                    .unwrap_or_else(chrono::Duration::zero),
                coverage: c.coverage,
            });
        }
        check_unit(d, "context.score_factor", def.context.score_factor, false)?;

        let partial = def.emit.mode == EmitMode::Partial;
        let partial_min_steps = def.emit.min_steps.unwrap_or(2.min(steps.len()));
        if partial && (partial_min_steps == 0 || partial_min_steps > steps.len()) {
            return Err(CorrelationError::invalid(
                d,
                "emit.min_steps",
                "must be in 1..=number of steps",
            ));
        }
        if !partial && def.emit.min_steps.is_some() {
            return Err(CorrelationError::invalid(
                d,
                "emit.min_steps",
                "only applies to mode: partial",
            ));
        }
        check_unit(
            d,
            "emit.partial_score_factor",
            def.emit.partial_score_factor,
            false,
        )?;
        check_unit(
            d,
            "confidence.min_join_confidence",
            def.confidence.min_join_confidence,
            false,
        )?;
        check_unit(
            d,
            "confidence.temporal_weight",
            def.confidence.temporal_weight,
            false,
        )?;
        check_unit(d, "score.base", def.score.base, false)?;
        check_unit(d, "score.max", def.score.max, false)?;
        if def.score.max < def.score.base {
            return Err(CorrelationError::invalid(
                d,
                "score.max",
                "must be at least score.base",
            ));
        }
        check_unit(d, "score.input_boost", def.score.input_boost, false)?;
        if let Some(sv) = &def.severity
            && let Some(max) = sv.max
            && max < sv.base
        {
            return Err(CorrelationError::invalid(
                d,
                "severity.max",
                "must be at least severity.base",
            ));
        }

        let lim = &def.limits;
        for (name, v, hi) in [
            (
                "limits.max_subjects_per_observation",
                lim.max_subjects_per_observation,
                64,
            ),
            ("limits.max_links_per_entity", lim.max_links_per_entity, 64),
            (
                "limits.max_candidates_per_bucket",
                lim.max_candidates_per_bucket,
                64,
            ),
            (
                "limits.max_candidates_per_step",
                lim.max_candidates_per_step,
                64,
            ),
            ("limits.query_limit", lim.query_limit, 10_000),
            (
                "limits.max_incidents_per_subject",
                lim.max_incidents_per_subject,
                64,
            ),
            (
                "limits.max_attribute_entities",
                lim.max_attribute_entities,
                256,
            ),
            ("limits.max_pending", lim.max_pending, 10_000_000),
        ] {
            if v == 0 || v > hi {
                return Err(CorrelationError::invalid(
                    d,
                    name,
                    format!("must be in 1..={hi}"),
                ));
            }
        }
        let bucket = lim
            .bucket
            .map(Span::as_duration)
            .unwrap_or_else(|| (within / 4).max(chrono::Duration::seconds(1)));

        let max_valid_for = links
            .iter()
            .map(|l| l.valid_for)
            .max()
            .unwrap_or_else(chrono::Duration::zero);
        let max_margin = context
            .iter()
            .map(|c| c.margin)
            .max()
            .unwrap_or_else(chrono::Duration::zero);
        let max_lookback = match def.max_lookback {
            Some(m) => {
                if m.as_duration() < within {
                    return Err(CorrelationError::invalid(
                        d,
                        "max_lookback",
                        "must be at least pattern.within",
                    ));
                }
                m.as_duration()
            }
            None => within + bucket * 2 + max_valid_for.max(max_margin),
        };

        let mut inputs: BTreeSet<SignalType> = all_step_signals;
        for l in &links {
            inputs.extend(l.signals.iter().cloned());
        }
        for c in &context {
            inputs.extend(c.signals.iter().cloned());
        }
        if inputs.contains(&def.output_signal) {
            return Err(CorrelationError::invalid(
                d,
                "output_signal",
                "must not be one of the correlator's own input signals",
            ));
        }
        let descriptor = CorrelatorDescriptor {
            id: def.id.clone(),
            version: def.version.clone(),
            input_signals: inputs.into_iter().collect(),
            output_signals: vec![def.output_signal.clone()],
            max_lookback,
        };

        Ok(Self {
            descriptor,
            kind,
            within,
            min_matches,
            distinct_by,
            links,
            context,
            context_score_factor: def.context.score_factor,
            context_max_severity: def.context.max_severity,
            partial,
            partial_min_steps,
            partial_score_factor: def.emit.partial_score_factor,
            refresh_after: def
                .emit
                .refresh_after
                .map(Span::as_duration)
                .unwrap_or(within),
            bucket,
            max_valid_for,
            max_margin,
            steps,
            source: def,
        })
    }

    pub fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.descriptor
    }

    pub fn definition(&self) -> &CorrelationDefinition {
        &self.source
    }

    pub(crate) fn subject_type(&self) -> &EntityType {
        &self.source.subject.entity_type
    }

    pub(crate) fn limits(&self) -> &Limits {
        &self.source.limits
    }

    /// Minimum matched steps for a match to be emitted at all.
    pub(crate) fn min_emit_steps(&self) -> usize {
        if self.partial {
            self.partial_min_steps
        } else {
            match self.kind {
                PatternKind::Sequence => self.min_matches.max(1),
                PatternKind::CoOccurrence => self.min_matches,
            }
        }
    }
}
