//! The pack manifest (`manifest.yaml`, spec 7 and 10).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sfd_contracts::{EntityType, EventKind, FindingType, PackId, RelationKind, SignalType};

use crate::error::{Diag, ErrorKind};
use crate::ids::check_local_id;

/// The runtime contract version this build provides.
pub const RUNTIME_CONTRACT_VERSION: &str = "1.0.0";

/// The parsed runtime contract version.
pub fn runtime_contract() -> semver::Version {
    semver::Version::parse(RUNTIME_CONTRACT_VERSION).expect("valid constant")
}

/// Limits on display metadata (plain data, length-bounded).
pub const MAX_LABEL_CHARS: usize = 64;
pub const MAX_TITLE_CHARS: usize = 128;
pub const MAX_TEXT_CHARS: usize = 1024;
pub const MAX_DISPLAY_ITEMS: usize = 32;

/// Manifest as written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestDoc {
    pub id: String,
    pub version: String,
    pub runtime_contract: String,
    pub description: String,
    #[serde(default)]
    pub requires: KindSet,
    #[serde(default)]
    pub optional: KindSet,
    #[serde(default)]
    pub external_signals: Vec<SignalType>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityEntry>,
    pub components: ComponentList,
    #[serde(default)]
    pub entities: Vec<EntityDecl>,
    #[serde(default)]
    pub relationships: Vec<RelationshipDecl>,
    #[serde(default)]
    pub attack: Vec<AttackMapping>,
    #[serde(default)]
    pub resources: Resources,
    #[serde(default)]
    pub display: Option<Display>,
    #[serde(default)]
    pub default_investigator: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindSet {
    #[serde(default)]
    pub event_kinds: Vec<EventKind>,
}

/// `- finding.emit` or `- inference: investigator`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CapabilityEntry {
    Bare(String),
    Scoped(BTreeMap<String, String>),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentList {
    #[serde(default)]
    pub detectors: Vec<String>,
    #[serde(default)]
    pub detector_presets: Vec<String>,
    #[serde(default)]
    pub correlations: Vec<String>,
    #[serde(default)]
    pub monitors: Vec<String>,
    #[serde(default)]
    pub policies: Vec<String>,
    #[serde(default)]
    pub investigators: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityDecl {
    #[serde(rename = "type")]
    pub entity_type: EntityType,
    /// The pack introduces this type (rather than using a type other packs or the core use).
    #[serde(default)]
    pub introduced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationshipDecl {
    pub kind: RelationKind,
    pub between: [EntityType; 2],
    #[serde(default)]
    pub introduced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// ATT&CK mapping: documentation of intended coverage, not evidence of efficacy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttackMapping {
    pub technique: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub components: Vec<String>,
}

/// Resource limits the pack declares for its detectors.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_keys_per_detector: Option<u64>,
}

/// Validated display metadata for the dashboard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Display {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Display names of entity types (each must be declared in `entities`).
    #[serde(default)]
    pub entity_types: BTreeMap<EntityType, String>,
    #[serde(default)]
    pub filterable_fields: Vec<String>,
    #[serde(default)]
    pub summary_metrics: Vec<SummaryMetric>,
    #[serde(default)]
    pub charts: Vec<Chart>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryMetric {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_type: Option<FindingType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<SignalType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChartType {
    TimeSeries,
    Counter,
    Table,
    Timeline,
    EntityGraph,
    Histogram,
    Bar,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chart {
    #[serde(rename = "type")]
    pub chart_type: ChartType,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<SignalType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<EntityType>,
}

/// A capability the pack requests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Capability {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// How a requested capability is handled by this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    Enforced,
    RequestedNotEnforceable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityReport {
    pub capability: Capability,
    pub status: CapabilityStatus,
    pub note: String,
}

/// The known capability names and whether they take a scope.
pub const KNOWN_CAPABILITIES: &[(&str, bool)] = &[
    ("state.read_write", true),
    ("evidence.query", true),
    ("inference", true),
    ("finding.emit", false),
];

/// A validated manifest.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Manifest {
    pub id: PackId,
    pub version: semver::Version,
    pub runtime_contract: semver::VersionReq,
    pub description: String,
    pub required_kinds: BTreeSet<EventKind>,
    pub optional_kinds: BTreeSet<EventKind>,
    pub external_signals: BTreeSet<SignalType>,
    pub capabilities: Vec<CapabilityReport>,
    pub components: ComponentList,
    pub entities: Vec<EntityDecl>,
    pub relationships: Vec<RelationshipDecl>,
    pub attack: Vec<AttackMapping>,
    pub resources: Resources,
    pub display: Option<Display>,
    pub default_investigator: Option<String>,
}

impl Manifest {
    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities.iter().any(|c| c.capability.name == name)
    }

    pub fn capability_scopes(&self, name: &str) -> Vec<&str> {
        self.capabilities
            .iter()
            .filter(|c| c.capability.name == name)
            .filter_map(|c| c.capability.scope.as_deref())
            .collect()
    }

    pub fn entity_types(&self) -> BTreeSet<&EntityType> {
        self.entities.iter().map(|e| &e.entity_type).collect()
    }

    /// Every event kind the pack declares (required and optional).
    pub fn declared_kinds(&self) -> BTreeSet<EventKind> {
        self.required_kinds
            .union(&self.optional_kinds)
            .cloned()
            .collect()
    }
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

fn token(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// Plain display text: bounded, no control characters, no markup.
pub(crate) fn check_text(s: &str, max: usize) -> Result<(), String> {
    if s.trim().is_empty() {
        return Err("must not be blank".into());
    }
    if s.chars().count() > max {
        return Err(format!("longer than {max} characters"));
    }
    if s.chars().any(|c| c.is_control() && c != '\n') {
        return Err("must not contain control characters".into());
    }
    if s.contains('<') || s.contains('>') || s.contains('`') {
        return Err(
            "must be plain text (no `<`, `>` or backticks: markup and script are not allowed)"
                .into(),
        );
    }
    let lower = s.to_ascii_lowercase();
    let scheme_at = |scheme: &str| {
        lower
            .match_indices(scheme)
            .any(|(i, _)| i == 0 || !lower.as_bytes()[i - 1].is_ascii_alphanumeric())
    };
    if scheme_at("javascript:") || scheme_at("vbscript:") || scheme_at("data:") {
        return Err("must not contain URLs with executable schemes".into());
    }
    Ok(())
}

/// Validates a parsed manifest.
pub(crate) fn validate(doc: ManifestDoc, file: &str, diag: &mut Diag) -> Option<Manifest> {
    let before = diag.errors.len();
    let mut err = |kind, path: &str, msg: String| diag.err(kind, file, path, msg);
    if let Err(e) = check_local_id(&doc.id) {
        err(ErrorKind::Invalid, "id", e);
    }
    let id = PackId::new(doc.id.as_str()).ok();
    let version = match semver::Version::parse(doc.version.trim()) {
        Ok(v) => Some(v),
        Err(e) => {
            err(
                ErrorKind::Invalid,
                "version",
                format!(
                    "{:?} is not a semantic version (major.minor.patch): {e}",
                    doc.version
                ),
            );
            None
        }
    };
    let req = match semver::VersionReq::parse(doc.runtime_contract.trim()) {
        Ok(r) => {
            let have = runtime_contract();
            if !r.matches(&have) {
                err(
                    ErrorKind::Incompatible,
                    "runtime_contract",
                    format!(
                        "the pack requires runtime contract {:?}, but this build provides {RUNTIME_CONTRACT_VERSION}; \
                         install a pack version written for contract {}.x",
                        doc.runtime_contract, have.major
                    ),
                );
            }
            Some(r)
        }
        Err(e) => {
            err(
                ErrorKind::Invalid,
                "runtime_contract",
                format!(
                    "{:?} is not a version requirement: {e}",
                    doc.runtime_contract
                ),
            );
            None
        }
    };
    if let Err(e) = check_text(&doc.description, MAX_TEXT_CHARS) {
        err(ErrorKind::Invalid, "description", e);
    }

    let required: BTreeSet<EventKind> = doc.requires.event_kinds.iter().cloned().collect();
    let optional: BTreeSet<EventKind> = doc.optional.event_kinds.iter().cloned().collect();
    if required.len() != doc.requires.event_kinds.len() {
        err(
            ErrorKind::Invalid,
            "requires.event_kinds",
            "duplicate event kind".into(),
        );
    }
    for k in required.intersection(&optional) {
        err(
            ErrorKind::Invalid,
            "optional.event_kinds",
            format!("{k} is listed as both required and optional"),
        );
    }

    let mut caps: Vec<CapabilityReport> = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, c) in doc.capabilities.iter().enumerate() {
        let path = format!("capabilities[{i}]");
        let (name, scope) = match c {
            CapabilityEntry::Bare(n) => (n.clone(), None),
            CapabilityEntry::Scoped(m) if m.len() == 1 => {
                let (k, v) = m.iter().next().expect("one entry");
                (k.clone(), Some(v.clone()))
            }
            CapabilityEntry::Scoped(_) => {
                err(
                    ErrorKind::Schema,
                    &path,
                    "a capability is a name or a single `name: scope` pair".into(),
                );
                continue;
            }
        };
        let Some((_, scoped)) = KNOWN_CAPABILITIES.iter().find(|(n, _)| *n == name) else {
            err(
                ErrorKind::Invalid,
                &path,
                format!(
                    "unknown capability {name:?}; known: {}",
                    KNOWN_CAPABILITIES
                        .iter()
                        .map(|(n, _)| *n)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
            continue;
        };
        match (scoped, &scope) {
            (true, None) => {
                err(
                    ErrorKind::Invalid,
                    &path,
                    format!("{name} needs a scope (`{name}: <scope>`)"),
                );
                continue;
            }
            (false, Some(_)) => {
                err(ErrorKind::Invalid, &path, format!("{name} takes no scope"));
                continue;
            }
            _ => {}
        }
        if let Some(s) = &scope
            && !token(s)
        {
            err(
                ErrorKind::Invalid,
                &path,
                format!("scope {s:?} must be 1-64 chars of [a-z0-9_-] starting with a letter"),
            );
            continue;
        }
        if name == "inference"
            && let Some(s) = &scope
            && s.starts_with(sfd_investigation::investigator::RESERVED_ROLE_PREFIX)
        {
            err(
                ErrorKind::Invalid,
                &path,
                format!(
                    "inference role {s:?} is reserved: roles starting with {:?} belong to the deployment's escalation stages and can never be granted to a pack",
                    sfd_investigation::investigator::RESERVED_ROLE_PREFIX
                ),
            );
            continue;
        }
        if !seen.insert((name.clone(), scope.clone())) {
            err(
                ErrorKind::Invalid,
                &path,
                format!("capability {name} requested twice"),
            );
            continue;
        }
        let (status, note) = match name.as_str() {
            "state.read_write" => {
                if scope.as_deref() != Some(doc.id.as_str()) {
                    err(
                        ErrorKind::Invalid,
                        &path,
                        format!(
                            "a pack may only request its own state namespace ({:?}), not {:?}",
                            doc.id,
                            scope.as_deref().unwrap_or("")
                        ),
                    );
                    continue;
                }
                (
                    CapabilityStatus::Enforced,
                    "plugin state is namespaced by the host per component id and version; components cannot name other state".to_string(),
                )
            }
            "finding.emit" => (
                CapabilityStatus::Enforced,
                "findings are produced only through the pack's validated finding policy, restricted to the pack's own observations".to_string(),
            ),
            "evidence.query" => (
                CapabilityStatus::Enforced,
                "enforced by the investigation orchestrator: an investigator whose scopes are not all granted is refused (ResolvedInvestigator::resolve names the missing `evidence.query: <scope>`; the built-in `sfd` scope needs its grant like any other), and only capabilities of granted scopes are offered and run (QueryRegistry::allowed / query::plan); the deployment decides which sources serve the scope".to_string(),
            ),
            _ => (
                CapabilityStatus::Enforced,
                "enforced by the investigation orchestrator: an investigator may only run under a granted role (ResolvedInvestigator::resolve refuses any other, the deployment's initial triage role included, naming the missing `inference: <role>`); pack investigators must name their model_role; the deployment maps the role to a provider".to_string(),
            ),
        };
        caps.push(CapabilityReport {
            capability: Capability { name, scope },
            status,
            note,
        });
    }

    let c = &doc.components;
    let mut ids: BTreeMap<&str, &str> = BTreeMap::new();
    for (list, items) in [
        ("components.detectors", &c.detectors),
        ("components.detector_presets", &c.detector_presets),
        ("components.correlations", &c.correlations),
        ("components.monitors", &c.monitors),
    ] {
        for (i, id) in items.iter().enumerate() {
            if let Err(e) = check_local_id(id) {
                err(ErrorKind::Invalid, &format!("{list}[{i}]"), e);
            } else if let Some(prev) = ids.insert(id.as_str(), list) {
                err(
                    ErrorKind::Conflict,
                    &format!("{list}[{i}]"),
                    format!(
                        "component id {id:?} is also listed in {prev}; component ids are unique within a pack"
                    ),
                );
            }
        }
    }
    for (list, items) in [
        ("components.policies", &c.policies),
        ("components.investigators", &c.investigators),
    ] {
        let mut s = BTreeSet::new();
        for (i, id) in items.iter().enumerate() {
            if let Err(e) = check_local_id(id) {
                err(ErrorKind::Invalid, &format!("{list}[{i}]"), e);
            } else if !s.insert(id) {
                err(
                    ErrorKind::Conflict,
                    &format!("{list}[{i}]"),
                    format!("{id:?} listed twice"),
                );
            }
        }
    }

    let mut ent = BTreeSet::new();
    for (i, e) in doc.entities.iter().enumerate() {
        if !ent.insert(&e.entity_type) {
            err(
                ErrorKind::Invalid,
                &format!("entities[{i}]"),
                format!("entity type {} declared twice", e.entity_type),
            );
        }
        if let Some(d) = &e.description
            && let Err(m) = check_text(d, MAX_TEXT_CHARS)
        {
            err(ErrorKind::Invalid, &format!("entities[{i}].description"), m);
        }
    }
    for (i, r) in doc.relationships.iter().enumerate() {
        for t in &r.between {
            if !ent.contains(t) {
                err(
                    ErrorKind::Reference,
                    &format!("relationships[{i}].between"),
                    format!("entity type {t} is not declared in `entities`"),
                );
            }
        }
    }
    for (i, a) in doc.attack.iter().enumerate() {
        if !valid_attack_id(&a.technique) {
            err(
                ErrorKind::Invalid,
                &format!("attack[{i}].technique"),
                format!(
                    "{:?} is not an ATT&CK technique id (T1234 or T1234.001)",
                    a.technique
                ),
            );
        }
        if a.components.is_empty() {
            err(
                ErrorKind::Invalid,
                &format!("attack[{i}].components"),
                "list at least one component".into(),
            );
        }
        for (j, comp) in a.components.iter().enumerate() {
            if !ids.contains_key(comp.as_str())
                || ids.get(comp.as_str()) == Some(&"components.detector_presets")
            {
                err(
                    ErrorKind::Reference,
                    &format!("attack[{i}].components[{j}]"),
                    format!("{comp:?} is not a detector, correlation or monitor of this pack"),
                );
            }
        }
    }
    if let Some(m) = doc.resources.max_keys_per_detector
        && m == 0
    {
        err(
            ErrorKind::Invalid,
            "resources.max_keys_per_detector",
            "must be at least 1".into(),
        );
    }
    if let Some(d) = &doc.display {
        validate_display(d, &ent, &mut err);
    }

    if diag.errors.len() > before {
        return None;
    }
    Some(Manifest {
        id: id?,
        version: version?,
        runtime_contract: req?,
        description: doc.description,
        required_kinds: required,
        optional_kinds: optional,
        external_signals: doc.external_signals.into_iter().collect(),
        capabilities: caps,
        components: doc.components,
        entities: doc.entities,
        relationships: doc.relationships,
        attack: doc.attack,
        resources: doc.resources,
        display: doc.display,
        default_investigator: doc.default_investigator,
    })
}

fn validate_display(
    d: &Display,
    entities: &BTreeSet<&EntityType>,
    err: &mut impl FnMut(ErrorKind, &str, String),
) {
    if let Err(e) = check_text(&d.label, MAX_LABEL_CHARS) {
        err(ErrorKind::Invalid, "display.label", e);
    }
    if let Some(s) = &d.summary
        && let Err(e) = check_text(s, MAX_TEXT_CHARS)
    {
        err(ErrorKind::Invalid, "display.summary", e);
    }
    for (t, name) in &d.entity_types {
        if !entities.contains(t) {
            err(
                ErrorKind::Reference,
                &format!("display.entity_types.{t}"),
                format!("entity type {t} is not declared in `entities`"),
            );
        }
        if let Err(e) = check_text(name, MAX_LABEL_CHARS) {
            err(ErrorKind::Invalid, &format!("display.entity_types.{t}"), e);
        }
    }
    for (name, n) in [
        ("display.filterable_fields", d.filterable_fields.len()),
        ("display.summary_metrics", d.summary_metrics.len()),
        ("display.charts", d.charts.len()),
        ("display.entity_types", d.entity_types.len()),
    ] {
        if n > MAX_DISPLAY_ITEMS {
            err(
                ErrorKind::Limit,
                name,
                format!("at most {MAX_DISPLAY_ITEMS} entries"),
            );
        }
    }
    for (i, f) in d.filterable_fields.iter().enumerate() {
        let quoted_key_ok = |k: &str| {
            !k.is_empty()
                && k.len() <= 128
                && k.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
                })
        };
        let quoted = f
            .strip_prefix("attributes[\"")
            .and_then(|r| r.strip_suffix("\"]"))
            .is_some_and(quoted_key_ok);
        let ok = quoted
            || !f.is_empty()
                && f.len() <= 128
                && f.split('.').all(|s| {
                    !s.is_empty()
                        && s.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                        })
                });
        if !ok {
            err(
                ErrorKind::Invalid,
                &format!("display.filterable_fields[{i}]"),
                format!(
                    "{f:?} must be a dotted field path of [a-z0-9_-] segments, at most 128 chars"
                ),
            );
        }
    }
    let mut ids = BTreeSet::new();
    for (i, m) in d.summary_metrics.iter().enumerate() {
        if check_local_id(&m.id).is_err() || !ids.insert(&m.id) {
            err(
                ErrorKind::Invalid,
                &format!("display.summary_metrics[{i}].id"),
                format!("{:?} must be a unique id", m.id),
            );
        }
        if let Err(e) = check_text(&m.label, MAX_LABEL_CHARS) {
            err(
                ErrorKind::Invalid,
                &format!("display.summary_metrics[{i}].label"),
                e,
            );
        }
        if m.finding_type.is_none() == m.signal.is_none() {
            err(
                ErrorKind::Invalid,
                &format!("display.summary_metrics[{i}]"),
                "give exactly one of `finding_type` or `signal`".into(),
            );
        }
    }
    for (i, c) in d.charts.iter().enumerate() {
        if let Err(e) = check_text(&c.title, MAX_TITLE_CHARS) {
            err(ErrorKind::Invalid, &format!("display.charts[{i}].title"), e);
        }
        if let Some(t) = &c.entity_type
            && !entities.contains(t)
        {
            err(
                ErrorKind::Reference,
                &format!("display.charts[{i}].entity_type"),
                format!("entity type {t} is not declared in `entities`"),
            );
        }
    }
}
