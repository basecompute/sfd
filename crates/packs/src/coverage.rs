//! Install-time coverage: given the event kinds the deployment's configured
//! sources can produce, which components of which packs can work.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sfd_contracts::{DetectorId, EventKind, PackId, SignalType};

/// One requirement: satisfied when any listed kind or signal is available.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NeedGroup {
    pub label: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<EventKind>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<SignalType>,
}

/// A component's requirements.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Needs {
    pub required: Vec<NeedGroup>,
    pub optional: Vec<NeedGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_least: Option<(usize, Vec<NeedGroup>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Detector,
    RuleSet,
    Monitor,
    Correlation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Full,
    Degraded,
    CannotRun,
}

impl CoverageStatus {
    pub fn runs(self) -> bool {
        self != CoverageStatus::CannotRun
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ComponentCoverage {
    pub component: String,
    pub kind: ComponentKind,
    pub status: CoverageStatus,
    pub plugins: Vec<DetectorId>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_required: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_optional: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub needs: Needs,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TechniqueCoverage {
    pub technique: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub covered_by: Vec<String>,
    pub not_covered_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PackCoverage {
    pub pack_id: PackId,
    pub status: CoverageStatus,
    pub missing_required_kinds: Vec<EventKind>,
    pub missing_optional_kinds: Vec<EventKind>,
    pub components: Vec<ComponentCoverage>,
    pub attack: Vec<TechniqueCoverage>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageReport {
    pub available_kinds: Vec<EventKind>,
    pub packs: Vec<PackCoverage>,
}

impl CoverageReport {
    pub fn pack(&self, id: &str) -> Option<&PackCoverage> {
        self.packs.iter().find(|p| p.pack_id.as_str() == id)
    }
}

impl PackCoverage {
    pub fn component(&self, id: &str) -> Option<&ComponentCoverage> {
        self.components.iter().find(|c| c.component == id)
    }
}

pub(crate) struct PackInput<'a> {
    pub pack_id: &'a PackId,
    pub required_kinds: &'a BTreeSet<EventKind>,
    pub optional_kinds: &'a BTreeSet<EventKind>,
    pub components: &'a [crate::plan::ComponentNeeds],
    pub attack: &'a [crate::manifest::AttackMapping],
}

fn group_ok(
    g: &NeedGroup,
    kinds: &BTreeSet<EventKind>,
    signals: &BTreeMap<SignalType, bool>,
) -> bool {
    g.kinds.iter().any(|k| kinds.contains(k))
        || g.signals
            .iter()
            .any(|s| signals.get(s).copied().unwrap_or(false))
}

fn describe(g: &NeedGroup) -> String {
    let mut parts: Vec<String> = g.kinds.iter().map(|k| format!("event kind {k}")).collect();
    parts.extend(g.signals.iter().map(|s| format!("signal {s}")));
    format!("{}: {}", g.label, parts.join(" or "))
}

type Evaluated = (CoverageStatus, Vec<String>, Vec<String>);

fn evaluate(
    n: &Needs,
    kinds: &BTreeSet<EventKind>,
    signals: &BTreeMap<SignalType, bool>,
) -> Evaluated {
    let mut missing_req = Vec::new();
    let mut missing_opt = Vec::new();
    for g in &n.required {
        if !group_ok(g, kinds, signals) {
            missing_req.push(describe(g));
        }
    }
    for g in &n.optional {
        if !group_ok(g, kinds, signals) {
            missing_opt.push(describe(g));
        }
    }
    if let Some((min, groups)) = &n.at_least {
        let missing: Vec<String> = groups
            .iter()
            .filter(|g| !group_ok(g, kinds, signals))
            .map(describe)
            .collect();
        if groups.len() - missing.len() < *min {
            missing_req.push(format!(
                "at least {min} of {} inputs needed, {} available",
                groups.len(),
                groups.len() - missing.len()
            ));
            missing_req.extend(missing);
        } else {
            missing_opt.extend(missing);
        }
    }
    let status = if !missing_req.is_empty() {
        CoverageStatus::CannotRun
    } else if !missing_opt.is_empty() {
        CoverageStatus::Degraded
    } else {
        CoverageStatus::Full
    };
    (status, missing_req, missing_opt)
}

pub(crate) fn compute(packs: &[PackInput<'_>], available: &BTreeSet<EventKind>) -> CoverageReport {
    let mut signals: BTreeMap<SignalType, bool> = BTreeMap::new();
    let total: usize = packs.iter().map(|p| p.components.len()).sum();
    let mut results: BTreeMap<(usize, usize), Evaluated> = BTreeMap::new();
    for _ in 0..=total + 1 {
        let mut changed = false;
        for (pi, p) in packs.iter().enumerate() {
            for (ci, c) in p.components.iter().enumerate() {
                let r = evaluate(&c.needs, available, &signals);
                for s in &c.produces {
                    let e = signals.entry(s.clone()).or_insert(false);
                    if r.0.runs() && !*e {
                        *e = true;
                        changed = true;
                    }
                }
                results.insert((pi, ci), r);
            }
        }
        if !changed {
            break;
        }
    }
    let mut out = Vec::new();
    for (pi, p) in packs.iter().enumerate() {
        let missing_required_kinds: Vec<EventKind> =
            p.required_kinds.difference(available).cloned().collect();
        let missing_optional_kinds: Vec<EventKind> =
            p.optional_kinds.difference(available).cloned().collect();
        let mut comps = Vec::new();
        for (ci, c) in p.components.iter().enumerate() {
            let (status, mr, mo) = results.remove(&(pi, ci)).expect("evaluated");
            comps.push(ComponentCoverage {
                component: c.component.clone(),
                kind: c.kind,
                status,
                plugins: c.plugins.clone(),
                missing_required: mr,
                missing_optional: mo,
                notes: c.notes.clone(),
                needs: c.needs.clone(),
            });
        }
        let status = if !missing_required_kinds.is_empty() {
            CoverageStatus::CannotRun
        } else if !missing_optional_kinds.is_empty()
            || comps.iter().any(|c| c.status != CoverageStatus::Full)
        {
            CoverageStatus::Degraded
        } else {
            CoverageStatus::Full
        };
        let attack = p
            .attack
            .iter()
            .map(|a| {
                let (yes, no): (Vec<&String>, Vec<&String>) = a.components.iter().partition(|c| {
                    comps
                        .iter()
                        .any(|cc| &cc.component == *c && cc.status.runs())
                });
                TechniqueCoverage {
                    technique: a.technique.clone(),
                    name: a.name.clone(),
                    covered_by: yes.into_iter().cloned().collect(),
                    not_covered_by: no.into_iter().cloned().collect(),
                }
            })
            .collect();
        out.push(PackCoverage {
            pack_id: p.pack_id.clone(),
            status,
            missing_required_kinds,
            missing_optional_kinds,
            components: comps,
            attack,
        });
    }
    CoverageReport {
        available_kinds: available.iter().cloned().collect(),
        packs: out,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DerivedKinds {
    pub signal: &'static str,
    pub prefix: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtlpKinds {
    pub fixed: BTreeSet<EventKind>,
    pub derived: Vec<DerivedKinds>,
}

impl OtlpKinds {
    pub fn may_produce(&self, kind: &EventKind) -> bool {
        self.fixed.contains(kind)
            || self.derived.iter().any(|d| {
                kind.as_str()
                    .strip_prefix(d.prefix.as_str())
                    .is_some_and(|rest| !rest.is_empty())
            })
    }

    /// True if `kind` is produced for certain whenever matching data arrives (a fixed kind).
    pub fn produces_fixed(&self, kind: &EventKind) -> bool {
        self.fixed.contains(kind)
    }
}

/// The kinds an OTLP mapping can produce (see [`OtlpKinds`]).
pub fn otlp_mapping_kinds(c: &sfd_ingest::OtlpMappingConfig) -> OtlpKinds {
    use sfd_ingest::otlp::{KindSource, KindSpec, RuleMatch};
    let mut fixed = BTreeSet::new();
    let mut derived = Vec::new();
    for (signal, default, rules) in [
        ("logs", "otel.log", &c.kind_rules.logs),
        ("spans", "otel.span", &c.kind_rules.spans),
        ("metrics", "otel.metric", &c.kind_rules.metrics),
    ] {
        let mut default_reachable = true;
        for r in rules {
            if !default_reachable {
                break;
            }
            let unconditional = r.when == RuleMatch::default();
            match &r.kind {
                KindSpec::Fixed(k) => {
                    fixed.insert(k.clone());
                    if unconditional {
                        default_reachable = false;
                    }
                }
                KindSpec::Derived(d) => {
                    let pinned: Option<Vec<String>> = match &d.from {
                        KindSource::MetricName => r.when.metric_name.clone().map(|n| vec![n]),
                        KindSource::SpanName => r.when.span_name.clone().map(|n| vec![n]),
                        KindSource::EventName => r.when.event_name.clone().map(|n| vec![n]),
                        KindSource::ScopeName => r.when.scope_name.clone().map(|n| vec![n]),
                        KindSource::Attribute(k) => pinned_values(&r.when.attributes, k),
                        KindSource::ResourceAttribute(k) => {
                            pinned_values(&r.when.resource_attributes, k)
                        }
                    };
                    if let Some(values) = pinned {
                        for v in values {
                            if let Ok(k) = EventKind::new(format!("{}{}", d.prefix, normalise(&v)))
                            {
                                fixed.insert(k);
                            }
                        }
                        if let Some(f) = &d.fallback {
                            fixed.insert(f.clone());
                        }
                        continue;
                    }
                    let mut prefix = d.prefix.clone();
                    if matches!(d.from, KindSource::MetricName)
                        && let Some(p) = &r.when.metric_name_prefix
                    {
                        prefix.push_str(&normalise(p));
                    }
                    let source = match &d.from {
                        KindSource::Attribute(k) => format!("attribute {k}"),
                        KindSource::ResourceAttribute(k) => format!("resource attribute {k}"),
                        KindSource::MetricName => "metric name".into(),
                        KindSource::SpanName => "span name".into(),
                        KindSource::EventName => "event name".into(),
                        KindSource::ScopeName => "scope name".into(),
                    };
                    derived.push(DerivedKinds {
                        signal,
                        prefix,
                        source,
                    });
                    if let Some(f) = &d.fallback {
                        fixed.insert(f.clone());
                        if unconditional {
                            default_reachable = false;
                        }
                    }
                }
            }
        }
        if default_reachable {
            fixed.insert(EventKind::new(default).expect("valid"));
        }
    }
    OtlpKinds { fixed, derived }
}

fn normalise(v: &str) -> String {
    v.chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn pinned_values(conds: &[sfd_ingest::otlp::AttrCondition], key: &str) -> Option<Vec<String>> {
    conds.iter().find(|c| c.key == key).and_then(|c| {
        c.equals
            .clone()
            .map(|e| vec![e])
            .or_else(|| c.one_of.clone())
    })
}

/// What one OTLP source mapping can feed a pack (spec 10: "validate prerequisites").
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OtlpSourceFit {
    pub pack_id: PackId,
    pub required_producible: Vec<EventKind>,
    pub required_missing: Vec<EventKind>,
    pub optional_producible: Vec<EventKind>,
    pub data_dependent: Vec<EventKind>,
    pub feeds_none_required: bool,
}

/// How well an OTLP mapping fits a pack's declared event kinds.
pub fn otlp_source_fit(
    pack_id: &PackId,
    required: &BTreeSet<EventKind>,
    optional: &BTreeSet<EventKind>,
    kinds: &OtlpKinds,
) -> OtlpSourceFit {
    let (rp, rm): (Vec<EventKind>, Vec<EventKind>) =
        required.iter().cloned().partition(|k| kinds.may_produce(k));
    let op: Vec<EventKind> = optional
        .iter()
        .filter(|k| kinds.may_produce(k))
        .cloned()
        .collect();
    let data_dependent = rp
        .iter()
        .chain(&op)
        .filter(|k| !kinds.produces_fixed(k))
        .cloned()
        .collect();
    OtlpSourceFit {
        pack_id: pack_id.clone(),
        feeds_none_required: rp.is_empty() && !required.is_empty(),
        required_producible: rp,
        required_missing: rm,
        optional_producible: op,
        data_dependent,
    }
}
