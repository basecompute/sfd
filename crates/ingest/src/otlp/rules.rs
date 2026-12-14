//! Kind rules and attribute layout for OTLP events (additive configuration: with no rules and the
//! default `nested` layout, events are exactly what they were before these existed).

use std::collections::BTreeMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sfd_contracts::EventKind;

use super::mapping::Signal;
use crate::normalise::EVENT_TIME_SOURCE_ATTR;

/// Ordered kind rules per signal.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct KindRules {
    /// Rules for log records, first match wins.
    #[schemars(!skip_serializing_if)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<KindRule>,
    /// Rules for spans, first match wins.
    #[schemars(!skip_serializing_if)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub spans: Vec<KindRule>,
    /// Rules for metric data points, first match wins.
    #[schemars(!skip_serializing_if)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<KindRule>,
}

impl KindRules {
    pub fn is_empty(&self) -> bool {
        self.logs.is_empty() && self.spans.is_empty() && self.metrics.is_empty()
    }

    pub(crate) fn for_signal(&self, s: Signal) -> &[KindRule] {
        match s {
            Signal::Logs => &self.logs,
            Signal::Traces => &self.spans,
            Signal::Metrics => &self.metrics,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        for (signal, rules) in [
            (Signal::Logs, &self.logs),
            (Signal::Traces, &self.spans),
            (Signal::Metrics, &self.metrics),
        ] {
            if rules.len() > 256 {
                return Err("at most 256 kind rules per signal".into());
            }
            for (i, r) in rules.iter().enumerate() {
                r.validate(signal)
                    .map_err(|e| format!("kind_rules.{}[{i}]: {e}", signal.rules_key()))?;
            }
        }
        Ok(())
    }
}

/// Attribute layout of an OTLP event.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// Record attributes under `attributes` (the default).
    #[default]
    Nested,
    /// Record attributes at the top level (keys that clash with structural keys stay under
    /// `attributes`); spans also get start_time, end_time, duration_ms and status, metrics
    /// their unit.
    Flat,
}

impl Layout {
    pub fn is_nested(&self) -> bool {
        *self == Layout::Nested
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KindRule {
    /// Conditions that must all hold for the rule to apply (empty: always).
    #[serde(rename = "match", default)]
    pub when: RuleMatch,
    /// A fixed kind, or {from, prefix, fallback} to derive it from an attribute or a name.
    pub kind: KindSpec,
    /// Overrides the config-level `layout` for matching items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<Layout>,
    /// Keep only these top-level attribute keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<Vec<String>>,
    /// Remove these top-level attribute keys.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Metrics only: the attribute name for a gauge/sum point's value (default `value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_field: Option<String>,
    /// Metrics only: merge matching points into one sample event (see module docs).
    #[schemars(
        description = "Metrics only (requires value_field): gauge and sum points of one export request with the same kind, resource, timestamp and values of these data-point attributes become one event, each point's value under its value_field. Identity is content."
    )]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_by: Option<Vec<String>>,
}

impl KindRule {
    fn validate(&self, signal: Signal) -> Result<(), String> {
        let m = &self.when;
        if signal != Signal::Metrics
            && (m.metric_name.is_some()
                || m.metric_name_prefix.is_some()
                || self.value_field.is_some()
                || self.merge_by.is_some())
        {
            return Err(
                "metric_name, metric_name_prefix, value_field and merge_by apply to metrics only"
                    .into(),
            );
        }
        if signal != Signal::Traces && m.span_name.is_some() {
            return Err("span_name applies to spans only".into());
        }
        if signal != Signal::Logs && m.event_name.is_some() {
            return Err("event_name applies to logs only".into());
        }
        if self.merge_by.is_some() && self.value_field.is_none() {
            return Err("merge_by requires value_field".into());
        }
        if self.value_field.as_deref() == Some("") {
            return Err("value_field must not be empty".into());
        }
        if let KindSpec::Derived(d) = &self.kind
            && !d.prefix.is_empty()
            && EventKind::new(format!("{}x", d.prefix)).is_err()
        {
            return Err(format!(
                "kind prefix {:?} is not valid in an event kind",
                d.prefix
            ));
        }
        for c in m.attributes.iter().chain(&m.resource_attributes) {
            if c.key.is_empty() {
                return Err("attribute condition key must not be empty".into());
            }
        }
        Ok(())
    }
}

/// Conditions of a kind rule; all must hold.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RuleMatch {
    /// Metrics only: the metric name, exactly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metric_name: Option<String>,
    /// Metrics only: a prefix of the metric name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metric_name_prefix: Option<String>,
    /// Spans only: the span name, exactly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_name: Option<String>,
    /// Logs only: the log record's event name, exactly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_name: Option<String>,
    /// The instrumentation scope name, exactly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_name: Option<String>,
    /// Conditions on the record's own attributes.
    #[schemars(!skip_serializing_if)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<AttrCondition>,
    /// Conditions on the resource attributes.
    #[schemars(!skip_serializing_if)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resource_attributes: Vec<AttrCondition>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttrCondition {
    /// The attribute key.
    pub key: String,
    /// The value must equal this (compared as text). With neither equals nor one_of, the
    /// attribute must merely be present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<String>,
    /// The value must be one of these (compared as text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<String>>,
}

impl AttrCondition {
    fn holds(&self, attrs: &Map<String, Value>) -> bool {
        let Some(v) = attrs.get(&self.key).filter(|v| !v.is_null()) else {
            return false;
        };
        if self.equals.is_none() && self.one_of.is_none() {
            return true;
        }
        let Some(text) = scalar_text(v) else {
            return false;
        };
        self.equals.as_deref().is_none_or(|e| e == text)
            && self.one_of.as_ref().is_none_or(|set| set.contains(&text))
    }
}

/// A fixed kind, or one derived from the item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum KindSpec {
    Fixed(#[schemars(schema_with = "crate::schema::event_kind")] EventKind),
    Derived(DerivedKind),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DerivedKind {
    /// Where the value comes from: {attribute: key}, {resource_attribute: key}, metric_name,
    /// span_name, event_name or scope_name.
    pub from: KindSource,
    /// Prepended to the normalised value, e.g. genai.
    #[serde(default)]
    pub prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::opt_event_kind")]
    pub fallback: Option<EventKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KindSource {
    Attribute(String),
    ResourceAttribute(String),
    MetricName,
    SpanName,
    EventName,
    ScopeName,
}

/// What a rule can look at, besides the attribute maps.
#[derive(Debug, Default)]
pub(crate) struct ItemInfo<'a> {
    pub scope_name: &'a str,
    pub metric_name: Option<&'a str>,
    pub span_name: Option<&'a str>,
    pub event_name: Option<&'a str>,
    pub unit: Option<&'a str>,
    pub start_nanos: u64,
    pub end_nanos: u64,
    pub number_value: Option<Value>,
}

pub(crate) fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

impl RuleMatch {
    pub(crate) fn holds(
        &self,
        info: &ItemInfo<'_>,
        resource: &Map<String, Value>,
        record: &Map<String, Value>,
    ) -> bool {
        let eq = |want: &Option<String>, got: Option<&str>| {
            want.as_deref().is_none_or(|w| got == Some(w))
        };
        eq(&self.metric_name, info.metric_name)
            && self
                .metric_name_prefix
                .as_deref()
                .is_none_or(|p| info.metric_name.is_some_and(|n| n.starts_with(p)))
            && eq(&self.span_name, info.span_name)
            && eq(&self.event_name, info.event_name)
            && eq(&self.scope_name, Some(info.scope_name))
            && self.attributes.iter().all(|c| c.holds(record))
            && self.resource_attributes.iter().all(|c| c.holds(resource))
    }
}

/// Normalises a derived value into the `EventKind` alphabet (see module docs).
pub fn normalise_kind_value(prefix: &str, raw: &str) -> Option<EventKind> {
    if raw.len() > 128 {
        return None;
    }
    let mapped: String = raw
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let joined = mapped
        .split('.')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(".");
    if joined.is_empty() {
        return None;
    }
    EventKind::new(format!("{prefix}{joined}")).ok()
}

impl KindRule {
    pub(crate) fn kind(
        &self,
        info: &ItemInfo<'_>,
        resource: &Map<String, Value>,
        record: &Map<String, Value>,
        default: &EventKind,
    ) -> EventKind {
        match &self.kind {
            KindSpec::Fixed(k) => k.clone(),
            KindSpec::Derived(d) => {
                let raw = match &d.from {
                    KindSource::Attribute(k) => record.get(k).and_then(scalar_text),
                    KindSource::ResourceAttribute(k) => resource.get(k).and_then(scalar_text),
                    KindSource::MetricName => info.metric_name.map(str::to_owned),
                    KindSource::SpanName => info.span_name.map(str::to_owned),
                    KindSource::EventName => info.event_name.map(str::to_owned),
                    KindSource::ScopeName => Some(info.scope_name.to_owned()),
                };
                raw.and_then(|r| normalise_kind_value(&d.prefix, &r))
                    .or_else(|| d.fallback.clone())
                    .unwrap_or_else(|| default.clone())
            }
        }
    }
}

fn autosi(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

fn nanos_time(n: u64) -> Option<DateTime<Utc>> {
    i64::try_from(n)
        .ok()
        .filter(|n| *n > 0)
        .map(DateTime::<Utc>::from_timestamp_nanos)
}

/// Applies layout, `value_field`, `include` and `exclude` to a nested item.
pub(crate) fn shape(
    mut flat: Map<String, Value>,
    signal: Signal,
    layout: Layout,
    rule: Option<&KindRule>,
    info: &ItemInfo<'_>,
) -> Map<String, Value> {
    if layout == Layout::Flat {
        let record = match flat.remove("attributes") {
            Some(Value::Object(m)) => m,
            _ => Map::new(),
        };
        match signal {
            Signal::Traces => {
                if let Some(s) = nanos_time(info.start_nanos) {
                    flat.insert("start_time".into(), autosi(s).into());
                }
                if let Some(e) = nanos_time(info.end_nanos) {
                    flat.insert("end_time".into(), autosi(e).into());
                }
                if let Some(ns) = flat.get("duration_ns").and_then(Value::as_u64) {
                    flat.insert("duration_ms".into(), (ns / 1_000_000).into());
                }
                if !flat.contains_key("status") {
                    let mut s = Map::new();
                    s.insert("code".into(), "unset".into());
                    flat.insert("status".into(), Value::Object(s));
                }
            }
            Signal::Metrics => {
                if let Some(u) = info.unit.filter(|u| !u.is_empty()) {
                    flat.insert("unit".into(), u.into());
                }
            }
            Signal::Logs => {}
        }
        let mut shadowed = Map::new();
        for (k, v) in record {
            if k == "attributes" || flat.contains_key(&k) {
                shadowed.insert(k, v);
            } else {
                flat.insert(k, v);
            }
        }
        if !shadowed.is_empty() {
            flat.insert("attributes".into(), Value::Object(shadowed));
        }
    }
    if let Some(rule) = rule {
        if let (Some(field), Some(_)) = (&rule.value_field, &info.number_value)
            && let Some(v) = flat.remove("value")
        {
            flat.insert(field.clone(), v);
        }
        select(&mut flat, rule);
    }
    flat
}

/// `include` then `exclude`.
pub(crate) fn select(flat: &mut Map<String, Value>, rule: &KindRule) {
    if let Some(keep) = &rule.include {
        flat.retain(|k, _| k == EVENT_TIME_SOURCE_ATTR || keep.iter().any(|x| x == k));
    }
    for k in &rule.exclude {
        flat.remove(k);
    }
}

/// Points waiting to be merged into samples, keyed deterministically.
#[derive(Default)]
pub(crate) struct Merges {
    pub groups: BTreeMap<String, MergeGroup>,
}

pub(crate) struct MergeGroup {
    pub first: crate::metrics::RecordLocation,
    pub kind: EventKind,
    pub time_nanos: u64,
    pub resource: Map<String, Value>,
    pub scope: Value,
    pub keys: Map<String, Value>,
    pub fields: Map<String, Value>,
    pub rule: KindRule,
}

impl Merges {
    /// Adds one point.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add(
        &mut self,
        loc: crate::metrics::RecordLocation,
        kind: EventKind,
        rule: &KindRule,
        info: &ItemInfo<'_>,
        time_nanos: u64,
        resource: &Map<String, Value>,
        scope: Value,
        record: &Map<String, Value>,
    ) -> Result<(), String> {
        let (Some(field), Some(by)) = (&rule.value_field, &rule.merge_by) else {
            return Err("not a merge rule".into());
        };
        let Some(value) = &info.number_value else {
            return Err("only gauge and sum points can be merged into a sample".into());
        };
        let mut keys = Map::new();
        for k in by {
            if let Some(v) = record.get(k) {
                keys.insert(k.clone(), v.clone());
            }
        }
        let canon = |m: &Map<String, Value>| {
            sfd_contracts::canonical::canonical_json(&Value::Object(m.clone()))
        };
        let key = format!(
            "{kind}\u{0}{time_nanos:020}\u{0}{}\u{0}{}",
            canon(resource),
            canon(&keys)
        );
        let group = self.groups.entry(key).or_insert_with(|| MergeGroup {
            first: loc,
            kind,
            time_nanos,
            resource: resource.clone(),
            scope,
            keys,
            fields: Map::new(),
            rule: rule.clone(),
        });
        if group.fields.contains_key(field) {
            return Err(format!("sample already has field {field}"));
        }
        group.fields.insert(field.clone(), value.clone());
        Ok(())
    }
}

impl MergeGroup {
    /// The flat attribute object of the merged sample.
    pub(crate) fn flat(&self) -> Map<String, Value> {
        let mut flat = Map::new();
        flat.insert("resource".into(), Value::Object(self.resource.clone()));
        flat.insert("scope".into(), self.scope.clone());
        for (k, v) in self.keys.iter().chain(&self.fields) {
            if k != "resource" && k != "scope" {
                flat.insert(k.clone(), v.clone());
            }
        }
        select(&mut flat, &self.rule);
        flat
    }
}

impl Signal {
    fn rules_key(self) -> &'static str {
        match self {
            Signal::Logs => "logs",
            Signal::Traces => "spans",
            Signal::Metrics => "metrics",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_value_normalisation() {
        let k = |p: &str, r: &str| normalise_kind_value(p, r).map(|k| k.to_string());
        assert_eq!(k("genai.", "chat").as_deref(), Some("genai.chat"));
        assert_eq!(
            k("", "inference.throughput").as_deref(),
            Some("inference.throughput")
        );
        assert_eq!(
            k("", "DCGM_FI_DEV_GPU_TEMP").as_deref(),
            Some("dcgm_fi_dev_gpu_temp")
        );
        assert_eq!(k("x.", "A..B ").as_deref(), Some("x.a.b_"));
        assert_eq!(k("x.", "tokens/s").as_deref(), Some("x.tokens_s"));
        assert_eq!(k("x.", "..."), None);
        assert_eq!(k("x.", &"a".repeat(200)), None);
    }
}
