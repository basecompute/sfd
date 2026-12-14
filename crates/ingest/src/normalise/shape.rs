//! Record shaping before mapping: the mapping keys `unwrap`, `decode`, `split`, `derive` and
//! `rules` (used by the native presets, see [`crate::presets`], and available to any mapping).

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    AttributeSelection, EntityMapping, EventTimeMapping, FieldPath, IdentityConfig, KindMapping,
    NormaliseError,
};
use crate::limits::RecordLimits;

/// `unwrap`: see the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnwrapRule {
    /// Where the single key is stored (e.g. `_path` for zeek-kafka records).
    pub key_into: String,
}

/// One `decode` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecodeStep {
    /// The string field to parse.
    pub field: FieldPath,
    /// What the string holds.
    pub format: DecodeFormat,
    /// Top-level key for the parsed object. Absent: the parsed object becomes the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub into: Option<String>,
    /// Keep the source string next to the parsed object (default: removed).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_source: bool,
    /// A string that does not parse leaves the record as it is instead of rejecting it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
}

/// What a `decode` step parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecodeFormat {
    /// A JSON document.
    Json,
    /// ArcSight CEF (see `formats::cef`).
    Cef,
    /// QRadar LEEF 1.0/2.0 (see `formats::leef`).
    Leef,
}

/// `split`: see the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SplitRule {
    /// Array fields that hold several records, tried in order.
    #[schemars(length(min = 1))]
    pub fields: Vec<FieldPath>,
    /// Top-level keys of the enclosing record copied into every element (unless the element
    /// has them), e.g. an osquery snapshot's `name` and `hostIdentifier`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherit: Vec<String>,
    /// Put each element under this key of the new record (with the inherited keys) instead of
    /// using it as the record (osquery snapshot rows become `columns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_into: Option<String>,
}

/// One `derive` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Derive {
    /// The top-level key to set.
    pub key: String,
    /// Candidate fields; the first present, non-null one is used.
    #[schemars(length(min = 1))]
    pub from: Vec<FieldPath>,
    /// How the value is transformed.
    #[serde(default, skip_serializing_if = "Transform::is_none")]
    pub transform: Transform,
    /// Join every present `from` value (as text) with this separator instead of taking the
    /// first (e.g. `<namespace>/<pod>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<String>,
    /// When the value is an array of objects, take this key of each (CloudTrail
    /// `resources[].ARN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pluck: Option<String>,
}

/// A `derive` transform.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    /// The value as it is.
    #[default]
    None,
    /// A string lower-cased (other values unchanged).
    Lowercase,
    /// A string, number or boolean as a string.
    Text,
    /// A string of decimal digits as an integer (numbers unchanged).
    Integer,
}

impl Transform {
    fn is_none(&self) -> bool {
        *self == Transform::None
    }
}

/// One `rules` entry.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MappingRule {
    /// Conditions that must all hold (none: always).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<Condition>,
    /// Matching records produce no event and no rejection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop: bool,
    /// The kind for matching records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<KindMapping>,
    /// The event time for matching records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_time: Option<EventTimeMapping>,
    /// The entities for matching records (replaces the mapping's list).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entities: Option<Vec<EntityMapping>>,
    /// The attributes for matching records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<AttributeSelection>,
    /// The identity for matching records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityConfig>,
}

/// A rule condition on a field; exactly one of `equals`, `one_of`, `present`, `prefix`.
/// Values compare as text: strings verbatim, numbers and booleans in their JSON form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// The field tested.
    pub field: FieldPath,
    /// The field's value equals this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<String>,
    /// The field's value is one of these.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<String>>,
    /// The field is present and not null (true), or absent or null (false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    /// The field's value starts with this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

impl Condition {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let n = [
            self.equals.is_some(),
            self.one_of.is_some(),
            self.present.is_some(),
            self.prefix.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if n != 1 {
            return Err(format!(
                "condition on {} needs exactly one of equals, one_of, present, prefix",
                self.field
            ));
        }
        Ok(())
    }

    fn holds(&self, record: &Value) -> bool {
        let v = self.field.lookup(record).filter(|v| !v.is_null());
        if let Some(p) = self.present {
            return v.is_some() == p;
        }
        let Some(text) = v.and_then(as_text) else {
            return false;
        };
        if let Some(e) = &self.equals {
            return text == *e;
        }
        if let Some(set) = &self.one_of {
            return set.iter().any(|s| *s == text);
        }
        if let Some(p) = &self.prefix {
            return text.starts_with(p.as_str());
        }
        false
    }
}

/// A scalar as text (strings verbatim, numbers and booleans in JSON form).
pub(crate) fn as_text(v: &Value) -> Option<Cow<'_, str>> {
    match v {
        Value::String(s) => Some(Cow::Borrowed(s)),
        Value::Number(n) => Some(Cow::Owned(n.to_string())),
        Value::Bool(b) => Some(Cow::Owned(b.to_string())),
        _ => None,
    }
}

/// The first rule whose conditions hold.
pub(crate) fn select<'r>(rules: &'r [MappingRule], record: &Value) -> Option<&'r MappingRule> {
    rules
        .iter()
        .find(|r| r.when.iter().all(|c| c.holds(record)))
}

fn reject<T>(s: impl Into<String>) -> Result<T, NormaliseError> {
    Err(NormaliseError(s.into()))
}

/// Applies `unwrap`, `decode`, `split` and `derive` (see the module docs).
pub(crate) fn expand<'a>(
    record: &'a Value,
    m: &super::MappingConfig,
) -> Result<Vec<Result<Cow<'a, Value>, NormaliseError>>, NormaliseError> {
    if m.unwrap.is_none() && m.decode.is_empty() && m.split.is_none() && m.derive.is_empty() {
        return Ok(vec![Ok(Cow::Borrowed(record))]);
    }
    let mut rec = record.clone();
    if let Some(u) = &m.unwrap {
        unwrap(&mut rec, u);
    }
    for step in &m.decode {
        decode(&mut rec, step, &m.limits)?;
    }
    let parts: Vec<Value> = match &m.split {
        Some(s) => match s.fields.iter().find_map(|f| match f.lookup(&rec) {
            Some(Value::Array(items)) => Some(items.clone()),
            _ => None,
        }) {
            Some(items) => items
                .into_iter()
                .map(|e| split_element(&rec, e, s))
                .collect(),
            None => vec![rec],
        },
        None => vec![rec],
    };
    Ok(parts
        .into_iter()
        .enumerate()
        .map(|(i, mut r)| {
            if !r.is_object() {
                return reject(format!("element {i} is not an object"));
            }
            for d in &m.derive {
                derive(&mut r, d);
            }
            m.limits.check(&r).map_err(NormaliseError)?;
            Ok(Cow::Owned(r))
        })
        .collect())
}

fn split_element(parent: &Value, element: Value, s: &SplitRule) -> Value {
    if s.inherit.is_empty() && s.element_into.is_none() {
        return element;
    }
    let mut out = match (&s.element_into, element) {
        (Some(key), e) => {
            let mut m = serde_json::Map::new();
            m.insert(key.clone(), e);
            m
        }
        (None, Value::Object(m)) => m,
        (None, other) => return other,
    };
    if let Value::Object(p) = parent {
        for k in &s.inherit {
            if let Some(v) = p.get(k)
                && !out.contains_key(k)
            {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(out)
}

fn unwrap(rec: &mut Value, u: &UnwrapRule) {
    let Value::Object(map) = rec else {
        return;
    };
    if map.len() != 1 {
        return;
    }
    let Some((key, Value::Object(_))) = map.iter().next() else {
        return;
    };
    let key = key.clone();
    let Some(Value::Object(mut inner)) = map.remove(&key) else {
        return;
    };
    inner
        .entry(u.key_into.clone())
        .or_insert_with(|| Value::String(key));
    *rec = Value::Object(inner);
}

fn decode(rec: &mut Value, step: &DecodeStep, limits: &RecordLimits) -> Result<(), NormaliseError> {
    let Some(v) = step.field.lookup(rec) else {
        return Ok(());
    };
    let Value::String(text) = v else {
        if step.optional || v.is_null() {
            return Ok(());
        }
        return reject(format!("{} is not a string", step.field));
    };
    let bounds = crate::formats::Bounds::within(limits);
    let parsed: Result<Value, String> = match step.format {
        DecodeFormat::Json => {
            if text.len() > bounds.max_input_bytes {
                Err(format!("longer than {} bytes", bounds.max_input_bytes))
            } else {
                serde_json::from_str(text).map_err(|e| e.to_string())
            }
        }
        DecodeFormat::Cef => crate::formats::cef::parse(text, &bounds).map(Value::Object),
        DecodeFormat::Leef => crate::formats::leef::parse(text, &bounds).map(Value::Object),
    };
    let parsed = match parsed {
        Ok(p) => p,
        Err(_) if step.optional => return Ok(()),
        Err(e) => {
            return reject(format!(
                "{} is not {}: {e}",
                step.field,
                match step.format {
                    DecodeFormat::Json => "JSON",
                    DecodeFormat::Cef => "CEF",
                    DecodeFormat::Leef => "LEEF",
                }
            ));
        }
    };
    if !step.keep_source {
        step.field.remove(rec);
    }
    match (&step.into, parsed) {
        (Some(key), p) => {
            if let Value::Object(map) = rec {
                map.insert(key.clone(), p);
            }
        }
        (None, Value::Object(obj)) => {
            *rec = Value::Object(obj);
        }
        (None, _) if step.optional => {}
        (None, _) => return reject(format!("{} does not hold an object", step.field)),
    }
    Ok(())
}

fn derive(rec: &mut Value, d: &Derive) {
    let v = match &d.join {
        Some(sep) => {
            let parts: Vec<String> = d
                .from
                .iter()
                .filter_map(|f| f.lookup(rec).and_then(as_text))
                .filter(|t| !t.is_empty())
                .map(|t| t.into_owned())
                .collect();
            if parts.is_empty() {
                return;
            }
            Value::String(parts.join(sep))
        }
        None => match d
            .from
            .iter()
            .find_map(|f| f.lookup(rec).filter(|v| !v.is_null()))
        {
            Some(v) => v.clone(),
            None => return,
        },
    };
    let v = match (&d.pluck, v) {
        (Some(key), Value::Array(items)) => Value::Array(
            items
                .iter()
                .filter_map(|i| i.get(key).filter(|v| !v.is_null()).cloned())
                .collect(),
        ),
        (_, v) => v,
    };
    let v = match (d.transform, v) {
        (Transform::Lowercase, Value::String(s)) => Value::String(s.to_lowercase()),
        (Transform::Text, v) => match as_text(&v) {
            Some(t) => Value::String(t.into_owned()),
            None => v,
        },
        (Transform::Integer, Value::String(s)) => match s.trim().parse::<i64>() {
            Ok(n) => Value::from(n),
            Err(_) => Value::String(s),
        },
        (_, v) => v,
    };
    if let Value::Object(map) = rec {
        map.insert(d.key.clone(), v);
    }
}

/// Validation of the shaping keys.
pub(crate) fn validate(m: &super::MappingConfig) -> Result<(), String> {
    if m.decode.len() > 8 {
        return Err("at most 8 decode steps".into());
    }
    if m.derive.len() > 256 {
        return Err("at most 256 derive entries".into());
    }
    if m.rules.len() > 256 {
        return Err("at most 256 rules".into());
    }
    for d in &m.derive {
        if d.key.is_empty() || d.from.is_empty() {
            return Err("derive entries need a key and at least one from field".into());
        }
    }
    if let Some(s) = &m.split
        && s.fields.is_empty()
    {
        return Err("split.fields must not be empty".into());
    }
    for (i, r) in m.rules.iter().enumerate() {
        for c in &r.when {
            c.validate().map_err(|e| format!("rules[{i}]: {e}"))?;
        }
        if let Some(t) = &r.event_time {
            super::validate_time(t).map_err(|e| format!("rules[{i}].{e}"))?;
        }
        if let Some(k) = &r.kind {
            super::validate_kind(k).map_err(|e| format!("rules[{i}].{e}"))?;
        }
        if let Some(id) = &r.identity {
            super::validate_identity(id).map_err(|e| format!("rules[{i}].{e}"))?;
        }
    }
    Ok(())
}
