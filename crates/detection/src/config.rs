//! Shared configuration vocabulary: durations, field paths, key specifications, filters and the
//! configuration error type.

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use sfd_contracts::common::EntityRef;
use sfd_contracts::{EntityType, Event};

use crate::sketch::stable_hash;

/// A configuration error, naming the field it concerns.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {message}")]
pub struct ConfigError {
    pub field: String,
    pub message: String,
}

impl ConfigError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Deserialises a config from JSON, reporting the path of the field that failed.
pub fn from_json<T: serde::de::DeserializeOwned>(
    value: &serde_json::Value,
) -> Result<T, ConfigError> {
    serde_path_to_error::deserialize::<_, T>(value).map_err(|e| {
        let path = e.path().to_string();
        let inner = e.into_inner().to_string();
        let field = match (
            extract_backticked(&inner, "unknown field `"),
            extract_backticked(&inner, "missing field `"),
        ) {
            (Some(f), _) | (None, Some(f)) => {
                if path == "." {
                    f
                } else if path == f || path.ends_with(&format!(".{f}")) {
                    path
                } else {
                    format!("{path}.{f}")
                }
            }
            _ => path,
        };
        ConfigError::new(field, inner)
    })
}

fn extract_backticked(msg: &str, prefix: &str) -> Option<String> {
    let rest = msg.strip_prefix(prefix)?;
    let end = rest.find('`')?;
    Some(rest[..end].to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(into = "String")]
pub struct DurationSpec(pub i64);

impl DurationSpec {
    pub const fn millis(ms: i64) -> Self {
        Self(ms)
    }
    pub const fn secs(s: i64) -> Self {
        Self(s * 1000)
    }
    pub const fn mins(m: i64) -> Self {
        Self(m * 60_000)
    }
    pub const fn hours(h: i64) -> Self {
        Self(h * 3_600_000)
    }
    pub const fn days(d: i64) -> Self {
        Self(d * 86_400_000)
    }
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("empty duration".into());
        }
        let mut total: i64 = 0;
        let mut rest = s;
        while !rest.is_empty() {
            let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0 {
                return Err(format!("invalid duration {s:?}: expected a number"));
            }
            let n: i64 = rest[..digits]
                .parse()
                .map_err(|_| format!("invalid duration {s:?}"))?;
            rest = &rest[digits..];
            let unit_len = rest.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
            let unit = &rest[..unit_len];
            rest = &rest[unit_len..];
            let ms = match unit {
                "ms" => 1,
                "s" => 1000,
                "m" => 60_000,
                "h" => 3_600_000,
                "d" => 86_400_000,
                "w" => 604_800_000,
                "" => {
                    return Err(format!(
                        "invalid duration {s:?}: missing unit (ms, s, m, h, d, w)"
                    ));
                }
                u => return Err(format!("invalid duration {s:?}: unknown unit {u:?}")),
            };
            total = n
                .checked_mul(ms)
                .and_then(|v| total.checked_add(v))
                .ok_or_else(|| format!("duration {s:?} is too large"))?;
        }
        Ok(Self(total))
    }
}

impl fmt::Display for DurationSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.0;
        for (unit, len) in [
            ("d", 86_400_000),
            ("h", 3_600_000),
            ("m", 60_000),
            ("s", 1000),
        ] {
            if ms != 0 && ms % len == 0 {
                return write!(f, "{}{unit}", ms / len);
            }
        }
        write!(f, "{ms}ms")
    }
}

impl From<DurationSpec> for String {
    fn from(d: DurationSpec) -> String {
        d.to_string()
    }
}

impl<'de> Deserialize<'de> for DurationSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Secs(u64),
            Text(String),
        }
        match Raw::deserialize(d)? {
            Raw::Secs(s) => i64::try_from(s)
                .ok()
                .and_then(|s| s.checked_mul(1000))
                .map(DurationSpec)
                .ok_or_else(|| serde::de::Error::custom("duration is too large")),
            Raw::Text(t) => DurationSpec::parse(&t).map_err(serde::de::Error::custom),
        }
    }
}

impl JsonSchema for DurationSpec {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Duration".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Duration such as `30s`, `15m`, `1h`, `7d` or `1h30m`; a number is seconds.",
            "oneOf": [
                {"type": "string", "pattern": "^([0-9]+(ms|s|m|h|d|w))+$"},
                {"type": "integer", "minimum": 0}
            ]
        })
    }
}

/// A path to a value inside an event.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FieldPath {
    text: String,
    root: FieldRoot,
    segments: Vec<Segment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FieldRoot {
    Attributes,
    Payload,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Segment {
    Plain(String),
    Quoted(String),
}

impl Segment {
    fn key(&self) -> &str {
        match self {
            Segment::Plain(k) | Segment::Quoted(k) => k,
        }
    }
}

impl FieldPath {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("empty field path".into());
        }
        if s.contains('[') {
            return Self::parse_bracketed(s);
        }
        let parts: Vec<&str> = s.split('.').collect();
        if parts.iter().any(|p| p.is_empty()) {
            return Err(format!("invalid field path {s:?}: empty segment"));
        }
        let (root, rest) = match parts[0] {
            "attributes" => (FieldRoot::Attributes, &parts[1..]),
            "payload" => (FieldRoot::Payload, &parts[1..]),
            _ => (FieldRoot::Attributes, &parts[..]),
        };
        if rest.is_empty() && root == FieldRoot::Attributes {
            return Err(format!("invalid field path {s:?}: names no attribute"));
        }
        Ok(Self {
            text: s.to_string(),
            root,
            segments: rest.iter().map(|p| Segment::Plain(p.to_string())).collect(),
        })
    }

    fn parse_bracketed(s: &str) -> Result<Self, String> {
        let chars: Vec<char> = s.chars().collect();
        let err =
            |pos: usize, msg: &str| format!("invalid field path {s:?} at position {pos}: {msg}");
        let starts_with_word = |w: &str| {
            let n = w.chars().count();
            chars.len() >= n
                && chars[..n].iter().copied().eq(w.chars())
                && matches!(chars.get(n), None | Some('.') | Some('['))
        };
        let (root, mut i) = if starts_with_word("attributes") {
            (FieldRoot::Attributes, "attributes".len())
        } else if starts_with_word("payload") {
            (FieldRoot::Payload, "payload".len())
        } else {
            (FieldRoot::Attributes, usize::MAX)
        };
        let mut segments = Vec::new();
        let mut expect_segment_start = i == usize::MAX;
        if expect_segment_start {
            i = 0;
        }
        while i < chars.len() || expect_segment_start {
            let c = chars.get(i).copied();
            match (c, expect_segment_start) {
                (Some('['), _) => {
                    let open = i;
                    i += 1;
                    let quote = match chars.get(i) {
                        Some(q @ ('"' | '\'')) => *q,
                        _ => return Err(err(i, "expected a quoted key after `[`")),
                    };
                    i += 1;
                    let mut key = String::new();
                    loop {
                        match chars.get(i) {
                            None => return Err(err(open, "unterminated quoted key")),
                            Some('\\') => {
                                i += 1;
                                match chars.get(i) {
                                    Some(c) if c.is_control() => {
                                        return Err(err(i, "control character in quoted key"));
                                    }
                                    Some(c) => key.push(*c),
                                    None => {
                                        return Err(err(
                                            i - 1,
                                            "unterminated escape in quoted key",
                                        ));
                                    }
                                }
                            }
                            Some(c) if *c == quote => break,
                            Some(c) if c.is_control() => {
                                return Err(err(i, "control character in quoted key"));
                            }
                            Some(c) => key.push(*c),
                        }
                        i += 1;
                    }
                    i += 1;
                    if chars.get(i) != Some(&']') {
                        return Err(err(i, "expected `]` after the quoted key"));
                    }
                    i += 1;
                    if key.is_empty() {
                        return Err(err(open, "empty quoted key"));
                    }
                    segments.push(Segment::Quoted(key));
                    expect_segment_start = false;
                }
                (Some('.'), false) => {
                    i += 1;
                    let start = i;
                    while i < chars.len() && chars[i] != '.' && chars[i] != '[' {
                        i += 1;
                    }
                    if i == start {
                        return Err(err(start, "empty segment"));
                    }
                    segments.push(Segment::Plain(chars[start..i].iter().collect()));
                }
                (_, true) => {
                    let start = i;
                    while i < chars.len() && chars[i] != '.' && chars[i] != '[' {
                        i += 1;
                    }
                    if i == start {
                        return Err(err(start, "empty segment"));
                    }
                    segments.push(Segment::Plain(chars[start..i].iter().collect()));
                    expect_segment_start = false;
                }
                (Some(c), false) => {
                    return Err(err(i, &format!("unexpected `{c}`: expected `.` or `[`")));
                }
                (None, false) => break,
            }
        }
        if segments.is_empty() && root == FieldRoot::Attributes {
            return Err(format!("invalid field path {s:?}: names no attribute"));
        }
        Ok(Self {
            text: s.to_string(),
            root,
            segments,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The JSON value at this path, if present.
    pub fn lookup<'e>(&self, event: &'e Event) -> Option<&'e serde_json::Value> {
        let mut segs = self.segments.iter();
        let mut cur: &serde_json::Value = match self.root {
            FieldRoot::Attributes => event.attributes.get(segs.next()?.key())?,
            FieldRoot::Payload => event.payload.as_ref()?,
        };
        for seg in segs {
            cur = match (cur, seg) {
                (serde_json::Value::Object(m), _) => m.get(seg.key())?,
                (serde_json::Value::Array(a), Segment::Plain(k)) => {
                    a.get(k.parse::<usize>().ok()?)?
                }
                _ => return None,
            };
        }
        Some(cur)
    }

    /// A finite number at this path.
    pub fn number(&self, event: &Event) -> Option<f64> {
        self.lookup(event)?.as_f64().filter(|v| v.is_finite())
    }

    pub fn scalar_text(&self, event: &Event) -> Option<String> {
        scalar_text(self.lookup(event)?)
    }
}

pub(crate) fn scalar_text(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

impl<'de> Deserialize<'de> for FieldPath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        FieldPath::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl Serialize for FieldPath {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text)
    }
}

impl JsonSchema for FieldPath {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "FieldPath".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "Path to a value in the event: `attributes.x.y` (nested objects), `payload.x.y`, `x.y` (attributes), or quoted keys for flat dotted names: `attributes[\"gen_ai.usage.output_tokens\"]`, `[\"service.name\"]` (single or double quotes; backslash escapes the next character)."
        })
    }
}

/// What state is kept per: an entity type, optionally refined by a dimension (a second entity
/// type, or an event field). `{entity: host}` keys by host; `{entity: host, dimension:
/// {entity: destination}}` keys by (host, destination) pair.
///
/// An event with several entities of the key type contributes to each of them (sorted, at
/// most [`KeySpec::MAX_KEYS_PER_EVENT`]); an event with none is skipped and counted.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeySpec {
    /// Entity type the state is kept per, e.g. `host`.
    #[schemars(with = "String")]
    pub entity: EntityType,
    /// Optional refinement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimension: Option<Dimension>,
}

/// A second key component: exactly one of `entity` or `field`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Dimension {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub entity: Option<EntityType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<FieldPath>,
}

/// A resolved key of one event.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyInstance {
    pub text: String,
    pub entities: Vec<EntityRef>,
}

impl KeyInstance {
    pub fn hash(&self) -> u64 {
        stable_hash(self.text.as_bytes())
    }
}

impl KeySpec {
    pub const MAX_KEYS_PER_EVENT: usize = 16;

    pub fn validate(&self, field: &str) -> Result<(), ConfigError> {
        if let Some(d) = &self.dimension {
            match (&d.entity, &d.field) {
                (Some(_), None) | (None, Some(_)) => {}
                _ => {
                    return Err(ConfigError::new(
                        format!("{field}.dimension"),
                        "exactly one of `entity` or `field` must be set",
                    ));
                }
            }
        }
        Ok(())
    }

    /// The keys an event maps to, sorted and unique.
    pub fn keys(&self, event: &Event) -> Vec<KeyInstance> {
        let primaries = entities_of(event, &self.entity);
        if primaries.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<KeyInstance> = Vec::new();
        match &self.dimension {
            None => {
                for p in primaries {
                    out.push(KeyInstance {
                        text: entity_text(&p),
                        entities: vec![p],
                    });
                }
            }
            Some(Dimension {
                entity: Some(t), ..
            }) => {
                let seconds = entities_of(event, t);
                for p in &primaries {
                    for s in &seconds {
                        if s == p {
                            continue;
                        }
                        out.push(KeyInstance {
                            text: format!("{}|{}", entity_text(p), entity_text(s)),
                            entities: vec![p.clone(), s.clone()],
                        });
                    }
                }
            }
            Some(Dimension { field: Some(f), .. }) => {
                if let Some(v) = f.scalar_text(event) {
                    for p in primaries {
                        out.push(KeyInstance {
                            text: format!("{}|{}={}", entity_text(&p), f.as_str(), v),
                            entities: vec![p],
                        });
                    }
                }
            }
            Some(_) => {}
        }
        out.sort();
        out.dedup();
        out.truncate(Self::MAX_KEYS_PER_EVENT);
        out
    }
}

fn entities_of(event: &Event, t: &EntityType) -> Vec<EntityRef> {
    let mut v: Vec<EntityRef> = event
        .entities
        .iter()
        .filter(|e| &e.entity_type == t)
        .cloned()
        .collect();
    v.sort();
    v.dedup();
    v
}

pub(crate) fn entity_text(e: &EntityRef) -> String {
    format!("{}:{}", e.entity_type, e.id)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Filter {
    clauses: Vec<(FieldPath, serde_json::Value)>,
}

impl Filter {
    pub fn from_map(
        map: &BTreeMap<String, serde_json::Value>,
        field: &str,
    ) -> Result<Self, ConfigError> {
        let mut clauses = Vec::new();
        for (k, v) in map {
            let p = FieldPath::parse(k).map_err(|e| ConfigError::new(format!("{field}.{k}"), e))?;
            clauses.push((p, v.clone()));
        }
        Ok(Self { clauses })
    }

    pub fn matches(&self, event: &Event) -> bool {
        self.clauses
            .iter()
            .all(|(p, want)| p.lookup(event) == Some(want))
    }
}

/// An address block (`10.0.0.0/8`, `fc00::/7`, or a single address), parsed at load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    text: String,
    base: std::net::IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let base: std::net::IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| format!("invalid address block {s:?}"))?;
        let max = if base.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("invalid prefix length in {s:?}"))?,
        };
        Ok(Self {
            text: s.to_string(),
            base,
            prefix,
        })
    }

    pub fn contains(&self, addr: std::net::IpAddr) -> bool {
        use std::net::IpAddr::{V4, V6};
        let (a, b, width) = match (self.base, addr) {
            (V4(x), V4(y)) => (u128::from(u32::from(x)), u128::from(u32::from(y)), 32),
            (V6(x), V6(y)) => (u128::from(x), u128::from(y), 128),
            _ => return false,
        };
        let shift = width - u32::from(self.prefix);
        shift >= 128 || (a >> shift) == (b >> shift)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Cidr::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text)
    }
}

impl JsonSchema for Cidr {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Cidr".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "An IPv4 or IPv6 address block such as `10.0.0.0/8` or `fc00::/7`; a bare address is a single host."
        })
    }
}

/// One `where` clause: a field, or the ids of the event's entities of one type, tested with
/// exactly one operator. Richer than [`Filter`]: set membership, numeric comparison and
/// address blocks.
///
/// A missing (or `null`) field fails every operator except `exists: false`; `not: true`
/// inverts the clause, so `{field: resp_bytes, gt: 0, not: true}` holds for a flow whose
/// `resp_bytes` is absent or zero. Numeric operators compare JSON numbers only. With
/// `entity`, the clause holds when any id of that type satisfies the operator. `in_cidr`
/// reads the value as an IP address; text that is not one fails it.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<FieldPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub entity: Option<EntityType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<serde_json::Value>,
    /// The value equals one of these.
    #[serde(default, rename = "in", skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<serde_json::Value>>,
    /// The value is an address inside one of these blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_cidr: Option<Vec<Cidr>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gte: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lte: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not: bool,
}

impl Predicate {
    pub const MAX_CLAUSES: usize = 16;
    pub const MAX_SET: usize = 64;

    pub fn validate(&self, field: &str) -> Result<(), ConfigError> {
        if self.field.is_some() == self.entity.is_some() {
            return Err(ConfigError::new(
                field,
                "exactly one of `field` or `entity` must be set",
            ));
        }
        let numeric = [self.gt, self.gte, self.lt, self.lte];
        let operators = usize::from(self.equals.is_some())
            + usize::from(self.one_of.is_some())
            + usize::from(self.in_cidr.is_some())
            + usize::from(self.exists.is_some())
            + numeric.iter().flatten().count();
        if operators != 1 {
            return Err(ConfigError::new(
                field,
                "exactly one of `equals`, `in`, `in_cidr`, `gt`, `gte`, `lt`, `lte`, `exists` must be set",
            ));
        }
        if numeric.iter().flatten().any(|v| !v.is_finite()) {
            return Err(ConfigError::new(field, "the bound must be a finite number"));
        }
        let sizes = [
            ("in", self.one_of.as_ref().map(Vec::len)),
            ("in_cidr", self.in_cidr.as_ref().map(Vec::len)),
        ];
        for (name, len) in sizes {
            if len.is_some_and(|n| n == 0 || n > Self::MAX_SET) {
                return Err(ConfigError::new(
                    format!("{field}.{name}"),
                    format!("must list 1..={} values", Self::MAX_SET),
                ));
            }
        }
        Ok(())
    }

    pub fn validate_all(clauses: &[Predicate], field: &str) -> Result<(), ConfigError> {
        if clauses.len() > Self::MAX_CLAUSES {
            return Err(ConfigError::new(
                field,
                format!("at most {} clauses", Self::MAX_CLAUSES),
            ));
        }
        for (i, c) in clauses.iter().enumerate() {
            c.validate(&format!("{field}.{i}"))?;
        }
        Ok(())
    }

    fn holds(&self, value: Option<&serde_json::Value>) -> bool {
        if let Some(want) = &self.equals {
            value == Some(want)
        } else if let Some(set) = &self.one_of {
            value.is_some_and(|v| set.contains(v))
        } else if let Some(blocks) = &self.in_cidr {
            value
                .and_then(serde_json::Value::as_str)
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .is_some_and(|a| blocks.iter().any(|b| b.contains(a)))
        } else if let Some(want) = self.exists {
            value.is_some() == want
        } else {
            value.and_then(serde_json::Value::as_f64).is_some_and(|n| {
                self.gt.is_none_or(|b| n > b)
                    && self.gte.is_none_or(|b| n >= b)
                    && self.lt.is_none_or(|b| n < b)
                    && self.lte.is_none_or(|b| n <= b)
            })
        }
    }

    pub fn matches(&self, event: &Event) -> bool {
        let holds = match (&self.field, &self.entity) {
            (Some(f), _) => self.holds(f.lookup(event).filter(|v| !v.is_null())),
            (None, Some(t)) => {
                let mut ids = event
                    .entities
                    .iter()
                    .filter(|e| &e.entity_type == t)
                    .map(|e| serde_json::Value::from(e.id.as_str()))
                    .peekable();
                if ids.peek().is_none() {
                    self.holds(None)
                } else {
                    ids.any(|v| self.holds(Some(&v)))
                }
            }
            (None, None) => false,
        };
        holds != self.not
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse() {
        assert_eq!(DurationSpec::parse("15m").unwrap(), DurationSpec::mins(15));
        assert_eq!(
            DurationSpec::parse("1h30m").unwrap(),
            DurationSpec::mins(90)
        );
        assert_eq!(
            DurationSpec::parse("250ms").unwrap(),
            DurationSpec::millis(250)
        );
        assert!(DurationSpec::parse("15").is_err());
        assert!(DurationSpec::parse("15y").is_err());
        let d: DurationSpec = serde_json::from_value(serde_json::json!(90)).unwrap();
        assert_eq!(d, DurationSpec::secs(90));
        assert_eq!(DurationSpec::mins(15).to_string(), "15m");
    }

    #[test]
    fn errors_name_the_field() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct Inner {
            a: u32,
        }
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct Outer {
            inner: Inner,
        }
        let e = from_json::<Outer>(&serde_json::json!({"inner": {"a": "x"}})).unwrap_err();
        assert_eq!(e.field, "inner.a");
        let e = from_json::<Outer>(&serde_json::json!({"inner": {"a": 1, "b": 2}})).unwrap_err();
        assert_eq!(e.field, "inner.b");
        let e = from_json::<Outer>(&serde_json::json!({"inner": {}})).unwrap_err();
        assert_eq!(e.field, "inner.a");
    }
}
