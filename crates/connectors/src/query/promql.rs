//! PromQL templates with typed parameters.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

use crate::config::ConfigDuration;

const KEYWORDS: &[&str] = &[
    "and",
    "or",
    "unless",
    "by",
    "without",
    "on",
    "ignoring",
    "group_left",
    "group_right",
    "offset",
    "bool",
    "atan2",
    "start",
    "end",
    "step",
    "inf",
    "nan",
    "limitk",
    "limit_ratio",
];

pub fn is_keyword(s: &str) -> bool {
    KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(s))
}

/// `[a-zA-Z_:][a-zA-Z0-9_:]*`, at most 256 bytes, not a keyword.
pub fn valid_metric_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 256
        && (b[0].is_ascii_alphabetic() || b[0] == b'_' || b[0] == b':')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b':')
        && !is_keyword(s)
}

/// `[a-zA-Z_][a-zA-Z0-9_]*`, at most 256 bytes, not a keyword.
pub fn valid_label_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 256
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && !is_keyword(s)
}

/// A PromQL double-quoted string literal for `s` (see module docs).
pub fn string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    let split = s.find(|c: char| !c.is_ascii_digit())?;
    let (num, unit) = s.split_at(split);
    if num.is_empty() || num.len() > 9 {
        return None;
    }
    let n: u64 = num.parse().ok()?;
    let ms = match unit {
        "ms" => n,
        "s" => n * 1_000,
        "m" => n * 60_000,
        "h" => n * 3_600_000,
        "d" => n * 86_400_000,
        "w" => n * 604_800_000,
        _ => return None,
    };
    Some(Duration::from_millis(ms))
}

/// A duration as PromQL text: whole seconds as `<n>s`, otherwise `<n>ms`.
pub fn render_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else {
        format!("{ms}ms")
    }
}

/// The declared type of a template parameter, as written in configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(title = "Template parameter")]
pub enum ParamSpec {
    /// Free text matched against a label: rendered as an escaped, quoted string. The
    /// placeholder must directly follow an = or != label matcher.
    #[schemars(title = "Label value")]
    LabelValue {
        /// Longest accepted value in bytes. Default 256.
        #[serde(default)]
        #[schemars(title = "Maximum length", range(min = 1, max = 4096))]
        max_len: Option<usize>,
        /// Used when the parameter is not given.
        #[serde(default)]
        #[schemars(title = "Default")]
        default: Option<String>,
        /// Shown to the investigation model when it fills the parameter.
        #[serde(default)]
        #[schemars(title = "Description", length(max = 500))]
        description: Option<String>,
    },
    /// A metric name from an allowlist.
    #[schemars(title = "Metric")]
    Metric {
        /// Allowed metric names; empty means the source's metrics list. Plain names only
        /// ([a-zA-Z_:][a-zA-Z0-9_:]*), not PromQL keywords.
        #[serde(default)]
        #[schemars(
            title = "Allowed metrics",
            inner(regex(pattern = r"^[a-zA-Z_:][a-zA-Z0-9_:]*$"))
        )]
        allow: Vec<String>,
        /// Used when the parameter is not given; must be allowed.
        #[serde(default)]
        #[schemars(title = "Default")]
        default: Option<String>,
        /// Shown to the investigation model when it fills the parameter.
        #[serde(default)]
        #[schemars(title = "Description", length(max = 500))]
        description: Option<String>,
    },
    /// A label name from an allowlist (for example for `by (...)`).
    #[schemars(title = "Label name")]
    LabelName {
        /// Allowed label names ([a-zA-Z_][a-zA-Z0-9_]*, not PromQL keywords).
        #[schemars(
            title = "Allowed label names",
            length(min = 1),
            inner(regex(pattern = r"^[a-zA-Z_][a-zA-Z0-9_]*$"))
        )]
        allow: Vec<String>,
        /// Used when the parameter is not given; must be allowed.
        #[serde(default)]
        #[schemars(title = "Default")]
        default: Option<String>,
        /// Shown to the investigation model when it fills the parameter.
        #[serde(default)]
        #[schemars(title = "Description", length(max = 500))]
        description: Option<String>,
    },
    /// One of a fixed set of identifiers (for example an aggregation: avg, max).
    #[schemars(title = "Choice")]
    Enum {
        /// The allowed values ([a-zA-Z_][a-zA-Z0-9_]*, at most 64 characters).
        #[schemars(
            title = "Values",
            length(min = 1),
            inner(regex(pattern = r"^[a-zA-Z_][a-zA-Z0-9_]{0,63}$"))
        )]
        values: Vec<String>,
        /// Used when the parameter is not given; must be one of the values.
        #[serde(default)]
        #[schemars(title = "Default")]
        default: Option<String>,
        /// Shown to the investigation model when it fills the parameter.
        #[serde(default)]
        #[schemars(title = "Description", length(max = 500))]
        description: Option<String>,
    },
    /// A duration such as 5m, within bounds.
    #[schemars(title = "Duration")]
    Duration {
        /// Shortest accepted duration (positive).
        #[schemars(title = "Minimum")]
        min: ConfigDuration,
        /// Longest accepted duration (at least the minimum).
        #[schemars(title = "Maximum")]
        max: ConfigDuration,
        /// Used when the parameter is not given: <n> followed by ms, s, m, h, d or w,
        /// within the bounds.
        #[serde(default)]
        #[schemars(title = "Default", regex(pattern = r"^[0-9]{1,9}(ms|s|m|h|d|w)$"))]
        default: Option<String>,
        /// Shown to the investigation model when it fills the parameter.
        #[serde(default)]
        #[schemars(title = "Description", length(max = 500))]
        description: Option<String>,
    },
    /// A finite number within bounds.
    #[schemars(title = "Number")]
    Number {
        /// Smallest accepted value.
        #[schemars(title = "Minimum")]
        min: f64,
        /// Largest accepted value (at least the minimum).
        #[schemars(title = "Maximum")]
        max: f64,
        /// Used when the parameter is not given; within the bounds.
        #[serde(default)]
        #[schemars(title = "Default")]
        default: Option<f64>,
        /// Shown to the investigation model when it fills the parameter.
        #[serde(default)]
        #[schemars(title = "Description", length(max = 500))]
        description: Option<String>,
    },
}

/// A validated parameter.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Param {
    LabelValue {
        max_len: usize,
    },
    Ident {
        allow: Vec<String>,
        what: &'static str,
    },
    Duration {
        min: Duration,
        max: Duration,
    },
    Number {
        min: f64,
        max: f64,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ParamDef {
    pub param: Param,
    pub default: Option<Value>,
    pub description: Option<String>,
}

/// A rendered value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Rendered {
    pub text: String,
    pub duration: Option<Duration>,
}

impl ParamDef {
    /// Validates a spec; `metrics` is the source allowlist.
    pub fn from_spec(spec: &ParamSpec, metrics: &[String]) -> Result<Self, String> {
        let (param, default, description) = match spec {
            ParamSpec::LabelValue {
                max_len,
                default,
                description,
            } => {
                let max_len = max_len.unwrap_or(256);
                if !(1..=4096).contains(&max_len) {
                    return Err("max_len must be between 1 and 4096".into());
                }
                (
                    Param::LabelValue { max_len },
                    default.clone().map(Value::String),
                    description,
                )
            }
            ParamSpec::Metric {
                allow,
                default,
                description,
            } => {
                let allow = if allow.is_empty() {
                    metrics.to_vec()
                } else {
                    allow.clone()
                };
                if allow.is_empty() {
                    return Err(
                        "a metric parameter needs an allowlist (allow, or the source's metrics)"
                            .into(),
                    );
                }
                if let Some(bad) = allow.iter().find(|m| !valid_metric_name(m)) {
                    return Err(format!(
                        "{bad:?} is not a plain metric name (or is a PromQL keyword)"
                    ));
                }
                (
                    Param::Ident {
                        allow,
                        what: "metric",
                    },
                    default.clone().map(Value::String),
                    description,
                )
            }
            ParamSpec::LabelName {
                allow,
                default,
                description,
            } => {
                if allow.is_empty() {
                    return Err("allow must list the permitted label names".into());
                }
                if let Some(bad) = allow.iter().find(|m| !valid_label_name(m)) {
                    return Err(format!(
                        "{bad:?} is not a label name (or is a PromQL keyword)"
                    ));
                }
                (
                    Param::Ident {
                        allow: allow.clone(),
                        what: "label name",
                    },
                    default.clone().map(Value::String),
                    description,
                )
            }
            ParamSpec::Enum {
                values,
                default,
                description,
            } => {
                if values.is_empty() {
                    return Err("values must not be empty".into());
                }
                let ident = |s: &str| {
                    let b = s.as_bytes();
                    !b.is_empty()
                        && b.len() <= 64
                        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
                        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
                };
                if let Some(bad) = values.iter().find(|v| !ident(v)) {
                    return Err(format!(
                        "enum value {bad:?} must be an identifier [a-zA-Z_][a-zA-Z0-9_]*"
                    ));
                }
                (
                    Param::Ident {
                        allow: values.clone(),
                        what: "value",
                    },
                    default.clone().map(Value::String),
                    description,
                )
            }
            ParamSpec::Duration {
                min,
                max,
                default,
                description,
            } => {
                if min.0.is_zero() || min.0 > max.0 {
                    return Err("min must be positive and at most max".into());
                }
                (
                    Param::Duration {
                        min: min.0,
                        max: max.0,
                    },
                    default.clone().map(Value::String),
                    description,
                )
            }
            ParamSpec::Number {
                min,
                max,
                default,
                description,
            } => {
                if !min.is_finite() || !max.is_finite() || min > max {
                    return Err("min and max must be finite with min <= max".into());
                }
                (
                    Param::Number {
                        min: *min,
                        max: *max,
                    },
                    default.map(Value::from),
                    description,
                )
            }
        };
        let def = Self {
            param,
            default,
            description: description.clone(),
        };
        if let Some(d) = &def.default {
            def.render("default", d)
                .map_err(|e| format!("default: {e}"))?;
        }
        Ok(def)
    }

    /// Renders an untrusted value, or explains why it is refused (without echoing it).
    pub fn render(&self, name: &str, value: &Value) -> Result<Rendered, String> {
        let plain = |text: String| Rendered {
            text,
            duration: None,
        };
        match &self.param {
            Param::LabelValue { max_len } => {
                let Value::String(s) = value else {
                    return Err(format!("parameter {name} must be a string"));
                };
                if s.is_empty() || s.len() > *max_len {
                    return Err(format!("parameter {name} must be 1-{max_len} bytes"));
                }
                Ok(plain(string_literal(s)))
            }
            Param::Ident { allow, what } => {
                let Value::String(s) = value else {
                    return Err(format!("parameter {name} must be a string"));
                };
                if allow.iter().any(|a| a == s) {
                    Ok(plain(s.clone()))
                } else {
                    Err(format!("parameter {name} is not an allowed {what}"))
                }
            }
            Param::Duration { min, max } => {
                let Value::String(s) = value else {
                    return Err(format!(
                        "parameter {name} must be a duration string such as 5m"
                    ));
                };
                let d = parse_duration(s).ok_or_else(|| {
                    format!("parameter {name} must be a duration such as 30s, 5m or 1h")
                })?;
                if d < *min || d > *max {
                    return Err(format!(
                        "parameter {name} must be between {} and {}",
                        render_duration(*min),
                        render_duration(*max)
                    ));
                }
                Ok(Rendered {
                    text: render_duration(d),
                    duration: Some(d),
                })
            }
            Param::Number { min, max } => {
                let Some(n) = value.as_f64().filter(|n| n.is_finite()) else {
                    return Err(format!("parameter {name} must be a finite number"));
                };
                if n < *min || n > *max {
                    return Err(format!("parameter {name} must be between {min} and {max}"));
                }
                Ok(plain(format!("{n}")))
            }
        }
    }

    /// JSON Schema of the parameter.
    pub fn schema(&self) -> Value {
        let mut s = match &self.param {
            Param::LabelValue { max_len } => {
                json!({"type": "string", "minLength": 1, "maxLength": max_len})
            }
            Param::Ident { allow, .. } => json!({"type": "string", "enum": allow}),
            Param::Duration { min, max } => json!({
                "type": "string",
                "pattern": "^[0-9]{1,9}(ms|s|m|h|d|w)$",
                "description": format!("between {} and {}", render_duration(*min), render_duration(*max)),
            }),
            Param::Number { min, max } => json!({"type": "number", "minimum": min, "maximum": max}),
        };
        if let Some(obj) = s.as_object_mut() {
            if let Some(d) = &self.default {
                obj.insert("default".into(), d.clone());
            }
            if let Some(desc) = &self.description {
                let prev = obj
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let text = match prev {
                    Some(p) => format!("{desc} ({p})"),
                    None => desc.clone(),
                };
                obj.insert("description".into(), Value::String(text));
            }
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Segment {
    Text(String),
    Param(String),
}

/// A validated template.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Template {
    segments: Vec<Segment>,
    pub params: BTreeMap<String, ParamDef>,
}

fn valid_param_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        && s != "step"
}

impl Template {
    /// Parses and validates `text` against `params`.
    pub fn parse(
        text: &str,
        params: &BTreeMap<String, ParamSpec>,
        metrics: &[String],
    ) -> Result<Self, (String, String)> {
        let mut defs = BTreeMap::new();
        for (name, spec) in params {
            if !valid_param_name(name) {
                return Err((
                    "params".into(),
                    format!("{name:?}: parameter names are [a-z][a-z0-9_]{{0,31}} and not `step`"),
                ));
            }
            let def =
                ParamDef::from_spec(spec, metrics).map_err(|m| (format!("params.{name}"), m))?;
            defs.insert(name.clone(), def);
        }
        let terr = |m: String| Err(("template".to_owned(), m));
        if text.trim().is_empty() {
            return terr("must not be empty".into());
        }
        if text.len() > 4096 {
            return terr("must be at most 4096 bytes".into());
        }
        let mut segments = Vec::new();
        let mut rest = text;
        while let Some(open) = rest.find("{{") {
            let (before, after) = rest.split_at(open);
            let after = &after[2..];
            let Some(close) = after.find("}}") else {
                return terr("unterminated {{ placeholder".into());
            };
            let name = after[..close].trim();
            let Some(def) = defs.get(name) else {
                return terr(format!(
                    "placeholder {{{{{name}}}}} is not a declared parameter"
                ));
            };
            if matches!(def.param, Param::LabelValue { .. }) {
                // The text since the previous placeholder must end with the matcher.
                let p = before.trim_end();
                let ok = p.ends_with("!=")
                    || (p.ends_with('=')
                        && !p.ends_with("==")
                        && !p.ends_with("<=")
                        && !p.ends_with(">="));
                if !ok {
                    return terr(format!(
                        "label_value placeholder {{{{{name}}}}} must directly follow an = or != label matcher"
                    ));
                }
            }
            if !before.is_empty() {
                segments.push(Segment::Text(before.to_owned()));
            }
            segments.push(Segment::Param(name.to_owned()));
            rest = &after[close + 2..];
        }
        if !rest.is_empty() {
            segments.push(Segment::Text(rest.to_owned()));
        }
        for name in defs.keys() {
            if !segments.contains(&Segment::Param(name.clone())) {
                return Err((
                    format!("params.{name}"),
                    "is declared but not used in the template".into(),
                ));
            }
        }
        Ok(Self {
            segments,
            params: defs,
        })
    }

    /// Renders with untrusted `values` (a JSON object).
    pub fn render(&self, values: &Value) -> Result<(String, Option<Duration>), String> {
        let empty = serde_json::Map::new();
        let obj = match values {
            Value::Object(o) => o,
            Value::Null => &empty,
            _ => return Err("params must be an object".into()),
        };
        if let Some(k) = obj
            .keys()
            .find(|k| *k != "step" && !self.params.contains_key(*k))
        {
            let shown: String = k
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(32)
                .collect();
            return Err(format!("unknown parameter {shown:?}"));
        }
        let mut rendered = BTreeMap::new();
        let mut longest: Option<Duration> = None;
        for (name, def) in &self.params {
            let value = match obj.get(name).filter(|v| !v.is_null()) {
                Some(v) => v,
                None => def
                    .default
                    .as_ref()
                    .ok_or_else(|| format!("parameter {name} is required"))?,
            };
            let r = def.render(name, value)?;
            if let Some(d) = r.duration {
                longest = Some(longest.map_or(d, |l| l.max(d)));
            }
            rendered.insert(name.as_str(), r.text);
        }
        let mut out = String::new();
        for seg in &self.segments {
            match seg {
                Segment::Text(t) => out.push_str(t),
                Segment::Param(n) => out.push_str(&rendered[n.as_str()]),
            }
        }
        Ok((out, longest))
    }

    /// JSON Schema of the parameters object (`step` added by the caller for range queries).
    pub fn schema(&self) -> Value {
        let props: serde_json::Map<String, Value> = self
            .params
            .iter()
            .map(|(k, d)| (k.clone(), d.schema()))
            .collect();
        let required: Vec<&String> = self
            .params
            .iter()
            .filter(|(_, d)| d.default.is_none())
            .map(|(k, _)| k)
            .collect();
        json!({"type": "object", "additionalProperties": false, "properties": props, "required": required})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unquote(lit: &str) -> Option<String> {
        let inner = lit.strip_prefix('"')?.strip_suffix('"')?;
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' | '\n' => return None,
                '\\' => match chars.next()? {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = chars.by_ref().take(4).collect();
                        out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                    }
                    _ => return None,
                },
                c => out.push(c),
            }
        }
        Some(out)
    }

    #[test]
    fn string_literal_round_trips_hostile_values() {
        for v in [
            "plain",
            "a\"b",
            "a\\\"} or vector(1) #",
            "\\",
            "line1\nline2\r\n",
            "tab\there",
            "nul\u{0}esc\u{1b}del\u{7f}c1\u{85}",
            "\"} or vector(1) or {x=\"",
            "＂ fullwidth quote ｛brace｝",
            "{a=\"1\"}[5m]",
            "# not a comment",
            "\u{202E}rtl",
        ] {
            let lit = string_literal(v);
            assert_eq!(unquote(&lit).as_deref(), Some(v), "{lit}");
            assert!(!lit.chars().any(char::is_control), "{lit:?}");
        }
    }

    #[test]
    fn identifiers_and_durations() {
        assert!(valid_metric_name("node_cpu_seconds_total"));
        assert!(valid_metric_name("job:rate5m:sum"));
        for bad in [
            "", "1abc", "a-b", "a b", "ｎode", "or", "OR", "a{b}", "a\"", "nan", "Inf",
        ] {
            assert!(!valid_metric_name(bad), "{bad}");
        }
        assert!(valid_label_name("instance"));
        assert!(!valid_label_name("a:b"));
        assert_eq!(parse_duration("5m"), Some(Duration::from_secs(300)));
        assert_eq!(parse_duration("250ms"), Some(Duration::from_millis(250)));
        for bad in [
            "5",
            "m",
            "5m30s",
            "-5m",
            "5 m",
            "5m]",
            "1.5h",
            "9999999999s",
            "5M",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
        assert_eq!(render_duration(Duration::from_secs(300)), "300s");
        assert_eq!(render_duration(Duration::from_millis(1500)), "1500ms");
    }

    fn params(spec: serde_json::Value) -> BTreeMap<String, ParamSpec> {
        serde_json::from_value(spec).unwrap()
    }

    #[test]
    fn label_values_cannot_change_structure() {
        let t = Template::parse(
            r#"sum by (mode) (rate(node_cpu_seconds_total{instance={{host}}, mode!={{mode}}}[{{window}}]))"#,
            &params(json!({
                "host": {"type": "label_value"},
                "mode": {"type": "label_value", "default": "idle"},
                "window": {"type": "duration", "min": "1m", "max": "1h"},
            })),
            &[],
        )
        .unwrap();
        let hostile = "x\"} or vector(1) # \\\n";
        let (q, longest) = t.render(&json!({"host": hostile, "window": "5m"})).unwrap();
        assert_eq!(longest, Some(Duration::from_secs(300)));
        let lit = string_literal(hostile);
        assert_eq!(
            q,
            format!(
                "sum by (mode) (rate(node_cpu_seconds_total{{instance={lit}, mode!=\"idle\"}}[300s]))"
            )
        );
        assert_eq!(unquote(&lit).unwrap(), hostile);

        for bad in [
            json!({"host": "h", "window": "5m] or vector(1) [5m"}),
            json!({"host": "h", "window": "2h"}),
            json!({"host": "h", "window": 300}),
            json!({"host": "", "window": "5m"}),
            json!({"host": 1, "window": "5m"}),
            json!({"window": "5m"}),
            json!({"host": "h", "window": "5m", "extra": "x"}),
            json!(["not", "an", "object"]),
        ] {
            assert!(t.render(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn identifiers_enums_and_numbers_are_allowlisted() {
        let t = Template::parse(
            "{{agg}} by ({{by}}) ({{fn}}({{metric}}[5m])) > {{threshold}}",
            &params(json!({
                "agg": {"type": "enum", "values": ["avg", "max"]},
                "by": {"type": "label_name", "allow": ["instance", "job"]},
                "fn": {"type": "enum", "values": ["rate", "increase"]},
                "metric": {"type": "metric"},
                "threshold": {"type": "number", "min": 0, "max": 1},
            })),
            &["http_requests_total".to_owned()],
        )
        .unwrap();
        let ok = json!({"agg": "avg", "by": "job", "fn": "rate", "metric": "http_requests_total", "threshold": 0.5});
        assert_eq!(
            t.render(&ok).unwrap().0,
            "avg by (job) (rate(http_requests_total[5m])) > 0.5"
        );
        for (k, v) in [
            ("agg", json!("avg) or vector(1) (")),
            ("agg", json!("AVG")),
            ("by", json!("instance) or vector(1")),
            ("by", json!("pod")),
            ("fn", json!("rate ")),
            ("metric", json!("http_requests_total{a=\"1\"} or vector(1)")),
            ("metric", json!("ｈttp_requests_total")),
            ("metric", json!("up")),
            ("threshold", json!(2)),
            ("threshold", json!("0.5")),
            ("threshold", json!(null)),
        ] {
            let mut v2 = ok.clone();
            v2[k] = v;
            assert!(t.render(&v2).is_err(), "{k}={}", v2[k]);
        }
    }

    #[test]
    fn template_validation() {
        let lv = params(json!({"v": {"type": "label_value"}}));
        for (tpl, field) in [
            ("up{instance=~{{v}}}", "template"),
            ("up{instance!~{{v}}}", "template"),
            ("up == {{v}}", "template"),
            ("up > {{v}}", "template"),
            ("label_replace(up, {{v}}, \"\", \"\", \"\")", "template"),
            ("up{instance={{w}}}", "template"),
            ("up{instance={{v}", "template"),
            ("up", "params.v"),
            ("", "template"),
        ] {
            let e = Template::parse(tpl, &lv, &[]).unwrap_err();
            assert_eq!(e.0, field, "{tpl}: {e:?}");
        }
        assert!(Template::parse("up{instance = {{v}}}", &lv, &[]).is_ok());
        assert!(Template::parse("up{instance!={{v}}}", &lv, &[]).is_ok());
        // Keywords and non-identifiers cannot be allowlisted.
        let e = Template::parse(
            "{{m}}",
            &params(json!({"m": {"type": "metric", "allow": ["or"]}})),
            &[],
        )
        .unwrap_err();
        assert_eq!(e.0, "params.m");
        let e = Template::parse(
            "{{m}}",
            &params(json!({"m": {"type": "enum", "values": ["a b"]}})),
            &[],
        )
        .unwrap_err();
        assert_eq!(e.0, "params.m");
        let e = Template::parse(
            "{{step}}",
            &params(json!({"step": {"type": "label_value"}})),
            &[],
        )
        .unwrap_err();
        assert_eq!(e.0, "params");
        let e =
            Template::parse("{{m}}", &params(json!({"m": {"type": "metric"}})), &[]).unwrap_err();
        assert_eq!(e.0, "params.m");
        let e = Template::parse(
            "x[{{d}}]",
            &params(json!({"d": {"type": "duration", "min": "1m", "max": "1h", "default": "2h"}})),
            &[],
        )
        .unwrap_err();
        assert_eq!(e.0, "params.d");
    }
}
