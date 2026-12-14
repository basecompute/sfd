//! Plain placeholder substitution for finding titles, summaries and claims.

use std::fmt;

use sfd_contracts::Observation;
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::text;

/// Longest substituted value, in characters.
pub const MAX_VALUE_CHARS: usize = 128;
/// Longest attribute name in an `attr.<name>` placeholder.
pub const MAX_ATTR_NAME: usize = 64;

/// The fixed placeholder vocabulary (without `attr.*`).
pub const PLACEHOLDERS: &[&str] = &[
    "signal_type",
    "detector_id",
    "detector_version",
    "pack_id",
    "entity",
    "entities",
    "entity_type",
    "entity_id",
    "score",
    "severity",
    "observed",
    "expected",
    "threshold",
    "window_start",
    "window_end",
    "dedupe_key",
    "join_confidence",
    "inputs",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(String),
    Field(String),
}

/// A parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    source: String,
    parts: Vec<Part>,
}

/// A template that failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid template {template:?}: {reason}")]
pub struct TemplateError {
    pub template: String,
    pub reason: String,
}

impl Template {
    /// Longest template source, in bytes.
    pub const MAX_SOURCE_BYTES: usize = 2048;

    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        let err = |reason: String| TemplateError {
            template: truncate_chars(source, 80),
            reason,
        };
        if source.len() > Self::MAX_SOURCE_BYTES {
            return Err(err(format!("longer than {} bytes", Self::MAX_SOURCE_BYTES)));
        }
        if source.chars().any(|c| c.is_control() && c != '\n') {
            return Err(err("contains control characters".into()));
        }
        let mut parts = Vec::new();
        let mut text = String::new();
        let mut chars = source.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '{' if chars.peek() == Some(&'{') => {
                    chars.next();
                    text.push('{');
                }
                '}' if chars.peek() == Some(&'}') => {
                    chars.next();
                    text.push('}');
                }
                '{' => {
                    let mut name = String::new();
                    let mut closed = false;
                    for n in chars.by_ref() {
                        if n == '}' {
                            closed = true;
                            break;
                        }
                        name.push(n);
                    }
                    if !closed {
                        return Err(err("unclosed '{'".into()));
                    }
                    let name = name.trim().to_owned();
                    check_placeholder(&name).map_err(err)?;
                    if !text.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut text)));
                    }
                    parts.push(Part::Field(name));
                }
                '}' => return Err(err("unmatched '}' (write '}}' for a literal brace)".into())),
                other => text.push(other),
            }
        }
        if !text.is_empty() {
            parts.push(Part::Text(text));
        }
        Ok(Self {
            source: source.to_owned(),
            parts,
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Renders against `obs` for single-line display (titles, claims): see [`bound_text`].
    pub fn render(&self, obs: &Observation, max_chars: usize) -> String {
        bound_text(&self.raw(obs), max_chars)
    }

    /// Renders against `obs` for multi-line display (summaries): see [`bound_multiline`].
    pub fn render_multiline(&self, obs: &Observation, max_chars: usize) -> String {
        bound_multiline(&self.raw(obs), max_chars)
    }

    fn raw(&self, obs: &Observation) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Text(t) => out.push_str(t),
                Part::Field(name) => out.push_str(&field_value(obs, name)),
            }
        }
        out
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

impl serde::Serialize for Template {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.source)
    }
}

impl<'de> serde::Deserialize<'de> for Template {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Template::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn check_placeholder(name: &str) -> Result<(), String> {
    if let Some(attr) = name.strip_prefix("attr.") {
        let ok = !attr.is_empty()
            && attr.len() <= MAX_ATTR_NAME
            && attr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        return if ok {
            Ok(())
        } else {
            Err(format!(
                "attribute placeholder {name:?} must be attr.<name> with 1-{MAX_ATTR_NAME} chars of [A-Za-z0-9_-]"
            ))
        };
    }
    if PLACEHOLDERS.contains(&name) {
        Ok(())
    } else {
        Err(format!("unknown placeholder {{{name}}}"))
    }
}

fn field_value(obs: &Observation, name: &str) -> String {
    let raw = match name {
        "signal_type" => obs.signal_type.to_string(),
        "detector_id" => obs.detector_id.to_string(),
        "detector_version" => obs.detector_version.clone(),
        "pack_id" => obs
            .pack_id
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default(),
        "entity" => obs
            .entities
            .first()
            .map(|e| format!("{}:{}", e.entity_type, e.id))
            .unwrap_or_default(),
        "entities" => {
            let mut s = obs
                .entities
                .iter()
                .take(5)
                .map(|e| format!("{}:{}", e.entity_type, e.id))
                .collect::<Vec<_>>()
                .join(", ");
            if obs.entities.len() > 5 {
                s.push_str(&format!(" (+{} more)", obs.entities.len() - 5));
            }
            s
        }
        "entity_type" => obs
            .entities
            .first()
            .map(|e| e.entity_type.to_string())
            .unwrap_or_default(),
        "entity_id" => obs
            .entities
            .first()
            .map(|e| e.id.to_string())
            .unwrap_or_default(),
        "score" => format_number(obs.score, 3),
        "severity" => obs
            .severity
            .map(|s| s.as_str().to_owned())
            .unwrap_or_default(),
        "observed" => json_text(obs.observed_value.as_ref()),
        "expected" => json_text(obs.expected_value.as_ref()),
        "threshold" => json_text(obs.threshold.as_ref()),
        "window_start" => rfc3339(obs.window.start),
        "window_end" => rfc3339(obs.window.end),
        "dedupe_key" => obs.dedupe_key.to_string(),
        "join_confidence" => obs
            .join_confidence
            .map(|c| format_number(c, 2))
            .unwrap_or_default(),
        "inputs" => obs.observation_refs.len().to_string(),
        other => match other.strip_prefix("attr.") {
            Some(attr) => json_text(obs.attributes.get(attr)),
            None => String::new(),
        },
    };
    bound_text(&raw, MAX_VALUE_CHARS)
}

fn rfc3339(t: chrono::DateTime<chrono::Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Compact text of a JSON value: strings without quotes, anything else as canonical JSON.
pub(crate) fn json_text(v: Option<&serde_json::Value>) -> String {
    match v {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => truncate_chars(s, MAX_VALUE_CHARS * 4),
        Some(other) => truncate_chars(&canonical_json(other), MAX_VALUE_CHARS * 4),
    }
}

pub(crate) fn format_number(x: f64, decimals: usize) -> String {
    if !x.is_finite() {
        return String::new();
    }
    let s = format!("{x:.decimals$}");
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        s
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

pub fn bound_text(s: &str, max_chars: usize) -> String {
    let neutral = text::neutralise_inline(s);
    let collapsed = collapse_whitespace(&neutral);
    text::truncate_chars(&collapsed, max_chars).into_owned()
}

pub fn bound_multiline(s: &str, max_chars: usize) -> String {
    let neutral = text::neutralise(s);
    let lines: Vec<String> = neutral.split('\n').map(collapse_whitespace).collect();
    let joined = lines.join("\n");
    text::truncate_chars(joined.trim(), max_chars).into_owned()
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rejects_unknown_and_unbalanced() {
        assert!(Template::parse("hello {nope}").is_err());
        assert!(Template::parse("hello {signal_type").is_err());
        assert!(Template::parse("hello }").is_err());
        assert!(Template::parse("{attr.bad name}").is_err());
        assert!(Template::parse("ok {{literal}} {signal_type} {attr.bytes_sent}").is_ok());
    }

    #[test]
    fn bound_text_neutralises_and_truncates() {
        assert_eq!(bound_text("  a  b\u{202E}c  ", 100), "a b\u{FFFD}c");
        assert_eq!(
            bound_text("a\nb\tc\u{200B}d\u{2028}e\u{2424}", 100),
            "a\u{FFFD}b\u{FFFD}c\u{FFFD}d\u{FFFD}e\u{FFFD}"
        );
        assert_eq!(bound_text("abcdef", 4), "abcd…[truncated 2 chars]");
        assert_eq!(bound_text("", 4), "");
        assert!(bound_text(&"x".repeat(10_000), 50).chars().count() <= 50 + 30);
        assert_eq!(
            bound_multiline("line 1  \n  line\u{202E} 2\r", 100),
            "line 1\nline\u{FFFD} 2\u{FFFD}"
        );
    }

    #[test]
    fn format_number_trims() {
        assert_eq!(format_number(0.5, 3), "0.5");
        assert_eq!(format_number(2.0, 3), "2");
        assert_eq!(format_number(f64::NAN, 3), "");
    }
}
