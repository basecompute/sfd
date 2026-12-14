//! Named event fields, used by dedupe-key templates, group-by keys and evidence excerpts.

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde_json::Value as Json;
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sfd_contracts::{EntityType, Event};
use std::fmt;

/// Maximum segments of an attribute path.
pub const MAX_PATH_SEGMENTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FieldRef {
    RuleId,
    DetectorId,
    Kind,
    SourceId,
    EventId,
    EventTime,
    Classification,
    Entity(EntityType),
    Attribute(Vec<String>),
}

impl FieldRef {
    /// Parses a reference.
    pub fn parse(s: &str, allow_rule_id: bool) -> Result<FieldRef, String> {
        let s = s.trim();
        match s {
            "rule_id" if allow_rule_id => return Ok(FieldRef::RuleId),
            "detector_id" if allow_rule_id => return Ok(FieldRef::DetectorId),
            "rule_id" | "detector_id" => {
                return Err(format!("`{s}` is only available in dedupe-key templates"));
            }
            "kind" => return Ok(FieldRef::Kind),
            "source_id" => return Ok(FieldRef::SourceId),
            "event_id" => return Ok(FieldRef::EventId),
            "event_time" => return Ok(FieldRef::EventTime),
            "classification" => return Ok(FieldRef::Classification),
            _ => {}
        }
        if let Some(t) = s.strip_prefix("entity.") {
            return EntityType::new(t)
                .map(FieldRef::Entity)
                .map_err(|e| format!("invalid entity type in `{s}`: {e}"));
        }
        if let Some(rest) = s.strip_prefix("attributes") {
            return parse_path(rest).map(FieldRef::Attribute);
        }
        Err(format!(
            "unknown field `{s}`: expected kind, source_id, event_id, event_time, \
             classification, entity.<type> or attributes.<path>"
        ))
    }

    /// The JSON value of this field on `event`, or `None` when missing.
    pub fn extract<'e>(&self, event: &'e Event) -> Option<FieldValue<'e>> {
        match self {
            FieldRef::RuleId | FieldRef::DetectorId => None,
            FieldRef::Kind => Some(FieldValue::Str(event.kind.as_str())),
            FieldRef::SourceId => Some(FieldValue::Str(event.source_id.as_str())),
            FieldRef::EventId => Some(FieldValue::Str(event.event_id.as_str())),
            FieldRef::EventTime => Some(FieldValue::Owned(Json::String(format_time(
                event.event_time,
            )))),
            FieldRef::Classification => Some(FieldValue::Str(event.classification.as_str())),
            FieldRef::Entity(t) => {
                let mut ids: Vec<&str> = event
                    .entities
                    .iter()
                    .filter(|e| &e.entity_type == t)
                    .map(|e| e.id.as_str())
                    .collect();
                if ids.is_empty() {
                    return None;
                }
                ids.sort_unstable();
                ids.dedup();
                Some(FieldValue::Owned(Json::Array(
                    ids.into_iter()
                        .map(|s| Json::String(s.to_owned()))
                        .collect(),
                )))
            }
            FieldRef::Attribute(path) => {
                let mut cur = event.attributes.get(path.first()?)?;
                for seg in &path[1..] {
                    cur = cur.as_object()?.get(seg)?;
                }
                Some(FieldValue::Borrowed(cur))
            }
        }
    }

    /// The value of this field as a key component: a string.
    pub fn key_component(&self, event: &Event, ids: KeyIds<'_>) -> Option<String> {
        match self {
            FieldRef::RuleId => return Some(ids.rule.to_owned()),
            FieldRef::DetectorId => return Some(ids.detector.to_owned()),
            _ => {}
        }
        if let FieldRef::Entity(t) = self {
            return event
                .entities
                .iter()
                .filter(|e| &e.entity_type == t)
                .map(|e| e.id.as_str())
                .min()
                .map(str::to_owned);
        }
        Some(match self.extract(event)? {
            FieldValue::Str(s) => s.to_owned(),
            other => match &*other.as_json() {
                Json::String(s) => s.clone(),
                v => canonical_json(v),
            },
        })
    }
}

impl fmt::Display for FieldRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldRef::RuleId => f.write_str("rule_id"),
            FieldRef::DetectorId => f.write_str("detector_id"),
            FieldRef::Kind => f.write_str("kind"),
            FieldRef::SourceId => f.write_str("source_id"),
            FieldRef::EventId => f.write_str("event_id"),
            FieldRef::EventTime => f.write_str("event_time"),
            FieldRef::Classification => f.write_str("classification"),
            FieldRef::Entity(t) => write!(f, "entity.{t}"),
            FieldRef::Attribute(path) => {
                f.write_str("attributes")?;
                for seg in path {
                    if is_plain_segment(seg) {
                        write!(f, ".{seg}")?;
                    } else {
                        f.write_str("[\"")?;
                        for c in seg.chars() {
                            if c == '"' || c == '\\' {
                                f.write_str("\\")?;
                            }
                            write!(f, "{c}")?;
                        }
                        f.write_str("\"]")?;
                    }
                }
                Ok(())
            }
        }
    }
}

/// The rule and detector ids a key is rendered for.
#[derive(Debug, Clone, Copy)]
pub struct KeyIds<'a> {
    pub rule: &'a str,
    pub detector: &'a str,
}

/// A field value, borrowed from the event where possible.
#[derive(Debug, Clone)]
pub enum FieldValue<'e> {
    Str(&'e str),
    Borrowed(&'e Json),
    Owned(Json),
}

impl FieldValue<'_> {
    pub fn as_json(&self) -> std::borrow::Cow<'_, Json> {
        match self {
            FieldValue::Str(s) => std::borrow::Cow::Owned(Json::String((*s).to_owned())),
            FieldValue::Borrowed(v) => std::borrow::Cow::Borrowed(v),
            FieldValue::Owned(v) => std::borrow::Cow::Borrowed(v),
        }
    }
}

fn is_plain_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn parse_path(rest: &str) -> Result<Vec<String>, String> {
    let mut segs = Vec::new();
    let chars: Vec<char> = rest.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '.' => {
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != '.' && chars[i] != '[' {
                    i += 1;
                }
                let seg: String = chars[start..i].iter().collect();
                if !is_plain_segment(&seg) {
                    return Err(format!(
                        "invalid attribute path segment `{seg}`: use [\"...\"] for keys with \
                         characters other than [A-Za-z0-9_-]"
                    ));
                }
                segs.push(seg);
            }
            '[' => {
                i += 1;
                let quote = match chars.get(i) {
                    Some(q @ ('"' | '\'')) => *q,
                    _ => return Err("expected a quoted key after `[`".into()),
                };
                i += 1;
                let mut seg = String::new();
                loop {
                    match chars.get(i) {
                        None => return Err("unterminated quoted key".into()),
                        Some('\\') => {
                            i += 1;
                            match chars.get(i) {
                                Some(c) => seg.push(*c),
                                None => return Err("unterminated escape in quoted key".into()),
                            }
                        }
                        Some(c) if *c == quote => break,
                        Some(c) if c.is_control() => {
                            return Err("control character in quoted key".into());
                        }
                        Some(c) => seg.push(*c),
                    }
                    i += 1;
                }
                i += 1;
                if chars.get(i) != Some(&']') {
                    return Err("expected `]` after quoted key".into());
                }
                i += 1;
                if seg.is_empty() {
                    return Err("empty attribute key".into());
                }
                segs.push(seg);
            }
            c => return Err(format!("unexpected `{c}` in attribute path")),
        }
        if segs.len() > MAX_PATH_SEGMENTS {
            return Err(format!(
                "attribute path has more than {MAX_PATH_SEGMENTS} segments"
            ));
        }
    }
    if segs.is_empty() {
        return Err("attribute path is empty: expected attributes.<key>".into());
    }
    Ok(segs)
}

/// RFC 3339 UTC with the shortest exact fractional seconds.
pub fn format_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    parts: Vec<TemplatePart>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TemplatePart {
    Lit(String),
    Field(FieldRef),
    Entities(Option<Vec<EntityType>>),
}

/// Rendered for a placeholder whose field is missing from the event.
pub const MISSING: &str = "<missing>";
/// Components longer than this, or with characters unsafe in keys, are replaced by a hash.
const MAX_COMPONENT_BYTES: usize = 128;
const MAX_KEY_BYTES: usize = 512;

impl Template {
    pub fn parse(s: &str) -> Result<Template, String> {
        let mut parts = Vec::new();
        let mut lit = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '{' if chars.peek() == Some(&'{') => {
                    chars.next();
                    lit.push('{');
                }
                '}' if chars.peek() == Some(&'}') => {
                    chars.next();
                    lit.push('}');
                }
                '{' => {
                    let mut name = String::new();
                    loop {
                        match chars.next() {
                            Some('}') => break,
                            Some(c) => name.push(c),
                            None => return Err("unterminated `{` in template".into()),
                        }
                    }
                    if !lit.is_empty() {
                        parts.push(TemplatePart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(TemplatePart::Field(FieldRef::parse(&name, true)?));
                }
                '}' => return Err("unmatched `}` in template (write `}}` for a literal)".into()),
                c if c.is_control() => return Err("control character in template".into()),
                c => lit.push(c),
            }
        }
        if !lit.is_empty() {
            parts.push(TemplatePart::Lit(lit));
        }
        if parts.is_empty() {
            return Err("template is empty".into());
        }
        Ok(Template { parts })
    }

    /// A template from field references joined by `:`, starting with the rule id.
    pub fn from_fields(fields: &[FieldRef]) -> Template {
        let mut parts = vec![TemplatePart::Field(FieldRef::RuleId)];
        for f in fields {
            parts.push(TemplatePart::Lit(":".into()));
            parts.push(TemplatePart::Field(f.clone()));
        }
        Template { parts }
    }

    pub fn rule_and_entities(types: Option<Vec<EntityType>>) -> Template {
        Template {
            parts: vec![
                TemplatePart::Field(FieldRef::RuleId),
                TemplatePart::Entities(types),
            ],
        }
    }

    pub fn fields(&self) -> impl Iterator<Item = &FieldRef> {
        self.parts.iter().filter_map(|p| match p {
            TemplatePart::Field(f) => Some(f),
            TemplatePart::Lit(_) | TemplatePart::Entities(_) => None,
        })
    }

    /// True if the rendering depends on the event's entities beyond the named fields.
    pub fn uses_all_entities(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, TemplatePart::Entities(_)))
    }

    pub fn starts_with_detector(&self, detector_id: &str) -> bool {
        match self.parts.first() {
            Some(TemplatePart::Field(FieldRef::DetectorId)) => true,
            Some(TemplatePart::Lit(l)) => l
                .strip_prefix(detector_id)
                .is_some_and(|rest| rest.starts_with(':')),
            _ => false,
        }
    }

    /// Renders the dedupe key of `event`.
    pub fn render(&self, event: &Event, ids: KeyIds<'_>) -> String {
        let mut out = String::new();
        if !self.starts_with_detector(ids.detector) {
            out.push_str(ids.detector);
            out.push(':');
        }
        for p in &self.parts {
            match p {
                TemplatePart::Lit(s) => out.push_str(s),
                TemplatePart::Field(f) => match f.key_component(event, ids) {
                    Some(v) => out.push_str(&safe_component(&v)),
                    None => out.push_str(MISSING),
                },
                TemplatePart::Entities(types) => {
                    let mut ents: Vec<(&str, &str)> = event
                        .entities
                        .iter()
                        .filter(|e| types.as_ref().is_none_or(|t| t.contains(&e.entity_type)))
                        .map(|e| (e.entity_type.as_str(), e.id.as_str()))
                        .collect();
                    ents.sort_unstable();
                    ents.dedup();
                    for (i, (t, id)) in ents.iter().enumerate() {
                        out.push(if i == 0 { ':' } else { ',' });
                        out.push_str(t);
                        out.push('=');
                        out.push_str(&safe_component(id));
                    }
                }
            }
        }
        finish_key(out)
    }
}

/// A key component as-is if short and printable, else `#` + 32 hex chars of its SHA-256.
pub fn safe_component(v: &str) -> String {
    if v.len() > MAX_COMPONENT_BYTES || v.chars().any(char::is_control) {
        return format!("#{}", &sha256_hex(v.as_bytes())[..32]);
    }
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '%' => out.push_str("%25"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            '=' => out.push_str("%3D"),
            '#' => out.push_str("%23"),
            '<' => out.push_str("%3C"),
            c => out.push(c),
        }
    }
    out
}

fn finish_key(out: String) -> String {
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return MISSING.to_owned();
    }
    if trimmed.len() > MAX_KEY_BYTES {
        let mut cut = 400;
        while !trimmed.is_char_boundary(cut) {
            cut -= 1;
        }
        return format!(
            "{}#{}",
            trimmed[..cut].trim_end(),
            &sha256_hex(trimmed.as_bytes())[..32]
        );
    }
    trimmed.to_owned()
}

/// Longest duration accepted in rule definitions.
pub const MAX_DURATION_SECS: i64 = 366 * 24 * 3600;

/// Parses `<n><unit>` with unit `s`, `m`, `h` or `d`, e.g. `10m`.
pub fn parse_duration(s: &str) -> Result<TimeDelta, String> {
    let s = s.trim();
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("duration `{s}` has no unit (s, m, h or d)"))?;
    let (num, unit) = s.split_at(split);
    let n: i64 = num
        .parse()
        .map_err(|_| format!("invalid duration `{s}`: expected <number><unit>, e.g. 10m"))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("invalid duration unit in `{s}`: use s, m, h or d")),
    };
    let secs = n
        .checked_mul(mult)
        .filter(|v| *v > 0 && *v <= MAX_DURATION_SECS)
        .ok_or_else(|| format!("duration `{s}` must be positive and at most 366d"))?;
    Ok(TimeDelta::seconds(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_references() {
        assert_eq!(FieldRef::parse("kind", false), Ok(FieldRef::Kind));
        assert_eq!(
            FieldRef::parse("attributes.a.b", false),
            Ok(FieldRef::Attribute(vec!["a".into(), "b".into()]))
        );
        assert_eq!(
            FieldRef::parse("attributes[\"process.exe\"].x", false),
            Ok(FieldRef::Attribute(vec!["process.exe".into(), "x".into()]))
        );
        assert_eq!(
            FieldRef::parse("attributes['a\\'b']", false),
            Ok(FieldRef::Attribute(vec!["a'b".into()]))
        );
        assert_eq!(
            FieldRef::parse("entity.k8s.pod", false),
            Ok(FieldRef::Entity(EntityType::new("k8s.pod").unwrap()))
        );
        assert!(FieldRef::parse("rule_id", false).is_err());
        assert!(FieldRef::parse("attributes", false).is_err());
        assert!(FieldRef::parse("attributes.a b", false).is_err());
        assert!(FieldRef::parse("payload.x", false).is_err());
        let f = FieldRef::parse("attributes[\"a.b\"].c", false).unwrap();
        assert_eq!(f.to_string(), "attributes[\"a.b\"].c");
        assert_eq!(FieldRef::parse(&f.to_string(), false), Ok(f));
    }

    #[test]
    fn templates() {
        let t = Template::parse("{rule_id}:{entity.host}:{{x}}").unwrap();
        assert_eq!(t.fields().count(), 2);
        assert!(!t.starts_with_detector("det"));
        assert!(
            Template::parse("{detector_id}/{rule_id}")
                .unwrap()
                .starts_with_detector("det")
        );
        assert!(
            Template::parse("det:{rule_id}")
                .unwrap()
                .starts_with_detector("det")
        );
        assert!(
            !Template::parse("det{rule_id}")
                .unwrap()
                .starts_with_detector("det")
        );
        assert!(
            !Template::parse("detx:{rule_id}")
                .unwrap()
                .starts_with_detector("det")
        );
        assert!(
            !Template::parse("{rule_id}:{detector_id}")
                .unwrap()
                .starts_with_detector("det")
        );
        assert!(FieldRef::parse("detector_id", false).is_err());
        assert!(Template::parse("{nope}").is_err());
        assert!(Template::parse("{kind").is_err());
        assert!(Template::parse("a}b").is_err());
        assert!(Template::parse("").is_err());
    }

    #[test]
    fn safe_components() {
        assert_eq!(safe_component("abc"), "abc");
        assert_eq!(safe_component("a,host=b"), "a%2Chost%3Db");
        assert_eq!(safe_component("a:b%#<"), "a%3Ab%25%23%3C");
        assert!(safe_component("a\nb").starts_with('#'));
        assert!(safe_component(&"x".repeat(200)).starts_with('#'));
        let long = finish_key("y".repeat(1000));
        assert!(long.len() <= 512);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("10m"), Ok(TimeDelta::minutes(10)));
        assert_eq!(parse_duration("2d"), Ok(TimeDelta::days(2)));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("10w").is_err());
        assert!(parse_duration("-1m").is_err());
        assert!(parse_duration("999999999999999999d").is_err());
    }
}
