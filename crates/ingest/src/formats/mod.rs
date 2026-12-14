//! Parsers for security-device message formats carried inside other records (a syslog message, a
//! text line, a JSON string field): CEF ([`cef`]) and LEEF ([`leef`]).

pub mod cef;
pub mod leef;
mod time;

use serde_json::{Map, Value};

/// Limits for one parsed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub max_input_bytes: usize,
    pub max_keys: usize,
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024,
            max_keys: 256,
            max_key_bytes: 64,
            max_value_bytes: 16 * 1024,
        }
    }
}

impl Bounds {
    /// Bounds within a mapping's record limits.
    pub fn within(limits: &crate::limits::RecordLimits) -> Self {
        let d = Self::default();
        Self {
            max_input_bytes: d.max_input_bytes.min(limits.max_record_bytes),
            max_keys: d.max_keys.min(limits.max_object_keys),
            max_key_bytes: d.max_key_bytes.min(limits.max_string_bytes),
            max_value_bytes: d.max_value_bytes.min(limits.max_string_bytes),
        }
    }
}

pub(crate) fn device_kind(vendor: &str, product: &str) -> String {
    format!("{}.{}", kind_segment(vendor), kind_segment(product))
}

pub(crate) fn kind_segment(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if out.is_empty() {
        out.push_str("unknown");
    }
    out
}

/// Unescapes `\\`, `\|`, `\=`, `\n`, `\r`, `\t`; any other backslash is kept as written.
pub(crate) fn unescape(s: &str) -> String {
    unescape_with(s, '|')
}

/// As [`unescape`], also turning `\<delimiter>` into the delimiter.
pub(crate) fn unescape_with(s: &str, delimiter: char) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('|') => out.push('|'),
            Some('=') => out.push('='),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(d) if d == delimiter => out.push(d),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

pub(crate) fn split_unescaped(s: &str, sep: char, max_parts: usize) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if parts.len() + 1 >= max_parts {
            break;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
        } else if c == sep {
            parts.push(&s[start..i]);
            start = i + c.len_utf8();
        }
    }
    parts.push(&s[start..]);
    parts
}

fn bounded(s: &str, max: usize, what: &str) -> Result<(), String> {
    if s.len() > max {
        Err(format!("{what} is longer than {max} bytes"))
    } else {
        Ok(())
    }
}

fn header(
    out: &mut Map<String, Value>,
    name: &str,
    raw: &str,
    bounds: &Bounds,
) -> Result<String, String> {
    let v = unescape(raw.trim());
    bounded(&v, bounds.max_value_bytes, name)?;
    out.insert(name.into(), Value::String(v.clone()));
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescaping_and_splitting() {
        assert_eq!(unescape(r"a\|b\=c\\d\ne"), "a|b=c\\d\ne");
        assert_eq!(unescape(r"x\"), "x\\");
        assert_eq!(
            split_unescaped(r"a|b\|c|d", '|', 10),
            vec!["a", r"b\|c", "d"]
        );
        assert_eq!(split_unescaped("a|b|c|d", '|', 3), vec!["a", "b", "c|d"]);
        assert_eq!(
            device_kind("Palo Alto Networks", "PAN-OS"),
            "palo_alto_networks.pan-os"
        );
        assert_eq!(kind_segment(""), "unknown");
    }
}
