//! Field paths into JSON records.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_SEGMENTS: usize = 32;
const MAX_PATH_BYTES: usize = 1024;

/// A path to a value inside a record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FieldPath {
    raw: String,
    kind: PathKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PathKind {
    Dotted(Vec<String>),
    Pointer,
}

impl FieldPath {
    pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
        let raw = raw.into();
        if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
            return Err(format!("field path must be 1-{MAX_PATH_BYTES} bytes"));
        }
        let kind = if let Some(pointer) = raw.strip_prefix('/') {
            let tokens = pointer.split('/');
            let mut n = 0;
            for t in tokens {
                n += 1;
                let bytes = t.as_bytes();
                for (i, b) in bytes.iter().enumerate() {
                    if *b == b'~' && !matches!(bytes.get(i + 1), Some(b'0' | b'1')) {
                        return Err(format!("invalid JSON pointer escape in {raw:?}"));
                    }
                }
            }
            if n > MAX_SEGMENTS {
                return Err(format!("field path has more than {MAX_SEGMENTS} segments"));
            }
            PathKind::Pointer
        } else {
            let segs: Vec<String> = raw.split('.').map(str::to_owned).collect();
            if segs.iter().any(String::is_empty) {
                return Err(format!("field path {raw:?} has an empty segment"));
            }
            if segs.len() > MAX_SEGMENTS {
                return Err(format!("field path has more than {MAX_SEGMENTS} segments"));
            }
            PathKind::Dotted(segs)
        };
        Ok(Self { raw, kind })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// The value at this path, if any.
    pub fn lookup<'v>(&self, root: &'v Value) -> Option<&'v Value> {
        match &self.kind {
            PathKind::Pointer => root.pointer(&self.raw),
            PathKind::Dotted(segs) => lookup_dotted(root, segs),
        }
    }

    /// Removes the value at this path, if any.
    pub fn remove(&self, root: &mut Value) -> Option<Value> {
        match &self.kind {
            PathKind::Pointer => {
                let (parent, last) = self.raw.rsplit_once('/')?;
                let last = last.replace("~1", "/").replace("~0", "~");
                let parent = if parent.is_empty() {
                    Some(root)
                } else {
                    root.pointer_mut(parent)
                }?;
                remove_child(parent, &last)
            }
            PathKind::Dotted(segs) => remove_dotted(root, segs),
        }
    }
}

fn lookup_dotted<'v>(mut cur: &'v Value, mut segs: &[String]) -> Option<&'v Value> {
    while !segs.is_empty() {
        match cur {
            Value::Object(map) => {
                let mut found = None;
                for end in (1..=segs.len()).rev() {
                    let key = segs[..end].join(".");
                    if let Some(v) = map.get(&key) {
                        found = Some((v, end));
                        break;
                    }
                }
                let (v, used) = found?;
                cur = v;
                segs = &segs[used..];
            }
            Value::Array(items) => {
                let idx: usize = segs[0].parse().ok()?;
                cur = items.get(idx)?;
                segs = &segs[1..];
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn remove_child(parent: &mut Value, key: &str) -> Option<Value> {
    match parent {
        Value::Object(map) => map.remove(key),
        Value::Array(items) => {
            let idx: usize = key.parse().ok()?;
            (idx < items.len()).then(|| items.remove(idx))
        }
        _ => None,
    }
}

fn remove_dotted(root: &mut Value, segs: &[String]) -> Option<Value> {
    let mut cur = root;
    let mut rest = segs;
    loop {
        let (key, used) = match &*cur {
            Value::Object(map) => {
                let mut found = None;
                for end in (1..=rest.len()).rev() {
                    let key = rest[..end].join(".");
                    if map.contains_key(&key) {
                        found = Some((key, end));
                        break;
                    }
                }
                found?
            }
            Value::Array(items) => {
                let idx: usize = rest[0].parse().ok()?;
                if idx >= items.len() {
                    return None;
                }
                (rest[0].clone(), 1)
            }
            _ => return None,
        };
        if used == rest.len() {
            return remove_child(cur, &key);
        }
        rest = &rest[used..];
        cur = match cur {
            Value::Object(map) => map.get_mut(&key)?,
            Value::Array(items) => items.get_mut(key.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
}

impl schemars::JsonSchema for FieldPath {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "FieldPath".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "title": "Field path",
            "description": "Where a value sits in a record: dot-separated keys (the longest literal key wins, so id.orig_h finds Zeek's \"id.orig_h\" key; a number indexes an array), or a JSON Pointer starting with '/' for keys the dotted form cannot express. At most 32 segments.",
            "minLength": 1,
            "maxLength": 1024,
            "pattern": "^(/.*|[^.]+(\\.[^.]+)*)$",
            "examples": ["id.orig_h", "/gen_ai.agent.id"]
        })
    }
}

impl TryFrom<String> for FieldPath {
    type Error = String;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(s)
    }
}

impl From<FieldPath> for String {
    fn from(p: FieldPath) -> String {
        p.raw
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(s: &str) -> FieldPath {
        FieldPath::parse(s).unwrap()
    }

    #[test]
    fn dotted_prefers_longest_literal_key() {
        let v = json!({"id.orig_h": "literal", "id": {"orig_h": "nested"}});
        assert_eq!(p("id.orig_h").lookup(&v), Some(&json!("literal")));
        let v = json!({"id": {"orig_h": "nested"}});
        assert_eq!(p("id.orig_h").lookup(&v), Some(&json!("nested")));
        let v = json!({"a": [{"b": 1}, {"b": 2}]});
        assert_eq!(p("a.1.b").lookup(&v), Some(&json!(2)));
        assert_eq!(p("a.9.b").lookup(&v), None);
    }

    #[test]
    fn pointer_is_exact() {
        let v = json!({"a.b": {"c/d": 1}});
        assert_eq!(p("/a.b/c~1d").lookup(&v), Some(&json!(1)));
        assert!(FieldPath::parse("/a~2").is_err());
    }

    #[test]
    fn remove_follows_lookup_rules() {
        let mut v = json!({"a": {"b": 1, "c": 2}, "x.y": 3});
        assert_eq!(p("a.b").remove(&mut v), Some(json!(1)));
        assert_eq!(p("x.y").remove(&mut v), Some(json!(3)));
        assert_eq!(p("/a/c").remove(&mut v), Some(json!(2)));
        assert_eq!(v, json!({"a": {}}));
    }

    #[test]
    fn rejects_bad_paths() {
        assert!(FieldPath::parse("").is_err());
        assert!(FieldPath::parse("a..b").is_err());
        assert!(FieldPath::parse(vec!["a"; 40].join(".")).is_err());
    }
}
