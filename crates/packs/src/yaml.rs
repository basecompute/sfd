//! YAML/JSON parsing with error locations (file, field path, line and column).

use std::cell::Cell;

use serde::de::{self, DeserializeOwned, DeserializeSeed, Visitor};

use crate::error::{ErrorKind, PackError};

pub(crate) fn check_bounds(
    file: &str,
    text: &str,
    max_nodes: u64,
    max_depth: usize,
) -> Result<(), PackError> {
    let nodes = Cell::new(0u64);
    for doc in yaml_serde::Deserializer::from_str(text) {
        let seed = Count {
            nodes: &nodes,
            max_nodes,
            depth: 0,
            max_depth,
        };
        if let Err(e) = seed.deserialize(doc) {
            let msg = e.to_string();
            let kind = if msg.contains("YAML nodes") || msg.contains("nesting deeper") {
                ErrorKind::Limit
            } else {
                ErrorKind::Syntax
            };
            let mut err = PackError::new(kind, msg).in_file(file);
            if let Some(l) = e.location() {
                err = err.at_line(l.line(), l.column());
            }
            return Err(err);
        }
    }
    Ok(())
}

struct Count<'a> {
    nodes: &'a Cell<u64>,
    max_nodes: u64,
    depth: usize,
    max_depth: usize,
}

impl Count<'_> {
    fn bump<E: de::Error>(&self) -> Result<(), E> {
        let n = self.nodes.get() + 1;
        self.nodes.set(n);
        if n > self.max_nodes {
            return Err(E::custom(format!(
                "document has more than {} YAML nodes (counting alias expansions); pack documents are bounded",
                self.max_nodes
            )));
        }
        Ok(())
    }

    fn child<E: de::Error>(&self) -> Result<Count<'_>, E> {
        if self.depth + 1 > self.max_depth {
            return Err(E::custom(format!(
                "document nesting deeper than {} levels; pack documents are bounded",
                self.max_depth
            )));
        }
        Ok(Count {
            nodes: self.nodes,
            max_nodes: self.max_nodes,
            depth: self.depth + 1,
            max_depth: self.max_depth,
        })
    }
}

impl<'de> DeserializeSeed<'de> for Count<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Count<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any YAML value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.bump()
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        self.bump()
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        self.bump()
    }
    fn visit_i128<E: de::Error>(self, _: i128) -> Result<(), E> {
        self.bump()
    }
    fn visit_u128<E: de::Error>(self, _: u128) -> Result<(), E> {
        self.bump()
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        self.bump()
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        self.bump()
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.bump()
    }
    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.bump()
    }
    fn visit_some<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        self.bump()?;
        self.child()?.deserialize(d)
    }
    fn visit_newtype_struct<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        self.bump()?;
        self.child()?.deserialize(d)
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.bump()?;
        while seq.next_element_seed(self.child()?)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.bump()?;
        while map.next_key_seed(self.child()?)?.is_some() {
            map.next_value_seed(self.child()?)?;
        }
        Ok(())
    }
    fn visit_enum<A: de::EnumAccess<'de>>(self, data: A) -> Result<(), A::Error> {
        use serde::de::VariantAccess;
        self.bump()?;
        let (_, variant): (de::IgnoredAny, _) = data.variant()?;
        variant.newtype_variant_seed(self.child()?)
    }
}

fn yaml_error(file: &str, e: &yaml_serde::Error, kind: ErrorKind, path: &str) -> PackError {
    let mut err = PackError::new(kind, e.to_string()).in_file(file).at(path);
    if let Some(l) = e.location() {
        err = err.at_line(l.line(), l.column());
    }
    err
}

/// Parses a YAML (or JSON) document into a JSON value.
pub(crate) fn parse_value(file: &str, text: &str) -> Result<serde_json::Value, PackError> {
    let _: yaml_serde::Value =
        yaml_serde::from_str(text).map_err(|e| yaml_error(file, &e, ErrorKind::Syntax, ""))?;
    let v: serde_json::Value =
        yaml_serde::from_str(text).map_err(|e| yaml_error(file, &e, ErrorKind::Syntax, ""))?;
    Ok(v)
}

pub(crate) fn parse_typed<T: DeserializeOwned>(file: &str, text: &str) -> Result<T, PackError> {
    parse_value(file, text)?;
    let de = yaml_serde::Deserializer::from_str(text);
    serde_path_to_error::deserialize(de).map_err(|e| {
        let path = e.path().to_string();
        let inner = e.into_inner();
        yaml_error(file, &inner, ErrorKind::Schema, &path)
    })
}

/// Deserialises a JSON value into `T`, prefixing the reported field path with `base`.
pub(crate) fn from_value<T: DeserializeOwned>(
    file: &str,
    base: &str,
    value: &serde_json::Value,
) -> Result<T, PackError> {
    serde_path_to_error::deserialize(value).map_err(|e| {
        let path = join_path(base, &e.path().to_string());
        PackError::new(ErrorKind::Schema, e.into_inner().to_string())
            .in_file(file)
            .at(path)
    })
}

pub(crate) fn join_path(base: &str, rest: &str) -> String {
    match (base.is_empty(), rest.is_empty() || rest == ".") {
        (true, _) => rest.to_string(),
        (false, true) => base.to_string(),
        (false, false) if rest.starts_with('[') => format!("{base}{rest}"),
        (false, false) => format!("{base}.{rest}"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn duplicate_keys_are_rejected() {
        let text = "a:\n  b: 1\na:\n  c: 2\n";
        let e = super::parse_value("x.yaml", text).unwrap_err();
        assert!(e.message.contains("duplicate"), "{e:?}");
        assert!(e.line.is_some());
        let nested = "a:\n  b: 1\n  b: 2\n";
        assert!(super::parse_value("x.yaml", nested).is_err());
    }
}

#[cfg(test)]
mod bound_tests {
    #[test]
    fn an_alias_bomb_is_refused_after_the_node_bound() {
        let items = vec!["0"; 3000].join(", ");
        let refs = vec!["*a"; 3000].join(", ");
        let text = format!("a: &a [{items}]\nb: [{refs}]\n");
        let started = std::time::Instant::now();
        let e = super::check_bounds("bomb.yaml", &text, 100_000, 64).unwrap_err();
        assert_eq!(e.kind, crate::error::ErrorKind::Limit, "{e:?}");
        assert!(e.message.contains("more than 100000 YAML nodes"), "{e:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn deep_nesting_is_refused() {
        let text = format!("{}0{}", "[".repeat(100), "]".repeat(100));
        let e = super::check_bounds("deep.yaml", &text, 100_000, 64).unwrap_err();
        assert!(e.message.contains("nesting deeper than 64"), "{e:?}");
    }

    #[test]
    fn ordinary_documents_pass() {
        super::check_bounds("ok.yaml", "a: [1, 2, {b: c}]\n---\nx: y\n", 100, 8).unwrap();
    }
}
