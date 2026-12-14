use serde_json::Value;

const KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "const",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
];

const TYPES: &[&str] = &[
    "object", "array", "string", "number", "integer", "boolean", "null",
];

/// A checked schema.
#[derive(Debug, Clone, PartialEq)]
pub struct EventSchema {
    root: Value,
}

impl EventSchema {
    /// Checks that `v` uses only the supported subset.
    pub fn parse(v: Value) -> Result<Self, (String, String)> {
        check(&v, "")?;
        Ok(Self { root: v })
    }

    /// Validates an instance; returns the first violation as (instance path, message).
    pub fn validate(&self, instance: &Value) -> Result<(), (String, String)> {
        validate(&self.root, instance, "")
    }
}

fn check(s: &Value, at: &str) -> Result<(), (String, String)> {
    let here = if at.is_empty() { "." } else { at };
    let m = match s {
        Value::Bool(_) => return Ok(()),
        Value::Object(m) => m,
        _ => {
            return Err((
                here.into(),
                "a schema must be an object or a boolean".into(),
            ));
        }
    };
    for (k, v) in m {
        if !KEYWORDS.contains(&k.as_str()) {
            return Err((
                here.into(),
                format!(
                    "unsupported schema keyword {k:?}; supported: {}",
                    KEYWORDS.join(", ")
                ),
            ));
        }
        match k.as_str() {
            "type" => {
                let names: Vec<&Value> = match v {
                    Value::Array(a) => a.iter().collect(),
                    other => vec![other],
                };
                for n in names {
                    if !n.as_str().is_some_and(|t| TYPES.contains(&t)) {
                        return Err((format!("{at}/type"), format!("unknown type {n}")));
                    }
                }
            }
            "properties" => {
                let Value::Object(p) = v else {
                    return Err((format!("{at}/properties"), "must be an object".into()));
                };
                for (name, sub) in p {
                    check(sub, &format!("{at}/properties/{name}"))?;
                }
            }
            "additionalProperties" | "items" => check(v, &format!("{at}/{k}"))?,
            "required" => {
                if !v.as_array().is_some_and(|a| a.iter().all(Value::is_string)) {
                    return Err((format!("{at}/required"), "must be a list of names".into()));
                }
            }
            "enum" => {
                if !v.is_array() {
                    return Err((format!("{at}/enum"), "must be a list".into()));
                }
            }
            "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                if !v.is_number() {
                    return Err((format!("{at}/{k}"), "must be a number".into()));
                }
            }
            "minLength" | "maxLength" | "minItems" | "maxItems" if !v.is_u64() => {
                return Err((format!("{at}/{k}"), "must be a non-negative integer".into()));
            }
            _ => {}
        }
    }
    Ok(())
}

fn type_matches(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => v.as_f64().is_some_and(|x| x.fract() == 0.0),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    }
}

fn validate(s: &Value, v: &Value, at: &str) -> Result<(), (String, String)> {
    let here = || {
        if at.is_empty() {
            "/".to_string()
        } else {
            at.to_string()
        }
    };
    let m = match s {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => return Err((here(), "no value is allowed here".into())),
        Value::Object(m) => m,
        _ => return Ok(()),
    };
    if let Some(t) = m.get("type") {
        let ok = match t {
            Value::Array(a) => a
                .iter()
                .filter_map(Value::as_str)
                .any(|t| type_matches(t, v)),
            Value::String(t) => type_matches(t, v),
            _ => true,
        };
        if !ok {
            return Err((here(), format!("expected type {t}, got {v}")));
        }
    }
    if let Some(Value::Array(opts)) = m.get("enum")
        && !opts.contains(v)
    {
        return Err((
            here(),
            format!("{v} is not one of {}", Value::Array(opts.clone())),
        ));
    }
    if let Some(c) = m.get("const")
        && c != v
    {
        return Err((here(), format!("expected {c}, got {v}")));
    }
    if let Some(x) = v.as_f64() {
        let bound = |k: &str| m.get(k).and_then(Value::as_f64);
        if bound("minimum").is_some_and(|b| x < b)
            || bound("maximum").is_some_and(|b| x > b)
            || bound("exclusiveMinimum").is_some_and(|b| x <= b)
            || bound("exclusiveMaximum").is_some_and(|b| x >= b)
        {
            return Err((here(), format!("{x} is outside the allowed range")));
        }
    }
    let len = |k: &str| m.get(k).and_then(Value::as_u64).map(|n| n as usize);
    if let Some(s) = v.as_str() {
        let n = s.chars().count();
        if len("minLength").is_some_and(|b| n < b) || len("maxLength").is_some_and(|b| n > b) {
            return Err((
                here(),
                format!("string length {n} is outside the allowed range"),
            ));
        }
    }
    if let Some(a) = v.as_array() {
        if len("minItems").is_some_and(|b| a.len() < b)
            || len("maxItems").is_some_and(|b| a.len() > b)
        {
            return Err((
                here(),
                format!("{} items is outside the allowed range", a.len()),
            ));
        }
        if let Some(items) = m.get("items") {
            for (i, x) in a.iter().enumerate() {
                validate(items, x, &format!("{at}/{i}"))?;
            }
        }
    }
    if let Some(o) = v.as_object() {
        if let Some(Value::Array(req)) = m.get("required") {
            for r in req.iter().filter_map(Value::as_str) {
                if !o.contains_key(r) {
                    return Err((here(), format!("missing required property {r:?}")));
                }
            }
        }
        let props = m.get("properties").and_then(Value::as_object);
        for (k, x) in o {
            let path = format!("{at}/{k}");
            match props.and_then(|p| p.get(k)) {
                Some(sub) => validate(sub, x, &path)?,
                None => {
                    if let Some(ap) = m.get("additionalProperties") {
                        validate(ap, x, &path)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn subset() {
        let s = EventSchema::parse(json!({
            "type": "object",
            "required": ["bytes"],
            "properties": {"bytes": {"type": "integer", "minimum": 0}, "proto": {"enum": ["tcp", "udp"]}},
            "additionalProperties": false
        }))
        .unwrap();
        assert!(s.validate(&json!({"bytes": 3, "proto": "tcp"})).is_ok());
        assert!(s.validate(&json!({"bytes": -1})).is_err());
        assert!(s.validate(&json!({"proto": "tcp"})).is_err());
        assert!(s.validate(&json!({"bytes": 1, "x": 1})).is_err());
        assert!(EventSchema::parse(json!({"pattern": "x"})).is_err());
    }
}
