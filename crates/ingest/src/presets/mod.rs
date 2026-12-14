use schemars::{Schema, SchemaGenerator, json_schema};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::normalise::MappingConfig;

const PRESETS: &[(&str, &str)] = &[
    ("zeek", include_str!("../../presets/native/zeek.json")),
    (
        "suricata",
        include_str!("../../presets/native/suricata.json"),
    ),
    ("cef", include_str!("../../presets/native/cef.json")),
    ("leef", include_str!("../../presets/native/leef.json")),
    (
        "cloudtrail",
        include_str!("../../presets/native/cloudtrail.json"),
    ),
    (
        "kubernetes_audit",
        include_str!("../../presets/native/kubernetes_audit.json"),
    ),
    (
        "windows_event",
        include_str!("../../presets/native/windows_event.json"),
    ),
    ("osquery", include_str!("../../presets/native/osquery.json")),
    ("falco", include_str!("../../presets/native/falco.json")),
];

/// The names of the bundled presets.
pub fn names() -> Vec<&'static str> {
    PRESETS.iter().map(|(n, _)| *n).collect()
}

/// A preset's JSON text, as shipped.
pub fn json(name: &str) -> Option<&'static str> {
    PRESETS.iter().find(|(n, _)| *n == name).map(|(_, j)| *j)
}

/// A preset as a mapping (with `preset` set to its name).
pub fn mapping(name: &str) -> Option<MappingConfig> {
    resolve(serde_json::json!({ "preset": name }))
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
}

pub fn resolve(v: Value) -> Result<Value, String> {
    let Value::Object(mut obj) = v else {
        return Ok(v);
    };
    let Some(name) = obj.remove("preset") else {
        return Ok(Value::Object(obj));
    };
    let Value::String(name) = name else {
        return Err("preset must be a preset name".into());
    };
    let text = json(&name).ok_or_else(|| {
        format!(
            "unknown preset {:?}; the presets are {}",
            name.chars().take(64).collect::<String>(),
            names().join(", ")
        )
    })?;
    let mut base: Map<String, Value> =
        serde_json::from_str(text).map_err(|e| format!("bundled preset {name}: {e}"))?;
    for (k, v) in obj {
        base.insert(k, v);
    }
    base.insert("preset".into(), Value::String(name));
    Ok(Value::Object(base))
}

/// `deserialize_with` for a mapping field: accepts a mapping or `{preset: name, ...}`.
pub fn deserialize_mapping<'de, D>(d: D) -> Result<MappingConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Value::deserialize(d)?;
    let v = resolve(v).map_err(serde::de::Error::custom)?;
    serde_path_to_error::deserialize::<_, MappingConfig>(v).map_err(|e| {
        let path = e.path().to_string();
        let inner = e.into_inner();
        if path.is_empty() || path == "." {
            serde::de::Error::custom(inner)
        } else {
            serde::de::Error::custom(format!("{INNER_PATH_PREFIX}{path}: {inner}"))
        }
    })
}

/// Prefix of an error raised inside a mapping, followed by the path within the mapping and `: `.
pub const INNER_PATH_PREFIX: &str = "at ";

/// [`deserialize_mapping`] for boxed mappings (record formats).
pub fn deserialize_boxed_mapping<'de, D>(d: D) -> Result<Box<MappingConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_mapping(d).map(Box::new)
}

const OVERRIDABLE: &[&str] = &[
    "kind",
    "event_time",
    "entities",
    "attributes",
    "identity",
    "classification",
    "payload",
    "limits",
    "external_ref_field",
    "unwrap",
    "decode",
    "split",
    "derive",
    "rules",
];

/// The schema of a mapping field: a mapping, or a preset reference.
pub(crate) fn mapping_schema(g: &mut SchemaGenerator) -> Schema {
    let mapping = g.subschema_for::<MappingConfig>();
    let names = names();
    let mut properties = Map::new();
    properties.insert(
        "preset".into(),
        serde_json::json!({
            "type": "string",
            "enum": names,
            "description": "zeek: Zeek JSON logs; suricata: Suricata EVE JSON; cef / leef: CEF or LEEF in a syslog message or text line; cloudtrail: AWS CloudTrail; kubernetes_audit: Kubernetes audit events; windows_event: Windows Event Log and Sysmon (Winlogbeat or NXLog JSON); osquery: osquery result logs; falco: Falco alerts."
        }),
    );
    for key in OVERRIDABLE {
        properties.insert(
            (*key).into(),
            serde_json::json!({"description": format!("Replaces the preset's {key} (same form as in a mapping).")}),
        );
    }
    json_schema!({
        "anyOf": [
            mapping,
            {
                "type": "object",
                "title": "Preset",
                "description": "A bundled mapping by name. Other keys replace the preset's keys of the same name (for example classification).",
                "properties": properties,
                "required": ["preset"],
                "additionalProperties": false
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_preset_parses_and_validates() {
        for n in super::names() {
            let m = super::mapping(n).unwrap_or_else(|| panic!("{n}"));
            m.validate().unwrap_or_else(|e| panic!("{n}: {e}"));
            assert_eq!(m.preset.as_deref(), Some(n));
        }
    }

    #[test]
    fn overrides_and_unknown_names() {
        let v =
            super::resolve(serde_json::json!({"preset": "zeek", "payload": "reference"})).unwrap();
        assert_eq!(v["payload"], "reference");
        assert!(super::resolve(serde_json::json!({"preset": "nope"})).is_err());
    }
}
