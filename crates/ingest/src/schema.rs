use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde_json::Value;
pub use sfd_connectors::schema::{ConfigType, SECRET_REF_KEYWORD, secret_ref_pointers};

fn config_type<T: JsonSchema>(
    type_name: &'static str,
    title: &'static str,
    description: &'static str,
) -> ConfigType {
    let mut schema = schemars::schema_for!(T).to_value();
    tidy(&mut schema);
    let secret_ref_pointers = secret_ref_pointers(&schema);
    ConfigType {
        type_name,
        title,
        description,
        schema,
        secret_ref_pointers,
    }
}

/// The ingestion source types, one entry per `type`, in the order a form should offer them.
pub fn source_types() -> Vec<ConfigType> {
    vec![
        config_type::<crate::otlp::OtlpReceiverConfig>(
            "otlp",
            "OpenTelemetry (OTLP)",
            "Logs, metrics and traces pushed by OpenTelemetry SDKs or a Collector over OTLP/gRPC and OTLP/HTTP.",
        ),
        config_type::<crate::http::HttpIngestConfig>(
            "http",
            "HTTP / JSON",
            "Batches of JSON records POSTed to /v1/events, mapped to events by a declarative mapping.",
        ),
        config_type::<crate::jsonl::JsonlConfig>(
            "jsonl",
            "JSONL file",
            "A file of JSON lines (or Collector OTLP/JSON export lines), read once for replay or followed like tail -F.",
        ),
        config_type::<crate::syslog::SyslogConfig>(
            "syslog",
            "Syslog",
            "RFC 5424 and RFC 3164 syslog over UDP, TCP and TLS. Syslog has no authentication: prefer TLS with client certificates or a peer allowlist.",
        ),
        config_type::<crate::kafka::KafkaConfig>(
            "kafka",
            "Kafka",
            "Records consumed read-only from Kafka topics; positions are checkpointed by SFD, so a restart never skips records.",
        ),
        config_type::<crate::nats::NatsConfig>(
            "nats",
            "NATS",
            "Messages from NATS subjects (at-most-once) or a JetStream durable consumer (acknowledged after delivery).",
        ),
    ]
}

/// The schema of a [`crate::normalise::MappingConfig`] alone (for mapping editors).
pub fn mapping_schema() -> Value {
    let mut schema = schemars::schema_for!(crate::normalise::MappingConfig).to_value();
    tidy(&mut schema);
    schema
}

/// The schema of an [`crate::otlp::OtlpMappingConfig`] alone (kind rules, entity rules).
pub fn otlp_mapping_schema() -> Value {
    let mut schema = schemars::schema_for!(crate::otlp::OtlpMappingConfig).to_value();
    tidy(&mut schema);
    schema
}

fn tidy(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, sub) in map.iter_mut() {
                match sub {
                    Value::String(s) if k == "description" || k == "title" => {
                        *s = unlink(&s.split_whitespace().collect::<Vec<_>>().join(" "))
                            .replace("a `MappingConfig`", "a mapping")
                            .replace("an `Event`", "an event");
                    }
                    _ => tidy(sub),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(tidy),
        _ => {}
    }
}

fn unlink(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'['
            && let Some(close) = s[i + 1..].find(']')
        {
            let inner = &s[i + 1..i + 1 + close];
            let after = i + 1 + close + 1;
            let is_link = inner.starts_with('`') || s[after..].starts_with('(');
            if is_link && !inner.is_empty() {
                out.push_str(inner);
                i = after;
                if s[i..].starts_with('(')
                    && let Some(end) = s[i..].find(')')
                {
                    i += end + 1;
                }
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

const DOTTED: &str = r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*$";

pub(crate) fn event_kind(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "title": "Event kind",
        "description": "Dot-separated segments of a-z, 0-9, '_' and '-', at most 128 characters, e.g. network.flow.",
        "pattern": DOTTED,
        "maxLength": 128,
        "examples": ["network.flow"]
    })
}

pub(crate) fn opt_event_kind(g: &mut SchemaGenerator) -> Schema {
    let mut s = event_kind(g);
    s.insert("type".into(), serde_json::json!(["string", "null"]));
    s
}

pub(crate) fn opt_event_kinds(g: &mut SchemaGenerator) -> Schema {
    let item = event_kind(g);
    json_schema!({"type": ["array", "null"], "items": item})
}

pub(crate) fn entity_type(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "title": "Entity type",
        "description": "Dot-separated segments of a-z, 0-9, '_' and '-', at most 128 characters, e.g. host or k8s.pod.",
        "pattern": DOTTED,
        "maxLength": 128,
        "examples": ["host"]
    })
}

pub(crate) fn cidrs(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "array",
        "items": {
            "type": "string",
            "description": "An IPv4 or IPv6 network in CIDR notation, e.g. 10.0.0.0/8.",
            "pattern": r"^[0-9A-Fa-f:.]+/[0-9]{1,3}$",
            "examples": ["10.0.0.0/8"]
        }
    })
}

pub(crate) fn kind_map(g: &mut SchemaGenerator) -> Schema {
    let kind = event_kind(g);
    json_schema!({
        "type": "object",
        "description": "Field values mapped to event kinds.",
        "additionalProperties": kind
    })
}

pub(crate) fn opt_classification(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": ["string", "null"],
        "enum": ["public", "internal", "confidential", "restricted", "unknown", null]
    })
}

pub(crate) fn socket_addr(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "description": "An IP address and port, e.g. 127.0.0.1:5514 or [::1]:5514 (no host names or IPv6 zones).",
        "pattern": r"^(\[[0-9A-Fa-f:.]+\]|[0-9.]+):[0-9]{1,5}$",
        "examples": ["127.0.0.1:5514"]
    })
}

pub(crate) fn opt_socket_addr(g: &mut SchemaGenerator) -> Schema {
    let mut s = socket_addr(g);
    s.insert("type".into(), serde_json::json!(["string", "null"]));
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn unlink_rustdoc_links() {
        assert_eq!(
            super::unlink("see [`Foo`] and [`Bar`](crate::Bar)."),
            "see `Foo` and `Bar`."
        );
        assert_eq!(super::unlink("a [b] c"), "a [b] c");
        assert_eq!(super::unlink("[`x`][y] z"), "`x`[y] z");
    }
}
