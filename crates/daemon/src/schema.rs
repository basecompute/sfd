//! JSON Schemas of source and output configuration entries (`GET /v1/sources/types`, `GET
//! /v1/outputs/types`), for the dashboard's guided forms.

use serde_json::{Map, Value, json};
use sfd_api::control::{ConfigTypeKind, ConfigTypeView};

fn classification() -> Value {
    json!({"type": "string", "enum": ["public", "internal", "confidential", "restricted", "unknown"]})
}

fn event_source_properties(type_name: &str) -> Vec<(&'static str, Value)> {
    let mut v = vec![
        ("enabled", json!({"type": "boolean", "default": true})),
        (
            "expected",
            json!({"type": "boolean", "default": true,
            "description": "Whether the pipeline waits for this source's first event."}),
        ),
        ("default_classification", classification()),
        (
            "lateness",
            json!({"type": "object",
            "description": "{allowed_lateness: 5m, idle_timeout: 15m}"}),
        ),
        (
            "event_kinds",
            json!({"type": "array", "items": {"type": "string"},
            "description": "Event kinds this source produces, for coverage when they cannot be read from the mapping."}),
        ),
        (
            "live_view",
            json!({"type": "boolean", "default": true,
            "description": "Show this source in the live event view."}),
        ),
        (
            "trusted_for_context",
            json!({"type": "boolean", "default": false,
            "description": "Trust this source for operational context: its ops.change events create change records (deployments, maintenance windows, scheduled jobs) that investigations see and that can mark a finding likely benign, which keeps it away from outputs by default. Whoever can write to this source can make activity look planned."}),
        ),
        (
            "max_future_skew",
            json!({"type": "string",
            "description": "Override of pipeline.max_future_skew (whole seconds, e.g. 2m): event times further ahead of ingest time are set to the ingest time."}),
        ),
        (
            "id_dedupe",
            json!({"type": "string",
            "description": "Per-event id dedupe horizon (e.g. 1h) or none; default pipeline.id_dedupe (push sources 1h, pull sources none)."}),
        ),
    ];
    if matches!(type_name, "http" | "otlp") {
        v.push((
            "authentication",
            json!({"type": "string", "enum": ["none", "service_token"], "default": "service_token",
                "description": "service_token (default): clients need an ingest-scoped service token. none: an explicit opt-out, loopback only; any local process can then inject events."}),
        ));
    }
    if type_name == "otlp" {
        v.push((
            "preset",
            json!({"type": "string", "enum": crate::config::OTLP_PRESETS,
                "description": "A bundled mapping; an explicit `mapping` wins."}),
        ));
    }
    v
}

fn routing_properties() -> Vec<(&'static str, Value)> {
    vec![
        ("enabled", json!({"type": "boolean", "default": true})),
        (
            "packs",
            json!({"type": "array", "items": {"type": "string"},
            "description": "Route only these packs' findings."}),
        ),
        (
            "types",
            json!({"type": "array", "items": {"type": "string"},
            "description": "Route only these finding types."}),
        ),
        (
            "events",
            json!({"type": "array", "items": {"type": "string",
            "enum": ["finding.created", "finding.updated", "finding.resolved"]}}),
        ),
        (
            "deliver_preliminary",
            json!({"type": "boolean", "default": true}),
        ),
        (
            "deliver_likely_benign",
            json!({"type": "boolean", "default": false,
            "description": "Also deliver findings, and their updates, while they are marked likely benign (default: they stay in SFD until the mark is cleared)."}),
        ),
    ]
}

fn merge(schema: &mut Value, type_name: &str, props: &[(&str, Value)]) {
    let Some(root) = schema.as_object_mut() else {
        return;
    };
    let p = root
        .entry("properties")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(p) = p.as_object_mut() {
        p.entry("id")
            .or_insert_with(|| json!({"type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"}));
        p.insert("type".into(), json!({"const": type_name}));
        for (k, v) in props {
            p.entry(k.to_string()).or_insert_with(|| v.clone());
        }
        if type_name == "http"
            && let Some(listen) = p.get_mut("listen")
        {
            let addr = listen.clone();
            *listen = json!({"anyOf": [addr, {"const": "api"}]});
        }
    }
    let req = root
        .entry("required")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(r) = req.as_array_mut() {
        for k in ["id", "type"] {
            if !r.iter().any(|x| x == k) {
                r.push(json!(k));
            }
        }
    }
}

fn view(t: sfd_connectors::schema::ConfigType, props: &[(&str, Value)]) -> ConfigTypeView {
    let mut schema = t.schema;
    merge(&mut schema, t.type_name, props);
    ConfigTypeView {
        type_name: t.type_name.into(),
        title: t.title.into(),
        description: Some(t.description.into()),
        schema,
        secret_fields: t.secret_ref_pointers,
    }
}

/// The schemas of every source or output type of this build.
pub fn config_types(kind: ConfigTypeKind) -> Vec<ConfigTypeView> {
    match kind {
        ConfigTypeKind::Source => {
            let mut out: Vec<ConfigTypeView> = sfd_ingest::schema::source_types()
                .into_iter()
                .map(|t| {
                    let props = event_source_properties(t.type_name);
                    view(t, &props)
                })
                .collect();
            out.extend(
                sfd_connectors::schema::query_source_types()
                    .into_iter()
                    .map(|t| {
                        view(
                            t,
                            &[("enabled", json!({"type": "boolean", "default": true}))],
                        )
                    }),
            );
            out
        }
        ConfigTypeKind::Output => sfd_connectors::schema::output_types()
            .into_iter()
            .map(|t| view(t, &routing_properties()))
            .collect(),
        ConfigTypeKind::EgressRule => vec![ConfigTypeView {
            type_name: "allow_rule".into(),
            title: "Egress allowlist rule".into(),
            description: Some(
                "One egress.allow entry: a host or CIDR, ports, the address class it is approved \
                 for, the transports it admits (omitted: http), and allow_plaintext."
                    .into(),
            ),
            schema: sfd_connectors::schema::egress_rule_schema(),
            secret_fields: Vec::new(),
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DaemonConfig;

    fn doc(section: &str, entry: Value) -> Value {
        json!({
            "runtime": {"tenant": "schema"},
            "state": {"provider": "sqlite", "path": "/tmp/schema.db"},
            "stream": {"provider": "in-process"},
            "web": {"enabled": true},
            section: [entry],
        })
    }

    fn check(kind: ConfigTypeKind, section: &str, examples: &[Value]) {
        let views = config_types(kind);
        for ex in examples {
            let ty = ex["type"].as_str().unwrap();
            let v = views
                .iter()
                .find(|v| v.type_name == ty)
                .unwrap_or_else(|| panic!("{ty} has a schema"));
            let validator = jsonschema::validator_for(&v.schema).unwrap();
            let errors: Vec<String> = validator.iter_errors(ex).map(|e| e.to_string()).collect();
            assert!(errors.is_empty(), "{ty}: {errors:?}\n{ex}");
            DaemonConfig::from_document(&doc(section, ex.clone()))
                .unwrap_or_else(|e| panic!("{ty}: the parser refuses {ex}: {e}"));
            let mut bad = ex.clone();
            bad["colour"] = json!("blue");
            assert!(!validator.is_valid(&bad), "{ty}: unknown keys are refused");
        }
    }

    #[test]
    fn every_json_mapped_source_type_offers_the_native_presets() {
        let views = config_types(ConfigTypeKind::Source);
        for ty in ["jsonl", "http", "syslog", "kafka", "nats"] {
            let v = views
                .iter()
                .find(|v| v.type_name == ty)
                .unwrap_or_else(|| panic!("{ty} has a schema"));
            let text = v.schema.to_string();
            for preset in sfd_ingest::presets::names() {
                assert!(
                    text.contains(&format!("\"{preset}\"")),
                    "{ty}: preset {preset} is not offered"
                );
            }
            assert!(
                text.contains("Suricata EVE JSON"),
                "{ty}: preset descriptions"
            );
            let entry = match ty {
                "jsonl" => json!({"id": "z", "type": "jsonl", "path": "/var/log/zeek/conn.log",
                    "log_type_field": "_path", "format": {"json": {"preset": "zeek"}}}),
                "http" => json!({"id": "h", "type": "http", "listen": "127.0.0.1:9000",
                    "mapping": {"preset": "cloudtrail"}}),
                "syslog" => json!({"id": "s", "type": "syslog", "tcp": "127.0.0.1:6514",
                    "mapping": {"preset": "cef"}}),
                "kafka" => json!({"id": "k", "type": "kafka", "bootstrap": ["127.0.0.1:9092"],
                    "topics": [{"name": "eve", "format": {"json": {"preset": "suricata"}}}]}),
                _ => json!({"id": "n", "type": "nats", "servers": ["nats://127.0.0.1:4222"],
                    "core": {"routes": [{"subject": "falco", "format": {"json": {"preset": "falco"}}}]}}),
            };
            let validator = jsonschema::validator_for(&v.schema).unwrap();
            let errors: Vec<String> = validator
                .iter_errors(&entry)
                .map(|e| e.to_string())
                .collect();
            assert!(errors.is_empty(), "{ty}: {errors:?}\n{entry}");
        }
    }

    #[test]
    fn source_schemas_accept_what_the_parser_accepts() {
        let mapping = json!({"kind": "app.event", "event_time": {"field": "ts"}});
        check(
            ConfigTypeKind::Source,
            "sources",
            &[
                json!({"id": "f", "type": "jsonl", "path": "/var/log/x.jsonl", "expected": false,
                    "default_classification": "internal", "format": {"json": mapping}}),
                json!({"id": "h", "type": "http", "listen": "127.0.0.1:9000", "mapping": mapping,
                    "authentication": "none", "live_view": false}),
                json!({"id": "a", "type": "http", "listen": "api", "mapping": mapping}),
                json!({"id": "o", "type": "otlp", "http_listen": "127.0.0.1:4318", "preset": "packs"}),
                json!({"id": "s", "type": "syslog", "udp": "127.0.0.1:5514"}),
                json!({"id": "sc", "type": "syslog", "udp": "127.0.0.1:5515",
                    "capture": {"path": "captures/s.jsonl", "keep_files": 2,
                        "classification": "restricted"}}),
                json!({"id": "nc", "type": "nats", "servers": ["nats://127.0.0.1:4222"],
                    "core": {"routes": [{"subject": "a.>", "format": {"json": mapping}}]},
                    "capture": {"path": "captures/n.jsonl"}}),
                json!({"id": "k", "type": "kafka", "bootstrap": ["127.0.0.1:9092"],
                    "topics": [{"name": "t", "format": {"json": mapping}}]}),
                json!({"id": "n", "type": "nats", "servers": ["nats://127.0.0.1:4222"],
                    "core": {"routes": [{"subject": "a.>", "format": {"json": mapping}}]}}),
            ],
        );
        let views = config_types(ConfigTypeKind::Source);
        assert!(views.iter().any(|v| v.type_name == "prometheus"));
        let kafka = views.iter().find(|v| v.type_name == "kafka").unwrap();
        assert!(
            kafka.secret_fields.iter().any(|p| p == "/sasl/password"),
            "{:?}",
            kafka.secret_fields
        );
    }

    #[test]
    fn egress_rule_schema_accepts_configured_rules() {
        let views = config_types(ConfigTypeKind::EgressRule);
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].type_name, "allow_rule");
        let validator = jsonschema::validator_for(&views[0].schema).unwrap();
        for rule in [
            json!({"host": "127.0.0.1", "ports": [9000], "class": "loopback"}),
            json!({"host": "10.1.2.3", "ports": [9092], "class": "private",
                "transports": ["kafka"], "allow_plaintext": true}),
        ] {
            let errors: Vec<String> = validator
                .iter_errors(&rule)
                .map(|e| e.to_string())
                .collect();
            assert!(errors.is_empty(), "{rule}: {errors:?}");
            let doc = json!({
                "runtime": {"tenant": "schema"},
                "state": {"provider": "sqlite", "path": "/tmp/schema.db"},
                "stream": {"provider": "in-process"},
                "egress": {"allow": [rule.clone()]},
            });
            DaemonConfig::from_document(&doc).unwrap_or_else(|e| panic!("{rule}: {e}"));
        }
        assert!(!validator.is_valid(&json!({"host": "x", "colour": "blue"})));
    }

    #[test]
    fn output_schemas_accept_what_the_parser_accepts() {
        check(
            ConfigTypeKind::Output,
            "outputs",
            &[
                json!({"id": "hook", "type": "webhook", "endpoint": "http://127.0.0.1:9000/findings",
                    "signing_secrets": ["secret://hook-signing"], "min_severity": "low",
                    "packs": ["network-security"], "deliver_preliminary": false, "enabled": true}),
                json!({"id": "chat", "type": "slack", "token": "secret://slack-bot",
                    "channel": "C0123456789", "api_base": "http://127.0.0.1:9000/api",
                    "min_severity": "high"}),
                json!({"id": "collector", "type": "otlp", "endpoint": "http://127.0.0.1:4318",
                    "headers": {"authorization": "secret://collector-auth"},
                    "events": ["finding.created"]}),
            ],
        );
    }
}
