//! The published source JSON Schemas and the parsers agree, in both directions (the same checks as
//! `crates/connectors/tests/schema.rs`).

mod common;

use common::*;
use serde_json::{Value, json};
use sfd_ingest::schema::{
    ConfigType, SECRET_REF_KEYWORD, mapping_schema, otlp_mapping_schema, secret_ref_pointers,
    source_types,
};
use sfd_ingest::{
    HttpIngestConfig, JsonlConfig, JsonlSource, MappingConfig, OtlpMappingConfig,
    OtlpReceiverConfig, kafka::KafkaConfig, nats::NatsConfig, syslog::SyslogConfig,
};
use std::path::{Path, PathBuf};

fn schema_of(type_name: &str) -> Value {
    source_types()
        .into_iter()
        .find(|t| t.type_name == type_name)
        .unwrap()
        .schema
}

fn schema_valid(schema: &Value, instance: &Value) -> Result<(), String> {
    let v = jsonschema::validator_for(schema).expect("schema compiles");
    let errors: Vec<String> = v.iter_errors(instance).map(|e| e.to_string()).collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn de<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| e.to_string())
}

fn parse(type_name: &str, v: &Value) -> Result<(), String> {
    match type_name {
        "jsonl" => JsonlSource::new(source_id("jsonl"), de::<JsonlConfig>(v)?)
            .map(|_| ())
            .map_err(|e| e.to_string()),
        "http" => de::<HttpIngestConfig>(v)?
            .validate()
            .map_err(|e| e.to_string()),
        "otlp" => de::<OtlpReceiverConfig>(v)?
            .validate()
            .map_err(|e| e.to_string()),
        "syslog" => de::<SyslogConfig>(v)?.validate().map_err(|e| e.to_string()),
        "kafka" => de::<KafkaConfig>(v)?.validate().map_err(|e| e.to_string()),
        "nats" => de::<NatsConfig>(v)?.validate().map_err(|e| e.to_string()),
        other => panic!("no parser for {other}"),
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

type Named = Vec<(String, Value)>;

fn pack_mappings() -> (Named, Named) {
    let (mut json_maps, mut otlp_maps) = (Vec::new(), Vec::new());
    let mut packs: Vec<_> = std::fs::read_dir(root().join("packs"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    packs.sort();
    for pack in packs {
        let dir = pack.join("fixtures/mappings");
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<_> = rd.map(|e| e.unwrap().path()).collect();
        files.sort();
        for f in files {
            let name = f.display().to_string();
            let text = std::fs::read_to_string(&f).unwrap();
            if name.ends_with(".otlp.json") {
                otlp_maps.push((name, serde_json::from_str(&text).unwrap()));
            } else if name.ends_with(".yaml") || name.ends_with(".yml") {
                otlp_or_json(&mut json_maps, name, &text);
            }
        }
    }
    assert!(
        json_maps.len() >= 4 && otlp_maps.len() >= 3,
        "pack fixtures not found"
    );
    (json_maps, otlp_maps)
}

fn otlp_or_json(out: &mut Vec<(String, Value)>, name: String, text: &str) {
    let v: Value = yaml_serde::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    out.push((name, v));
}

fn presets() -> Vec<(String, Value)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("presets");
    let mut out: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| {
            let v = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            (p.display().to_string(), v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(out.len() >= 3, "presets not found");
    out
}

fn zeek_conn() -> Value {
    json!({
        "kind": "network.flow",
        "event_time": {"field": "ts", "formats": ["epoch_seconds"]},
        "entities": [
            {"type": "host", "field": "id.orig_h", "required": true},
            {"type": "destination", "field": "id.resp_h", "required": true}
        ],
        "attributes": {"include": ["proto", "service", "duration", "id.resp_p"]},
        "identity": {"basis": "native", "native_id_field": "uid"}
    })
}

fn examples() -> Vec<(&'static str, Value)> {
    let preset = presets()[0].1.clone();
    vec![
        (
            "jsonl",
            json!({"path": "/var/log/zeek/conn.log", "mode": "follow", "format": {"json": zeek_conn()},
                   "poll_interval_ms": 500, "limits": {"max_line_bytes": 65536}}),
        ),
        (
            "jsonl",
            json!({"path": "/var/lib/otelcol/export.jsonl", "format": {"otlp_json": preset}}),
        ),
        (
            "http",
            json!({"listen": "127.0.0.1:8088", "mapping": {
                "kind": {"field": "event_type", "prefix": "app.", "default": "app.other"},
                "event_time": {"field": "@timestamp", "formats": ["rfc3339"], "missing": "ingest_time"},
                "entities": [{"type": "user", "field": "user.name"}],
                "classification": {"field": "labels.classification"},
                "payload": "reference",
                "external_ref_field": "ticket.id"
            }, "max_records": 500}),
        ),
        (
            "otlp",
            json!({"grpc_listen": "127.0.0.1:4317", "http_listen": "[::1]:4318",
                   "mapping": presets()[1].1, "max_events_per_sink_batch": 2000}),
        ),
        ("otlp", json!({})),
        (
            "jsonl",
            json!({"path": "/var/log/zeek/conn.log", "format": {"json": {"preset": "zeek"}},
                   "log_type_field": "_path"}),
        ),
        (
            "jsonl",
            json!({"path": "/var/log/firewall/cef.log", "lines": "text",
                   "format": {"json": {"preset": "cef", "classification": {"default": "confidential"}}}}),
        ),
        ("http", json!({"mapping": {"preset": "suricata"}})),
        (
            "syslog",
            json!({"udp": "127.0.0.1:5514", "tcp": "127.0.0.1:5514",
                   "identity": "content",
                   "rfc3164": {"timezone": "+05:30", "hostname": "present", "future_tolerance_hours": 2},
                   "limits": {"max_message_bytes": 8192, "per_peer_rate": 100},
                   "retry": {"initial_backoff_ms": 50, "max_backoff_ms": 5000}}),
        ),
        (
            "syslog",
            json!({"tls": {"listen": "0.0.0.0:6514", "cert_chain_file": "/etc/sfd/syslog.pem",
                           "private_key": "secret://syslog-tls-key",
                           "client_ca_file": "/etc/sfd/syslog-clients.pem", "require_client_cert": true},
                   "allow_peers": ["10.0.0.0/8", "fd00::/8"],
                   "capture": {"path": "/var/lib/sfd/captures/syslog.jsonl", "max_file_bytes": 1048576,
                               "keep_files": 2, "queue_capacity": 500, "classification": "confidential"}}),
        ),
        (
            "kafka",
            json!({"bootstrap": ["kafka-1.internal:9093", "kafka-2.internal:9093"],
                   "topics": [
                       {"name": "zeek-conn", "format": {"json": zeek_conn()}},
                       {"name": "otel-logs", "format": {"otlp_json": {}}},
                       {"name": "app-text", "format": {"text": {"kind": "app.log", "event_time": {"field": "ts"}}}}
                   ],
                   "client_id": "sfd-prod",
                   "tls": {"ca_file": "/etc/sfd/kafka-ca.pem", "client_cert_file": "/etc/sfd/kafka.pem",
                           "client_key": "secret://kafka-client-key"},
                   "sasl": {"mechanism": "scram_sha512", "username": "sfd-reader", "password": "secret://kafka-password"},
                   "start_from": "latest", "identity": "mapping",
                   "metadata_field": "@kafka", "time_fallback": "message_timestamp",
                   "commit_hint_group": "sfd-lag",
                   "capture": {"path": "/var/lib/sfd/captures/kafka.jsonl"},
                   "limits": {"max_poll_records": 200}}),
        ),
        (
            "kafka",
            json!({"bootstrap": ["127.0.0.1:9092"], "topics": [{"name": "t", "format": {"otlp_json": {}}}],
                   "sasl": {"mechanism": "oauthbearer", "token": "secret://kafka-token"}}),
        ),
        (
            "nats",
            json!({"servers": ["tls://nats-1.internal:4222", "tls://nats-2.internal:4222"],
                   "auth": {"credentials": "secret://nats-creds"},
                   "tls": {"ca_file": "/etc/sfd/nats-ca.pem", "client_cert_file": "/etc/sfd/nats.pem",
                           "client_key": "secret://nats-client-key", "server_name": "nats.internal"},
                   "jetstream": {"stream": "TELEMETRY", "consumer": "sfd", "create_consumer": true,
                                 "routes": [{"subject": "zeek.conn", "format": {"json": zeek_conn()}},
                                            {"subject": "otel.>", "format": {"otlp_json": {}}}]},
                   "identity": "offset", "metadata_field": "@nats", "time_fallback": "message_timestamp",
                   "limits": {"fetch_batch": 64}}),
        ),
        (
            "nats",
            json!({"servers": ["nats://127.0.0.1:4222"], "auth": {"user": "sfd", "password": "secret://nats-pw"},
                   "core": {"routes": [{"subject": "logs.*", "format": {"text": {"kind": "app.log", "event_time": {"field": "ts"}}}}]}}),
        ),
    ]
}

#[test]
fn examples_validate_and_parse() {
    for (t, ex) in examples() {
        schema_valid(&schema_of(t), &ex).unwrap_or_else(|e| panic!("{t} schema rejects {ex}: {e}"));
        parse(t, &ex).unwrap_or_else(|e| panic!("{t} parser rejects {ex}: {e}"));
    }
}

#[test]
fn pack_fixtures_and_presets_validate_and_parse() {
    let (json_maps, otlp_maps) = pack_mappings();
    let (ms, oms) = (mapping_schema(), otlp_mapping_schema());
    for (name, m) in &json_maps {
        schema_valid(&ms, m).unwrap_or_else(|e| panic!("{name}: {e}"));
        de::<MappingConfig>(m)
            .and_then(|c| c.validate().map_err(|e| e.to_string()))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let fmt = json!({"json": m});
        for (t, cfg) in [
            ("jsonl", json!({"path": "/x.jsonl", "format": fmt})),
            ("http", json!({"mapping": m})),
            ("syslog", json!({"udp": "127.0.0.1:5514", "mapping": m})),
            (
                "kafka",
                json!({"bootstrap": ["k:9092"], "topics": [{"name": "t", "format": fmt}]}),
            ),
            (
                "nats",
                json!({"servers": ["nats://n:4222"], "core": {"routes": [{"subject": "a", "format": fmt}]}}),
            ),
        ] {
            schema_valid(&schema_of(t), &cfg).unwrap_or_else(|e| panic!("{t} {name}: {e}"));
            parse(t, &cfg).unwrap_or_else(|e| panic!("{t} {name}: {e}"));
        }
    }
    for (name, m) in otlp_maps.iter().chain(&presets()) {
        schema_valid(&oms, m).unwrap_or_else(|e| panic!("{name}: {e}"));
        de::<OtlpMappingConfig>(m)
            .and_then(|c| c.validate().map_err(|e| e.to_string()))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let fmt = json!({"otlp_json": m});
        for (t, cfg) in [
            ("otlp", json!({"mapping": m})),
            ("jsonl", json!({"path": "/x.jsonl", "format": fmt})),
            (
                "kafka",
                json!({"bootstrap": ["k:9092"], "topics": [{"name": "t", "format": fmt}]}),
            ),
            (
                "nats",
                json!({"servers": ["nats://n:4222"], "jetstream": {"stream": "S", "consumer": "c", "routes": [{"subject": "a.>", "format": fmt}]}}),
            ),
        ] {
            schema_valid(&schema_of(t), &cfg).unwrap_or_else(|e| panic!("{t} {name}: {e}"));
            parse(t, &cfg).unwrap_or_else(|e| panic!("{t} {name}: {e}"));
        }
    }
}

fn generate(root: &Value, node: &Value) -> Value {
    if let Some(d) = node.get("default") {
        return d.clone();
    }
    let node = match node.get("$ref").and_then(Value::as_str) {
        Some(r) => root.pointer(&r[1..]).unwrap(),
        None => node,
    };
    if let Some(d) = node.get("default") {
        return d.clone();
    }
    if let Some(c) = node.get("const") {
        return c.clone();
    }
    if let Some(e) = node.get("examples").and_then(|e| e.get(0)) {
        return e.clone();
    }
    if let Some(e) = node.get("enum").and_then(|e| e.get(0)) {
        return e.clone();
    }
    let is_object = node.get("type").and_then(Value::as_str) == Some("object");
    if !is_object {
        for key in ["anyOf", "oneOf"] {
            if let Some(alts) = node.get(key).and_then(Value::as_array) {
                let alt = alts
                    .iter()
                    .find(|a| a.get("type") != Some(&json!("null")))
                    .unwrap_or(&alts[0]);
                return generate(root, alt);
            }
        }
    }
    match node.get("type").and_then(Value::as_str) {
        Some("object") => {
            let props = node
                .get("properties")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut required: Vec<String> = node
                .get("required")
                .and_then(Value::as_array)
                .map(|r| {
                    r.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            for key in ["anyOf", "oneOf"] {
                if let Some(first) = node.get(key).and_then(|a| a.get(0)) {
                    for r in first["required"].as_array().unwrap() {
                        required.push(r.as_str().unwrap().to_owned());
                    }
                }
            }
            let mut out = serde_json::Map::new();
            for (k, sub) in &props {
                if required.contains(k) || sub.get("default").is_some() {
                    out.insert(k.clone(), generate(root, sub));
                }
            }
            Value::Object(out)
        }
        Some("array") => {
            let min = node.get("minItems").and_then(Value::as_u64).unwrap_or(0);
            let item = generate(root, &node["items"]);
            Value::Array((0..min).map(|_| item.clone()).collect())
        }
        other => panic!("cannot generate {other:?}: {node}"),
    }
}

#[test]
fn schema_defaults_produce_a_valid_config() {
    for t in source_types() {
        let instance = generate(&t.schema, &t.schema);
        schema_valid(&t.schema, &instance)
            .unwrap_or_else(|e| panic!("{}: {e}\n{instance}", t.type_name));
        parse(t.type_name, &instance)
            .unwrap_or_else(|e| panic!("{}: {e}\n{instance}", t.type_name));
    }
}

#[test]
fn unknown_properties_are_rejected_by_both() {
    for (t, ex) in examples() {
        let mut paths: Vec<&str> = vec![""];
        match t {
            "jsonl" => paths.extend([
                "/limits",
                "/format/json",
                "/format/json/event_time",
                "/format/json/entities/0",
                "/format/json/attributes",
                "/format/json/identity",
                "/format/otlp_json",
                "/format/otlp_json/entities/0",
                "/format/otlp_json/kind_rules",
                "/format/otlp_json/kind_rules/spans/0",
                "/format/otlp_json/kind_rules/spans/0/kind",
                "/format/otlp_json/limits",
            ]),
            "http" => paths.extend(["/mapping/kind", "/mapping/classification"]),
            "syslog" => paths.extend(["/rfc3164", "/limits", "/retry", "/tls", "/capture"]),
            "kafka" => paths.extend(["/topics/0", "/tls", "/sasl", "/limits", "/capture"]),
            "nats" => paths.extend([
                "/auth",
                "/tls",
                "/jetstream",
                "/jetstream/routes/0",
                "/core",
                "/core/routes/0",
                "/limits",
            ]),
            _ => {}
        }
        for path in paths {
            let mut v = ex.clone();
            let Some(Value::Object(obj)) = v.pointer_mut(path) else {
                continue;
            };
            obj.insert("bogus_field".into(), json!(1));
            assert!(
                schema_valid(&schema_of(t), &v).is_err(),
                "{t}{path}: schema accepted an unknown field"
            );
            let e = parse(t, &v).unwrap_err();
            assert!(
                e.contains("bogus_field") || e.contains("unknown") || e.contains("did not match"),
                "{t}{path}: {e}"
            );
        }
    }
}

#[allow(clippy::type_complexity)]
fn invalid() -> Vec<(&'static str, usize, &'static str, Value, bool)> {
    vec![
        ("jsonl", 0, "/mode", json!("tail"), true),
        ("jsonl", 0, "/path", json!(42), true),
        ("jsonl", 0, "/poll_interval_ms", json!(0), true),
        ("jsonl", 0, "/limits/max_line_bytes", json!(0), true),
        ("jsonl", 0, "/format", json!({"csv": {}}), true),
        (
            "jsonl",
            0,
            "/format",
            json!({"json": zeek_conn(), "otlp_json": {}}),
            true,
        ),
        (
            "jsonl",
            0,
            "/retry",
            json!({"initial_backoff_ms": 500, "max_backoff_ms": 100}),
            false,
        ),
        ("jsonl", 0, "/retry", json!({"initial_backoff_ms": 0}), true),
        ("jsonl", 0, "/format/json/kind", json!("Bad Kind"), true),
        (
            "jsonl",
            0,
            "/format/json/kind",
            json!({"prefix": "x."}),
            true,
        ),
        (
            "jsonl",
            0,
            "/format/json/event_time/formats",
            json!([]),
            true,
        ),
        (
            "jsonl",
            0,
            "/format/json/event_time/formats",
            json!(["iso"]),
            true,
        ),
        (
            "jsonl",
            0,
            "/format/json/event_time/formats",
            json!(["epoch_seconds", "epoch_millis"]),
            false,
        ),
        ("jsonl", 0, "/format/json/event_time/field", json!(""), true),
        (
            "jsonl",
            0,
            "/format/json/event_time/missing",
            json!("now"),
            true,
        ),
        (
            "jsonl",
            0,
            "/format/json/entities",
            json!([{"type": "host"}]),
            true,
        ),
        (
            "jsonl",
            0,
            "/format/json/entities",
            json!([{"type": "Host Name", "field": "h"}]),
            true,
        ),
        (
            "jsonl",
            0,
            "/format/json/identity",
            json!({"basis": "native"}),
            false,
        ),
        (
            "jsonl",
            0,
            "/format/json/identity",
            json!({"basis": "row"}),
            true,
        ),
        ("jsonl", 0, "/format/json/payload", json!("drop"), true),
        (
            "jsonl",
            0,
            "/format/json/limits",
            json!({"max_depth": 0}),
            true,
        ),
        (
            "jsonl",
            0,
            "/format/json/classification",
            json!({"unrecognised": "public"}),
            true,
        ),
        (
            "jsonl",
            1,
            "/format/otlp_json/span_identity",
            json!("trace"),
            true,
        ),
        (
            "jsonl",
            1,
            "/format/otlp_json/limits",
            json!({"max_span_links": 0}),
            true,
        ),
        (
            "jsonl",
            1,
            "/format/otlp_json/entities",
            json!([{"type": "host", "attribute": ""}]),
            false,
        ),
        (
            "jsonl",
            1,
            "/format/otlp_json/entities",
            json!([{"type": "host", "attribute": "host.name", "from": "span"}]),
            true,
        ),
        (
            "jsonl",
            1,
            "/format/otlp_json/kind_rules",
            json!({"logs": [{"match": {"metric_name": "x"}, "kind": "a.b"}]}),
            false,
        ),
        (
            "jsonl",
            1,
            "/format/otlp_json/kind_rules",
            json!({"metrics": [{"merge_by": ["gpu.id"], "kind": "gpu.sample"}]}),
            false,
        ),
        (
            "jsonl",
            1,
            "/format/otlp_json/kind_rules",
            json!({"traces": [{"kind": "a.b"}]}),
            true,
        ),
        ("jsonl", 1, "/format/otlp_json/layout", json!("wide"), true),
        ("http", 0, "/listen", json!("localhost:8088"), true),
        ("http", 0, "/listen", json!("127.0.0.1"), true),
        ("http", 0, "/max_records", json!(0), true),
        ("http", 0, "/max_body_bytes", json!(-1), true),
        (
            "http",
            0,
            "/mapping/kind/default",
            json!("Not A Kind"),
            true,
        ),
        ("otlp", 0, "/grpc_listen", json!("0.0.0.0"), true),
        ("otlp", 0, "/max_events_per_sink_batch", json!(0), true),
        (
            "otlp",
            0,
            "/mapping/unrecognised_label",
            json!("public"),
            true,
        ),
        ("syslog", 0, "/udp", json!("syslog.internal:514"), true),
        ("syslog", 0, "/identity", json!("native"), true),
        ("syslog", 0, "/limits/max_connections", json!(0), true),
        ("syslog", 0, "/rfc3164/hostname", json!("maybe"), true),
        (
            "syslog",
            0,
            "/rfc3164/timezone",
            json!("Mars/Olympus"),
            false,
        ),
        (
            "syslog",
            0,
            "/retry",
            json!({"initial_backoff_ms": 0}),
            true,
        ),
        ("syslog", 1, "/allow_peers", json!(["10.0.0.0"]), true),
        ("syslog", 1, "/allow_peers", json!(["10.0.0.0/33"]), false),
        (
            "syslog",
            1,
            "/tls/private_key",
            json!("-----BEGIN PRIVATE KEY-----"),
            true,
        ),
        (
            "syslog",
            1,
            "/tls",
            json!({"listen": "0.0.0.0:6514", "cert_chain_file": "/c.pem", "private_key": "secret://k", "require_client_cert": true}),
            false,
        ),
        ("syslog", 1, "/tls", json!({"listen": "0.0.0.0:6514"}), true),
        ("kafka", 0, "/bootstrap", json!([]), true),
        ("kafka", 0, "/bootstrap", json!(["kafka-1.internal"]), false),
        ("kafka", 0, "/topics", json!([]), true),
        (
            "kafka",
            0,
            "/topics",
            json!([{"name": "a", "format": {"otlp_json": {}}}, {"name": "a", "format": {"otlp_json": {}}}]),
            false,
        ),
        ("kafka", 0, "/topics/0/format", json!({"avro": {}}), true),
        (
            "kafka",
            0,
            "/tls",
            json!({"client_key": "secret://k"}),
            true,
        ),
        ("kafka", 0, "/tls/client_key", json!("inline-pem"), true),
        (
            "kafka",
            0,
            "/tls",
            json!({"ca_file": "/ca.pem", "client_cert_file": "/c.pem"}),
            false,
        ),
        ("kafka", 0, "/sasl/mechanism", json!("gssapi"), true),
        ("kafka", 0, "/sasl/password", json!("hunter2"), true),
        (
            "kafka",
            0,
            "/sasl",
            json!({"mechanism": "plain", "username": "u"}),
            false,
        ),
        ("kafka", 0, "/start_from", json!("committed"), true),
        ("kafka", 0, "/identity", json!("content"), true),
        ("kafka", 0, "/time_fallback", json!("ingest_time"), true),
        (
            "kafka",
            0,
            "/topics/0/format/json/event_time/field",
            json!("ts.nested"),
            false,
        ),
        ("kafka", 0, "/limits/poll_timeout_ms", json!(0), true),
        ("nats", 0, "/servers", json!([]), true),
        (
            "nats",
            0,
            "/servers",
            json!(["https://nats.internal:4222"]),
            false,
        ),
        (
            "nats",
            0,
            "/servers",
            json!(["nats://user:pw@nats.internal:4222"]),
            false,
        ),
        ("nats", 0, "/tls/server_name", json!(null), false),
        (
            "nats",
            0,
            "/auth",
            json!({"token": "secret://t", "credentials": "secret://c"}),
            false,
        ),
        ("nats", 0, "/auth/token", json!("plain-token"), true),
        (
            "nats",
            0,
            "/core",
            json!({"routes": [{"subject": "a", "format": {"otlp_json": {}}}]}),
            true,
        ),
        ("nats", 0, "/jetstream", json!(null), true),
        ("nats", 0, "/jetstream/routes", json!([]), true),
        (
            "nats",
            0,
            "/jetstream/routes/0/subject",
            json!("a..b"),
            false,
        ),
        ("nats", 0, "/jetstream/stream", json!(7), true),
        ("nats", 0, "/identity", json!("content"), true),
        ("nats", 0, "/limits/fetch_batch", json!(0), true),
        (
            "nats",
            0,
            "/tls",
            json!({"client_cert_file": "/c.pem", "client_key": "secret://k", "server_name": "nats.internal"}),
            false,
        ),
        ("nats", 1, "/core/routes", json!([]), true),
        ("syslog", 1, "/capture/max_file_bytes", json!(100), true),
        ("syslog", 1, "/capture/queue_capacity", json!(0), true),
        ("syslog", 1, "/capture/keep_files", json!(5000), true),
        (
            "kafka",
            0,
            "/capture",
            json!({"max_file_bytes": 1048576}),
            true,
        ),
        ("kafka", 0, "/capture/path", json!(""), false),
    ]
}

fn set(v: &mut Value, pointer: &str, new: Value) {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    let target = if parent.is_empty() {
        &mut *v
    } else {
        v.pointer_mut(parent)
            .unwrap_or_else(|| panic!("no {parent}"))
    };
    target.as_object_mut().unwrap().insert(key.to_owned(), new);
}

#[test]
fn invalid_configs_are_rejected() {
    let examples = examples();
    for (t, index, pointer, value, schema_can) in invalid() {
        let mut v = examples
            .iter()
            .filter(|(n, _)| *n == t)
            .nth(index)
            .unwrap()
            .1
            .clone();
        set(&mut v, pointer, value.clone());
        assert!(
            parse(t, &v).is_err(),
            "{t}[{index}]{pointer}={value}: the parser accepted it"
        );
        assert_eq!(
            schema_valid(&schema_of(t), &v).is_err(),
            schema_can,
            "{t}[{index}]{pointer}={value}: schema verdict differs from the table"
        );
    }
}

#[test]
fn listener_and_mode_alternatives_match_the_parser() {
    for (cfg, ok) in [
        (json!({}), false),
        (json!({"udp": null}), false),
        (json!({"udp": null, "tcp": "127.0.0.1:601"}), true),
        (
            json!({"tls": {"listen": "127.0.0.1:6514", "cert_chain_file": "/c", "private_key": "secret://k"}}),
            true,
        ),
    ] {
        assert_eq!(parse("syslog", &cfg).is_ok(), ok, "{cfg}");
        assert_eq!(
            schema_valid(&schema_of("syslog"), &cfg).is_ok(),
            ok,
            "{cfg}"
        );
    }
    let core = json!({"routes": [{"subject": "a", "format": {"otlp_json": {}}}]});
    let js = json!({"stream": "S", "consumer": "c", "routes": [{"subject": "a", "format": {"otlp_json": {}}}]});
    for (extra, ok) in [
        (json!({}), false),
        (json!({"core": core}), true),
        (json!({"core": core, "jetstream": null}), true),
        (json!({"core": null, "jetstream": js}), true),
        (json!({"core": core, "jetstream": js}), false),
        (json!({"core": null, "jetstream": null}), false),
    ] {
        let mut cfg = json!({"servers": ["nats://127.0.0.1:4222"]});
        cfg.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert_eq!(parse("nats", &cfg).is_ok(), ok, "{cfg}");
        assert_eq!(schema_valid(&schema_of("nats"), &cfg).is_ok(), ok, "{cfg}");
    }
}

#[test]
fn schema_is_stricter_only_where_documented() {
    let zoned = json!({"tcp": "[fe80::1%2]:601"});
    assert!(parse("syslog", &zoned).is_ok());
    assert!(schema_valid(&schema_of("syslog"), &zoned).is_err());
    let label = json!({"tcp": "127.0.0.1:601", "capture": {"path": "/c.jsonl", "classification": "secret"}});
    assert!(parse("syslog", &label).is_ok());
    assert!(schema_valid(&schema_of("syslog"), &label).is_err());
    for (t, v) in [
        (
            "syslog",
            json!({"tcp": "[::1]:601", "allow_peers": ["::ffff:10.0.0.0/104"]}),
        ),
        (
            "http",
            json!({"listen": "0.0.0.0:65535", "mapping": {"kind": "a-b.c_d", "event_time": {"field": "/a~1b/0"}}}),
        ),
        (
            "http",
            json!({"mapping": {"kind": {"field": "a.0.b", "prefix": ""}, "event_time": {"field": "/"}}}),
        ),
    ] {
        parse(t, &v).unwrap_or_else(|e| panic!("{t} parser: {e}"));
        schema_valid(&schema_of(t), &v).unwrap_or_else(|e| panic!("{t} schema: {e}"));
    }
}

#[test]
fn secret_reference_pointers_come_from_the_schema() {
    let ptrs = |t: &str| {
        source_types()
            .into_iter()
            .find(|x| x.type_name == t)
            .unwrap()
            .secret_ref_pointers
    };
    assert!(ptrs("jsonl").is_empty() && ptrs("http").is_empty() && ptrs("otlp").is_empty());
    assert_eq!(ptrs("syslog"), ["/tls/private_key"]);
    assert_eq!(
        ptrs("kafka"),
        ["/sasl/password", "/sasl/token", "/tls/client_key"]
    );
    assert_eq!(
        ptrs("nats"),
        [
            "/auth/credentials",
            "/auth/nkey_seed",
            "/auth/password",
            "/auth/token",
            "/tls/client_key"
        ]
    );
    for t in source_types() {
        if !t.secret_ref_pointers.is_empty() {
            assert!(
                t.schema
                    .to_string()
                    .contains(&format!("\"{SECRET_REF_KEYWORD}\":true")),
                "{}",
                t.type_name
            );
        }
        assert_eq!(secret_ref_pointers(&t.schema), t.secret_ref_pointers);
    }
}

fn descriptions_are_single_lines(v: &Value, at: &str) {
    match v {
        Value::Object(map) => {
            for (k, sub) in map {
                if let (true, Value::String(s)) = (k == "description" || k == "title", sub) {
                    assert!(!s.contains('\n'), "{at}/{k}: unwrapped");
                    assert!(!s.contains("[`"), "{at}/{k}: rustdoc link in {s:?}");
                    assert!(!s.contains("crate::"), "{at}/{k}: code path in {s:?}");
                }
                descriptions_are_single_lines(sub, &format!("{at}/{k}"));
            }
        }
        Value::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(i, s)| descriptions_are_single_lines(s, &format!("{at}/{i}"))),
        _ => {}
    }
}

#[test]
fn schemas_are_documented_and_compose() {
    let names: Vec<&str> = source_types().iter().map(|t| t.type_name).collect();
    assert_eq!(names, ["otlp", "http", "jsonl", "syslog", "kafka", "nats"]);
    for t in source_types() {
        let ConfigType {
            type_name,
            title,
            description,
            schema: s,
            ..
        } = &t;
        assert_eq!(s["$schema"], "https://json-schema.org/draft/2020-12/schema");
        assert_eq!(s["type"], "object", "{type_name}");
        assert_eq!(s["additionalProperties"], false, "{type_name}");
        assert!(
            s.get("allOf").is_none(),
            "{type_name}: allOf does not compose"
        );
        for daemon_key in [
            "id",
            "type",
            "default_classification",
            "preset",
            "authentication",
        ] {
            assert!(
                s["properties"].get(daemon_key).is_none(),
                "{type_name}.{daemon_key}"
            );
        }
        assert!(!title.is_empty() && !description.is_empty());
        for (name, prop) in s["properties"].as_object().unwrap() {
            let text = prop
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            assert!(
                prop.get("title").is_some() || !text.is_empty(),
                "{type_name}.{name} has neither title nor description"
            );
        }
        for (def, d) in s["$defs"].as_object().unwrap() {
            for (name, prop) in d
                .get("properties")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                assert!(
                    prop.get("title").is_some() || prop.get("description").is_some(),
                    "{type_name}: {def}.{name} has neither title nor description"
                );
            }
            if d.get("properties").is_some() {
                assert_eq!(d["additionalProperties"], false, "{type_name}: {def}");
            }
        }
        descriptions_are_single_lines(s, type_name);
    }
}

#[test]
fn daemon_keys_compose_into_the_root() {
    let mut s = schema_of("kafka");
    let props = s["properties"].as_object_mut().unwrap();
    props.insert("id".into(), json!({"type": "string"}));
    props.insert("type".into(), json!({"const": "kafka"}));
    s["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("id"), json!("type")]);
    let mut entry = examples()
        .into_iter()
        .find(|(t, _)| *t == "kafka")
        .unwrap()
        .1;
    entry["id"] = json!("kafka-prod");
    entry["type"] = json!("kafka");
    schema_valid(&s, &entry).unwrap();
    entry["bogus"] = json!(1);
    assert!(schema_valid(&s, &entry).is_err());
}
