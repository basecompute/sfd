//! The published JSON Schemas and the parsers agree, in both directions.

mod common;

use common::*;
use serde_json::{Value, json};
use sfd_connectors::egress::{EgressPolicy, EgressPolicyConfig, EgressRuleConfig, NetworkMode};
use sfd_connectors::query::QueryDeps;
use sfd_connectors::query::prometheus::PrometheusQueryProvider;
use sfd_connectors::schema::{
    ConfigType, egress_policy_schema, output_types, query_source_types, secret_ref_pointers,
};
use sfd_connectors::{AddressClass, OutputSink};
use sfd_contracts::ManualClock;
use std::sync::Arc;

fn types() -> Vec<ConfigType> {
    output_types()
        .into_iter()
        .chain(query_source_types())
        .collect()
}

fn schema_of(type_name: &str) -> Value {
    types()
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

fn permissive() -> Env {
    let rule = |host: &str, class: AddressClass| EgressRuleConfig {
        host: Some(host.into()),
        cidr: None,
        ports: vec![],
        class,
        allow_plaintext: true,
    };
    let mut rules: Vec<sfd_connectors::EgressRule> = vec![
        sfd_connectors::EgressRule {
            host: Some("siem.internal".into()),
            cidr: None,
            ports: vec![514, 601, 6514],
            class: AddressClass::Private,
            allow_plaintext: true,
            transports: vec!["syslog".into()],
        },
        sfd_connectors::EgressRule {
            host: Some("smtp.internal".into()),
            cidr: None,
            ports: vec![25, 465, 587],
            class: AddressClass::Private,
            allow_plaintext: true,
            transports: vec!["smtp".into()],
        },
    ];
    let http: Vec<EgressRuleConfig> = vec![
        rule("hooks.example.com", AddressClass::Public),
        rule("slack.com", AddressClass::Public),
        rule("workflows.internal", AddressClass::Private),
        rule("events.pagerduty.com", AddressClass::Public),
        rule("events.eu.pagerduty.com", AddressClass::Public),
        EgressRuleConfig {
            ports: vec![8088],
            ..rule("splunk.internal", AddressClass::Private)
        },
        rule("prod-12.westus.logic.azure.com", AddressClass::Public),
        rule("api.opsgenie.com", AddressClass::Public),
        rule("api.eu.opsgenie.com", AddressClass::Public),
        rule("acme.atlassian.net", AddressClass::Public),
        rule("jira.internal", AddressClass::Private),
        rule("acme.service-now.com", AddressClass::Public),
        EgressRuleConfig {
            ports: vec![9200],
            ..rule("es.internal", AddressClass::Private)
        },
        EgressRuleConfig {
            ports: vec![4318],
            ..rule("collector.internal", AddressClass::Private)
        },
        EgressRuleConfig {
            ports: vec![9090],
            ..rule("prometheus.internal", AddressClass::Private)
        },
    ];
    rules.extend(http.into_iter().map(Into::into));
    env_with_rules(NetworkMode::External, rules)
}

fn parse(type_name: &str, v: &Value) -> Result<(), String> {
    let env = permissive();
    match type_name {
        "prometheus" => PrometheusQueryProvider::from_value(
            v.clone(),
            QueryDeps {
                egress: env.deps.egress.clone(),
                secrets: env.deps.secrets.clone(),
                clock: Arc::new(ManualClock::new(now())),
            },
        )
        .map(|_| ())
        .map_err(|e| e.to_string()),
        _ => OutputSink::from_value(v.clone(), env.deps.clone())
            .map(|_| ())
            .map_err(|e| e.to_string()),
    }
}

fn examples() -> Vec<(&'static str, Value)> {
    vec![
        (
            "syslog",
            json!({"id": "siem-syslog", "type": "syslog", "host": "siem.internal", "format": "cef"}),
        ),
        (
            "syslog",
            json!({
                "id": "siem-udp", "type": "syslog", "host": "siem.internal", "transport": "udp",
                "format": "json", "facility": "authpriv", "hostname": "sfd-lab", "app_name": "sfd",
                "sd_id": "sfd@32473", "max_message_bytes": 2048, "max_field_chars": 512
            }),
        ),
        (
            "email",
            json!({
                "id": "soc-mail", "type": "email", "host": "smtp.internal",
                "from": "sfd@acme.example", "to": ["soc@acme.example"],
                "username": "sfd@acme.example", "password": "secret://smtp-password"
            }),
        ),
        (
            "email",
            json!({
                "id": "soc-mail-465", "type": "email", "host": "smtp.internal", "tls": "implicit",
                "from": "sfd@acme.example", "from_name": "SFD Alerts",
                "to": ["soc@acme.example", "oncall@acme.example"], "cc": ["ciso@acme.example"],
                "auth_mechanism": "login", "username": "sfd", "password": "secret://smtp-password",
                "helo_name": "sfd.acme.example", "subject_prefix": "[SEC]",
                "dashboard_base_url": "https://sfd.internal:8081"
            }),
        ),
        (
            "jira",
            json!({
                "id": "tickets", "type": "jira", "base_url": "https://acme.atlassian.net",
                "project_key": "SEC",
                "auth": {"type": "basic", "username": "sfd-bot@acme.example", "token": "secret://jira-api-token"}
            }),
        ),
        (
            "jira",
            json!({
                "id": "dc-tickets", "type": "jira", "base_url": "https://jira.internal/jira",
                "deployment": "data_center", "project_key": "SOC", "issue_type": "Bug",
                "labels": ["security", "sfd-auto"], "set_priority": true,
                "priority_map": {"critical": "Blocker", "high": "Critical", "medium": "Major", "low": "Minor", "info": "Trivial"},
                "resolve_transition": "31", "resolution": "Fixed", "reopen_transition": "Reopen Issue",
                "auth": {"type": "bearer", "token": "secret://jira-pat"},
                "redaction": {"max_classification": "confidential", "on_exceed": "mark"}
            }),
        ),
        (
            "servicenow",
            json!({
                "id": "itsm", "type": "servicenow", "instance_url": "https://acme.service-now.com",
                "auth": {"type": "basic", "username": "sfd.integration", "password": "secret://snow-password"},
                "fields": {"assignment_group": "Security Operations", "category": "security"}
            }),
        ),
        (
            "servicenow",
            json!({
                "id": "itsm-oauth", "type": "servicenow", "instance_url": "https://acme.service-now.com",
                "auth": {"type": "bearer", "token": "secret://snow-oauth"},
                "close_state": "7", "close_code": "Resolved by caller", "reopen_state": "1",
                "severity_map": {"critical": {"impact": 1, "urgency": 1}, "high": {"impact": 2, "urgency": 1}}
            }),
        ),
        (
            "pagerduty",
            json!({"id": "oncall", "type": "pagerduty", "routing_key": "secret://pagerduty-routing-key"}),
        ),
        (
            "pagerduty",
            json!({
                "id": "oncall-eu", "type": "pagerduty",
                "routing_key": "secret://pd-eu", "api_base": "https://events.eu.pagerduty.com",
                "send_acknowledge": true, "source": "sfd-lab", "component": "network",
                "group": "soc", "dashboard_base_url": "https://sfd.internal:8081",
                "min_severity": "high"
            }),
        ),
        (
            "splunk",
            json!({
                "id": "siem", "type": "splunk", "endpoint": "https://splunk.internal:8088",
                "token": "secret://splunk-hec-token", "index": "security"
            }),
        ),
        (
            "splunk",
            json!({
                "id": "siem-ack", "type": "splunk", "endpoint": "https://splunk.internal:8088",
                "token": "secret://splunk-hec-token", "sourcetype": "sfd:finding",
                "source": "sfd", "host": "sfd-lab", "indexer_ack": true,
                "ack_channel": "0f6e4c1a-1b2c-4d5e-8f90-123456789abc", "ack_timeout": "30s",
                "redaction": {"max_classification": "confidential", "on_exceed": "mark"}
            }),
        ),
        (
            "teams",
            json!({
                "id": "soc-channel", "type": "teams",
                "endpoint": "https://prod-12.westus.logic.azure.com",
                "webhook_url": "secret://teams-soc-webhook"
            }),
        ),
        (
            "opsgenie",
            json!({
                "id": "genie", "type": "opsgenie", "api_key": "secret://opsgenie-api-key",
                "region": "eu", "tags": ["soc"], "source": "sfd-lab"
            }),
        ),
        (
            "elasticsearch",
            json!({
                "id": "es", "type": "elasticsearch", "endpoint": "https://es.internal:9200",
                "index": "sfd-findings", "auth": {"type": "api_key", "api_key": "secret://es-api-key"}
            }),
        ),
        (
            "elasticsearch",
            json!({
                "id": "os", "type": "elasticsearch", "endpoint": "https://es.internal:9200/opensearch",
                "index": "logs-sfd-default", "pipeline": "sfd-enrich",
                "auth": {"type": "basic", "username": "sfd_writer", "password": "secret://os-password"}
            }),
        ),
        (
            "webhook",
            json!({
                "id": "local-workflow", "type": "webhook",
                "endpoint": "http://workflows.internal/findings",
                "min_severity": "medium",
                "signing_secrets": ["secret://local-workflow-signing"],
                "timeout": "10s",
                "redaction": {"max_classification": "confidential", "on_exceed": "mark"}
            }),
        ),
        (
            "webhook",
            json!({
                "id": "partner", "type": "webhook",
                "endpoint": "https://hooks.example.com/sfd?tenant=a",
                "signing_secrets": ["secret://hook-a", "secret://hook-b.next"],
                "timeout": "5s", "connect_timeout": "2s", "max_concurrency": 8,
                "rate_limit": null, "queue_timeout": "30s",
                "max_response_bytes": 65536, "max_body_bytes": 1048576, "max_field_chars": 8192,
                "max_retry_after": "15m",
                "redaction": {"max_classification": "internal", "on_exceed": "omit_excerpts"}
            }),
        ),
        (
            "slack",
            json!({
                "id": "secops-slack", "type": "slack",
                "token": "secret://secops-slack-bot-token",
                "channel": "C0123456789",
                "dashboard_base_url": "https://sfd.internal:8081",
                "min_severity": "high",
                "redaction": {"max_classification": "internal", "on_exceed": "mark"}
            }),
        ),
        (
            "otlp",
            json!({
                "id": "local-observability", "type": "otlp",
                "endpoint": "http://collector.internal:4318",
                "headers": {"authorization": "secret://collector-auth"},
                "rate_limit": {"per_minute": 120, "burst": 10}
            }),
        ),
        (
            "prometheus",
            json!({
                "id": "infra-metrics", "type": "prometheus",
                "endpoint": "http://prometheus.internal:9090", "mode": "federated",
                "classification": "internal",
                "entity_labels": {"host": "instance", "inference_node": "node"},
                "metrics": ["node_load1", "node_cpu_seconds_total", "inference_tokens_per_second"],
                "queries": [
                    {
                        "name": "cpu_by_mode",
                        "description": "CPU time per mode for one host, as a rate.",
                        "template": "sum by (mode) (rate(node_cpu_seconds_total{instance={{host}}}[{{window}}]))",
                        "params": {
                            "host": {"type": "label_value", "description": "the host's instance label"},
                            "window": {"type": "duration", "min": "1m", "max": "1h", "default": "5m"}
                        },
                        "max_lookback": "24h"
                    },
                    {
                        "name": "top_by",
                        "description": "Highest series by a label.",
                        "kind": "instant",
                        "template": "topk({{k}}, {{agg}} by ({{by}}) ({{metric}}))",
                        "params": {
                            "k": {"type": "number", "min": 1, "max": 20, "default": 5},
                            "agg": {"type": "enum", "values": ["avg", "max"]},
                            "by": {"type": "label_name", "allow": ["instance", "job"]},
                            "metric": {"type": "metric", "allow": ["up"]}
                        },
                        "max_series": 20
                    }
                ],
                "limits": {"max_lookback": "7d", "max_points_per_series": 500, "max_series": 50, "timeout": "15s"}
            }),
        ),
        (
            "prometheus",
            json!({
                "id": "metrics-tls", "type": "prometheus",
                "endpoint": "https://prometheus.internal:9090/prom",
                "credential": {"basic": {"username": "sfd-reader", "password": "secret://prom-password"}},
                "metrics": ["up"], "entity_labels": {"host": "instance"}
            }),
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
    for key in ["anyOf", "oneOf"] {
        if let Some(alts) = node.get(key).and_then(Value::as_array) {
            return generate(root, &alts[0]);
        }
    }
    match node.get("type").and_then(Value::as_str) {
        Some("object") => {
            let props = node
                .get("properties")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let required: Vec<&str> = node
                .get("required")
                .and_then(Value::as_array)
                .map(|r| r.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let mut out = serde_json::Map::new();
            for (k, sub) in &props {
                if required.contains(&k.as_str()) || sub.get("default").is_some() {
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
    for t in types() {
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
            "webhook" | "slack" => paths.push("/redaction"),
            "otlp" => paths.push("/rate_limit"),
            "pagerduty" | "splunk" | "teams" | "opsgenie" | "syslog" | "email" => {
                paths.push("/redaction")
            }
            "elasticsearch" | "jira" | "servicenow" => paths.push("/auth"),
            "prometheus" => paths.extend([
                "/limits",
                "/queries/0",
                "/queries/0/params/window",
                "/credential",
                "/credential/basic",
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
                e.contains("bogus_field") || e.contains("unknown") || e.contains("single key"),
                "{t}{path}: {e}"
            );
        }
    }
}

fn invalid() -> Vec<(&'static str, &'static str, Value, bool)> {
    vec![
        ("webhook", "/type", json!("slack"), true),
        ("webhook", "/id", json!("Bad Id"), true),
        ("webhook", "/signing_secrets", json!([]), true),
        (
            "webhook",
            "/signing_secrets",
            json!(["secret://a", "secret://b", "secret://c"]),
            true,
        ),
        (
            "webhook",
            "/signing_secrets",
            json!(["secret://a", "secret://a"]),
            true,
        ),
        (
            "webhook",
            "/signing_secrets",
            json!(["plain-secret-value"]),
            true,
        ),
        (
            "webhook",
            "/signing_secrets",
            json!(["secret://a..b"]),
            true,
        ),
        (
            "webhook",
            "/signing_secrets",
            json!(["secret://Upper"]),
            true,
        ),
        ("webhook", "/timeout", json!("10"), true),
        ("webhook", "/timeout", json!("10 seconds"), true),
        ("webhook", "/timeout", json!("1h"), false),
        ("webhook", "/connect_timeout", json!("30s"), false),
        ("webhook", "/max_concurrency", json!(0), true),
        ("webhook", "/max_concurrency", json!(1000), true),
        ("webhook", "/max_body_bytes", json!(100), true),
        ("webhook", "/max_field_chars", json!(10), true),
        ("webhook", "/max_retry_after", json!("2d"), false),
        (
            "webhook",
            "/rate_limit",
            json!({"per_minute": 0, "burst": 1}),
            true,
        ),
        ("webhook", "/rate_limit", json!({"per_minute": 10}), true),
        ("webhook", "/min_severity", json!("urgent"), true),
        (
            "webhook",
            "/redaction",
            json!({"max_classification": "secret"}),
            true,
        ),
        (
            "webhook",
            "/redaction",
            json!({"max_classification": "internal", "on_exceed": "drop"}),
            true,
        ),
        ("webhook", "/redaction", json!({"on_exceed": "omit"}), true),
        ("webhook", "/endpoint", json!(""), true),
        (
            "webhook",
            "/endpoint",
            json!("ftp://workflows.internal/x"),
            false,
        ),
        (
            "webhook",
            "/endpoint",
            json!("http://user:pw@workflows.internal/"),
            false,
        ),
        (
            "webhook",
            "/endpoint",
            json!("https://not-allowlisted.example/"),
            false,
        ),
        ("webhook", "/ca_file", json!("/etc/ca.pem"), false),
        ("slack", "/channel", json!("#general"), true),
        ("slack", "/token", json!("xoxb-inline-token"), true),
        ("slack", "/api_base", json!(""), true),
        (
            "slack",
            "/dashboard_base_url",
            json!("https://sfd.example/?a=1"),
            false,
        ),
        ("otlp", "/protocol", json!("grpc"), true),
        (
            "otlp",
            "/headers",
            json!({"Authorization": "secret://x"}),
            true,
        ),
        (
            "otlp",
            "/headers",
            json!({"authorization": "Bearer inline"}),
            true,
        ),
        (
            "otlp",
            "/headers",
            json!({"content-type": "secret://x"}),
            false,
        ),
        ("otlp", "/service_name", json!(""), true),
        ("otlp", "/max_entities", json!(0), true),
        ("otlp", "/max_attribute_chars", json!(100), true),
        ("pagerduty", "/routing_key", json!("R0UTINGKEYINLINE"), true),
        (
            "pagerduty",
            "/api_base",
            json!("https://events.pagerduty.com/?k=1"),
            false,
        ),
        (
            "pagerduty",
            "/api_base",
            json!("https://evil.example"),
            false,
        ),
        ("pagerduty", "/source", json!("a\nb"), false),
        ("splunk", "/index", json!("Security"), true),
        ("splunk", "/token", json!("inline-hec-token"), true),
        ("splunk", "/ack_channel", json!("not-a-guid"), true),
        ("splunk", "/indexer_ack", json!(true), false),
        ("splunk", "/ack_timeout", json!("1h"), false),
        (
            "teams",
            "/endpoint",
            json!("https://prod-12.westus.logic.azure.com/workflows/abc"),
            false,
        ),
        (
            "teams",
            "/webhook_url",
            json!("https://prod-12.westus.logic.azure.com/workflows/abc?sig=x"),
            true,
        ),
        ("teams", "/max_items", json!(0), true),
        ("opsgenie", "/region", json!("apac"), true),
        ("opsgenie", "/api_key", json!("inline-genie-key"), true),
        ("opsgenie", "/tags", json!(["a,b"]), false),
        ("elasticsearch", "/index", json!("Bad Index"), false),
        ("elasticsearch", "/index", json!("../_all"), false),
        (
            "elasticsearch",
            "/auth",
            json!({"type": "api_key", "api_key": "inline"}),
            true,
        ),
        ("elasticsearch", "/auth", json!({"type": "bearer"}), true),
        (
            "elasticsearch",
            "/auth",
            json!({"type": "basic", "username": "a:b", "password": "secret://p"}),
            false,
        ),
        ("jira", "/project_key", json!("sec"), true),
        ("jira", "/project_key", json!("S"), true),
        ("jira", "/deployment", json!("server"), true),
        (
            "jira",
            "/auth",
            json!({"type": "basic", "username": "a@b", "token": "plain-token"}),
            true,
        ),
        ("jira", "/auth", json!({"type": "bearer"}), true),
        ("jira", "/labels", json!(["has space"]), false),
        ("jira", "/priority_map", json!({"urgent": "High"}), true),
        ("jira", "/resolve_transition", json!(""), true),
        (
            "jira",
            "/base_url",
            json!("https://acme.atlassian.net/?x=1"),
            false,
        ),
        (
            "servicenow",
            "/fields",
            json!({"short_description": "x"}),
            false,
        ),
        (
            "servicenow",
            "/fields",
            json!({"sys_created_by": "x"}),
            false,
        ),
        ("servicenow", "/fields", json!({"Bad Name": "x"}), false),
        ("servicenow", "/fields", json!({"category": "a\nb"}), false),
        ("servicenow", "/close_state", json!("resolved"), true),
        ("servicenow", "/table", json!("../sys_user"), true),
        (
            "servicenow",
            "/severity_map",
            json!({"high": {"impact": 4, "urgency": 1}}),
            true,
        ),
        (
            "servicenow",
            "/auth",
            json!({"type": "basic", "username": "u", "password": "inline"}),
            true,
        ),
        ("syslog", "/transport", json!("relp"), true),
        ("syslog", "/format", json!("leef"), true),
        ("syslog", "/facility", json!("local9"), true),
        ("syslog", "/host", json!("siem.internal:514"), false),
        ("syslog", "/host", json!("not-allowlisted.example"), false),
        ("syslog", "/hostname", json!("has space"), false),
        ("syslog", "/sd_id", json!("sfd"), false),
        ("syslog", "/max_message_bytes", json!(100), true),
        ("syslog", "/ca_file", json!("/etc/ca.pem"), false),
        ("email", "/to", json!([]), true),
        ("email", "/to", json!(["Soc <soc@acme.example>"]), false),
        (
            "email",
            "/to",
            json!(["soc@acme.example\r\nBcc: x@evil.example"]),
            false,
        ),
        (
            "email",
            "/from",
            json!("sfd@acme.example>\r\nBcc: x"),
            false,
        ),
        ("email", "/password", json!("inline-password"), true),
        ("email", "/username", Value::Null, false),
        ("email", "/tls", json!("ssl"), true),
        ("email", "/tls", json!("none"), false),
        ("email", "/from_name", json!("Evil\" <x@evil>"), false),
        ("email", "/helo_name", json!("bad name"), false),
        ("prometheus", "/mode", json!("streaming"), true),
        ("prometheus", "/metrics", json!(["node-load"]), true),
        ("prometheus", "/metrics", json!(["or"]), false),
        (
            "prometheus",
            "/entity_labels",
            json!({"host": "inst-ance"}),
            true,
        ),
        (
            "prometheus",
            "/entity_labels",
            json!({"Host": "instance"}),
            true,
        ),
        (
            "prometheus",
            "/credential",
            json!({"bearer": "inline-token"}),
            true,
        ),
        (
            "prometheus",
            "/credential",
            json!({"basic": {"username": "a:b", "password": "secret://p"}}),
            true,
        ),
        (
            "prometheus",
            "/credential",
            json!({"bearer": "secret://t", "basic": {"username": "u", "password": "secret://p"}}),
            true,
        ),
        (
            "prometheus",
            "/limits",
            json!({"max_points_per_series": 20000}),
            true,
        ),
        ("prometheus", "/limits", json!({"max_series": 0}), true),
        (
            "prometheus",
            "/limits",
            json!({"max_lookback": "500d"}),
            false,
        ),
        ("prometheus", "/queries/0/name", json!("Bad-Name"), true),
        (
            "prometheus",
            "/queries/0/name",
            json!("metric_range"),
            false,
        ),
        ("prometheus", "/queries/0/kind", json!("streaming"), true),
        ("prometheus", "/queries/0/description", json!(" "), true),
        (
            "prometheus",
            "/queries/0/params/step",
            json!({"type": "label_value"}),
            true,
        ),
        (
            "prometheus",
            "/queries/0/params/Host",
            json!({"type": "label_value"}),
            true,
        ),
        (
            "prometheus",
            "/queries/0/params/window",
            json!({"type": "regex"}),
            true,
        ),
        (
            "prometheus",
            "/queries/0/params/window",
            json!({"type": "duration", "min": "1m"}),
            true,
        ),
        (
            "prometheus",
            "/queries/0/params/host",
            json!({"type": "label_value", "max_len": 0}),
            true,
        ),
        (
            "prometheus",
            "/queries/0/template",
            json!("up{instance=~{{host}}}[{{window}}]"),
            false,
        ),
        ("prometheus", "/queries/0/template", json!(""), true),
        (
            "prometheus",
            "/queries/1/params/agg",
            json!({"type": "enum", "values": ["avg) or vector(1"]}),
            true,
        ),
        (
            "prometheus",
            "/queries/1/params/agg",
            json!({"type": "enum", "values": []}),
            true,
        ),
    ]
}

fn set(v: &mut Value, pointer: &str, new: Value) {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    let target = if parent.is_empty() {
        &mut *v
    } else {
        v.pointer_mut(parent).unwrap()
    };
    target.as_object_mut().unwrap().insert(key.to_owned(), new);
}

#[test]
fn invalid_configs_are_rejected() {
    let base = |t: &str| examples().into_iter().find(|(n, _)| *n == t).unwrap().1;
    for (t, pointer, value, schema_can) in invalid() {
        let mut v = base(t);
        set(&mut v, pointer, value.clone());
        assert!(
            parse(t, &v).is_err(),
            "{t}{pointer}={value}: the parser accepted it"
        );
        assert_eq!(
            schema_valid(&schema_of(t), &v).is_err(),
            schema_can,
            "{t}{pointer}={value}: schema verdict differs from the table"
        );
    }
}

/// Where the schema is deliberately stricter than the parser (documented for forms).
#[test]
fn schema_is_stricter_only_where_documented() {
    let mut v = examples()
        .into_iter()
        .find(|(n, _)| *n == "prometheus")
        .unwrap()
        .1;
    v["classification"] = json!("Secret");
    assert!(parse("prometheus", &v).is_ok());
    assert!(schema_valid(&schema_of("prometheus"), &v).is_err());
}

#[test]
fn secret_reference_pointers_come_from_the_schema() {
    let ptrs = |t: &str| {
        types()
            .into_iter()
            .find(|x| x.type_name == t)
            .unwrap()
            .secret_ref_pointers
    };
    assert_eq!(ptrs("webhook"), ["/signing_secrets/*"]);
    assert_eq!(ptrs("slack"), ["/token"]);
    assert_eq!(ptrs("otlp"), ["/headers/*"]);
    assert_eq!(
        ptrs("prometheus"),
        ["/credential/basic/password", "/credential/bearer"]
    );
    for t in types() {
        for p in &t.secret_ref_pointers {
            assert!(
                t.schema.to_string().contains("\"x-sfd-secret-ref\":true"),
                "{p}"
            );
        }
        assert_eq!(secret_ref_pointers(&t.schema), t.secret_ref_pointers);
    }
}

#[test]
fn schemas_are_documented() {
    for t in types() {
        let s = &t.schema;
        assert_eq!(s["$schema"], "https://json-schema.org/draft/2020-12/schema");
        assert_eq!(s["additionalProperties"], false, "{}", t.type_name);
        assert_eq!(s["properties"]["type"]["const"], t.type_name);
        assert!(!t.title.is_empty() && !t.description.is_empty());
        for (name, prop) in s["properties"].as_object().unwrap() {
            let text = prop
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            assert!(
                prop.get("title").is_some() || !text.is_empty() || name == "type",
                "{}.{name} has neither title nor description",
                t.type_name
            );
            assert!(
                !text.contains('\n'),
                "{}.{name}: unwrapped description",
                t.type_name
            );
        }
    }
}

#[test]
fn egress_policy_schema_matches_its_parser() {
    let schema = egress_policy_schema();
    let parse = |v: &Value| {
        serde_json::from_value::<EgressPolicyConfig>(v.clone())
            .map_err(|e| e.to_string())
            .and_then(|c| {
                EgressPolicy::from_config(&c)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
    };
    let ok = json!({"network_mode": "local-only", "allow": [
        {"host": "workflows.internal", "class": "private", "allow_plaintext": true},
        {"host": "hooks.example.com", "class": "public", "ports": [443, 8443]},
        {"cidr": "10.20.0.0/16", "class": "private"}
    ]});
    schema_valid(&schema, &ok).unwrap();
    parse(&ok).unwrap();
    for (rule, schema_can) in [
        (
            json!({"host": "a.test", "cidr": "10.0.0.0/8", "class": "private"}),
            true,
        ),
        (json!({"class": "private"}), true),
        (json!({"host": "a.test", "class": "internet"}), true),
        (
            json!({"host": "a.test", "class": "private", "ports": [0]}),
            true,
        ),
        (
            json!({"host": "a.test", "class": "private", "bogus": 1}),
            true,
        ),
        (json!({"host": "10.0.0.1", "class": "public"}), false),
        (json!({"cidr": "0.0.0.0/0", "class": "public"}), false),
    ] {
        let v = json!({"network_mode": "external", "allow": [rule]});
        assert!(parse(&v).is_err(), "{v}");
        assert_eq!(schema_valid(&schema, &v).is_err(), schema_can, "{v}");
    }
    assert!(schema_valid(&schema, &json!({"network_mode": "everywhere"})).is_err());
}

#[test]
fn egress_rule_schema_matches_its_parser() {
    use sfd_connectors::EgressRule;
    let schema = sfd_connectors::schema::egress_rule_schema();
    let parse = |v: &Value| {
        serde_json::from_value::<EgressRule>(v.clone())
            .map_err(|e| e.to_string())
            .and_then(|r| {
                EgressPolicy::from_rules(NetworkMode::External, &[r])
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
    };
    for ok in [
        json!({"host": "workflows.internal", "class": "private", "allow_plaintext": true}),
        json!({"host": "broker.internal", "class": "private", "ports": [9093], "transports": ["kafka"]}),
        json!({"cidr": "10.20.0.0/16", "class": "private", "ports": [443, 4222], "transports": ["http", "nats"]}),
    ] {
        schema_valid(&schema, &ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        parse(&ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for (bad, schema_can) in [
        (
            json!({"host": "b.internal", "class": "private", "ports": [9093], "transports": ["Kafka"]}),
            true,
        ),
        (
            json!({"host": "b.internal", "class": "private", "ports": [9093], "transports": ["kafka", "kafka"]}),
            true,
        ),
        (
            json!({"host": "b.internal", "class": "private", "ports": [9093], "transports": "kafka"}),
            true,
        ),
        (
            json!({"host": "b.internal", "class": "private", "transports": ["kafka"]}),
            false,
        ),
        (
            json!({"host": "b.internal", "class": "private", "ports": [1], "transports": ["https"]}),
            false,
        ),
    ] {
        assert!(parse(&bad).is_err(), "{bad}");
        assert_eq!(schema_valid(&schema, &bad).is_err(), schema_can, "{bad}");
    }
    let old = egress_policy_schema();
    assert!(old.to_string().contains("allow_plaintext"));
    assert!(
        !old.to_string().contains("transports"),
        "the old schema must not change"
    );
}
