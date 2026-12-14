//! JSON Schemas of the configuration a deployment can write, for the dashboard's guided forms (`GET
//! /v1/outputs/types`, `GET /v1/sources/types`).

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Serialize;
use serde_json::Value;

/// The extension keyword marking a secret reference.
pub const SECRET_REF_KEYWORD: &str = "x-sfd-secret-ref";

/// One configurable type, for the dashboard.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigType {
    pub type_name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub schema: Value,
    pub secret_ref_pointers: Vec<String>,
}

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

/// The output (sink) types, in the order a form should offer them.
pub fn output_types() -> Vec<ConfigType> {
    vec![
        config_type::<crate::webhook::WebhookSinkConfig>(
            crate::webhook::KIND,
            "HTTP webhook",
            "Signed finding events (CloudEvents JSON) POSTed to an HTTP endpoint.",
        ),
        config_type::<crate::slack::SlackSinkConfig>(
            crate::slack::KIND,
            "Slack",
            "Human-readable finding summaries posted to a Slack channel by a bot. Slack is outside the deployment's trust boundary.",
        ),
        config_type::<crate::otlp::OtlpSinkConfig>(
            crate::otlp::KIND,
            "OpenTelemetry (OTLP)",
            "Each finding revision exported as an OTLP log record over OTLP/HTTP protobuf.",
        ),
        config_type::<crate::sinks::pagerduty::PagerDutySinkConfig>(
            crate::sinks::pagerduty::KIND,
            "PagerDuty",
            "One PagerDuty alert per finding through the Events API v2: triggered while open, resolved when the finding closes. PagerDuty is outside the deployment's trust boundary.",
        ),
        config_type::<crate::sinks::splunk::SplunkSinkConfig>(
            crate::sinks::splunk::KIND,
            "Splunk HTTP Event Collector",
            "One event per finding revision into a Splunk index through the HTTP Event Collector.",
        ),
        config_type::<crate::sinks::teams::TeamsSinkConfig>(
            crate::sinks::teams::KIND,
            "Microsoft Teams",
            "Adaptive Cards posted to a Teams channel through a Workflows or incoming webhook. Teams is outside the deployment's trust boundary.",
        ),
        config_type::<crate::sinks::opsgenie::OpsgenieSinkConfig>(
            crate::sinks::opsgenie::KIND,
            "Opsgenie",
            "One Opsgenie alert per finding (alias sfd-<finding id>): created, kept current and closed with the finding. Opsgenie is outside the deployment's trust boundary.",
        ),
        config_type::<crate::sinks::elasticsearch::ElasticsearchSinkConfig>(
            crate::sinks::elasticsearch::KIND,
            "Elasticsearch / OpenSearch",
            "One document per finding revision (_id = the delivery's idempotency key) in an index or data stream.",
        ),
        config_type::<crate::sinks::jira::JiraSinkConfig>(
            crate::sinks::jira::KIND,
            "Jira",
            "One Jira issue per finding (Cloud or Data Center): created, updated and commented on new revisions, transitioned when the finding is resolved.",
        ),
        config_type::<crate::sinks::servicenow::ServiceNowSinkConfig>(
            crate::sinks::servicenow::KIND,
            "ServiceNow",
            "One ServiceNow incident per finding (correlation id sfd-<finding id>): created, updated with work notes, resolved with the finding. ServiceNow is outside the deployment's trust boundary.",
        ),
        config_type::<crate::sinks::syslog::SyslogSinkConfig>(
            crate::sinks::syslog::KIND,
            "Syslog (RFC 5424, JSON or CEF)",
            "One syslog message per finding revision, JSON or CEF, over TLS, TCP or UDP, for QRadar, ArcSight or any SIEM.",
        ),
        config_type::<crate::sinks::email::EmailSinkConfig>(
            crate::sinks::email::KIND,
            "Email (SMTP)",
            "One threaded email per finding event through an SMTP relay with STARTTLS or implicit TLS, to recipients fixed in configuration.",
        ),
    ]
}

/// The federated query-source types.
pub fn query_source_types() -> Vec<ConfigType> {
    vec![config_type::<
        crate::query::prometheus::PrometheusSourceConfig,
    >(
        crate::query::prometheus::KIND,
        "Prometheus",
        "Bounded, read-only evidence queries against a Prometheus HTTP API, through declared capabilities only.",
    )]
}

/// The schema of the egress policy (`network_mode` and the allowlist).
pub fn egress_policy_schema() -> Value {
    let mut schema = schemars::schema_for!(crate::egress::EgressPolicyConfig).to_value();
    tidy(&mut schema);
    schema
}

pub fn egress_rule_schema() -> Value {
    let mut schema = schemars::schema_for!(crate::egress::EgressRule).to_value();
    tidy(&mut schema);
    schema
}

pub fn secret_store_schema() -> Value {
    let mut schema = schemars::schema_for!(crate::secret::SecretStoreConfig).to_value();
    tidy(&mut schema);
    schema
}

fn tidy(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, sub) in map.iter_mut() {
                match sub {
                    Value::String(s) if k == "description" || k == "title" => {
                        *s = s.split_whitespace().collect::<Vec<_>>().join(" ");
                    }
                    _ => tidy(sub),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(tidy),
        _ => {}
    }
}

/// Walks a schema and returns the JSON Pointers of every secret-reference field.
pub fn secret_ref_pointers(schema: &Value) -> Vec<String> {
    let mut out = Vec::new();
    walk(schema, schema, String::new(), &mut out, 0);
    out.sort();
    out.dedup();
    out
}

fn walk(root: &Value, node: &Value, path: String, out: &mut Vec<String>, depth: usize) {
    if depth > 32 {
        return;
    }
    let Some(obj) = node.as_object() else {
        return;
    };
    if obj.get(SECRET_REF_KEYWORD) == Some(&Value::Bool(true)) {
        out.push(path.clone());
    }
    if let Some(Value::String(r)) = obj.get("$ref")
        && let Some(target) = r.strip_prefix('#').and_then(|p| root.pointer(p))
    {
        walk(root, target, path.clone(), out, depth + 1);
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(Value::Array(alts)) = obj.get(key) {
            for alt in alts {
                walk(root, alt, path.clone(), out, depth + 1);
            }
        }
    }
    if let Some(Value::Object(props)) = obj.get("properties") {
        for (name, sub) in props {
            let escaped = name.replace('~', "~0").replace('/', "~1");
            walk(root, sub, format!("{path}/{escaped}"), out, depth + 1);
        }
    }
    for key in ["items", "additionalProperties"] {
        if let Some(sub @ Value::Object(_)) = obj.get(key) {
            walk(root, sub, format!("{path}/*"), out, depth + 1);
        }
    }
}

pub(crate) fn sink_id(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "title": "Id",
        "description": "Unique name of this output: 1-64 characters of a-z, 0-9, '_' and '-'.",
        "pattern": "^[a-z0-9_-]{1,64}$",
        "examples": ["local-workflow"]
    })
}

pub(crate) fn source_id(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "title": "Id",
        "description": "Unique name of this source: 1-64 characters of a-z, 0-9, '_' and '-'.",
        "pattern": "^[a-z0-9_-]{1,64}$",
        "examples": ["infra-metrics"]
    })
}

pub(crate) fn classification(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "title": "Classification",
        "description": "Data classification of what this source returns: public < internal < confidential < restricted. unknown (also any unrecognised label) is handled as restricted.",
        "enum": ["public", "internal", "confidential", "restricted", "unknown"],
        "default": "unknown"
    })
}

pub(crate) fn effective_classification(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "enum": ["public", "internal", "confidential", "restricted"]
    })
}

pub(crate) fn type_webhook(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "const": "webhook", "title": "Type"})
}

pub(crate) fn type_slack(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "const": "slack", "title": "Type"})
}

pub(crate) fn type_otlp(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "const": "otlp", "title": "Type"})
}

pub(crate) fn type_prometheus(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "const": "prometheus", "title": "Type"})
}

pub(crate) fn mode_federated(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "const": "federated",
        "title": "Mode",
        "description": "federated: answers bounded evidence queries on demand; this adapter does not ingest.",
        "default": "federated"
    })
}

pub(crate) fn otlp_protocol(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "const": "http/protobuf",
        "title": "Protocol",
        "description": "OTLP/HTTP with protobuf bodies (collectors usually serve it on port 4318). gRPC is not supported.",
        "default": "http/protobuf"
    })
}
