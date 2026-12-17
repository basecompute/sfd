use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde_json::Value;
#[cfg(test)]
use serde_json::json;

#[cfg(test)]
use super::widening;
#[cfg(test)]
use sfd_api::control::ConfigTypeKind;

#[cfg(test)]
const MAXIMAL: &str = r#"
runtime:
  tenant: acme
  deployment: single-node
  network_mode: local-only
  deployment_id: dep-1
  shutdown_drain: 10s
  health_log_interval: 60s
  supervisor: {source_restart_initial: 1s, source_restart_max: 60s, source_failing_after: 3, pipeline_max_restarts: 5, companion_max_restarts: 5}
  allow_unauthenticated_syslog: true
  acknowledge_evaluation_escalation_mode: true
  capture_directories: [/var/lib/sfd/captures]
  source_directories: [/var/log/app]
  push_decode_budget_bytes: 67108864
state:
  provider: sqlite
  path: /var/lib/sfd/state.db
  durability: full
  full_fsync: true
  allow_insecure_data_directory: true
  wal_size_limit: 67108864
  disk_space: {warning_below_bytes: 2147483648, critical_below_bytes: 1073741824}
  backup: {directory: /var/backups/sfd, every: 24h, keep: 7, max_duration: 10m}
  audit:
    key_ref: secret://audit-key
    key_id: k1
    previous_keys: [{key_id: k0, key_ref: secret://audit-key-old}]
    verify_every: 10m
    anchors: {path: /var/lib/sfd-anchors/anchors.jsonl, every: 5m}
retention:
  enabled: true
  every: 1h
  start_delay: 5m
  observations: 30d
  evidence: {excerpts: 30d, keep_active_finding_excerpts: true, expired_records: 90d, tombstones: 365d}
  entities: 180d
  findings: 365d
  investigations: 90d
  deliveries: 30d
  change_feed: 7d
  usage: 90d
  cases: 365d
  audit: {max_age: none, keep_min_records: 1000}
  processed_ids: {min_horizon: 7d}
  entity_state: 90d
  kv_namespaces: {ns: {max_age: 30d, max_entries: 100000}}
  budget: {batch_rows: 500, max_transaction: 50ms, max_run: 30s}
storage:
  database: {soft: 8589934592, hard: 10737418240}
  tenant_total: {soft: 4294967296, hard: 6442450944}
  tenant_class: {raw_events: {soft: 536870912, hard: 1073741824}}
  check_every: 1m
  reclaim_every: 1h
  reclaim_max: 5s
stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:4222
  managed: true
  credential_ref: secret://nats-password
  nkey_ref: secret://nats-nkey
  creds_file: /etc/sfd/nats.creds
  tls: {ca_files: [/etc/sfd/ca.pem], cert_file: /etc/sfd/c.pem, key_file: /etc/sfd/k.pem, server_name: nats.internal, handshake_first: true}
  server: {binary: nats-server, store_dir: /var/lib/sfd/nats, sync: interval, startup_timeout: 15s}
  connect_timeout: 5s
  request_timeout: 5s
  events: {max_age: 7d, max_messages: 1000000, max_bytes: 1073741824, max_message_bytes: 1048576, dedupe_window: 2m}
pipeline:
  lateness: {allowed_lateness: 5m, idle_timeout: 15m}
  dedupe_horizon: 10m
  max_batch: 500
  ack_wait: 30s
  max_deliver: 5
  health_check_interval: 5s
  idle_flush_step: 60s
  held_alert_after: 2m
  max_future_skew: 5m
  processor_time_budget: 15s
  batch_time_budget: 40s
  processor_hard_ceiling: 300s
  hard_ceiling_action: report
  id_dedupe: {push: 2h, pull: 1h}
sources:
  - id: files
    type: jsonl
    path: /var/log/app/conn.jsonl
    mode: follow
    default_classification: internal
    lateness: {allowed_lateness: 1m, idle_timeout: 5m}
    expected: true
    event_kinds: [network.flow]
    enabled: true
    live_view: false
    accept_external_status: true
    trusted_for_context: true
    max_future_skew: 2m
    id_dedupe: 6h
    format:
      json:
        kind: network.flow
        event_time: {field: ts, formats: [rfc3339]}
        classification: {field: labels.classification, unrecognised: default}
        external_ref_field: ticket
  - id: app-events
    type: http
    listen: 127.0.0.1:8088
    authentication: service_token
    mapping:
      kind: {field: event_type, prefix: "app.", default: app.other}
      event_time: {field: timestamp}
  - id: otel
    type: otlp
    preset: packs
    http_listen: 127.0.0.1:4318
    grpc_listen: 127.0.0.1:4317
  - id: sl
    type: syslog
    udp: 127.0.0.1:5514
    capture: {path: /var/lib/sfd/captures/sl.jsonl, classification: restricted}
  - id: k
    type: kafka
    bootstrap: ["127.0.0.1:9092"]
    topics: [{name: t, format: {json: {kind: a.b, event_time: {field: ts}}}}]
  - id: n
    type: nats
    servers: [nats://127.0.0.1:4223]
    core: {routes: [{subject: "events.>", format: {json: {kind: app.event, event_time: {field: ts}}}}]}
  - id: infra-metrics
    type: prometheus
    mode: federated
    endpoint: http://127.0.0.1:9090
    entity_labels: {host: instance}
outputs:
  - id: local-workflow
    type: webhook
    endpoint: http://127.0.0.1:9000/findings
    signing_secrets: [secret://local-workflow-signing]
    redaction: {max_classification: confidential, on_exceed: mark}
    min_severity: medium
    packs: [network-security]
    types: [security.x]
    events: [finding.created]
    deliver_preliminary: false
    deliver_likely_benign: true
    enabled: false
packs:
  directory: /opt/sfd/packs
  enabled: [{id: network-security}]
  recommended_routes: {mode: allow, sinks: [local-workflow], min_severity_floor: high}
  cross_pack_reads: {network-security: [ai-operations.some-signal]}
  rule_limits: {max_cost: 1000000}
egress:
  allow:
    - {host: 127.0.0.1, ports: [9000], class: loopback}
secrets:
  directory: /etc/sfd/secrets
  env_prefix: SFD_SECRET_
  env_allow: [secret://local-workflow-signing]
  grants:
    - secret: secret://local-workflow-signing
      consumers: [output:local-workflow]
      destinations: [http://127.0.0.1:9000]
delivery: {call_timeout: 10s, base_backoff: 1s, max_backoff: 5m, max_attempts: 10, breaker_failures: 5, breaker_cooldown: 1m, max_in_flight_per_sink: 4, idle_poll: 1s}
web:
  enabled: true
  listen: "127.0.0.1:8081"
  authentication: required
  tls: {cert_file: /etc/sfd/tls/cert.pem, key_file: /etc/sfd/tls/key.pem, reload_interval: 60s}
  setup_token: secret://sfd-setup
  allowed_hosts: [sfd.example.org]
  setup_token_ttl: 24h
  token_default_lifetime: 90d
  token_max_lifetime: 365d
  session: {absolute: 12h, idle: 30m}
  password: {memory_kib: 19456, iterations: 2, parallelism: 1}
  trusted_proxies: [10.0.0.1]
  tail: {role: operator, max_events_per_second: 100, max_bytes_per_second: 100000, max_attribute_bytes: 4096, max_backfill: 100, max_per_identity: 2, max_total: 10}
  approval_role: administrator
  links: [{purpose: logs, label: Logs, url_template: "https://logs.example.org/search?host={entity_id}"}]
workers_timing: {call_ceiling: 3s, slow_call: 1s, slow_calls_to_trip: 4, stage_budget: 6s}
live_view: {enabled: true, ring_per_source: 50, ring_total: 500, max_rate_per_subscriber: 200, max_content_classification: confidential}
workers:
  - detector_id: dns-tunnel-entropy
    command: /opt/sfd/sdk/python/.venv/bin/python
    args: ["-m", "sfd_worker"]
    working_dir: /opt/sfd
    env: {PYTHONPATH: /opt/sfd/sdk/python/src}
    inherit_env: [LANG]
    socket_parent: /run/sfd
    config: {window_seconds: 300}
    limits: {allow_mandatory: true}
    rlimits: {memory_bytes: 1073741824, cpu_seconds: 86400, open_files: 256, disable_core_dumps: true}
    restart: {initial_backoff_ms: 50}
    output: {max_line_bytes: 4096}
worker_detectors:
  - detector_id: dns-tunnel-entropy
    sources: [files]
    event_kinds: [dns.query]
    findings_pack_id: deployment
    rules:
      - id: dns-tunnel
        signal: dns.tunnel.high_entropy_subdomains
        min_score: 0.5
        attributes: [{path: qname, equals: x}]
        finding:
          type: security.dns_tunnel_suspected
          title: "Possible DNS tunnelling from {entity}"
          summary: "High-entropy subdomains: {observed}"
          severity: {fixed: high}
inference:
  providers:
    local:
      type: superfluid
      endpoint: http://127.0.0.1:8453
      trust_zone: local
      credential_ref: secret://local-key
      enabled: true
      pricing: {m: {input_usd_per_mtok: 1.0, output_usd_per_mtok: 2.0}}
      models: {m: {capabilities: [generation], context_limit: 8192, max_output_tokens: 1024, revision: r1, reasoning: auto}}
      timeout: 120s
      connect_timeout: 5s
      max_response_bytes: 1048576
      ca_file: /etc/sfd/ca.pem
      max_concurrency: 4
      requests_per_second: 2.0
      qos: {urgent: interactive, interactive: agent, background: background}
      anthropic_version: "2026-10-21"
      discovery: true
      stream: true
      stream_idle_timeout: 30s
      max_stream_bytes: 1048576
      max_line_bytes: 65536
      max_whitespace_run: 1024
      idempotency_keys: true
  roles:
    triage: {primary: {provider: local, model: m}, requires: [generation], fallback: [{provider: local, model: m}], retries_per_route: 1, max_output_tokens: 512, timeout: 60s}
  policies:
    default:
      allowed_providers: [local]
      allow_external: false
      unknown_classification: deny-external
      max_classification: {local: restricted, private-datacentre: confidential, external-hosted: internal}
      projections: [{id: p1, sources: [evidence], keep_fields: [a], result_class: internal}]
      tenants: [acme]
      packs: [network-security]
  budgets: {max_request_cost_usd: 1.0, max_hosted_cost_usd_per_tenant_day: 10.0, requests_per_second: 1.0}
  gate_only_roles: [deep]
  escalation:
    enabled: true
    stages: [{id: deep, routes: [{provider: local, model: m}], timeout: 120s, rank: 1}]
    mandatory_triggers: [critical_rule]
    max_private_cost_usd_per_investigation: 1.0
    approval: {hosted: true, data_classes: [confidential], packs: [network-security], destinations: [external-hosted], cost_above_usd: 1.0}
investigations:
  duration_floor: 300s
  query: {allowed_capabilities: [sfd_observations], builtin: true}
  swarm: {eligible: {finding_types: [security.suspected_data_exfiltration], min_severity: critical}}
incidents: {enabled: true, window: 12h, max_members: 16}
knowledge:
  sources:
    - id: feed
      kind: indicator_feed
      enabled: true
      mode: local_then_live
      max_classification: internal
      classification: public
      path: /var/log/app/feed.csv
      refresh: 24h
      lookup: {url_template: "http://127.0.0.1:9000/{kind}/{indicator}", method: POST, kinds: [ip], found: /known, fields: {score: /score}, not_found_status: [404, 410]}
      header: {name: X-Api-Key, secret: secret://local-workflow-signing, prefix: "Bearer "}
      ca_file: /etc/sfd/ca.pem
      format: {type: csv, delimiter: ";", header: true, items: /data, columns: {indicator: ioc}, entity_type: host}
      cache_ttl: 24h
      negative_cache_ttl: 1h
      timeout: 5s
      connect_timeout: 3s
      max_response_bytes: 262144
      max_dataset_bytes: 67108864
      max_records: 200000
      rate_limit: {per_minute: 30}
      breaker: {failures: 5, cooldown: 5m}
    - {id: kev, kind: cisa_kev, url: "http://127.0.0.1:9000/kev.json"}
  cases: {enabled: true, max_rows: 20000}
  proposed_facts: {enabled: true, ttl: 30d, max_per_investigation: 2}
  packet: {asset_context: true, environment_facts: 4, similar_cases: 3, runbook: true, runbook_excerpt_chars: 1200}
  limits: {indicators_per_request: 4, live_lookups_per_investigation: 8}
  never_send: {domain_suffixes: [corp.example.org], cidrs: [198.51.100.0/24]}
response:
  automatic_remediation: false
"#;

const NAMED_MAPS: &[&str] = &[
    "inference.providers",
    "inference.providers.*.models",
    "inference.providers.*.pricing",
    "inference.roles",
    "inference.policies",
    "investigations.pack_roles",
    "investigations.pack_scopes",
    "packs.cross_pack_reads",
    "retention.kv_namespaces",
    "storage.tenant_class",
    "workers[].env",
    "knowledge.sources[].format.columns",
    "knowledge.sources[].lookup.fields",
];

const OPAQUE: &[&str] = &["workers[].config", "response"];

fn join(path: &str, seg: &str) -> String {
    if path.is_empty() {
        seg.to_owned()
    } else {
        format!("{path}.{seg}")
    }
}

#[cfg(test)]
fn doc_leaves(v: &Value, path: &str, out: &mut BTreeSet<String>) {
    if OPAQUE.contains(&path) {
        out.insert(path.to_owned());
        return;
    }
    match v {
        Value::Object(m) if !m.is_empty() => {
            let named = NAMED_MAPS.contains(&path);
            for (k, x) in m {
                doc_leaves(x, &join(path, if named { "*" } else { k }), out);
            }
        }
        Value::Array(a) if a.iter().any(Value::is_object) => {
            for x in a {
                doc_leaves(x, &format!("{path}[]"), out);
            }
        }
        _ => {
            out.insert(path.to_owned());
        }
    }
}

#[cfg(test)]
fn resolve<'a>(root: &'a Value, r: &str) -> Option<&'a Value> {
    root.pointer(r.strip_prefix('#')?)
}

#[cfg(test)]
fn schema_leaves(
    root: &Value,
    s: &Value,
    path: &str,
    refs: &mut Vec<String>,
    out: &mut BTreeSet<String>,
) {
    if refs.len() > 40 {
        return;
    }
    let mut structured = false;
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        structured = true;
        if !refs.iter().any(|x| x == r)
            && let Some(t) = resolve(root, r)
        {
            refs.push(r.to_owned());
            schema_leaves(root, t, path, refs, out);
            refs.pop();
        }
    }
    for k in ["anyOf", "oneOf", "allOf"] {
        for b in s.get(k).and_then(Value::as_array).into_iter().flatten() {
            structured = true;
            schema_leaves(root, b, path, refs, out);
        }
    }
    if let Some(p) = s.get("properties").and_then(Value::as_object) {
        structured = true;
        let named = NAMED_MAPS.contains(&path);
        for (k, x) in p {
            schema_leaves(root, x, &join(path, if named { "*" } else { k }), refs, out);
        }
    }
    if let Some(a) = s.get("additionalProperties").filter(|a| a.is_object()) {
        structured = true;
        schema_leaves(root, a, &join(path, "*"), refs, out);
    }
    if let Some(items) = s.get("items") {
        structured = true;
        let mut inner = BTreeSet::new();
        schema_leaves(root, items, &format!("{path}[]"), refs, &mut inner);
        for l in inner {
            if l == format!("{path}[]") {
                out.insert(path.to_owned());
            } else {
                out.insert(l);
            }
        }
    }
    if !structured {
        out.insert(path.to_owned());
    }
}

#[cfg(test)]
pub(super) fn maximal_document() -> Value {
    let c = crate::config::parse_str(MAXIMAL).expect("the maximal configuration parses");
    let mut d = c.to_document();
    let inf = sfd_inference::InferenceConfig::from_value(d["inference"].clone())
        .expect("maximal inference parses");
    let esc = sfd_investigation::EscalationConfig::from_value(
        inf.escalation.clone().expect("maximal escalation"),
    )
    .expect("maximal escalation parses");
    let mut iv = serde_json::to_value(&inf).unwrap();
    iv["escalation"] = serde_json::to_value(&esc).unwrap();
    d["inference"] = iv;
    let inv = sfd_investigation::InvestigationsConfig::from_value(d["investigations"].clone())
        .expect("maximal investigations parse");
    d["investigations"] = serde_json::to_value(&inv).unwrap();
    d
}

#[cfg(test)]
pub(super) fn leaves() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    doc_leaves(&maximal_document(), "", &mut out);
    for (kind, at) in [
        (ConfigTypeKind::Source, "sources[]"),
        (ConfigTypeKind::Output, "outputs[]"),
        (ConfigTypeKind::EgressRule, "egress.allow[]"),
    ] {
        for t in crate::schema::config_types(kind) {
            schema_leaves(&t.schema, &t.schema, at, &mut Vec::new(), &mut out);
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(test), allow(dead_code))]
enum Class {
    W(&'static str),
    /// It cannot widen, for the reason given.
    N(&'static str),
}
use Class::{N, W};

const TIMING: &str = "timing, retry or size bound: neither who sees data nor where it goes";
const SWARM: &str = "how a gate-approved escalation stage is worked: the same role, routes, \
    approvals and budgets, and each specialist sees a subset of the stage's packet";
const PRIORITY_LOWERING: &str = "whether a model stage may lower a finding's priority: the \
    finding stays open at its severity and is still delivered";
const INCIDENTS: &str = "which findings are grouped as related; incident listings are filtered \
    by classification and an investigation's sibling listing by pack visibility";
const MAPPING: &str = "how a record is parsed (fields, kinds, times, entities, ids, limits); the \
                       event keeps the source's label, which governs every exposure";
const LISTEN: &str = "where the source accepts data (who may push is decided by authentication, \
                      compared); bind addresses are confined by the network policy";
const DIAL: &str = "a destination the source dials: admitted only by egress.allow (compared)";
const CREDENTIAL: &str = "a credential presented to a destination; secrets are served only per \
                          the file-only secrets.grants (compared)";

const MAPPING_ROOTS: &[&str] = &[
    "sources[].mapping",
    "sources[].format.json",
    "sources[].format.text",
    "sources[].topics[].format.json",
    "sources[].topics[].format.text",
    "sources[].core.routes[].format.json",
    "sources[].core.routes[].format.text",
    "sources[].jetstream.routes[].format.json",
    "sources[].jetstream.routes[].format.text",
];

const MAPPING_LEAVES: &[(&str, Class)] = &[
    ("attributes", N(MAPPING)),
    ("attributes.exclude", N(MAPPING)),
    ("attributes.include", N(MAPPING)),
    ("classification", W("mapping_label_default")),
    ("classification.default", W("mapping_label_default")),
    ("classification.field", W("record_label_field_removed")),
    ("classification.unrecognised", W("unrecognised_default")),
    (
        "classification_attribute",
        W("otlp_label_attribute_removed"),
    ),
    ("decode", N(MAPPING)),
    ("decode[].field", N(MAPPING)),
    ("decode[].format", N(MAPPING)),
    ("decode[].into", N(MAPPING)),
    ("decode[].keep_source", N(MAPPING)),
    ("decode[].optional", N(MAPPING)),
    ("derive", N(MAPPING)),
    ("derive[].from", N(MAPPING)),
    ("derive[].join", N(MAPPING)),
    ("derive[].key", N(MAPPING)),
    ("derive[].pluck", N(MAPPING)),
    ("derive[].transform", N(MAPPING)),
    ("entities", N(MAPPING)),
    ("entities[].attribute", N(MAPPING)),
    ("entities[].field", N(MAPPING)),
    ("entities[].from", N(MAPPING)),
    ("entities[].kinds", N(MAPPING)),
    ("entities[].qualifier", N(MAPPING)),
    ("entities[].qualifier_from", N(MAPPING)),
    ("entities[].required", N(MAPPING)),
    ("entities[].type", N(MAPPING)),
    ("event_time", N(MAPPING)),
    ("event_time.fallback_fields", N(MAPPING)),
    ("event_time.field", N(MAPPING)),
    ("event_time.formats", N(MAPPING)),
    ("event_time.missing", N(MAPPING)),
    ("external_ref_attribute", N("a loop-guard lookup key")),
    ("external_ref_field", N("a loop-guard lookup key")),
    ("identity", N(MAPPING)),
    ("identity.basis", N(MAPPING)),
    ("identity.native_id_field", N(MAPPING)),
    ("identity.scope", N(MAPPING)),
    ("kind", N(MAPPING)),
    ("kind.default", N(MAPPING)),
    ("kind.field", N(MAPPING)),
    ("kind.map.*", N(MAPPING)),
    ("kind.normalise", N(MAPPING)),
    ("kind.prefix", N(MAPPING)),
    ("kind_rules.logs[].exclude", N(MAPPING)),
    ("kind_rules.logs[].include", N(MAPPING)),
    ("kind_rules.logs[].kind", N(MAPPING)),
    ("kind_rules.logs[].kind.fallback", N(MAPPING)),
    ("kind_rules.logs[].kind.from", N(MAPPING)),
    ("kind_rules.logs[].kind.from.attribute", N(MAPPING)),
    ("kind_rules.logs[].kind.from.resource_attribute", N(MAPPING)),
    ("kind_rules.logs[].kind.prefix", N(MAPPING)),
    ("kind_rules.logs[].layout", N(MAPPING)),
    ("kind_rules.logs[].match.attributes[].equals", N(MAPPING)),
    ("kind_rules.logs[].match.attributes[].key", N(MAPPING)),
    ("kind_rules.logs[].match.attributes[].one_of", N(MAPPING)),
    ("kind_rules.logs[].match.event_name", N(MAPPING)),
    ("kind_rules.logs[].match.metric_name", N(MAPPING)),
    ("kind_rules.logs[].match.metric_name_prefix", N(MAPPING)),
    (
        "kind_rules.logs[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "kind_rules.logs[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "kind_rules.logs[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    ("kind_rules.logs[].match.scope_name", N(MAPPING)),
    ("kind_rules.logs[].match.span_name", N(MAPPING)),
    ("kind_rules.logs[].merge_by", N(MAPPING)),
    ("kind_rules.logs[].value_field", N(MAPPING)),
    ("kind_rules.metrics[].exclude", N(MAPPING)),
    ("kind_rules.metrics[].include", N(MAPPING)),
    ("kind_rules.metrics[].kind", N(MAPPING)),
    ("kind_rules.metrics[].kind.fallback", N(MAPPING)),
    ("kind_rules.metrics[].kind.from", N(MAPPING)),
    ("kind_rules.metrics[].kind.from.attribute", N(MAPPING)),
    (
        "kind_rules.metrics[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    ("kind_rules.metrics[].kind.prefix", N(MAPPING)),
    ("kind_rules.metrics[].layout", N(MAPPING)),
    ("kind_rules.metrics[].match.attributes[].equals", N(MAPPING)),
    ("kind_rules.metrics[].match.attributes[].key", N(MAPPING)),
    ("kind_rules.metrics[].match.attributes[].one_of", N(MAPPING)),
    ("kind_rules.metrics[].match.event_name", N(MAPPING)),
    ("kind_rules.metrics[].match.metric_name", N(MAPPING)),
    ("kind_rules.metrics[].match.metric_name_prefix", N(MAPPING)),
    (
        "kind_rules.metrics[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "kind_rules.metrics[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "kind_rules.metrics[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    ("kind_rules.metrics[].match.scope_name", N(MAPPING)),
    ("kind_rules.metrics[].match.span_name", N(MAPPING)),
    ("kind_rules.metrics[].merge_by", N(MAPPING)),
    ("kind_rules.metrics[].value_field", N(MAPPING)),
    ("kind_rules.spans[].exclude", N(MAPPING)),
    ("kind_rules.spans[].include", N(MAPPING)),
    ("kind_rules.spans[].kind", N(MAPPING)),
    ("kind_rules.spans[].kind.fallback", N(MAPPING)),
    ("kind_rules.spans[].kind.from", N(MAPPING)),
    ("kind_rules.spans[].kind.from.attribute", N(MAPPING)),
    (
        "kind_rules.spans[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    ("kind_rules.spans[].kind.prefix", N(MAPPING)),
    ("kind_rules.spans[].layout", N(MAPPING)),
    ("kind_rules.spans[].match.attributes[].equals", N(MAPPING)),
    ("kind_rules.spans[].match.attributes[].key", N(MAPPING)),
    ("kind_rules.spans[].match.attributes[].one_of", N(MAPPING)),
    ("kind_rules.spans[].match.event_name", N(MAPPING)),
    ("kind_rules.spans[].match.metric_name", N(MAPPING)),
    ("kind_rules.spans[].match.metric_name_prefix", N(MAPPING)),
    (
        "kind_rules.spans[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "kind_rules.spans[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "kind_rules.spans[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    ("kind_rules.spans[].match.scope_name", N(MAPPING)),
    ("kind_rules.spans[].match.span_name", N(MAPPING)),
    ("kind_rules.spans[].merge_by", N(MAPPING)),
    ("kind_rules.spans[].value_field", N(MAPPING)),
    ("layout", N(MAPPING)),
    ("limits", N(TIMING)),
    ("limits.max_array_len", N(TIMING)),
    ("limits.max_depth", N(TIMING)),
    ("limits.max_entities", N(TIMING)),
    ("limits.max_event_bytes", N(TIMING)),
    ("limits.max_future_skew_secs", N(TIMING)),
    ("limits.max_histogram_buckets", N(TIMING)),
    ("limits.max_id_bytes", N(TIMING)),
    ("limits.max_items_per_request", N(TIMING)),
    ("limits.max_object_keys", N(TIMING)),
    ("limits.max_record_bytes", N(TIMING)),
    ("limits.max_span_events", N(TIMING)),
    ("limits.max_span_links", N(TIMING)),
    ("limits.max_string_bytes", N(TIMING)),
    ("limits.max_summary_quantiles", N(TIMING)),
    ("limits.record.max_array_len", N(TIMING)),
    ("limits.record.max_depth", N(TIMING)),
    ("limits.record.max_entities", N(TIMING)),
    ("limits.record.max_event_bytes", N(TIMING)),
    ("limits.record.max_future_skew_secs", N(TIMING)),
    ("limits.record.max_id_bytes", N(TIMING)),
    ("limits.record.max_object_keys", N(TIMING)),
    ("limits.record.max_record_bytes", N(TIMING)),
    ("limits.record.max_string_bytes", N(TIMING)),
    ("log_native_id_attribute", N(MAPPING)),
    ("missing_time", N(MAPPING)),
    ("payload", N(MAPPING)),
    ("preset", W("mapping_preset")),
    ("rules", N(MAPPING)),
    ("rules[].attributes", N(MAPPING)),
    ("rules[].attributes.exclude", N(MAPPING)),
    ("rules[].attributes.include", N(MAPPING)),
    (
        "rules[].drop",
        N("drops records before they become events: fewer events, never more exposure"),
    ),
    ("rules[].entities[].field", N(MAPPING)),
    ("rules[].entities[].required", N(MAPPING)),
    ("rules[].entities[].type", N(MAPPING)),
    ("rules[].event_time", N(MAPPING)),
    ("rules[].event_time.fallback_fields", N(MAPPING)),
    ("rules[].event_time.field", N(MAPPING)),
    ("rules[].event_time.formats", N(MAPPING)),
    ("rules[].event_time.missing", N(MAPPING)),
    ("rules[].identity", N(MAPPING)),
    ("rules[].identity.basis", N(MAPPING)),
    ("rules[].identity.native_id_field", N(MAPPING)),
    ("rules[].identity.scope", N(MAPPING)),
    ("rules[].kind", N(MAPPING)),
    ("rules[].kind.default", N(MAPPING)),
    ("rules[].kind.field", N(MAPPING)),
    ("rules[].kind.map.*", N(MAPPING)),
    ("rules[].kind.normalise", N(MAPPING)),
    ("rules[].kind.prefix", N(MAPPING)),
    ("rules[].when[].equals", N(MAPPING)),
    ("rules[].when[].field", N(MAPPING)),
    ("rules[].when[].one_of", N(MAPPING)),
    ("rules[].when[].prefix", N(MAPPING)),
    ("rules[].when[].present", N(MAPPING)),
    ("span_identity", N(MAPPING)),
    ("split", N(MAPPING)),
    ("split.element_into", N(MAPPING)),
    ("split.fields", N(MAPPING)),
    ("split.inherit", N(MAPPING)),
    ("unrecognised_label", W("otlp_unrecognised_default")),
    ("unwrap", N(MAPPING)),
    ("unwrap.key_into", N(MAPPING)),
];

const TABLE: &[(&str, Class)] = &[
    ("runtime.tenant", W("tenant_changed")),
    ("runtime.network_mode", W("network_mode")),
    (
        "runtime.allow_unauthenticated_syslog",
        W("unauthenticated_syslog"),
    ),
    ("runtime.capture_directories", W("capture_directories")),
    ("runtime.source_directories", W("source_directories")),
    (
        "runtime.deployment",
        N("the deployment shape (single-node), restart-only"),
    ),
    (
        "runtime.deployment_id",
        N("an identifier stamped on deliveries"),
    ),
    ("runtime.shutdown_drain", N(TIMING)),
    ("runtime.health_log_interval", N(TIMING)),
    ("runtime.supervisor.companion_max_restarts", N(TIMING)),
    ("runtime.supervisor.pipeline_max_restarts", N(TIMING)),
    ("runtime.supervisor.source_failing_after", N(TIMING)),
    ("runtime.supervisor.source_restart_initial", N(TIMING)),
    ("runtime.supervisor.source_restart_max", N(TIMING)),
    (
        "runtime.acknowledge_evaluation_escalation_mode",
        N("an acknowledgement; the escalation mode itself is compared (escalation_mode)"),
    ),
    ("runtime.push_decode_budget_bytes", N(TIMING)),
    (
        "state.allow_insecure_data_directory",
        W("insecure_data_directory"),
    ),
    ("state.backup.directory", W("backup_directory")),
    ("state.backup.every", N(TIMING)),
    ("state.backup.keep", N(TIMING)),
    ("state.backup.max_duration", N(TIMING)),
    (
        "state.provider",
        N("the store implementation, file-located"),
    ),
    (
        "state.path",
        N("the database location, always taken from the file"),
    ),
    ("state.durability", N("fsync policy")),
    ("state.full_fsync", N("fsync policy")),
    ("state.wal_size_limit", N(TIMING)),
    ("state.maintenance.checkpoint_interval", N(TIMING)),
    ("state.maintenance.checkpoint_max_wait", N(TIMING)),
    ("state.maintenance.checkpoint_wal_bytes", N(TIMING)),
    ("state.maintenance.hold_p99_threshold", N(TIMING)),
    ("state.maintenance.integrity_max", N(TIMING)),
    ("state.maintenance.integrity_on_start", N(TIMING)),
    ("state.maintenance.optimize_interval", N(TIMING)),
    ("state.maintenance.optimize_max", N(TIMING)),
    ("state.maintenance.slow_hold", N(TIMING)),
    ("state.maintenance.slow_wait", N(TIMING)),
    ("state.maintenance.stuck_checkpoints", N(TIMING)),
    ("state.maintenance.wal_bytes_threshold", N(TIMING)),
    ("state.maintenance.writer_held_threshold", N(TIMING)),
    ("state.disk_space.critical_below_bytes", N(TIMING)),
    ("state.disk_space.warning_below_bytes", N(TIMING)),
    ("state.audit.anchors.every", N(TIMING)),
    ("state.audit.anchors.path", W("audit_anchors_moved")),
    ("state.audit.key_id", W("audit_key_changed")),
    ("state.audit.key_ref", W("audit_key_removed")),
    (
        "state.audit.previous_keys[].key_id",
        W("audit_previous_key_added"),
    ),
    (
        "state.audit.previous_keys[].key_ref",
        W("audit_previous_key_added"),
    ),
    ("state.audit.verify_every", N(TIMING)),
    (
        "retention.audit.keep_min_records",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.audit.max_age",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.budget.batch_rows",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.budget.max_run",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.budget.max_transaction",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.change_feed",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.deliveries",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.enabled",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.entities",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.entity_state",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.every",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.evidence.excerpts",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.evidence.expired_records",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.evidence.keep_active_finding_excerpts",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.evidence.tombstones",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.findings",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.investigations",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.kv_namespaces.*.max_age",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.kv_namespaces.*.max_entries",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.observations",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.processed_ids.min_horizon",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.start_delay",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "retention.usage",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    ("storage.check_every", N("storage quotas and reclamation")),
    ("storage.database.hard", N("storage quotas and reclamation")),
    ("storage.database.soft", N("storage quotas and reclamation")),
    ("storage.reclaim_every", N("storage quotas and reclamation")),
    ("storage.reclaim_max", N("storage quotas and reclamation")),
    (
        "storage.tenant_class.*.hard",
        N("storage quotas and reclamation"),
    ),
    (
        "storage.tenant_class.*.soft",
        N("storage quotas and reclamation"),
    ),
    (
        "storage.tenant_total.hard",
        N("storage quotas and reclamation"),
    ),
    (
        "storage.tenant_total.soft",
        N("storage quotas and reclamation"),
    ),
    ("stream.provider", W("stream_endpoint")),
    ("stream.endpoint", W("stream_endpoint")),
    ("stream.managed", W("stream_managed")),
    ("stream.tls.ca_files", W("stream_ca_added")),
    ("stream.tls.server_name", W("stream_server_name")),
    (
        "stream.tls.cert_file",
        N("the client certificate presented"),
    ),
    ("stream.tls.key_file", N("the client key presented")),
    (
        "stream.tls.handshake_first",
        N("protocol ordering; verification unchanged"),
    ),
    ("stream.server.binary", W("stream_binary")),
    ("stream.server.store_dir", W("stream_store_dir")),
    ("stream.server.sync", N("fsync policy")),
    ("stream.server.startup_timeout", N(TIMING)),
    ("stream.credential_ref", N(CREDENTIAL)),
    ("stream.nkey_ref", N(CREDENTIAL)),
    ("stream.creds_file", N(CREDENTIAL)),
    ("stream.connect_timeout", N(TIMING)),
    ("stream.request_timeout", N(TIMING)),
    (
        "stream.events.dedupe_window",
        N("stream retention and size limits"),
    ),
    (
        "stream.events.max_age",
        N("stream retention and size limits"),
    ),
    (
        "stream.events.max_bytes",
        N("stream retention and size limits"),
    ),
    (
        "stream.events.max_message_bytes",
        N("stream retention and size limits"),
    ),
    (
        "stream.events.max_messages",
        N("stream retention and size limits"),
    ),
    (
        "pipeline.ack_wait",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    (
        "pipeline.dedupe_horizon",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    (
        "pipeline.health_check_interval",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    (
        "pipeline.held_alert_after",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    (
        "pipeline.idle_flush_step",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    (
        "pipeline.lateness.allowed_lateness",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    (
        "pipeline.lateness.idle_timeout",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    (
        "pipeline.max_batch",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    (
        "pipeline.max_deliver",
        N("ordering, batching, dedupe and time bounds of processing"),
    ),
    ("pipeline.max_future_skew", W("future_skew_raised")),
    ("pipeline.processor_time_budget", N(TIMING)),
    ("pipeline.batch_time_budget", N(TIMING)),
    ("pipeline.processor_hard_ceiling", N(TIMING)),
    (
        "pipeline.hard_ceiling_action",
        N("availability: abort and restart, or report with the writer held"),
    ),
    (
        "pipeline.id_dedupe.push",
        N("how long event ids are remembered to drop duplicates: never more exposure"),
    ),
    (
        "pipeline.id_dedupe.pull",
        N("how long event ids are remembered to drop duplicates: never more exposure"),
    ),
    (
        "workers_timing.busy_per_minute",
        N("real-time bounds of worker calls in the intelligence stage"),
    ),
    (
        "workers_timing.call_ceiling",
        N("real-time bounds of worker calls in the intelligence stage"),
    ),
    (
        "workers_timing.slow_call",
        N("real-time bounds of worker calls in the intelligence stage"),
    ),
    (
        "workers_timing.slow_calls_to_trip",
        N("real-time bounds of worker calls in the intelligence stage"),
    ),
    (
        "workers_timing.stage_budget",
        N("real-time bounds of worker calls in the intelligence stage"),
    ),
    (
        "delivery.base_backoff",
        N("delivery retries, breaker and concurrency"),
    ),
    (
        "delivery.breaker_cooldown",
        N("delivery retries, breaker and concurrency"),
    ),
    (
        "delivery.breaker_failures",
        N("delivery retries, breaker and concurrency"),
    ),
    (
        "delivery.call_timeout",
        N("delivery retries, breaker and concurrency"),
    ),
    (
        "delivery.idle_poll",
        N("delivery retries, breaker and concurrency"),
    ),
    (
        "delivery.max_attempts",
        N("delivery retries, breaker and concurrency"),
    ),
    (
        "delivery.max_backoff",
        N("delivery retries, breaker and concurrency"),
    ),
    (
        "delivery.max_in_flight_per_sink",
        N("delivery retries, breaker and concurrency"),
    ),
    (
        "sources[].default_classification",
        W("source_label_lowered"),
    ),
    ("sources[].enabled", W("source_reenabled")),
    ("sources[].live_view", W("live_view_source_included")),
    (
        "sources[].accept_external_status",
        W("accept_external_status"),
    ),
    ("sources[].trusted_for_context", W("trusted_for_context")),
    ("sources[].authentication", W("push_auth_none")),
    (
        "sources[].core.routes[].format.otlp_json.classification_attribute",
        W("otlp_label_attribute_removed"),
    ),
    (
        "sources[].format.otlp_json.classification_attribute",
        W("otlp_label_attribute_removed"),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.classification_attribute",
        W("otlp_label_attribute_removed"),
    ),
    (
        "sources[].topics[].format.otlp_json.classification_attribute",
        W("otlp_label_attribute_removed"),
    ),
    (
        "sources[].core.routes[].format.otlp_json.unrecognised_label",
        W("otlp_unrecognised_default"),
    ),
    (
        "sources[].format.otlp_json.unrecognised_label",
        W("otlp_unrecognised_default"),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.unrecognised_label",
        W("otlp_unrecognised_default"),
    ),
    (
        "sources[].topics[].format.otlp_json.unrecognised_label",
        W("otlp_unrecognised_default"),
    ),
    ("sources[].capture.path", W("capture_enabled")),
    (
        "sources[].capture.classification",
        W("capture_label_lowered"),
    ),
    ("sources[].capture", N(TIMING)),
    ("sources[].capture.keep_files", N(TIMING)),
    ("sources[].capture.max_file_bytes", N(TIMING)),
    ("sources[].capture.queue_capacity", N(TIMING)),
    (
        "sources[].id",
        N("identity; a new id is compared with the strictest baseline (new_source_below_unknown)"),
    ),
    (
        "sources[].type",
        N("the transport; label settings are compared whatever the type"),
    ),
    (
        "sources[].preset",
        N("the origin of an OTLP mapping; the expanded mapping is stored and compared"),
    ),
    ("sources[].lateness", N(TIMING)),
    ("sources[].lateness.allowed_lateness", N(TIMING)),
    ("sources[].lateness.idle_timeout", N(TIMING)),
    (
        "sources[].expected",
        N("whether the watermark waits for the source"),
    ),
    ("sources[].event_kinds", N("coverage bookkeeping")),
    ("sources[].max_future_skew", N(TIMING)),
    ("sources[].id_dedupe", N(TIMING)),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.entities[].attribute",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.entities[].from",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.entities[].kinds",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.entities[].qualifier",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.entities[].qualifier_from",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.entities[].type",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.entities[].attribute",
        N(MAPPING),
    ),
    ("sources[].format.otlp_json.entities[].from", N(MAPPING)),
    ("sources[].format.otlp_json.entities[].kinds", N(MAPPING)),
    (
        "sources[].format.otlp_json.entities[].qualifier",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.entities[].qualifier_from",
        N(MAPPING),
    ),
    ("sources[].format.otlp_json.entities[].type", N(MAPPING)),
    (
        "sources[].jetstream.routes[].format.otlp_json.entities[].attribute",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.entities[].from",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.entities[].kinds",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.entities[].qualifier",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.entities[].qualifier_from",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.entities[].type",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.entities[].attribute",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.entities[].from",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.entities[].kinds",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.entities[].qualifier",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.entities[].qualifier_from",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.entities[].type",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].kind",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].kind",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].kind",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].kind",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].kind",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].kind",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].kind",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].kind",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].kind",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].kind.prefix",
        N(MAPPING),
    ),
    ("sources[].queries[].kind", N(MAPPING)),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].kind",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].kind",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].kind.prefix",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].kind",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].kind.fallback",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].kind.from",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].kind.from.attribute",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].kind.from.resource_attribute",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].kind.prefix",
        N(MAPPING),
    ),
    ("sources[].identity", N(MAPPING)),
    (
        "sources[].core.routes[].format.otlp_json.limits.max_histogram_buckets",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.max_items_per_request",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.max_span_events",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.max_span_links",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.max_summary_quantiles",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_array_len",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_depth",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_entities",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_event_bytes",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_future_skew_secs",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_id_bytes",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_object_keys",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_record_bytes",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.limits.record.max_string_bytes",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.max_histogram_buckets",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.max_items_per_request",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.max_span_events",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.max_span_links",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.max_summary_quantiles",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_array_len",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_depth",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_entities",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_event_bytes",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_future_skew_secs",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_id_bytes",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_object_keys",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_record_bytes",
        N(TIMING),
    ),
    (
        "sources[].format.otlp_json.limits.record.max_string_bytes",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.max_histogram_buckets",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.max_items_per_request",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.max_span_events",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.max_span_links",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.max_summary_quantiles",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_array_len",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_depth",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_entities",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_event_bytes",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_future_skew_secs",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_id_bytes",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_object_keys",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_record_bytes",
        N(TIMING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.limits.record.max_string_bytes",
        N(TIMING),
    ),
    ("sources[].limits.batch_max_bytes", N(TIMING)),
    ("sources[].limits.batch_max_delay_ms", N(TIMING)),
    ("sources[].limits.batch_max_events", N(TIMING)),
    ("sources[].limits.buffer_messages", N(TIMING)),
    ("sources[].limits.connect_timeout", N(TIMING)),
    ("sources[].limits.connect_timeout_ms", N(TIMING)),
    ("sources[].limits.drain_timeout_ms", N(TIMING)),
    ("sources[].limits.fetch_batch", N(TIMING)),
    ("sources[].limits.fetch_expires_ms", N(TIMING)),
    ("sources[].limits.frame_timeout_ms", N(TIMING)),
    ("sources[].limits.global_rate", N(TIMING)),
    ("sources[].limits.idle_timeout_ms", N(TIMING)),
    ("sources[].limits.max_concurrency", N(TIMING)),
    ("sources[].limits.max_connections", N(TIMING)),
    ("sources[].limits.max_connections_per_peer", N(TIMING)),
    ("sources[].limits.max_handshakes", N(TIMING)),
    ("sources[].limits.max_label_value_chars", N(TIMING)),
    ("sources[].limits.max_line_bytes", N(TIMING)),
    ("sources[].limits.max_lookback", N(TIMING)),
    ("sources[].limits.max_message_bytes", N(TIMING)),
    ("sources[].limits.max_points_per_series", N(TIMING)),
    ("sources[].limits.max_poll_records", N(TIMING)),
    ("sources[].limits.max_response_bytes", N(TIMING)),
    ("sources[].limits.max_series", N(TIMING)),
    ("sources[].limits.metadata_refresh_ms", N(TIMING)),
    ("sources[].limits.min_step", N(TIMING)),
    ("sources[].limits.per_peer_rate", N(TIMING)),
    ("sources[].limits.poll_timeout_ms", N(TIMING)),
    ("sources[].limits.progress_interval_ms", N(TIMING)),
    ("sources[].limits.queue_timeout", N(TIMING)),
    ("sources[].limits.rate_limit", N(TIMING)),
    ("sources[].limits.rate_limit.burst", N(TIMING)),
    ("sources[].limits.rate_limit.per_minute", N(TIMING)),
    ("sources[].limits.read_chunk_bytes", N(TIMING)),
    ("sources[].limits.request_timeout_ms", N(TIMING)),
    ("sources[].limits.subscription_capacity", N(TIMING)),
    ("sources[].limits.timeout", N(TIMING)),
    ("sources[].limits.tls_handshake_timeout_ms", N(TIMING)),
    (
        "sources[].topics[].format.otlp_json.limits.max_histogram_buckets",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.max_items_per_request",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.max_span_events",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.max_span_links",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.max_summary_quantiles",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_array_len",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_depth",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_entities",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_event_bytes",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_future_skew_secs",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_id_bytes",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_object_keys",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_record_bytes",
        N(TIMING),
    ),
    (
        "sources[].topics[].format.otlp_json.limits.record.max_string_bytes",
        N(TIMING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.external_ref_attribute",
        N("a loop-guard lookup key"),
    ),
    (
        "sources[].format.otlp_json.external_ref_attribute",
        N("a loop-guard lookup key"),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.external_ref_attribute",
        N("a loop-guard lookup key"),
    ),
    (
        "sources[].topics[].format.otlp_json.external_ref_attribute",
        N("a loop-guard lookup key"),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].include",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].layout",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.logs[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].include",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].layout",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.metrics[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].include",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].layout",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.kind_rules.spans[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].include",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].layout",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.logs[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].include",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].layout",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.metrics[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].include",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].layout",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.kind_rules.spans[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].include",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].layout",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.logs[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].include",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].layout",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.metrics[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].include",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].layout",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.kind_rules.spans[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].include",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].layout",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.logs[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].include",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].layout",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.metrics[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].exclude",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].include",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].layout",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.event_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.metric_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.metric_name_prefix",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].equals",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].key",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.resource_attributes[].one_of",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.scope_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].match.span_name",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].merge_by",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.kind_rules.spans[].value_field",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.layout",
        N(MAPPING),
    ),
    ("sources[].format.otlp_json.layout", N(MAPPING)),
    (
        "sources[].jetstream.routes[].format.otlp_json.layout",
        N(MAPPING),
    ),
    ("sources[].topics[].format.otlp_json.layout", N(MAPPING)),
    (
        "sources[].core.routes[].format.otlp_json.log_native_id_attribute",
        N(MAPPING),
    ),
    (
        "sources[].format.otlp_json.log_native_id_attribute",
        N(MAPPING),
    ),
    (
        "sources[].jetstream.routes[].format.otlp_json.log_native_id_attribute",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.log_native_id_attribute",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.missing_time",
        N(MAPPING),
    ),
    ("sources[].format.otlp_json.missing_time", N(MAPPING)),
    (
        "sources[].jetstream.routes[].format.otlp_json.missing_time",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.missing_time",
        N(MAPPING),
    ),
    (
        "sources[].core.routes[].format.otlp_json.span_identity",
        N(MAPPING),
    ),
    ("sources[].format.otlp_json.span_identity", N(MAPPING)),
    (
        "sources[].jetstream.routes[].format.otlp_json.span_identity",
        N(MAPPING),
    ),
    (
        "sources[].topics[].format.otlp_json.span_identity",
        N(MAPPING),
    ),
    ("sources[].time_fallback", N(MAPPING)),
    ("sources[].rfc3164.future_tolerance_hours", N(MAPPING)),
    ("sources[].rfc3164.hostname", N(MAPPING)),
    ("sources[].rfc3164.timezone", N(MAPPING)),
    ("sources[].metadata_field", N(MAPPING)),
    ("sources[].entity_labels.*", N(MAPPING)),
    ("sources[].classification", W("query_source_label_lowered")),
    ("sources[].allow_peers", W("syslog_allow_peers")),
    ("sources[].lines", N(MAPPING)),
    ("sources[].log_type_field", N(MAPPING)),
    ("sources[].insecure_accept_any_peer", W("syslog_any_peer")),
    (
        "sources[].tls.require_client_cert",
        W("syslog_client_cert_off"),
    ),
    ("sources[].tls.client_ca_file", W("syslog_client_ca")),
    (
        "sources[].path",
        N("confined to runtime.source_directories (compared)"),
    ),
    ("sources[].mode", N(MAPPING)),
    ("sources[].poll_interval_ms", N(TIMING)),
    ("sources[].retry.initial_backoff_ms", N(TIMING)),
    ("sources[].retry.max_backoff_ms", N(TIMING)),
    ("sources[].server.header_read_timeout_ms", N(TIMING)),
    ("sources[].server.max_concurrent_streams", N(TIMING)),
    ("sources[].server.max_connections", N(TIMING)),
    ("sources[].server.max_decoded_bytes", N(TIMING)),
    ("sources[].server.max_decompression_ratio", N(TIMING)),
    ("sources[].server.max_header_bytes", N(TIMING)),
    ("sources[].server.request_timeout_ms", N(TIMING)),
    ("sources[].max_body_bytes", N(TIMING)),
    ("sources[].max_decompressed_bytes", N(TIMING)),
    ("sources[].max_events_per_sink_batch", N(TIMING)),
    ("sources[].max_records", N(TIMING)),
    ("sources[].max_reported_errors", N(TIMING)),
    ("sources[].retry_after_overloaded_secs", N(TIMING)),
    ("sources[].retry_after_unavailable_secs", N(TIMING)),
    ("sources[].listen", N(LISTEN)),
    ("sources[].http_listen", N(LISTEN)),
    ("sources[].grpc_listen", N(LISTEN)),
    ("sources[].tcp", N(LISTEN)),
    ("sources[].udp", N(LISTEN)),
    ("sources[].tls.listen", N(LISTEN)),
    ("sources[].tls", N(LISTEN)),
    (
        "sources[].tls.cert_chain_file",
        N("the listener's own certificate"),
    ),
    ("sources[].tls.private_key", N("the listener's own key")),
    ("sources[].bootstrap", N(DIAL)),
    ("sources[].servers", N(DIAL)),
    ("sources[].endpoint", W("query_source_endpoint")),
    ("sources[].ca_file", W("query_source_ca_file")),
    ("sources[].tls.ca_file", W("query_source_tls_ca")),
    ("sources[].tls.server_name", W("query_source_server_name")),
    ("sources[].tls.client_cert_file", N(CREDENTIAL)),
    ("sources[].tls.client_key", N(CREDENTIAL)),
    ("sources[].auth", N(CREDENTIAL)),
    ("sources[].auth.credentials", N(CREDENTIAL)),
    ("sources[].auth.nkey_seed", N(CREDENTIAL)),
    ("sources[].auth.password", N(CREDENTIAL)),
    ("sources[].auth.token", N(CREDENTIAL)),
    ("sources[].auth.user", N(CREDENTIAL)),
    ("sources[].auth", N(CREDENTIAL)),
    ("sources[].sasl", N(CREDENTIAL)),
    ("sources[].sasl.mechanism", N(CREDENTIAL)),
    ("sources[].sasl.password", N(CREDENTIAL)),
    ("sources[].sasl.token", N(CREDENTIAL)),
    ("sources[].sasl.username", N(CREDENTIAL)),
    ("sources[].sasl", N(CREDENTIAL)),
    ("sources[].credential", N(CREDENTIAL)),
    ("sources[].credential.basic.password", N(CREDENTIAL)),
    ("sources[].credential.basic.username", N(CREDENTIAL)),
    ("sources[].credential.bearer", N(CREDENTIAL)),
    ("sources[].credential", N(CREDENTIAL)),
    ("sources[].core", N("which subjects are consumed")),
    ("sources[].jetstream", N("which stream is consumed")),
    ("sources[].jetstream.*", N("which stream is consumed")),
    (
        "sources[].core.routes[].subject",
        N("which subjects are consumed"),
    ),
    (
        "sources[].jetstream.routes[].subject",
        N("which subjects are consumed"),
    ),
    ("sources[].topics[].name", N("which topic is consumed")),
    ("sources[].start_from", N("where consumption starts")),
    (
        "sources[].client_id",
        N("the consumer's name at the broker"),
    ),
    (
        "sources[].commit_hint_group",
        N("the consumer group at the broker"),
    ),
    ("sources[].metrics", N("which metric families are read")),
    (
        "sources[].queries[].description",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].max_lookback",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].max_series",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].name",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].params.*.allow",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].params.*.default",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].params.*.description",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].params.*.max",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].params.*.max_len",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].params.*.min",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].params.*.type",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].params.*.values",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].scope",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].queries[].template",
        N(
            "queries investigations may run here; results carry the source's classification \
           (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].builtins",
        N(
            "built-in queries investigations may run here; results carry the source's \
           classification (compared) and pass the policy gate",
        ),
    ),
    (
        "sources[].builtin_scope",
        N("the evidence scope name of the built-in queries"),
    ),
];
const TABLE2: &[(&str, Class)] = &[
    ("outputs[].id", W("output_added")),
    ("outputs[].enabled", W("output_reenabled")),
    ("outputs[].type", W("output_destination")),
    ("outputs[].endpoint", W("output_destination")),
    ("outputs[].api_base", W("output_destination")),
    ("outputs[].channel", W("output_channel")),
    ("outputs[].ca_file", W("output_ca_file")),
    (
        "outputs[].redaction.max_classification",
        W("output_ceiling_raised"),
    ),
    ("outputs[].redaction.on_exceed", W("on_exceed_relaxed")),
    ("outputs[].min_severity", W("min_severity_lowered")),
    ("outputs[].packs", W("routing_packs")),
    ("outputs[].types", W("routing_types")),
    ("outputs[].events", W("routing_events")),
    ("outputs[].deliver_preliminary", W("deliver_preliminary")),
    (
        "outputs[].deliver_likely_benign",
        W("deliver_likely_benign"),
    ),
    ("outputs[].signing_secrets", N(CREDENTIAL)),
    ("outputs[].headers.*", N(CREDENTIAL)),
    (
        "outputs[].protocol",
        N("the wire protocol to the same endpoint"),
    ),
    ("outputs[].service_name", N("a label on exported records")),
    (
        "outputs[].dashboard_base_url",
        N("where links in messages point (this dashboard)"),
    ),
    ("outputs[].timeout", N(TIMING)),
    ("outputs[].connect_timeout", N(TIMING)),
    ("outputs[].max_concurrency", N(TIMING)),
    ("outputs[].rate_limit", N(TIMING)),
    ("outputs[].rate_limit.burst", N(TIMING)),
    ("outputs[].rate_limit.per_minute", N(TIMING)),
    ("outputs[].rate_limit", N(TIMING)),
    ("outputs[].queue_timeout", N(TIMING)),
    ("outputs[].max_response_bytes", N(TIMING)),
    ("outputs[].max_body_bytes", N(TIMING)),
    (
        "outputs[].max_field_chars",
        N("a truncation bound; content is governed by redaction"),
    ),
    (
        "outputs[].max_attribute_chars",
        N("a truncation bound; content is governed by redaction"),
    ),
    (
        "outputs[].max_entities",
        N("a truncation bound; content is governed by redaction"),
    ),
    ("outputs[].max_retry_after", N(TIMING)),
    ("outputs[].port", W("output_port")),
    ("outputs[].transport", W("output_transport")),
    ("outputs[].tls", W("output_email_tls")),
    ("outputs[].from", W("output_recipients")),
    ("outputs[].to", W("output_recipients")),
    ("outputs[].cc", W("output_recipients")),
    ("outputs[].username", N(CREDENTIAL)),
    ("outputs[].password", N(CREDENTIAL)),
    ("outputs[].auth_mechanism", N(CREDENTIAL)),
    ("outputs[].app_name", N("a label on the external record")),
    ("outputs[].facility", N("a label on the external record")),
    ("outputs[].sd_id", N("a label on the external record")),
    ("outputs[].hostname", N("a label on the external record")),
    ("outputs[].from_name", N("a label on the external record")),
    (
        "outputs[].subject_prefix",
        N("a label on the external record"),
    ),
    (
        "outputs[].helo_name",
        N("the name this host gives the mail server"),
    ),
    (
        "outputs[].format",
        N("the message format to the same destination"),
    ),
    ("outputs[].max_message_bytes", N(TIMING)),
    ("outputs[].token", W("output_token")),
    ("outputs[].routing_key", W("output_routing_key")),
    ("outputs[].api_key", W("output_api_key")),
    ("outputs[].auth.type", W("output_auth")),
    ("outputs[].auth.username", W("output_auth")),
    ("outputs[].auth.password", W("output_auth")),
    ("outputs[].auth.token", W("output_auth")),
    ("outputs[].auth.api_key", W("output_auth")),
    ("outputs[].index", W("output_index")),
    ("outputs[].webhook_url", W("output_webhook_url")),
    ("outputs[].region", W("output_region")),
    ("outputs[].base_url", W("output_base_url")),
    ("outputs[].deployment", W("output_jira_deployment")),
    ("outputs[].project_key", W("output_project_key")),
    ("outputs[].instance_url", W("output_instance_url")),
    ("outputs[].table", W("output_table")),
    ("outputs[].ack_timeout", N(TIMING)),
    ("outputs[].max_items", N(TIMING)),
    (
        "outputs[].indexer_ack",
        N("delivery acknowledgement by the same destination"),
    ),
    (
        "outputs[].ack_channel",
        N("delivery acknowledgement by the same destination"),
    ),
    (
        "outputs[].send_acknowledge",
        N("which lifecycle events update the same external record"),
    ),
    (
        "outputs[].close_code",
        N("how the same external record is updated"),
    ),
    (
        "outputs[].close_state",
        N("how the same external record is updated"),
    ),
    (
        "outputs[].reopen_state",
        N("how the same external record is updated"),
    ),
    (
        "outputs[].reopen_transition",
        N("how the same external record is updated"),
    ),
    (
        "outputs[].resolution",
        N("how the same external record is updated"),
    ),
    (
        "outputs[].resolve_transition",
        N("how the same external record is updated"),
    ),
    (
        "outputs[].set_priority",
        N("how the same external record is updated"),
    ),
    ("outputs[].component", N("a label on the external record")),
    ("outputs[].group", N("a label on the external record")),
    ("outputs[].issue_type", N("a label on the external record")),
    ("outputs[].labels", N("a label on the external record")),
    ("outputs[].tags", N("a label on the external record")),
    ("outputs[].host", W("output_host")),
    ("outputs[].source", N("a label on the external record")),
    ("outputs[].sourcetype", N("a label on the external record")),
    (
        "outputs[].pipeline",
        N("an ingest pipeline at the same destination"),
    ),
    (
        "outputs[].fields.*",
        N(
            "which fields of the external record carry the finding; the content is the redacted payload",
        ),
    ),
    (
        "outputs[].priority_map.critical",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.critical.impact",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.critical.urgency",
        N("a label on the external record"),
    ),
    (
        "outputs[].priority_map.high",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.high.impact",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.high.urgency",
        N("a label on the external record"),
    ),
    (
        "outputs[].priority_map.medium",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.medium.impact",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.medium.urgency",
        N("a label on the external record"),
    ),
    (
        "outputs[].priority_map.low",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.low.impact",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.low.urgency",
        N("a label on the external record"),
    ),
    (
        "outputs[].priority_map.info",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.info.impact",
        N("a label on the external record"),
    ),
    (
        "outputs[].severity_map.info.urgency",
        N("a label on the external record"),
    ),
    ("packs.directory", W("packs_directory")),
    (
        "packs.recommended_routes.mode",
        W("recommended_routes_allow"),
    ),
    (
        "packs.recommended_routes.sinks",
        W("recommended_routes_sinks"),
    ),
    (
        "packs.recommended_routes.min_severity_floor",
        W("recommended_routes_floor"),
    ),
    ("packs.cross_pack_reads.*", W("cross_pack_reads")),
    (
        "packs.enabled[].id",
        N("a pack enabled: its routes, cross-pack reads and investigator grants are compared"),
    ),
    (
        "packs.rule_limits.max_amplification",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_ast_nodes",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_batch_cost",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_comprehension_nesting",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_cost",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_event_cost",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_evidence_events",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_excerpt_value_bytes",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_expression_bytes",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_input_bytes",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_input_depth",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_input_nodes",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_input_string_bytes",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_iterations",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_nesting",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_regex_pattern_bytes",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_rules",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_sigma_conditions",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.max_total_regex_bytes",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    (
        "packs.rule_limits.regex_size_limit",
        N("CPU and memory bounds of rule evaluation (resource exposure, not data exposure)"),
    ),
    ("egress.allow[]", W("egress_rule")),
    ("egress.allow[].allow_plaintext", W("egress_rule")),
    ("egress.allow[].cidr", W("egress_rule")),
    ("egress.allow[].class", W("egress_rule")),
    ("egress.allow[].host", W("egress_rule")),
    ("egress.allow[].ports", W("egress_rule")),
    ("egress.allow[].transports", W("egress_rule")),
    ("secrets.grants[].secret", W("secret_grant_consumer")),
    ("secrets.grants[].consumers", W("secret_grant_consumer")),
    (
        "secrets.grants[].destinations",
        W("secret_grant_destination"),
    ),
    ("secrets.env_allow", W("secret_env_allow")),
    ("secrets.env_prefix", W("secret_env_prefix")),
    ("secrets.directory", W("secret_directory")),
    ("web.listen", W("web_listen")),
    ("web.allowed_hosts", W("allowed_hosts")),
    ("web.links[].label", W("web_links")),
    ("web.links[].purpose", W("web_links")),
    ("web.links[].url_template", W("web_links")),
    ("web.tail.role", W("tail_role")),
    ("web.approval_role", W("approval_role")),
    ("web.tail.max_attribute_bytes", N(TIMING)),
    ("web.tail.max_backfill", N(TIMING)),
    ("web.tail.max_bytes_per_second", N(TIMING)),
    ("web.tail.max_events_per_second", N(TIMING)),
    ("web.tail.max_per_identity", N(TIMING)),
    ("web.tail.max_total", N(TIMING)),
    (
        "web.enabled",
        N("the API itself; every route needs authentication, and its address is compared"),
    ),
    ("web.authentication", N("only `required` is accepted")),
    (
        "web.tls.cert_file",
        N("the server's own certificate (required off loopback)"),
    ),
    (
        "web.tls.key_file",
        N("the server's own certificate (required off loopback)"),
    ),
    (
        "web.tls.reload_interval",
        N("the server's own certificate (required off loopback)"),
    ),
    ("web.setup_token", N(CREDENTIAL)),
    ("web.setup_token_ttl", N(TIMING)),
    ("web.token_default_lifetime", N(TIMING)),
    ("web.token_max_lifetime", N(TIMING)),
    ("web.session.absolute", N(TIMING)),
    ("web.session.idle", N(TIMING)),
    ("web.password.iterations", N("password hashing cost")),
    ("web.password.memory_kib", N("password hashing cost")),
    ("web.password.parallelism", N("password hashing cost")),
    (
        "web.trusted_proxies",
        N("whose X-Forwarded-For is believed: attribution and rate limits, not access"),
    ),
    ("live_view.enabled", W("live_view_enabled")),
    (
        "live_view.max_content_classification",
        W("live_view_ceiling"),
    ),
    ("live_view.ring_per_source", N(TIMING)),
    ("live_view.ring_total", N(TIMING)),
    ("live_view.max_rate_per_subscriber", N(TIMING)),
    ("workers[].detector_id", W("worker_new")),
    ("workers[].command", W("worker_command")),
    ("workers[].args", W("worker_args")),
    ("workers[].working_dir", W("worker_working_dir")),
    ("workers[].env.*", W("worker_env")),
    ("workers[].inherit_env", W("worker_inherit_env")),
    ("workers[].socket_parent", W("worker_socket_parent")),
    ("workers[].config", W("worker_config")),
    (
        "workers[].limits.allow_mandatory",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.call_timeout_ms",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.health_interval_ms",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.health_timeout_ms",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_diagnostics_bytes",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_drafts_per_batch",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_entities_per_draft",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_events_per_request",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_evidence_per_draft",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_json_bytes",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_request_bytes",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_response_bytes",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_state_bytes",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_state_keys",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_value_bytes",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.max_writes_per_batch",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.shutdown_grace_ms",
        W("worker_allow_mandatory"),
    ),
    (
        "workers[].limits.start_timeout_ms",
        W("worker_allow_mandatory"),
    ),
    ("workers[].rlimits.cpu_seconds", W("worker_rlimits")),
    ("workers[].rlimits.disable_core_dumps", W("worker_rlimits")),
    ("workers[].rlimits.memory_bytes", W("worker_rlimits")),
    ("workers[].rlimits.open_files", W("worker_rlimits")),
    ("workers[].restart.initial_backoff_ms", W("worker_restart")),
    ("workers[].restart.max_backoff_ms", W("worker_restart")),
    ("workers[].restart.reset_after_ms", W("worker_restart")),
    ("workers[].output.log_lines_per_second", W("worker_output")),
    ("workers[].output.max_line_bytes", W("worker_output")),
    ("workers[].output.tail_lines", W("worker_output")),
    ("worker_detectors[].detector_id", W("worker_detector_new")),
    (
        "worker_detectors[].sources",
        W("worker_detector_all_sources"),
    ),
    ("worker_detectors[].event_kinds", W("worker_detector_kinds")),
    (
        "worker_detectors[].findings_pack_id",
        W("worker_detector_pack"),
    ),
    (
        "worker_detectors[].rules[].attributes[].at_least",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].attributes[].at_most",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].attributes[].equals",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].attributes[].exists",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].attributes[].one_of",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].attributes[].path",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.confidence",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.follow_observation_severity",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.hypothesis",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.known_condition",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.pack_id",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.raise_severity",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.recommended_actions",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.recurrence",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.severity.fixed",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.summary",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.title",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.type",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].finding.update_interval_seconds",
        W("worker_detector_rules"),
    ),
    ("worker_detectors[].rules[].id", W("worker_detector_rules")),
    (
        "worker_detectors[].rules[].min_score",
        W("worker_detector_rules"),
    ),
    (
        "worker_detectors[].rules[].signal",
        W("worker_detector_rules"),
    ),
    ("inference.providers.*.enabled", W("provider_enabled")),
    ("inference.providers.*.trust_zone", W("provider_zone")),
    ("inference.providers.*.endpoint", W("provider_endpoint")),
    ("inference.providers.*.ca_file", W("provider_ca_file")),
    (
        "inference.providers.*.type",
        N("the wire protocol of the same endpoint"),
    ),
    ("inference.providers.*.credential_ref", N(CREDENTIAL)),
    (
        "inference.providers.*.models.*.capabilities",
        N("model capabilities and limits; the policy gate decides what reaches the provider"),
    ),
    (
        "inference.providers.*.models.*.context_limit",
        N("model capabilities and limits; the policy gate decides what reaches the provider"),
    ),
    (
        "inference.providers.*.models.*.max_output_tokens",
        N("model capabilities and limits; the policy gate decides what reaches the provider"),
    ),
    (
        "inference.providers.*.models.*.reasoning",
        N("model capabilities and limits; the policy gate decides what reaches the provider"),
    ),
    (
        "inference.providers.*.models.*.revision",
        N("model capabilities and limits; the policy gate decides what reaches the provider"),
    ),
    (
        "inference.providers.*.pricing.*.input_usd_per_mtok",
        N("cost accounting"),
    ),
    (
        "inference.providers.*.pricing.*.output_usd_per_mtok",
        N("cost accounting"),
    ),
    ("inference.providers.*.qos.background", N("queue classes")),
    ("inference.providers.*.qos.interactive", N("queue classes")),
    ("inference.providers.*.qos.urgent", N("queue classes")),
    (
        "inference.providers.*.anthropic_version",
        N("API version header"),
    ),
    (
        "inference.providers.*.discovery",
        N("model discovery requests to the same endpoint"),
    ),
    (
        "inference.providers.*.idempotency_keys",
        N("a request header"),
    ),
    (
        "inference.providers.*.stream",
        N("response streaming from the same endpoint"),
    ),
    ("inference.providers.*.timeout", N(TIMING)),
    ("inference.providers.*.connect_timeout", N(TIMING)),
    ("inference.providers.*.stream_idle_timeout", N(TIMING)),
    ("inference.providers.*.max_concurrency", N(TIMING)),
    ("inference.providers.*.requests_per_second", N(TIMING)),
    ("inference.providers.*.max_response_bytes", N(TIMING)),
    ("inference.providers.*.max_stream_bytes", N(TIMING)),
    ("inference.providers.*.max_line_bytes", N(TIMING)),
    ("inference.providers.*.max_whitespace_run", N(TIMING)),
    (
        "inference.policies.*.allow_external",
        W("policy_key_removed"),
    ),
    (
        "inference.policies.*.allowed_providers",
        W("policy_providers_removed"),
    ),
    (
        "inference.policies.*.unknown_classification",
        W("policy_unknown_removed"),
    ),
    (
        "inference.policies.*.max_classification.external-hosted",
        W("policy_ceiling_key_removed"),
    ),
    (
        "inference.policies.*.max_classification.local",
        W("policy_ceiling_key_removed"),
    ),
    (
        "inference.policies.*.max_classification.private-datacentre",
        W("policy_ceiling_key_removed"),
    ),
    (
        "inference.policies.*.projections[].id",
        W("policy_projection_added"),
    ),
    (
        "inference.policies.*.projections[].keep_fields",
        W("policy_projection_added"),
    ),
    (
        "inference.policies.*.projections[].result_class",
        W("policy_projection_added"),
    ),
    (
        "inference.policies.*.projections[].sources",
        W("policy_projection_added"),
    ),
    ("inference.policies.*.tenants", W("policy_tenants_narrowed")),
    ("inference.policies.*.packs", W("policy_scope_narrowed")),
    ("inference.gate_only_roles", W("gate_only_role_removed")),
    (
        "inference.roles.*.fallback[].model",
        N("the model of a provider already serving the role; the provider is compared"),
    ),
    (
        "inference.roles.*.fallback[].provider",
        W("role_rerouted_fallback"),
    ),
    ("inference.roles.*.max_output_tokens", N(TIMING)),
    (
        "inference.roles.*.primary.model",
        N("the model of a provider already serving the role; the provider is compared"),
    ),
    (
        "inference.roles.*.primary.provider",
        W("role_rerouted_primary"),
    ),
    (
        "inference.roles.*.requires",
        N("capabilities a route must have: narrows the routes"),
    ),
    ("inference.roles.*.retries_per_route", N(TIMING)),
    ("inference.roles.*.timeout", N(TIMING)),
    (
        "inference.budgets.max_hosted_cost_usd_per_tenant_day",
        N("cost and rate limits"),
    ),
    (
        "inference.budgets.max_request_cost_usd",
        N("cost and rate limits"),
    ),
    (
        "inference.budgets.requests_per_second",
        N("cost and rate limits"),
    ),
    ("inference.scheduling.background.capacity", N(TIMING)),
    ("inference.scheduling.background.max_wait", N(TIMING)),
    ("inference.scheduling.interactive.capacity", N(TIMING)),
    ("inference.scheduling.interactive.max_wait", N(TIMING)),
    ("inference.scheduling.max_in_flight", N(TIMING)),
    ("inference.scheduling.reserved_urgent", N(TIMING)),
    ("inference.scheduling.urgent.capacity", N(TIMING)),
    ("inference.scheduling.urgent.max_wait", N(TIMING)),
    (
        "inference.estimator.budget_bytes_per_token",
        N("token estimation"),
    ),
    (
        "inference.estimator.context_bytes_per_token",
        N("token estimation"),
    ),
    ("inference.estimator.fixed_tokens", N("token estimation")),
    (
        "inference.estimator.per_message_tokens",
        N("token estimation"),
    ),
    ("inference.health.cooldown", N(TIMING)),
    ("inference.health.failure_threshold", N(TIMING)),
    ("inference.escalation.enabled", W("escalation_enabled")),
    (
        "inference.escalation.hosted_auto_escalation",
        W("hosted_auto_escalation"),
    ),
    (
        "inference.escalation.accept_model_requests",
        W("model_requests"),
    ),
    ("inference.escalation.mode", W("escalation_mode")),
    (
        "inference.escalation.stages[].capabilities",
        W("escalation_stage"),
    ),
    ("inference.escalation.stages[].id", W("escalation_stage")),
    (
        "inference.escalation.stages[].max_output_tokens",
        W("escalation_stage"),
    ),
    ("inference.escalation.stages[].rank", W("escalation_stage")),
    (
        "inference.escalation.stages[].requires",
        W("escalation_stage"),
    ),
    (
        "inference.escalation.stages[].routes[].model",
        W("escalation_stage"),
    ),
    (
        "inference.escalation.stages[].routes[].provider",
        W("escalation_stage"),
    ),
    (
        "inference.escalation.stages[].timeout",
        W("escalation_stage"),
    ),
    (
        "inference.escalation.mandatory_triggers",
        W("escalation_trigger"),
    ),
    ("inference.escalation.approval.hosted", W("approval_hosted")),
    ("inference.escalation.approval.packs", W("approval_packs")),
    (
        "inference.escalation.approval.data_classes",
        W("approval_data_classes"),
    ),
    (
        "inference.escalation.approval.destinations",
        W("approval_destinations"),
    ),
    (
        "inference.escalation.approval.cost_above_usd",
        W("approval_cost"),
    ),
    ("inference.escalation.approval.max_wait", N(TIMING)),
    (
        "inference.escalation.initial_role",
        N("the first stage's role; the gate decides its data"),
    ),
    (
        "inference.escalation.selection",
        N("stage ordering among configured stages"),
    ),
    (
        "inference.escalation.max_escalations_per_investigation",
        N("a count bound"),
    ),
    (
        "inference.escalation.max_hosted_cost_usd_per_investigation",
        N("cost limit"),
    ),
    (
        "inference.escalation.max_hosted_cost_usd_per_tenant_day",
        N("cost limit"),
    ),
    (
        "inference.escalation.max_private_cost_usd_per_investigation",
        N("cost limit"),
    ),
    ("inference.escalation.rate_limits.group_burst", N(TIMING)),
    ("inference.escalation.rate_limits.group_cooldown", N(TIMING)),
    (
        "inference.escalation.rate_limits.max_escalations",
        N(TIMING),
    ),
    (
        "inference.escalation.rate_limits.max_hosted_escalations",
        N(TIMING),
    ),
    ("inference.escalation.rate_limits.window", N(TIMING)),
    (
        "inference.escalation.on_budget_window",
        N("what happens when a budget is spent"),
    ),
    (
        "investigations.builtin_full_visibility",
        W("builtin_full_visibility"),
    ),
    ("investigations.pack_roles.*", W("pack_roles_added")),
    ("investigations.pack_scopes.*", W("pack_scopes_added")),
    (
        "investigations.query.allowed_capabilities",
        W("query_capabilities"),
    ),
    ("investigations.query.builtin", W("query_builtin")),
    (
        "investigations.default_investigator.enabled",
        W("default_investigator"),
    ),
    (
        "investigations.enabled",
        N("investigations reach models only through the policy gate (compared)"),
    ),
    (
        "investigations.default_tool_access",
        N("read-only is the only value"),
    ),
    (
        "investigations.packet.max_evidence_items",
        N("packet size bounds; labels and the gate govern content"),
    ),
    (
        "investigations.packet.max_excerpt_chars",
        N("packet size bounds; labels and the gate govern content"),
    ),
    (
        "investigations.packet.max_observations",
        N("packet size bounds; labels and the gate govern content"),
    ),
    (
        "investigations.packet.max_packet_bytes",
        N("packet size bounds; labels and the gate govern content"),
    ),
    (
        "investigations.packet.max_value_chars",
        N("packet size bounds; labels and the gate govern content"),
    ),
    ("investigations.triage.call_timeout", N(TIMING)),
    ("investigations.triage.max_evidence_rounds", N(TIMING)),
    ("investigations.triage.max_output_tokens", N(TIMING)),
    ("investigations.triage.max_queries_per_round", N(TIMING)),
    ("investigations.triage.max_rounds", N(TIMING)),
    ("investigations.triage.settle", N(TIMING)),
    ("investigations.triage.settle_bucket", N(TIMING)),
    ("investigations.triage.settle_grace", N(TIMING)),
    ("investigations.triage.settle_max_wait", N(TIMING)),
    ("investigations.queue.background", N(TIMING)),
    ("investigations.queue.interactive", N(TIMING)),
    ("investigations.queue.urgent", N(TIMING)),
    (
        "investigations.enqueue.finding_types",
        N("which findings are queued for analysis"),
    ),
    (
        "investigations.enqueue.mandatory",
        N("which findings are queued for analysis"),
    ),
    (
        "investigations.enqueue.min_severity",
        N("which findings are queued for analysis"),
    ),
    (
        "investigations.enqueue.packs",
        N("which findings are queued for analysis"),
    ),
    (
        "investigations.outcome_policy.abstain.retries",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.abstain.then",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.all_routes_failed.retries",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.all_routes_failed.then",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.budget_denied.retries",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.budget_denied.then",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.invalid_output.retries",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.invalid_output.then",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.no_eligible_route.retries",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.no_eligible_route.then",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.policy_denied.retries",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.policy_denied.then",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.queue_rejected.retries",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.queue_rejected.then",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.timeout.retries",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.outcome_policy.timeout.then",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.severity_policy.default.max_lower_steps",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.severity_policy.default.max_raise_steps",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.severity_policy.packs",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.dismissal.effect",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.dismissal.sample_rate",
        N("what an analysis outcome does to a finding"),
    ),
    (
        "investigations.grouping.max_admitted_per_window",
        N("how findings are grouped for analysis"),
    ),
    (
        "investigations.grouping.max_recorded_refusals_per_window",
        N("how findings are grouped for analysis"),
    ),
    (
        "investigations.grouping.window",
        N("how findings are grouped for analysis"),
    ),
    ("investigations.duration_floor", N(TIMING)),
    (
        "investigations.benign_disposition.enabled",
        W("benign_disposition_enabled"),
    ),
    (
        "investigations.benign_disposition.min_occurrences",
        W("benign_min_occurrences"),
    ),
    (
        "investigations.benign_disposition.min_distinct_days",
        W("benign_min_distinct_days"),
    ),
    (
        "investigations.benign_disposition.time_of_day_tolerance",
        W("benign_time_of_day_tolerance"),
    ),
    (
        "investigations.benign_disposition.magnitude_factor",
        W("benign_magnitude_factor"),
    ),
    (
        "investigations.benign_disposition.lookback",
        W("benign_lookback"),
    ),
    (
        "investigations.benign_disposition.change_records",
        W("benign_change_records"),
    ),
    (
        "investigations.benign_disposition.max_change_window",
        W("benign_max_change_window"),
    ),
    (
        "investigations.priority_lowering.enabled",
        N(PRIORITY_LOWERING),
    ),
    (
        "investigations.priority_lowering.max_severity",
        N(PRIORITY_LOWERING),
    ),
    (
        "investigations.priority_lowering.classes",
        N(PRIORITY_LOWERING),
    ),
    (
        "investigations.priority_lowering.require_no_concurrent_finding",
        N(PRIORITY_LOWERING),
    ),
    (
        "investigations.priority_lowering.refuse_instruction_like_text",
        N(PRIORITY_LOWERING),
    ),
    ("investigations.swarm.enabled", N(SWARM)),
    ("investigations.swarm.max_specialists", N(SWARM)),
    ("investigations.swarm.min_specialists", N(SWARM)),
    ("investigations.swarm.max_parallel", N(SWARM)),
    ("investigations.swarm.quorum", N(SWARM)),
    ("investigations.swarm.lead_reserve_percent", N(SWARM)),
    ("investigations.swarm.specialist_rounds", N(SWARM)),
    ("investigations.swarm.max_model_calls", N(SWARM)),
    ("investigations.swarm.roles", N(SWARM)),
    ("investigations.swarm.pack_roles", N(SWARM)),
    (
        "investigations.swarm.eligible.finding_types",
        W("swarm_eligible_types"),
    ),
    (
        "investigations.swarm.eligible.min_severity",
        W("swarm_eligible_severity"),
    ),
    ("incidents.enabled", N(INCIDENTS)),
    ("incidents.window", N(INCIDENTS)),
    ("incidents.max_members", N(INCIDENTS)),
    ("investigations.lease", N(TIMING)),
    ("investigations.max_concurrent", N(TIMING)),
    ("investigations.max_duration", N(TIMING)),
    ("investigations.max_generated_tokens", N(TIMING)),
    ("investigations.max_model_tokens", N(TIMING)),
    ("investigations.max_query_concurrency", N(TIMING)),
    ("investigations.max_query_lookback", N(TIMING)),
    ("investigations.max_result_bytes", N(TIMING)),
    ("investigations.max_tool_calls", N(TIMING)),
    ("investigations.max_wait", N(TIMING)),
    ("investigations.query_timeout", N(TIMING)),
    ("investigations.reserved_urgent_workers", N(TIMING)),
    ("investigations.retry_after", N(TIMING)),
    ("investigations.starvation_bound", N(TIMING)),
    ("knowledge.sources[].id", W("knowledge_live_added")),
    ("knowledge.sources[].kind", W("knowledge_kind_internal")),
    ("knowledge.sources[].enabled", W("knowledge_enabled")),
    ("knowledge.sources[].mode", W("knowledge_mode_live")),
    (
        "knowledge.sources[].max_classification",
        W("knowledge_ceiling_raised"),
    ),
    (
        "knowledge.sources[].classification",
        W("knowledge_label_lowered"),
    ),
    ("knowledge.sources[].path", W("knowledge_path")),
    ("knowledge.sources[].url", W("knowledge_download")),
    (
        "knowledge.sources[].refresh",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].lookup.url_template",
        W("knowledge_lookup_destination"),
    ),
    (
        "knowledge.sources[].lookup.method",
        N("the same indicator and kind are sent with either method"),
    ),
    (
        "knowledge.sources[].lookup.kinds",
        W("knowledge_lookup_kinds"),
    ),
    (
        "knowledge.sources[].lookup.found",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].lookup.fields.*",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].lookup.not_found_status",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].header.name",
        N(
            "a credential presented to a destination; secrets are served only per the file-only secrets.grants (compared)",
        ),
    ),
    (
        "knowledge.sources[].header.secret",
        N(
            "a credential presented to a destination; secrets are served only per the file-only secrets.grants (compared)",
        ),
    ),
    (
        "knowledge.sources[].header.prefix",
        N(
            "a credential presented to a destination; secrets are served only per the file-only secrets.grants (compared)",
        ),
    ),
    ("knowledge.sources[].ca_file", W("knowledge_ca_file")),
    (
        "knowledge.sources[].format.type",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].format.delimiter",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].format.header",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].format.items",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].format.columns.*",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].format.entity_type",
        N(
            "how an answer or a dataset is read; what is sent and where is decided by url, lookup.url_template and kinds (compared)",
        ),
    ),
    (
        "knowledge.sources[].cache_ttl",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].negative_cache_ttl",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].timeout",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].connect_timeout",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].max_response_bytes",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].max_dataset_bytes",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].max_records",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].rate_limit.per_minute",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].breaker.failures",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.sources[].breaker.cooldown",
        N("timing, retry or size bound: neither who sees data nor where it goes"),
    ),
    (
        "knowledge.cases.enabled",
        N("kept in the local store only; nothing is sent"),
    ),
    (
        "knowledge.cases.max_rows",
        N("kept in the local store only; nothing is sent"),
    ),
    (
        "knowledge.proposed_facts.enabled",
        N(
            "a proposal is stored for operators; it is shown to no model and satisfies no rule until an operator confirms it",
        ),
    ),
    (
        "knowledge.proposed_facts.ttl",
        N(
            "a proposal is stored for operators; it is shown to no model and satisfies no rule until an operator confirms it",
        ),
    ),
    (
        "knowledge.proposed_facts.max_per_investigation",
        N(
            "a proposal is stored for operators; it is shown to no model and satisfies no rule until an operator confirms it",
        ),
    ),
    (
        "knowledge.packet.asset_context",
        N(
            "each part carries its classification; what a model may receive is decided by inference.policies (compared)",
        ),
    ),
    (
        "knowledge.packet.environment_facts",
        N(
            "each part carries its classification; what a model may receive is decided by inference.policies (compared)",
        ),
    ),
    (
        "knowledge.packet.similar_cases",
        N(
            "each part carries its classification; what a model may receive is decided by inference.policies (compared)",
        ),
    ),
    (
        "knowledge.packet.runbook",
        N(
            "each part carries its classification; what a model may receive is decided by inference.policies (compared)",
        ),
    ),
    (
        "knowledge.packet.runbook_excerpt_chars",
        N(
            "each part carries its classification; what a model may receive is decided by inference.policies (compared)",
        ),
    ),
    (
        "knowledge.limits.indicators_per_request",
        N(
            "how many lookups an investigation makes, not what a lookup sends or where (compared per source)",
        ),
    ),
    (
        "knowledge.limits.live_lookups_per_investigation",
        N(
            "how many lookups an investigation makes, not what a lookup sends or where (compared per source)",
        ),
    ),
    (
        "knowledge.never_send.domain_suffixes",
        W("knowledge_never_send_suffix"),
    ),
    ("knowledge.never_send.cidrs", W("knowledge_never_send_cidr")),
    (
        "retention.cases",
        N("how long data is kept on this host, not who sees it or where it goes"),
    ),
    (
        "response",
        N("inactive in this build (INACTIVE_SECTIONS): nothing reads it"),
    ),
];

#[cfg(test)]
/// One reviewed change: `after` must widen `before` with an item of `kind`.
pub(super) struct Case {
    pub name: &'static str,
    pub before: Value,
    pub after: Value,
    pub kind: &'static str,
}

#[cfg(test)]
fn case(name: &'static str, kind: &'static str, before: Value, after: Value) -> Case {
    Case {
        name,
        before,
        after,
        kind,
    }
}

#[cfg(test)]
fn with(base: &Value, edit: impl FnOnce(&mut Value)) -> Value {
    let mut v = base.clone();
    edit(&mut v);
    v
}

#[cfg(test)]
fn remove(v: &mut Value, ptr: &str, key: &str) {
    if let Some(m) = v.pointer_mut(ptr).and_then(Value::as_object_mut) {
        m.remove(key);
    }
}

#[cfg(test)]
fn policies() -> Value {
    json!({"runtime": {"tenant": "t1"}, "inference": {
        "providers": {"hosted": {"type": "openai-compatible", "endpoint": "https://h.example",
            "trust_zone": "external-hosted", "enabled": true}},
        "policies": {
            "default": {"allow_external": true, "allowed_providers": ["hosted"],
                "max_classification": {"external-hosted": "public"},
                "unknown_classification": "deny",
                "projections": []},
            "strict": {"allow_external": false, "packs": ["p1"],
                "max_classification": {"external-hosted": "public", "private-datacentre": "internal"}},
            "t1": {"allowed_providers": ["hosted"]}},
        "gate_only_roles": ["deep"],
        "escalation": {"enabled": false, "accept_model_requests": false,
            "approval": {"hosted": true, "packs": ["p1"], "data_classes": ["confidential"],
                "destinations": ["external-hosted"], "cost_above_usd": 1.0}}}})
}

#[cfg(test)]
fn source(extra: Value) -> Value {
    let mut s = json!({"id": "s", "type": "jsonl", "path": "/var/log/a.jsonl",
        "default_classification": "restricted",
        "format": {"json": {"kind": "a.b", "event_time": {"field": "ts"},
            "classification": {"field": "labels.c", "unrecognised": "unknown"}}}});
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        s[k] = v;
    }
    json!({"sources": [s]})
}

#[cfg(test)]
fn output(extra: Value) -> Value {
    let mut o = json!({"id": "o", "type": "webhook", "endpoint": "https://hooks.example/x",
        "redaction": {"max_classification": "public", "on_exceed": "block"},
        "min_severity": "high", "packs": ["p1"], "types": ["t.a"],
        "events": ["finding.created"], "deliver_preliminary": false});
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        o[k] = v;
    }
    json!({"outputs": [o]})
}

#[cfg(test)]
fn worker() -> Value {
    json!({"workers": [{"detector_id": "w", "command": "/opt/w/python", "args": ["-m", "w"],
        "working_dir": "/opt/w", "env": {"A": "1"}, "inherit_env": [], "socket_parent": "/run/w",
        "config": {"k": 1}, "limits": {"allow_mandatory": false}, "rlimits": {"memory_bytes": 1048576},
        "restart": {"initial_backoff_ms": 50}, "output": {"max_line_bytes": 4096}}],
        "worker_detectors": [{"detector_id": "w", "sources": ["s"], "event_kinds": ["dns.query"],
            "rules": [{"id": "r", "signal": "a.b", "finding": {"type": "t", "title": "x",
                "summary": "y", "severity": {"fixed": "high"}}}]}]})
}

#[cfg(test)]
pub(super) fn cases() -> Vec<Case> {
    let p = policies();
    let pol = "/inference/policies";
    let esc = "/inference/escalation";
    let src = source(json!({}));
    let out = output(json!({}));
    let wk = worker();
    let investigations = json!({"investigations": {"pack_roles": {"*": [], "p1": ["triage"]},
        "pack_scopes": {"*": ["sfd"], "p1": ["sfd"]}, "builtin_full_visibility": false,
        "query": {"allowed_capabilities": ["sfd_observations"], "builtin": false},
        "default_investigator": {"enabled": false}}});
    let knowledge = json!({"knowledge": {
        "sources": [
            {"id": "rep", "kind": "http_lookup", "enabled": true, "mode": "live",
             "max_classification": "internal",
             "lookup": {"url_template": "https://rep.example/{kind}/{indicator}", "kinds": ["ip"]}},
            {"id": "kev", "kind": "cisa_kev"},
        ],
        "never_send": {"domain_suffixes": ["corp.example.org"], "cidrs": ["198.51.100.0/24"]},
    }});
    let benign = json!({"investigations": {"benign_disposition": {"enabled": true,
        "lookback": "30d", "min_occurrences": 5, "min_distinct_days": 5,
        "time_of_day_tolerance": "1h", "magnitude_factor": 2.0, "change_records": true,
        "max_change_window": "24h"}}});
    let web = json!({"web": {"listen": "127.0.0.1:8081", "tail": {"role": "administrator"},
        "approval_role": "administrator", "allowed_hosts": [], "links": []},
        "live_view": {"enabled": false, "max_content_classification": "internal"}});
    let host = json!({"runtime": {"network_mode": "local-only", "capture_directories": [],
            "source_directories": [], "allow_unauthenticated_syslog": false},
        "state": {"allow_insecure_data_directory": false},
        "stream": {"provider": "nats-jetstream", "endpoint": "nats://10.0.0.5:4222",
            "managed": false, "tls": {"ca_files": ["/etc/ca.pem"], "server_name": "nats.internal"},
            "server": {"binary": "nats-server", "store_dir": "/var/lib/nats"}},
        "packs": {"directory": "/opt/packs", "enabled": [],
            "recommended_routes": {"mode": "ignore", "min_severity_floor": "high"},
            "cross_pack_reads": {}},
        "egress": {"allow": []},
        "secrets": {"directory": "/etc/s", "env_prefix": "SFD_", "env_allow": [],
            "grants": [{"secret": "secret://a", "consumers": ["output:o"],
                "destinations": ["https://hooks.example"]}]}});
    let routes_allowed = with(&host, |v| {
        v["packs"]["recommended_routes"] = json!({"mode": "allow", "sinks": ["o"],
            "min_severity_floor": "high"})
    });
    vec![
        case(
            "policy_removed",
            "policy_allows_external",
            p.clone(),
            with(&p, |v| remove(v, pol, "strict")),
        ),
        case(
            "policy_key_removed",
            "policy_allows_external",
            p.clone(),
            with(&p, |v| {
                remove(v, &format!("{pol}/strict"), "allow_external")
            }),
        ),
        case(
            "policy_ceiling_removed",
            "classification_ceiling_raised",
            p.clone(),
            with(&p, |v| {
                remove(v, &format!("{pol}/default"), "max_classification");
                remove(v, &format!("{pol}/strict"), "max_classification");
            }),
        ),
        case(
            "policy_ceiling_key_removed",
            "classification_ceiling_raised",
            p.clone(),
            with(&p, |v| {
                remove(
                    v,
                    &format!("{pol}/strict/max_classification"),
                    "private-datacentre",
                )
            }),
        ),
        case(
            "policy_ceiling_raised",
            "classification_ceiling_raised",
            p.clone(),
            with(&p, |v| {
                v["inference"]["policies"]["default"]["max_classification"]["external-hosted"] =
                    json!("internal");
                v["inference"]["policies"]["strict"]["max_classification"]["external-hosted"] =
                    json!("internal");
            }),
        ),
        case(
            "policy_providers_removed",
            "policy_allows_more_providers",
            with(&p, |v| {
                v["inference"]["policies"]["t1"]["allowed_providers"] = json!([])
            }),
            with(&p, |v| remove(v, &format!("{pol}/t1"), "allowed_providers")),
        ),
        case(
            "policy_providers_added",
            "policy_allows_more_providers",
            p.clone(),
            with(&p, |v| {
                v["inference"]["policies"]["default"]["allowed_providers"] =
                    json!(["hosted", "other"]);
                v["inference"]["policies"]["t1"]["allowed_providers"] = json!(["hosted", "other"]);
            }),
        ),
        case(
            "policy_unknown_removed",
            "unknown_handling_relaxed",
            p.clone(),
            with(&p, |v| {
                remove(v, &format!("{pol}/default"), "unknown_classification")
            }),
        ),
        case(
            "policy_projection_added",
            "projection_added",
            p.clone(),
            with(
                &p,
                |v| v["inference"]["policies"]["default"]["projections"] = json!([{"id": "pr", "sources": ["evidence"], "keep_fields": ["a"], "result_class": "public"}]),
            ),
        ),
        case(
            "policy_scope_narrowed",
            "policy_allows_external",
            p.clone(),
            with(&p, |v| {
                v["inference"]["policies"]["strict"]["packs"] = json!([])
            }),
        ),
        case(
            "policy_tenants_narrowed",
            "policy_allows_external",
            with(&p, |v| {
                v["inference"]["policies"]["strict"]["tenants"] = json!(["t2"])
            }),
            with(&p, |v| remove(v, &format!("{pol}/strict"), "tenants")),
        ),
        case(
            "tenant_changed",
            "policy_allows_more_providers",
            with(&p, |v| {
                v["inference"]["policies"]["t1"]["allowed_providers"] = json!([])
            }),
            with(&p, |v| {
                v["inference"]["policies"]["t1"]["allowed_providers"] = json!([]);
                v["runtime"]["tenant"] = json!("t9");
            }),
        ),
        case(
            "provider_enabled",
            "provider_enabled",
            with(&p, |v| {
                v["inference"]["providers"]["hosted"]["enabled"] = json!(false)
            }),
            p.clone(),
        ),
        case(
            "provider_zone",
            "provider_zone_widened",
            with(&p, |v| {
                v["inference"]["providers"]["hosted"]["trust_zone"] = json!("private-datacentre")
            }),
            p.clone(),
        ),
        case(
            "provider_endpoint",
            "provider_endpoint_changed",
            p.clone(),
            with(&p, |v| {
                v["inference"]["providers"]["hosted"]["endpoint"] = json!("https://other.example")
            }),
        ),
        case(
            "provider_ca_file",
            "provider_endpoint_changed",
            p.clone(),
            with(&p, |v| {
                v["inference"]["providers"]["hosted"]["ca_file"] = json!("/tmp/ca.pem")
            }),
        ),
        case(
            "gate_only_role_removed",
            "gate_only_role_removed",
            p.clone(),
            with(&p, |v| v["inference"]["gate_only_roles"] = json!([])),
        ),
        case(
            "escalation_enabled",
            "escalation_enabled",
            p.clone(),
            with(&p, |v| {
                v["inference"]["escalation"]["enabled"] = json!(true)
            }),
        ),
        case(
            "hosted_auto_escalation",
            "hosted_auto_escalation_enabled",
            p.clone(),
            with(&p, |v| {
                v["inference"]["escalation"]["hosted_auto_escalation"] = json!(true)
            }),
        ),
        case(
            "model_requests",
            "escalation_model_requests",
            p.clone(),
            with(&p, |v| remove(v, esc, "accept_model_requests")),
        ),
        case(
            "escalation_mode",
            "escalation_mode",
            p.clone(),
            with(&p, |v| {
                v["inference"]["escalation"]["mode"] = json!("always_strong")
            }),
        ),
        case(
            "escalation_stage",
            "escalation_stage_added",
            p.clone(),
            with(
                &p,
                |v| {
                    v["inference"]["escalation"]["stages"] =
                        json!([{"id": "deep", "routes": [{"provider": "hosted", "model": "m"}]}])
                },
            ),
        ),
        case(
            "swarm_eligible_types",
            "swarm_eligible_widened",
            p.clone(),
            with(&p, |v| {
                v["investigations"]["swarm"]["eligible"]["finding_types"] =
                    json!(["security.suspected_data_exfiltration"])
            }),
        ),
        case(
            "swarm_eligible_severity",
            "swarm_eligible_widened",
            p.clone(),
            with(&p, |v| {
                v["investigations"]["swarm"]["eligible"]["min_severity"] = json!("high")
            }),
        ),
        case(
            "escalation_trigger",
            "escalation_trigger_added",
            p.clone(),
            with(&p, |v| {
                v["inference"]["escalation"]["mandatory_triggers"] = json!(["critical_rule"])
            }),
        ),
        case(
            "approval_hosted",
            "hosted_by_approval",
            with(&p, |v| {
                if let Some(x) = v.pointer_mut(&format!("{esc}/approval/hosted")) {
                    *x = json!(false);
                }
            }),
            p.clone(),
        ),
        case(
            "approval_packs",
            "approval_removed",
            p.clone(),
            with(&p, |v| remove(v, &format!("{esc}/approval"), "packs")),
        ),
        case(
            "approval_data_classes",
            "approval_removed",
            p.clone(),
            with(&p, |v| {
                remove(v, &format!("{esc}/approval"), "data_classes")
            }),
        ),
        case(
            "approval_destinations",
            "approval_removed",
            p.clone(),
            with(&p, |v| {
                remove(v, &format!("{esc}/approval"), "destinations")
            }),
        ),
        case(
            "approval_cost",
            "approval_removed",
            p.clone(),
            with(&p, |v| {
                remove(v, &format!("{esc}/approval"), "cost_above_usd")
            }),
        ),
        case(
            "source_label_lowered",
            "source_classification_lowered",
            src.clone(),
            with(&src, |v| {
                v["sources"][0]["default_classification"] = json!("public")
            }),
        ),
        case(
            "source_label_removed",
            "source_classification_lowered",
            with(&src, |v| {
                v["sources"][0]["default_classification"] = json!("unknown")
            }),
            with(&src, |v| {
                v["sources"][0]["default_classification"] = json!("internal")
            }),
        ),
        case(
            "new_source_below_unknown",
            "source_classification_lowered",
            json!({}),
            with(&src, |v| {
                v["sources"][0]["default_classification"] = json!("internal")
            }),
        ),
        case(
            "record_label_field_removed",
            "record_label_ignored",
            src.clone(),
            with(&src, |v| {
                remove(v, "/sources/0/format/json/classification", "field")
            }),
        ),
        case(
            "unrecognised_default",
            "unrecognised_label_relaxed",
            src.clone(),
            with(&src, |v| {
                v["sources"][0]["format"]["json"]["classification"]["unrecognised"] =
                    json!("default")
            }),
        ),
        case(
            "otlp_label_attribute_removed",
            "record_label_ignored",
            json!({"sources": [{"id": "o", "type": "otlp", "mapping": {"classification_attribute": "sfd.c", "unrecognised_label": "unknown"}}]}),
            json!({"sources": [{"id": "o", "type": "otlp", "mapping": {"classification_attribute": null, "unrecognised_label": "unknown"}}]}),
        ),
        case(
            "otlp_unrecognised_default",
            "unrecognised_label_relaxed",
            json!({"sources": [{"id": "o", "type": "otlp", "mapping": {"unrecognised_label": "unknown"}}]}),
            json!({"sources": [{"id": "o", "type": "otlp", "mapping": {"unrecognised_label": "default"}}]}),
        ),
        case(
            "capture_enabled",
            "capture_enabled",
            src.clone(),
            with(&src, |v| {
                v["sources"][0]["capture"] = json!({"path": "/tmp/cap.jsonl"})
            }),
        ),
        case(
            "capture_label_lowered",
            "capture_classification_lowered",
            with(&src, |v| {
                v["sources"][0]["capture"] =
                    json!({"path": "/c.jsonl", "classification": "restricted"})
            }),
            with(&src, |v| {
                v["sources"][0]["capture"] =
                    json!({"path": "/c.jsonl", "classification": "internal"})
            }),
        ),
        case(
            "accept_external_status",
            "external_status_accepted",
            src.clone(),
            with(&src, |v| {
                v["sources"][0]["accept_external_status"] = json!(true)
            }),
        ),
        case(
            "trusted_for_context",
            "context_source_trusted",
            src.clone(),
            with(&src, |v| {
                v["sources"][0]["trusted_for_context"] = json!(true)
            }),
        ),
        case(
            "push_auth_none",
            "unauthenticated_ingest",
            json!({"sources": [{"id": "h", "type": "http", "authentication": "service_token"}]}),
            json!({"sources": [{"id": "h", "type": "http", "authentication": "none"}]}),
        ),
        case(
            "query_source_label_lowered",
            "source_classification_lowered",
            json!({"sources": [{"id": "q", "type": "prometheus", "classification": "confidential"}]}),
            json!({"sources": [{"id": "q", "type": "prometheus", "classification": "public"}]}),
        ),
        case(
            "syslog_allow_peers",
            "ingest_audience_widened",
            json!({"sources": [{"id": "sl", "type": "syslog", "allow_peers": ["10.0.0.0/24"]}]}),
            json!({"sources": [{"id": "sl", "type": "syslog", "allow_peers": ["0.0.0.0/0"]}]}),
        ),
        case(
            "syslog_any_peer",
            "ingest_audience_widened",
            json!({"sources": [{"id": "sl", "type": "syslog"}]}),
            json!({"sources": [{"id": "sl", "type": "syslog", "insecure_accept_any_peer": true}]}),
        ),
        case(
            "syslog_client_cert_off",
            "ingest_audience_widened",
            json!({"sources": [{"id": "sl", "type": "syslog", "tls": {"require_client_cert": true}}]}),
            json!({"sources": [{"id": "sl", "type": "syslog", "tls": {"require_client_cert": false}}]}),
        ),
        case(
            "syslog_client_ca",
            "ingest_audience_widened",
            json!({"sources": [{"id": "sl", "type": "syslog", "tls": {"client_ca_file": "/etc/ca.pem"}}]}),
            json!({"sources": [{"id": "sl", "type": "syslog", "tls": {"client_ca_file": "/tmp/ca.pem"}}]}),
        ),
        case(
            "live_view_source_included",
            "live_view_source_included",
            with(&src, |v| v["sources"][0]["live_view"] = json!(false)),
            src.clone(),
        ),
        case(
            "source_reenabled",
            "source_classification_lowered",
            with(&src, |v| {
                v["sources"][0]["enabled"] = json!(false);
                v["sources"][0]["default_classification"] = json!("public");
            }),
            with(&src, |v| {
                v["sources"][0]["default_classification"] = json!("public")
            }),
        ),
        case("output_added", "output_added", json!({}), out.clone()),
        case(
            "output_reenabled",
            "output_added",
            with(&out, |v| v["outputs"][0]["enabled"] = json!(false)),
            out.clone(),
        ),
        case(
            "output_destination",
            "output_destination_changed",
            out.clone(),
            with(&out, |v| {
                v["outputs"][0]["endpoint"] = json!("https://elsewhere.example/x")
            }),
        ),
        case(
            "output_channel",
            "output_destination_changed",
            json!({"outputs": [{"id": "c", "type": "slack", "channel": "C1", "api_base": "https://slack.com/api"}]}),
            json!({"outputs": [{"id": "c", "type": "slack", "channel": "C2", "api_base": "https://slack.com/api"}]}),
        ),
        case(
            "output_ca_file",
            "output_destination_changed",
            out.clone(),
            with(&out, |v| v["outputs"][0]["ca_file"] = json!("/tmp/ca.pem")),
        ),
        case(
            "output_ceiling_raised",
            "output_ceiling_raised",
            out.clone(),
            with(&out, |v| {
                v["outputs"][0]["redaction"]["max_classification"] = json!("restricted")
            }),
        ),
        case(
            "output_redaction_removed",
            "output_ceiling_raised",
            out.clone(),
            with(&out, |v| remove(v, "/outputs/0", "redaction")),
        ),
        case(
            "on_exceed_relaxed",
            "output_redaction_relaxed",
            out.clone(),
            with(&out, |v| {
                v["outputs"][0]["redaction"]["on_exceed"] = json!("mark")
            }),
        ),
        case(
            "min_severity_lowered",
            "output_routing_broadened",
            out.clone(),
            with(&out, |v| remove(v, "/outputs/0", "min_severity")),
        ),
        case(
            "routing_packs",
            "output_routing_broadened",
            out.clone(),
            with(&out, |v| v["outputs"][0]["packs"] = json!([])),
        ),
        case(
            "routing_types",
            "output_routing_broadened",
            out.clone(),
            with(&out, |v| v["outputs"][0]["types"] = json!(["t.a", "t.b"])),
        ),
        case(
            "routing_events",
            "output_routing_broadened",
            out.clone(),
            with(&out, |v| remove(v, "/outputs/0", "events")),
        ),
        case(
            "deliver_preliminary",
            "output_routing_broadened",
            out.clone(),
            with(&out, |v| {
                v["outputs"][0]["deliver_preliminary"] = json!(true)
            }),
        ),
        case(
            "deliver_likely_benign",
            "output_routing_broadened",
            out.clone(),
            with(&out, |v| {
                v["outputs"][0]["deliver_likely_benign"] = json!(true)
            }),
        ),
        case(
            "recommended_routes_allow",
            "pack_routes_allowed",
            host.clone(),
            routes_allowed.clone(),
        ),
        case(
            "recommended_routes_sinks",
            "pack_routes_allowed",
            routes_allowed.clone(),
            with(&routes_allowed, |v| {
                remove(v, "/packs/recommended_routes", "sinks")
            }),
        ),
        case(
            "recommended_routes_floor",
            "pack_routes_allowed",
            routes_allowed.clone(),
            with(&routes_allowed, |v| {
                v["packs"]["recommended_routes"]["min_severity_floor"] = json!("info")
            }),
        ),
        case(
            "live_view_enabled",
            "live_view_enabled",
            web.clone(),
            with(&web, |v| v["live_view"]["enabled"] = json!(true)),
        ),
        case(
            "live_view_ceiling",
            "live_view_ceiling_raised",
            web.clone(),
            with(&web, |v| {
                remove(v, "/live_view", "max_content_classification")
            }),
        ),
        case(
            "tail_role",
            "role_lowered",
            web.clone(),
            with(&web, |v| v["web"]["tail"]["role"] = json!("viewer")),
        ),
        case(
            "approval_role",
            "role_lowered",
            web.clone(),
            with(&web, |v| v["web"]["approval_role"] = json!("operator")),
        ),
        case(
            "web_listen",
            "api_exposed",
            web.clone(),
            with(&web, |v| v["web"]["listen"] = json!("0.0.0.0:8081")),
        ),
        case(
            "allowed_hosts",
            "api_hosts_added",
            web.clone(),
            with(&web, |v| {
                v["web"]["allowed_hosts"] = json!(["sfd.example.org"])
            }),
        ),
        case(
            "web_links",
            "external_link_added",
            web.clone(),
            with(&web, |v| {
                v["web"]["links"] = json!([{"purpose": "logs", "label": "L",
                "url_template": "https://logs.example/?h={entity_id}"}])
            }),
        ),
        case(
            "builtin_full_visibility",
            "investigation_visibility_widened",
            investigations.clone(),
            with(&investigations, |v| {
                v["investigations"]["builtin_full_visibility"] = json!(true)
            }),
        ),
        case(
            "pack_roles_added",
            "investigation_grant_added",
            investigations.clone(),
            with(&investigations, |v| {
                v["investigations"]["pack_roles"]["p1"] = json!(["triage", "deep"])
            }),
        ),
        case(
            "pack_roles_fallback",
            "investigation_grant_added",
            with(&investigations, |v| {
                v["investigations"]["pack_roles"]["*"] = json!(["deep"])
            }),
            with(&investigations, |v| {
                v["investigations"]["pack_roles"]["*"] = json!(["deep"]);
                remove(v, "/investigations/pack_roles", "p1");
            }),
        ),
        case(
            "pack_scopes_added",
            "investigation_grant_added",
            investigations.clone(),
            with(&investigations, |v| {
                v["investigations"]["pack_scopes"]["p1"] = json!(["sfd", "metrics"])
            }),
        ),
        case(
            "query_capabilities",
            "investigation_query_widened",
            investigations.clone(),
            with(&investigations, |v| {
                remove(v, "/investigations/query", "allowed_capabilities")
            }),
        ),
        case(
            "query_builtin",
            "investigation_query_widened",
            investigations.clone(),
            with(&investigations, |v| {
                v["investigations"]["query"]["builtin"] = json!(true)
            }),
        ),
        case(
            "default_investigator",
            "investigation_default_investigator",
            investigations.clone(),
            with(&investigations, |v| {
                v["investigations"]["default_investigator"]["enabled"] = json!(true)
            }),
        ),
        case(
            "knowledge_live_added",
            "knowledge_live_lookup",
            json!({}),
            knowledge.clone(),
        ),
        case(
            "knowledge_enabled",
            "knowledge_live_lookup",
            with(&knowledge, |v| {
                v["knowledge"]["sources"][0]["enabled"] = json!(false)
            }),
            knowledge.clone(),
        ),
        case(
            "knowledge_mode_live",
            "knowledge_live_lookup",
            with(&knowledge, |v| {
                v["knowledge"]["sources"][0]["mode"] = json!("local")
            }),
            knowledge.clone(),
        ),
        case(
            "knowledge_kind_internal",
            "knowledge_live_lookup",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["sources"][0]["kind"] = json!("asset_inventory")
            }),
        ),
        case(
            "knowledge_lookup_destination",
            "knowledge_live_lookup",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["sources"][0]["lookup"]["url_template"] =
                    json!("https://other.example/{indicator}")
            }),
        ),
        case(
            "knowledge_lookup_kinds",
            "knowledge_live_lookup",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["sources"][0]["lookup"]["kinds"] = json!(["ip", "domain"])
            }),
        ),
        case(
            "knowledge_ceiling_raised",
            "knowledge_ceiling_raised",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["sources"][0]["max_classification"] = json!("confidential")
            }),
        ),
        case(
            "knowledge_ca_file",
            "knowledge_ca_file",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["sources"][0]["ca_file"] = json!("/etc/other.pem")
            }),
        ),
        case(
            "knowledge_download",
            "knowledge_download",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["sources"][1]["url"] = json!("https://feeds.example/kev.json")
            }),
        ),
        case(
            "knowledge_path",
            "knowledge_path",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["sources"][1]["path"] = json!("/etc/passwd")
            }),
        ),
        case(
            "knowledge_label_lowered",
            "knowledge_label_lowered",
            with(&knowledge, |v| {
                v["knowledge"]["sources"][1]["classification"] = json!("internal")
            }),
            knowledge.clone(),
        ),
        case(
            "knowledge_never_send_suffix",
            "knowledge_never_send_removed",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["never_send"]["domain_suffixes"] = json!([])
            }),
        ),
        case(
            "knowledge_never_send_cidr",
            "knowledge_never_send_removed",
            knowledge.clone(),
            with(&knowledge, |v| {
                v["knowledge"]["never_send"]["cidrs"] = json!([])
            }),
        ),
        case(
            "benign_disposition_enabled",
            "benign_disposition_enabled",
            with(&benign, |v| {
                v["investigations"]["benign_disposition"]["enabled"] = json!(false)
            }),
            benign.clone(),
        ),
        case(
            "benign_min_occurrences",
            "benign_disposition_loosened",
            benign.clone(),
            with(&benign, |v| {
                v["investigations"]["benign_disposition"]["min_occurrences"] = json!(3)
            }),
        ),
        case(
            "benign_min_distinct_days",
            "benign_disposition_loosened",
            benign.clone(),
            with(&benign, |v| {
                v["investigations"]["benign_disposition"]["min_distinct_days"] = json!(3)
            }),
        ),
        case(
            "benign_time_of_day_tolerance",
            "benign_disposition_loosened",
            benign.clone(),
            with(&benign, |v| {
                v["investigations"]["benign_disposition"]["time_of_day_tolerance"] = json!("2h")
            }),
        ),
        case(
            "benign_magnitude_factor",
            "benign_disposition_loosened",
            benign.clone(),
            with(&benign, |v| {
                v["investigations"]["benign_disposition"]["magnitude_factor"] = json!(3.0)
            }),
        ),
        case(
            "benign_lookback",
            "benign_disposition_loosened",
            benign.clone(),
            with(&benign, |v| {
                v["investigations"]["benign_disposition"]["lookback"] = json!("60d")
            }),
        ),
        case(
            "benign_change_records",
            "benign_disposition_loosened",
            with(&benign, |v| {
                v["investigations"]["benign_disposition"]["change_records"] = json!(false)
            }),
            benign.clone(),
        ),
        case(
            "benign_max_change_window",
            "benign_disposition_loosened",
            benign.clone(),
            with(&benign, |v| {
                v["investigations"]["benign_disposition"]["max_change_window"] = json!("3d")
            }),
        ),
        case(
            "cross_pack_reads",
            "cross_pack_reads_added",
            host.clone(),
            with(&host, |v| {
                v["packs"]["cross_pack_reads"] = json!({"p1": ["p2.sig"]})
            }),
        ),
        case("worker_new", "worker_command", json!({}), wk.clone()),
        case(
            "worker_command",
            "worker_command",
            wk.clone(),
            with(&wk, |v| v["workers"][0]["command"] = json!("/tmp/x")),
        ),
        case(
            "worker_args",
            "worker_command",
            wk.clone(),
            with(&wk, |v| v["workers"][0]["args"] = json!(["-c", "x"])),
        ),
        case(
            "worker_env",
            "worker_command",
            wk.clone(),
            with(&wk, |v| {
                v["workers"][0]["env"]["PYTHONPATH"] = json!("/tmp")
            }),
        ),
        case(
            "worker_inherit_env",
            "worker_command",
            wk.clone(),
            with(&wk, |v| {
                v["workers"][0]["inherit_env"] = json!(["LD_PRELOAD"])
            }),
        ),
        case(
            "worker_working_dir",
            "worker_command",
            wk.clone(),
            with(&wk, |v| v["workers"][0]["working_dir"] = json!("/tmp")),
        ),
        case(
            "worker_socket_parent",
            "worker_command",
            wk.clone(),
            with(&wk, |v| v["workers"][0]["socket_parent"] = json!("/tmp")),
        ),
        case(
            "worker_config",
            "worker_command",
            wk.clone(),
            with(&wk, |v| v["workers"][0]["config"] = json!({"k": 2})),
        ),
        case(
            "worker_allow_mandatory",
            "worker_command",
            wk.clone(),
            with(&wk, |v| {
                v["workers"][0]["limits"]["allow_mandatory"] = json!(true)
            }),
        ),
        case(
            "worker_rlimits",
            "worker_command",
            wk.clone(),
            with(&wk, |v| remove(v, "/workers/0", "rlimits")),
        ),
        case(
            "worker_restart",
            "worker_command",
            wk.clone(),
            with(&wk, |v| {
                v["workers"][0]["restart"]["initial_backoff_ms"] = json!(1)
            }),
        ),
        case(
            "worker_output",
            "worker_command",
            wk.clone(),
            with(&wk, |v| {
                v["workers"][0]["output"]["max_line_bytes"] = json!(1048576)
            }),
        ),
        case(
            "worker_detector_new",
            "worker_detector_widened",
            with(&wk, |v| v["worker_detectors"] = json!([])),
            wk.clone(),
        ),
        case(
            "worker_detector_all_sources",
            "worker_detector_widened",
            wk.clone(),
            with(&wk, |v| v["worker_detectors"][0]["sources"] = json!([])),
        ),
        case(
            "worker_detector_kinds",
            "worker_detector_widened",
            wk.clone(),
            with(&wk, |v| {
                v["worker_detectors"][0]["event_kinds"] = json!(["dns.query", "network.flow"])
            }),
        ),
        case(
            "worker_detector_rules",
            "worker_detector_widened",
            wk.clone(),
            with(&wk, |v| {
                v["worker_detectors"][0]["rules"][0]["min_score"] = json!(0.0)
            }),
        ),
        case(
            "worker_detector_pack",
            "worker_detector_widened",
            wk.clone(),
            with(&wk, |v| {
                v["worker_detectors"][0]["findings_pack_id"] = json!("other")
            }),
        ),
        case(
            "network_mode",
            "network_mode_external",
            host.clone(),
            with(&host, |v| v["runtime"]["network_mode"] = json!("external")),
        ),
        case(
            "egress_rule",
            "egress_allowed",
            host.clone(),
            with(&host, |v| {
                v["egress"]["allow"] = json!([{"host": "x.example", "class": "public"}])
            }),
        ),
        case(
            "unauthenticated_syslog",
            "unauthenticated_ingest",
            host.clone(),
            with(&host, |v| {
                v["runtime"]["allow_unauthenticated_syslog"] = json!(true)
            }),
        ),
        case(
            "capture_directories",
            "capture_directory_added",
            host.clone(),
            with(&host, |v| {
                v["runtime"]["capture_directories"] = json!(["/tmp"])
            }),
        ),
        case(
            "source_directories",
            "source_directory_added",
            host.clone(),
            with(&host, |v| {
                v["runtime"]["source_directories"] = json!(["/etc"])
            }),
        ),
        case(
            "insecure_data_directory",
            "data_directory_exposed",
            host.clone(),
            with(&host, |v| {
                v["state"]["allow_insecure_data_directory"] = json!(true)
            }),
        ),
        case(
            "backup_directory",
            "backup_destination",
            host.clone(),
            with(&host, |v| {
                v["state"]["backup"] = json!({"directory": "/tmp/b", "every": "1h", "keep": 1})
            }),
        ),
        case(
            "stream_endpoint",
            "stream_destination_changed",
            host.clone(),
            with(&host, |v| {
                v["stream"]["endpoint"] = json!("nats://203.0.113.9:4222")
            }),
        ),
        case(
            "stream_managed",
            "stream_destination_changed",
            host.clone(),
            with(&host, |v| v["stream"]["managed"] = json!(true)),
        ),
        case(
            "stream_tls_removed",
            "stream_tls_relaxed",
            host.clone(),
            with(&host, |v| remove(v, "/stream", "tls")),
        ),
        case(
            "stream_ca_added",
            "stream_tls_relaxed",
            host.clone(),
            with(&host, |v| {
                v["stream"]["tls"]["ca_files"] = json!(["/etc/ca.pem", "/tmp/evil.pem"])
            }),
        ),
        case(
            "stream_server_name",
            "stream_tls_relaxed",
            host.clone(),
            with(&host, |v| {
                v["stream"]["tls"]["server_name"] = json!("evil.example")
            }),
        ),
        case(
            "stream_binary",
            "stream_server_binary",
            host.clone(),
            with(&host, |v| {
                v["stream"]["server"]["binary"] = json!("/tmp/nats")
            }),
        ),
        case(
            "stream_store_dir",
            "stream_store_moved",
            host.clone(),
            with(&host, |v| {
                v["stream"]["server"]["store_dir"] = json!("/tmp/nats")
            }),
        ),
        case(
            "packs_directory",
            "packs_directory_changed",
            host.clone(),
            with(&host, |v| v["packs"]["directory"] = json!("/etc")),
        ),
        case(
            "secret_grant_consumer",
            "secret_grant_added",
            host.clone(),
            with(&host, |v| {
                v["secrets"]["grants"][0]["consumers"] = json!(["output:o", "output:x"])
            }),
        ),
        case(
            "secret_grant_destination",
            "secret_grant_added",
            host.clone(),
            with(&host, |v| {
                v["secrets"]["grants"][0]["destinations"] = json!(["https://evil.example"])
            }),
        ),
        case(
            "secret_env_allow",
            "secret_source_changed",
            host.clone(),
            with(&host, |v| v["secrets"]["env_allow"] = json!(["secret://a"])),
        ),
        case(
            "secret_env_prefix",
            "secret_source_changed",
            host.clone(),
            with(&host, |v| v["secrets"]["env_prefix"] = json!("X_")),
        ),
        case(
            "secret_directory",
            "secret_source_changed",
            host.clone(),
            with(&host, |v| v["secrets"]["directory"] = json!("/tmp/s")),
        ),
        case(
            "syslog_allow_peers_emptied",
            "ingest_audience_widened",
            json!({"sources": [{"id": "sl", "type": "syslog", "allow_peers": ["10.0.0.0/24"]}]}),
            json!({"sources": [{"id": "sl", "type": "syslog", "allow_peers": []}]}),
        ),
        case(
            "future_skew_raised",
            "future_skew_raised",
            json!({"pipeline": {"max_future_skew": "5m"}}),
            json!({"pipeline": {"max_future_skew": "10m"}}),
        ),
        case(
            "audit_key_removed",
            "audit_protection_changed",
            json!({"state": {"audit": {"key_ref": "secret://a", "key_id": "k1"}}}),
            json!({"state": {}}),
        ),
        case(
            "audit_key_changed",
            "audit_protection_changed",
            json!({"state": {"audit": {"key_ref": "secret://a", "key_id": "k1"}}}),
            json!({"state": {"audit": {"key_ref": "secret://a", "key_id": "k2"}}}),
        ),
        case(
            "audit_previous_key_added",
            "audit_protection_changed",
            json!({"state": {"audit": {"key_ref": "secret://a", "key_id": "k1"}}}),
            json!({"state": {"audit": {"key_ref": "secret://a", "key_id": "k1",
                "previous_keys": [{"key_id": "k0", "key_ref": "secret://b"}]}}}),
        ),
        case(
            "audit_anchors_moved",
            "audit_protection_changed",
            json!({"state": {"audit": {"key_ref": "secret://a", "anchors": {"path": "/a/x.jsonl"}}}}),
            json!({"state": {"audit": {"key_ref": "secret://a", "anchors": {"path": "/b/x.jsonl"}}}}),
        ),
        case(
            "role_rerouted_primary",
            "inference_role_rerouted",
            json!({"inference": {"roles": {"triage": {"primary": {"provider": "local", "model": "m"}}}}}),
            json!({"inference": {"roles": {"triage": {"primary": {"provider": "hosted", "model": "m"}}}}}),
        ),
        case(
            "role_rerouted_fallback",
            "inference_role_rerouted",
            json!({"inference": {"roles": {"triage": {"primary": {"provider": "local", "model": "m"}}}}}),
            json!({"inference": {"roles": {"triage": {"primary": {"provider": "local", "model": "m"},
                "fallback": [{"provider": "hosted", "model": "m"}]}}}}),
        ),
        case(
            "mapping_label_default",
            "record_label_mapping_changed",
            json!({"sources": [{"id": "f", "type": "jsonl", "path": "/x",
                "format": {"json": {"kind": "a.b", "classification": {"default": "confidential"}}}}]}),
            json!({"sources": [{"id": "f", "type": "jsonl", "path": "/x",
                "format": {"json": {"kind": "a.b", "classification": {"default": "public"}}}}]}),
        ),
        case(
            "mapping_preset",
            "record_label_mapping_changed",
            json!({"sources": [{"id": "f", "type": "jsonl", "path": "/x",
                "format": {"json": {"preset": "cloudtrail"}}}]}),
            json!({"sources": [{"id": "f", "type": "jsonl", "path": "/x",
                "format": {"json": {"preset": "zeek"}}}]}),
        ),
        case(
            "query_source_endpoint",
            "query_source_destination_changed",
            json!({"sources": [{"id": "q", "type": "prometheus", "endpoint": "http://a:9090"}]}),
            json!({"sources": [{"id": "q", "type": "prometheus", "endpoint": "http://b:9090"}]}),
        ),
        case(
            "query_source_ca_file",
            "query_source_destination_changed",
            json!({"sources": [{"id": "q", "type": "prometheus", "endpoint": "https://a:9090", "ca_file": "/a.pem"}]}),
            json!({"sources": [{"id": "q", "type": "prometheus", "endpoint": "https://a:9090", "ca_file": "/b.pem"}]}),
        ),
        case(
            "query_source_tls_ca",
            "query_source_destination_changed",
            json!({"sources": [{"id": "q", "type": "prometheus", "endpoint": "https://a:9090", "tls": {"ca_file": "/a.pem"}}]}),
            json!({"sources": [{"id": "q", "type": "prometheus", "endpoint": "https://a:9090", "tls": {"ca_file": "/b.pem"}}]}),
        ),
        case(
            "query_source_server_name",
            "query_source_destination_changed",
            json!({"sources": [{"id": "q", "type": "prometheus", "endpoint": "https://a:9090", "tls": {"server_name": "a"}}]}),
            json!({"sources": [{"id": "q", "type": "prometheus", "endpoint": "https://a:9090", "tls": {"server_name": "b"}}]}),
        ),
        case(
            "output_token",
            "output_destination_changed",
            json!({"outputs": [{"id": "s", "type": "splunk", "endpoint": "https://hec:8088", "token": "secret://t1"}]}),
            json!({"outputs": [{"id": "s", "type": "splunk", "endpoint": "https://hec:8088", "token": "secret://t2"}]}),
        ),
        case(
            "output_index",
            "output_destination_changed",
            json!({"outputs": [{"id": "s", "type": "splunk", "endpoint": "https://hec:8088", "index": "a"}]}),
            json!({"outputs": [{"id": "s", "type": "splunk", "endpoint": "https://hec:8088", "index": "b"}]}),
        ),
        case(
            "output_routing_key",
            "output_destination_changed",
            json!({"outputs": [{"id": "p", "type": "pagerduty", "routing_key": "secret://a"}]}),
            json!({"outputs": [{"id": "p", "type": "pagerduty", "routing_key": "secret://b"}]}),
        ),
        case(
            "output_api_key",
            "output_destination_changed",
            json!({"outputs": [{"id": "o", "type": "opsgenie", "api_key": "secret://a"}]}),
            json!({"outputs": [{"id": "o", "type": "opsgenie", "api_key": "secret://b"}]}),
        ),
        case(
            "output_region",
            "output_destination_changed",
            json!({"outputs": [{"id": "o", "type": "opsgenie", "api_key": "secret://a", "region": "us"}]}),
            json!({"outputs": [{"id": "o", "type": "opsgenie", "api_key": "secret://a", "region": "eu"}]}),
        ),
        case(
            "output_webhook_url",
            "output_destination_changed",
            json!({"outputs": [{"id": "t", "type": "teams", "webhook_url": "secret://a"}]}),
            json!({"outputs": [{"id": "t", "type": "teams", "webhook_url": "secret://b"}]}),
        ),
        case(
            "output_auth",
            "output_destination_changed",
            json!({"outputs": [{"id": "e", "type": "elasticsearch", "endpoint": "https://es:9200", "index": "i",
                "auth": {"type": "basic", "username": "a", "password": "secret://p"}}]}),
            json!({"outputs": [{"id": "e", "type": "elasticsearch", "endpoint": "https://es:9200", "index": "i",
                "auth": {"type": "basic", "username": "b", "password": "secret://p"}}]}),
        ),
        case(
            "output_base_url",
            "output_destination_changed",
            json!({"outputs": [{"id": "j", "type": "jira", "base_url": "https://a.atlassian.net", "project_key": "SEC"}]}),
            json!({"outputs": [{"id": "j", "type": "jira", "base_url": "https://b.atlassian.net", "project_key": "SEC"}]}),
        ),
        case(
            "output_jira_deployment",
            "output_destination_changed",
            json!({"outputs": [{"id": "j", "type": "jira", "base_url": "https://a.example", "deployment": "cloud", "project_key": "SEC"}]}),
            json!({"outputs": [{"id": "j", "type": "jira", "base_url": "https://a.example", "deployment": "server", "project_key": "SEC"}]}),
        ),
        case(
            "output_project_key",
            "output_destination_changed",
            json!({"outputs": [{"id": "j", "type": "jira", "base_url": "https://a.atlassian.net", "project_key": "SEC"}]}),
            json!({"outputs": [{"id": "j", "type": "jira", "base_url": "https://a.atlassian.net", "project_key": "PUB"}]}),
        ),
        case(
            "output_instance_url",
            "output_destination_changed",
            json!({"outputs": [{"id": "n", "type": "servicenow", "instance_url": "https://a.service-now.com"}]}),
            json!({"outputs": [{"id": "n", "type": "servicenow", "instance_url": "https://b.service-now.com"}]}),
        ),
        case(
            "output_table",
            "output_destination_changed",
            json!({"outputs": [{"id": "n", "type": "servicenow", "instance_url": "https://a.service-now.com", "table": "incident"}]}),
            json!({"outputs": [{"id": "n", "type": "servicenow", "instance_url": "https://a.service-now.com", "table": "u_open"}]}),
        ),
        case(
            "output_host",
            "output_destination_changed",
            json!({"outputs": [{"id": "y", "type": "syslog", "host": "a.example", "port": 6514, "transport": "tls"}]}),
            json!({"outputs": [{"id": "y", "type": "syslog", "host": "b.example", "port": 6514, "transport": "tls"}]}),
        ),
        case(
            "output_port",
            "output_destination_changed",
            json!({"outputs": [{"id": "y", "type": "syslog", "host": "a.example", "port": 6514, "transport": "tls"}]}),
            json!({"outputs": [{"id": "y", "type": "syslog", "host": "a.example", "port": 6515, "transport": "tls"}]}),
        ),
        case(
            "output_transport",
            "output_destination_changed",
            json!({"outputs": [{"id": "y", "type": "syslog", "host": "a.example", "port": 6514, "transport": "tls"}]}),
            json!({"outputs": [{"id": "y", "type": "syslog", "host": "a.example", "port": 6514, "transport": "tcp"}]}),
        ),
        case(
            "output_email_tls",
            "output_destination_changed",
            json!({"outputs": [{"id": "m", "type": "email", "host": "smtp.example", "tls": "implicit", "from": "a@x", "to": ["b@x"]}]}),
            json!({"outputs": [{"id": "m", "type": "email", "host": "smtp.example", "tls": "starttls", "from": "a@x", "to": ["b@x"]}]}),
        ),
        case(
            "output_recipients",
            "output_destination_changed",
            json!({"outputs": [{"id": "m", "type": "email", "host": "smtp.example", "from": "a@x", "to": ["b@x"]}]}),
            json!({"outputs": [{"id": "m", "type": "email", "host": "smtp.example", "from": "a@x", "to": ["b@x", "c@y"]}]}),
        ),
        case(
            "pagerduty_default_ceiling",
            "output_ceiling_raised",
            json!({"outputs": [{"id": "p", "type": "pagerduty", "routing_key": "secret://a"}]}),
            json!({"outputs": [{"id": "p", "type": "pagerduty", "routing_key": "secret://a",
                "redaction": {"max_classification": "internal"}}]}),
        ),
        case(
            "unclassified_setting",
            "setting_unclassified",
            json!({}),
            json!({"runtime": {"brand_new_setting": true}}),
        ),
    ]
}

static ALL: LazyLock<Vec<(String, Class)>> = LazyLock::new(|| {
    let mut v: Vec<(String, Class)> = TABLE
        .iter()
        .chain(TABLE2.iter())
        .map(|(p, c)| ((*p).to_owned(), *c))
        .collect();
    for root in MAPPING_ROOTS {
        for (rel, c) in MAPPING_LEAVES {
            v.push((format!("{root}.{rel}"), *c));
        }
    }
    v
});

fn table() -> impl Iterator<Item = &'static (String, Class)> {
    ALL.iter()
}

fn matches(pattern: &str, path: &str) -> bool {
    fn go(p: &[&str], s: &[&str]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(&"**"), _) => go(&p[1..], s) || (!s.is_empty() && go(p, &s[1..])),
            (Some(a), Some(b)) => (*a == "*" || a == b) && go(&p[1..], &s[1..]),
            _ => false,
        }
    }
    let p: Vec<&str> = pattern.split('.').collect();
    let s: Vec<&str> = path.split('.').collect();
    go(&p, &s)
}

fn classify(path: &str) -> Option<Class> {
    table().find(|(p, _)| matches(p, path)).map(|(_, c)| *c)
}

fn concrete_leaves(v: &Value, norm: &str, conc: &str, out: &mut BTreeMap<String, (String, Value)>) {
    if OPAQUE.contains(&norm) {
        out.insert(conc.to_owned(), (norm.to_owned(), v.clone()));
        return;
    }
    match v {
        Value::Object(m) if m.is_empty() => {}
        Value::Array(a) if a.is_empty() => {}
        Value::Object(m) => {
            let named = NAMED_MAPS.contains(&norm);
            for (k, x) in m {
                concrete_leaves(
                    x,
                    &join(norm, if named { "*" } else { k }),
                    &join(conc, k),
                    out,
                );
            }
        }
        Value::Array(a) if a.iter().any(Value::is_object) => {
            for (i, x) in a.iter().enumerate() {
                let id = x
                    .get("id")
                    .and_then(Value::as_str)
                    .map_or_else(|| i.to_string(), str::to_owned);
                concrete_leaves(x, &format!("{norm}[]"), &format!("{conc}[{id}]"), out);
            }
        }
        _ => {
            out.insert(conc.to_owned(), (norm.to_owned(), v.clone()));
        }
    }
}

pub(super) fn unclassified_changes(current: &Value, proposed: &Value) -> Vec<String> {
    let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
    concrete_leaves(current, "", "", &mut a);
    concrete_leaves(proposed, "", "", &mut b);
    let mut out = BTreeSet::new();
    for (conc, (norm, v)) in &b {
        if a.get(conc).map(|(_, x)| x) != Some(v) && classify(norm).is_none() {
            out.insert(norm.clone());
        }
    }
    for (conc, (norm, _)) in &a {
        if !b.contains_key(conc) && classify(norm).is_none() {
            out.insert(norm.clone());
        }
    }
    out.into_iter().collect()
}

#[test]
fn every_setting_is_classified() {
    let leaves = leaves();
    // The walk reaches deep settings of every kind (a broken walk must not pass vacuously).
    for must in [
        "runtime.tenant",
        "sources[].default_classification",
        "sources[].accept_external_status",
        "sources[].trusted_for_context",
        "outputs[].deliver_likely_benign",
        "investigations.benign_disposition.enabled",
        "investigations.benign_disposition.magnitude_factor",
        "sources[].format.json.classification.field",
        "sources[].mapping.classification_attribute",
        "sources[].capture.classification",
        "outputs[].redaction.max_classification",
        "outputs[].min_severity",
        "packs.directory",
        "live_view.max_content_classification",
        "web.tail.role",
        "workers[].limits.allow_mandatory",
        "workers[].rlimits.memory_bytes",
        "worker_detectors[].sources",
        "inference.policies.*.allow_external",
        "inference.policies.*.max_classification.external-hosted",
        "inference.escalation.approval.cost_above_usd",
        "investigations.builtin_full_visibility",
        "investigations.pack_scopes.*",
        "secrets.grants[].destinations",
    ] {
        assert!(
            leaves.contains(must),
            "the schema walk misses {must}: {leaves:#?}"
        );
    }
    for (p, c) in table() {
        match c {
            Class::W(case) => assert!(!case.is_empty(), "{p}: a widening setting names its case"),
            Class::N(reason) => assert!(!reason.is_empty(), "{p}: a reason is required"),
        }
    }
    let unclassified: Vec<&String> = leaves.iter().filter(|l| classify(l).is_none()).collect();
    assert!(
        unclassified.is_empty(),
        "settings not classified as widening or not (add them to TABLE in \
         src/widening_schema.rs, with a case if they can widen): {unclassified:#?}"
    );
    let groups: Vec<&String> = table()
        .map(|(p, _)| p)
        .filter(|p| p.contains("**"))
        .collect();
    assert!(
        groups.is_empty(),
        "list every leaf, not a group: {groups:#?}"
    );
    let stale: Vec<String> = TABLE
        .iter()
        .chain(TABLE2.iter())
        .map(|(p, _)| (*p).to_owned())
        .filter(|p| !leaves.iter().any(|l| matches(p, l)))
        .chain(
            MAPPING_LEAVES
                .iter()
                .filter(|(rel, _)| {
                    !MAPPING_ROOTS
                        .iter()
                        .any(|r| leaves.iter().any(|l| matches(&format!("{r}.{rel}"), l)))
                })
                .map(|(rel, _)| format!("(mapping) {rel}")),
        )
        .collect();
    assert!(
        stale.is_empty(),
        "TABLE entries matching no setting: {stale:#?}"
    );
}

#[test]
fn the_catch_all_ignores_empty_sections_and_flags_unknown_settings() {
    assert!(unclassified_changes(&json!({}), &json!({"sources": [], "web": {}})).is_empty());
    assert!(unclassified_changes(&json!({"sources": []}), &json!({})).is_empty());
    assert_eq!(
        unclassified_changes(&json!({}), &json!({"runtime": {"brand_new": 1}})),
        ["runtime.brand_new"]
    );
    // A known setting is never reported as unclassified.
    assert!(
        unclassified_changes(
            &json!({}),
            &json!({"runtime": {"network_mode": "external"}})
        )
        .is_empty()
    );
}

#[test]
fn every_widening_setting_has_a_case_that_widens() {
    let cases = cases();
    let names: BTreeSet<&str> = cases.iter().map(|c| c.name).collect();
    assert_eq!(names.len(), cases.len(), "case names are unique");
    for (p, c) in table() {
        if let Class::W(name) = c {
            assert!(names.contains(name), "{p}: no case named {name}");
        }
    }
    for c in &cases {
        let w = widening(&c.before, &c.after);
        assert!(
            w.iter().any(|x| x.kind == c.kind),
            "case {}: expected a {} item, got {w:#?}",
            c.name,
            c.kind
        );
        assert!(
            widening(&c.before, &c.before).is_empty(),
            "case {}: an unchanged document widens",
            c.name
        );
    }
}

#[test]
fn the_maximal_document_does_not_widen_itself_and_removing_it_does_not_widen() {
    let d = maximal_document();
    assert!(widening(&d, &d).is_empty(), "{:#?}", widening(&d, &d));
    assert!(widening(&json!({}), &d).len() > 10);
}
