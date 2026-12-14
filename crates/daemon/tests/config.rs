//! Configuration loading and validation: the example loads, and each documented error case produces
//! a precise message.

mod common;

use std::path::{Path, PathBuf};

use sfd_daemon::config::{self, ConfigError, DaemonConfig, SourceTransport, StreamProvider};

fn example_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sfd.example.yaml")
}

const BASE: &str = r#"
runtime:
  tenant: acme
state:
  provider: sqlite
  path: ./data/state.db
stream:
  provider: in-process
"#;

fn load_text(text: &str) -> Result<config::LoadedConfig, ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("sfd.yaml");
    std::fs::write(&p, text).unwrap();
    config::load(&p)
}

fn err_text(text: &str) -> String {
    match load_text(text) {
        Ok(_) => panic!("configuration unexpectedly valid:\n{text}"),
        Err(e) => e.to_string(),
    }
}

fn with_sources(sources: &str) -> String {
    format!("{BASE}sources:{sources}")
}

#[test]
fn example_loads() {
    let loaded = config::load(&example_path()).expect("example config loads");
    let c = &loaded.config;
    assert_eq!(c.runtime.tenant, "acme");
    assert_eq!(c.stream.provider, StreamProvider::NatsJetstream);
    assert!(c.stream.managed);
    assert_eq!(c.sources.len(), 2);
    assert!(matches!(c.sources[0].transport, SourceTransport::Jsonl(_)));
    assert!(matches!(c.sources[1].transport, SourceTransport::Http(_)));
    assert!(c.state.path.is_absolute());
    assert!(c.state.path.starts_with(example_path().parent().unwrap()));
    assert_eq!(c.inactive_sections(), vec!["response"]);
    assert!(c.web.enabled);
    assert_eq!(c.outputs.len(), 1);
    assert_eq!(c.outputs[0].id.as_str(), "local-workflow");
    assert_eq!(
        c.outputs[0].route.min_severity,
        sfd_contracts::Severity::Medium
    );
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(
        report.contains("configured but not active in this build: response"),
        "{report}"
    );
    assert!(report.contains("local-network: jsonl"), "{report}");
}

#[test]
fn canonical_document_round_trips_and_validates() {
    let loaded = config::load(&example_path()).unwrap();
    let doc = loaded.config.to_document();
    let back = DaemonConfig::from_document(&doc).expect("document reads back");
    assert_eq!(back, loaded.config);
    assert_eq!(back.to_document(), doc);
    sfd_daemon::validate_document(&common::tenant(), &doc).expect("document validates");
    assert_eq!(
        doc["inference"]["providers"]["datacentre"]["credential_ref"],
        "secret://datacentre-api-key"
    );
}

#[test]
fn minimal_config_has_defaults() {
    let loaded = load_text(BASE).unwrap();
    let c = &loaded.config;
    assert!(c.sources.is_empty());
    assert!(c.inactive_sections().is_empty());
    assert_eq!(c.runtime.shutdown_drain.to_string(), "10s");
}

#[test]
fn unknown_top_level_key_is_an_error() {
    let e = err_text(&format!("{BASE}telemetry: {{}}\n"));
    assert!(e.contains("unknown field `telemetry`"), "{e}");
    assert!(e.contains("line"), "should carry a location: {e}");
}

#[test]
fn unknown_nested_key_names_its_path() {
    let e = err_text(&BASE.replace("  path: ./data/state.db", "  path: ./x.db\n  journal: wal"));
    assert!(e.contains("state"), "{e}");
    assert!(e.contains("unknown field `journal`"), "{e}");
}

#[test]
fn unknown_key_in_a_source_names_the_source() {
    let e = err_text(&with_sources(
        r#"
  - id: hook
    type: http
    lisen: 127.0.0.1:9000
    mapping: {kind: a.b, event_time: {field: ts}}
"#,
    ));
    assert!(e.contains("sources[0]"), "{e}");
    assert!(e.contains("source \"hook\""), "{e}");
    assert!(e.contains("unknown field `lisen`"), "{e}");
}

#[test]
fn unknown_key_deep_in_a_mapping_names_its_path() {
    let e = err_text(&with_sources(
        r#"
  - id: files
    type: jsonl
    path: ./in.jsonl
    format: {json: {kind: a.b, event_time: {field: ts, format: rfc3339}}}
"#,
    ));
    assert!(e.contains("format.json.event_time"), "{e}");
    assert!(e.contains("unknown field `format`"), "{e}");
}

#[test]
fn bad_tenant_id() {
    let e = err_text(&BASE.replace("tenant: acme", "tenant: Acme Corp"));
    assert!(e.contains("runtime.tenant"), "{e}");
    assert!(e.contains("invalid tenant id \"Acme Corp\""), "{e}");
}

#[test]
fn non_loopback_push_listener() {
    let e = err_text(&with_sources(
        r#"
  - id: hook
    type: http
    listen: 0.0.0.0:9000
    authentication: none
    mapping: {kind: a.b, event_time: {field: ts}}
"#,
    ));
    assert!(e.contains("sources[0] (http \"hook\")"), "{e}");
    assert!(
        e.contains("listen 0.0.0.0:9000 is not a loopback address"),
        "{e}"
    );
    assert!(e.contains("remove `authentication: none`"), "{e}");
    for auth in ["    authentication: service_token\n", ""] {
        let c = load_text(&with_sources(&format!(
            r#"
  - id: hook
    type: http
    listen: 0.0.0.0:9000
{auth}    mapping: {{kind: a.b, event_time: {{field: ts}}}}
"#
        )))
        .expect("a token-authenticated push source may listen beyond loopback");
        assert_eq!(
            c.config.sources[0].authentication,
            sfd_daemon::config::PushAuthentication::ServiceToken
        );
    }

    let e = err_text(&with_sources(
        r#"
  - id: otel
    type: otlp
    authentication: none
    grpc_listen: 10.1.2.3:4317
    http_listen: null
"#,
    ));
    assert!(
        e.contains("grpc_listen 10.1.2.3:4317 is not a loopback address"),
        "{e}"
    );
}

#[test]
fn duplicate_source_ids() {
    let e = err_text(&with_sources(
        r#"
  - id: same
    type: http
    listen: 127.0.0.1:9000
    mapping: {kind: a.b, event_time: {field: ts}}
  - id: same
    type: http
    listen: 127.0.0.1:9001
    mapping: {kind: a.b, event_time: {field: ts}}
"#,
    ));
    assert!(e.contains("sources[1]"), "{e}");
    assert!(e.contains("duplicate source id \"same\""), "{e}");
}

#[test]
fn unsupported_providers_and_types() {
    let e = err_text(&BASE.replace("provider: in-process", "provider: kafka"));
    assert!(e.contains("stream.provider"), "{e}");
    assert!(e.contains("unknown variant `kafka`"), "{e}");
    assert!(e.contains("nats-jetstream"), "{e}");

    let e = err_text(&BASE.replace("provider: sqlite", "provider: postgres"));
    assert!(e.contains("state.provider"), "{e}");
    assert!(e.contains("unknown variant `postgres`"), "{e}");

    let e = err_text(&with_sources(
        r#"
  - id: infra-metrics
    type: mqtt
    endpoint: http://mqtt.internal:9090
"#,
    ));
    assert!(e.contains("unsupported source type \"mqtt\""), "{e}");
    assert!(
        e.contains("jsonl, http, otlp, prometheus, syslog, kafka, nats"),
        "{e}"
    );

    let e = err_text(&BASE.replace("runtime:\n", "runtime:\n  deployment: distributed\n"));
    assert!(e.contains("unknown variant `distributed`"), "{e}");
}

#[test]
fn stream_endpoint_rules() {
    let e = err_text(&BASE.replace("provider: in-process", "provider: nats-jetstream"));
    assert!(e.contains("stream.endpoint is required"), "{e}");

    let e = err_text(&BASE.replace(
        "provider: in-process",
        "provider: nats-jetstream\n  endpoint: nats://10.0.0.5:4222\n  managed: true",
    ));
    assert!(e.contains("not a loopback address"), "{e}");

    let e = err_text(&BASE.replace(
        "provider: in-process",
        "provider: nats-jetstream\n  endpoint: nats://admin:hunter2@127.0.0.1:4222",
    ));
    assert!(e.contains("contains credentials"), "{e}");
    assert!(
        !e.contains("hunter2"),
        "the password must not be echoed: {e}"
    );
}

#[test]
fn secrets_must_be_references() {
    let e = err_text(&format!(
        "{BASE}inference:\n  providers:\n    hosted:\n      credential_ref: sk-plaintext\n"
    ));
    assert!(
        e.contains("inference.providers.hosted.credential_ref"),
        "{e}"
    );
    assert!(e.contains("secret:// reference"), "{e}");

    load_text(&BASE.replace(
        "provider: in-process",
        "provider: nats-jetstream\n  endpoint: nats://127.0.0.1:4222\n  credential_ref: secret://nats\negress: {allow: [{host: 127.0.0.1, ports: [4222], class: loopback, transports: [nats], allow_plaintext: true}]}",
    ))
    .expect("credential reference accepted");
    let e = err_text(&BASE.replace(
        "provider: in-process",
        "provider: nats-jetstream\n  endpoint: nats://127.0.0.1:4222\n  managed: true\n  credential_ref: secret://nats",
    ));
    assert!(e.contains("cannot be used with `managed: true`"), "{e}");
    let e = err_text(&format!(
        "{BASE}outputs:\n  - id: hook\n    type: webhook\n    endpoint: http://127.0.0.1:9000/x\n    signing_secrets: [hunter2hunter2hunter2]\negress: {{allow: [{{host: 127.0.0.1, ports: [9000], class: loopback}}]}}\n"
    ));
    assert!(e.contains("signing_secrets"), "{e}");
    assert!(e.contains("secret://"), "{e}");
    assert!(
        !e.contains("hunter2"),
        "the plaintext must not be echoed: {e}"
    );
}

#[test]
fn environment_substitution_is_rejected_visibly() {
    let e = err_text(&BASE.replace("./data/state.db", "${SFD_DATA}/state.db"));
    assert!(e.contains("state.path"), "{e}");
    assert!(e.contains("environment substitution"), "{e}");
}

#[test]
fn bad_durations_and_classifications() {
    let e = err_text(&BASE.replace("runtime:\n", "runtime:\n  shutdown_drain: 10\n"));
    assert!(e.contains("runtime.shutdown_drain"), "{e}");
    assert!(e.contains("duration"), "{e}");

    let e = err_text(&with_sources(
        r#"
  - id: hook
    type: http
    listen: 127.0.0.1:9000
    default_classification: secret
    mapping: {kind: a.b, event_time: {field: ts}}
"#,
    ));
    assert!(e.contains("default_classification"), "{e}");
    assert!(e.contains("unknown variant `secret`"), "{e}");
}

#[test]
fn several_problems_are_reported_together() {
    let text = with_sources(
        r#"
  - id: a
    type: http
    listen: 0.0.0.0:9000
    authentication: none
    mapping: {kind: a.b, event_time: {field: ts}}
  - id: a
    type: http
    listen: 127.0.0.1:9001
    mapping: {kind: a.b, event_time: {field: ts}}
"#,
    )
    .replace("tenant: acme", "tenant: BAD");
    match load_text(&text) {
        Err(ConfigError::Invalid { errors, .. }) => {
            assert_eq!(errors.len(), 3, "{errors:#?}");
        }
        other => panic!("expected invalid configuration, got {other:?}"),
    }
}

#[test]
fn inactive_sections_are_reported_by_name() {
    let loaded = load_text(&format!(
        "{BASE}web: {{enabled: true}}\nresponse: {{automatic_remediation: false}}\ninvestigations: {{max_concurrent: 4}}\n"
    ))
    .unwrap();
    assert_eq!(loaded.config.inactive_sections(), vec!["response"]);
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(
        report.contains("configured but not active in this build: response"),
        "{report}"
    );
}

#[test]
fn missing_file_is_an_io_error() {
    let e = config::load(Path::new("/nonexistent/sfd.yaml")).unwrap_err();
    assert!(matches!(e, ConfigError::Io { .. }), "{e}");
    assert!(e.to_string().contains("/nonexistent/sfd.yaml"));
}

#[test]
fn show_messages() {
    for text in [
        format!("{BASE}telemetry: {{}}\n"),
        BASE.replace("tenant: acme", "tenant: Acme Corp"),
        BASE.replace("provider: in-process", "provider: kafka"),
        with_sources(
            "\n  - id: hook\n    type: http\n    lisen: 127.0.0.1:9000\n    mapping: {kind: a.b, event_time: {field: ts}}\n",
        ),
        with_sources(
            "\n  - id: f\n    type: jsonl\n    path: x\n    format: {json: {kind: a.b, event_time: {field: ts, format: rfc3339}}}\n",
        ),
    ] {
        common::loud(&format!("--- {}", err_text(&text)));
    }
}

fn with_output(output: &str, egress: &str) -> String {
    format!("{BASE}outputs:{output}egress:{egress}")
}

const HOOK: &str = r#"
  - id: hook
    type: webhook
    endpoint: http://127.0.0.1:9000/findings
    signing_secrets: [secret://hook-signing]
"#;

const LOOPBACK_9000: &str = "\n  allow: [{host: 127.0.0.1, ports: [9000], class: loopback}]\n";

#[test]
fn outputs_load_with_routing_keys() {
    let loaded = load_text(&with_output(
        &HOOK.replace(
            "    signing_secrets",
            "    min_severity: high\n    types: [x.y]\n    events: [finding.created]\n    deliver_preliminary: false\n    signing_secrets",
        ),
        LOOPBACK_9000,
    ))
    .unwrap();
    let o = &loaded.config.outputs[0];
    assert_eq!(o.route.min_severity, sfd_contracts::Severity::High);
    assert_eq!(o.route.types.len(), 1);
    assert!(!o.route.deliver_preliminary);
    assert_eq!(o.route.min_severity, sfd_contracts::Severity::High);
    let doc = loaded.config.to_document();
    assert_eq!(
        doc["outputs"][0]["signing_secrets"][0],
        "secret://hook-signing"
    );
    assert_eq!(doc["outputs"][0]["deliver_preliminary"], false);
    assert_eq!(DaemonConfig::from_document(&doc).unwrap(), loaded.config);
}

#[test]
fn unsupported_output_type() {
    let e = err_text(&with_output(
        "\n  - id: chat\n    type: carrier-pigeon\n    channel: '#sec'\n",
        LOOPBACK_9000,
    ));
    assert!(e.contains("output \"chat\""), "{e}");
    assert!(
        e.contains("output type \"carrier-pigeon\" is not supported in this build"),
        "{e}"
    );
    assert!(
        e.contains("supported: webhook, slack, otlp, pagerduty"),
        "{e}"
    );
}

#[test]
fn unknown_key_in_an_output() {
    let e = err_text(&with_output(
        &HOOK.replace("    signing_secrets", "    endpont: x\n    signing_secrets"),
        LOOPBACK_9000,
    ));
    assert!(e.contains("unknown field `endpont`"), "{e}");
}

#[test]
fn webhook_without_signing_secret() {
    let e = err_text(&with_output(
        "\n  - id: hook\n    type: webhook\n    endpoint: http://127.0.0.1:9000/findings\n    signing_secrets: []\n",
        LOOPBACK_9000,
    ));
    assert!(e.contains("signing_secrets"), "{e}");
    assert!(e.contains("at least one signing secret"), "{e}");
}

#[test]
fn egress_not_allowlisted_is_refused() {
    let e = err_text(&with_output(HOOK, " {allow: []}\n"));
    assert!(e.contains("outputs[0] (webhook \"hook\")"), "{e}");
    assert!(e.contains("refused by the egress policy"), "{e}");
    assert!(e.contains("egress.allow"), "{e}");
    let e = err_text(&with_output(
        HOOK,
        "\n  allow: [{host: 127.0.0.1, ports: [9001], class: loopback}]\n",
    ));
    assert!(e.contains("refused by the egress policy"), "{e}");
}

#[test]
fn local_only_refuses_public_even_if_allowlisted() {
    let public = "\n  - id: saas\n    type: webhook\n    endpoint: https://hooks.example.com/sfd\n    signing_secrets: [secret://saas]\n";
    let allow = "\n  allow: [{host: hooks.example.com, class: public}]\n";
    let e = err_text(&with_output(public, allow));
    assert!(e.contains("refused by the egress policy"), "{e}");
    assert!(
        e.contains("local-only") || e.contains("network_mode"),
        "{e}"
    );
    let text =
        with_output(public, allow).replace("runtime:\n", "runtime:\n  network_mode: external\n");
    load_text(&text).expect("external mode permits an allowlisted public destination");
}

#[test]
fn routing_to_a_pack_that_is_not_enabled() {
    let e = err_text(&with_output(
        &HOOK.replace(
            "    signing_secrets",
            "    packs: [network-security]\n    signing_secrets",
        ),
        LOOPBACK_9000,
    ));
    assert!(
        e.contains("routes pack \"network-security\", which is not enabled"),
        "{e}"
    );
}

#[test]
fn duplicate_outputs_and_packs() {
    let e = err_text(&with_output(
        &format!("{HOOK}{}", &HOOK[1..]),
        LOOPBACK_9000,
    ));
    assert!(e.contains("routed twice") || e.contains("hook"), "{e}");
    let e = err_text(&format!("{BASE}packs:\n  - id: a\n  - id: a\n"));
    assert!(e.contains("pack \"a\" is listed twice"), "{e}");
}

#[test]
fn packs_section_accepts_both_shapes() {
    let a = load_text(&format!("{BASE}packs:\n  - id: network-security\n")).unwrap();
    let p = a.config.packs.as_ref().unwrap();
    assert!(p.directory.ends_with("packs"));
    assert_eq!(p.enabled[0].id, "network-security");
    let b = load_text(&format!(
        "{BASE}packs:\n  directory: ./my-packs\n  enabled: [{{id: network-security}}]\n"
    ))
    .unwrap();
    assert!(
        b.config
            .packs
            .as_ref()
            .unwrap()
            .directory
            .ends_with("my-packs")
    );
    let e = err_text(&format!("{BASE}packs:\n  dir: x\n"));
    assert!(e.contains("unknown field `dir`"), "{e}");
}

#[test]
fn source_expected_flag() {
    let text = with_sources(
        r#"
  - id: quiet
    type: http
    listen: 127.0.0.1:9000
    expected: false
    mapping: {kind: a.b, event_time: {field: ts}}
  - id: busy
    type: http
    listen: 127.0.0.1:9001
    mapping: {kind: a.b, event_time: {field: ts}}
"#,
    );
    let loaded = load_text(&text).unwrap();
    let pc = loaded.config.pipeline_config(common::tenant());
    let expected: Vec<&str> = pc.expected_sources.iter().map(|s| s.as_str()).collect();
    assert_eq!(expected, vec!["busy"]);
    let e = err_text(&text.replace("expected: false", "expected: maybe"));
    assert!(e.contains("`expected` must be true or false"), "{e}");
}

#[test]
fn deployment_id_rules() {
    load_text(&BASE.replace("runtime:\n", "runtime:\n  deployment_id: lab-1\n")).unwrap();
    let e = err_text(&BASE.replace("runtime:\n", "runtime:\n  deployment_id: 'lab 1'\n"));
    assert!(e.contains("runtime.deployment_id"), "{e}");
}

#[test]
fn web_beyond_loopback_requires_tls() {
    let e = err_text(&format!(
        "{BASE}web: {{enabled: true, listen: \"0.0.0.0:8443\"}}\n"
    ));
    assert!(
        e.contains("web.listen 0.0.0.0:8443 is not a loopback address"),
        "{e}"
    );
    assert!(e.contains("requires TLS"), "{e}");
    assert!(e.contains("web.tls: {cert_file"), "{e}");
    let ok = load_text(&format!(
        "{BASE}web: {{enabled: true, listen: \"0.0.0.0:8443\", tls: {{cert_file: tls/cert.pem, key_file: tls/key.pem}}}}\n"
    ))
    .expect("TLS listener accepted");
    let tls = ok.config.web.tls.as_ref().unwrap();
    assert!(tls.cert_file.is_absolute() && tls.cert_file.ends_with("tls/cert.pem"));
    let off = load_text(&format!(
        "{BASE}web: {{enabled: false, listen: \"0.0.0.0:8443\"}}\n"
    ))
    .unwrap();
    assert!(!off.config.web.enabled);
}

#[test]
fn web_defaults_and_refusals() {
    let c = load_text(&format!("{BASE}web: {{enabled: true}}\n"))
        .unwrap()
        .config;
    assert_eq!(c.web.listen.to_string(), "127.0.0.1:8081");
    assert!(c.inactive_sections().is_empty());
    let e = err_text(&format!(
        "{BASE}web: {{enabled: true, authentication: none}}\n"
    ));
    assert!(e.contains("web.authentication"), "{e}");
    assert!(e.contains("required"), "{e}");
    let e = err_text(&format!(
        "{BASE}web: {{enabled: true, setup_token: plaintext-token-value}}\n"
    ));
    assert!(e.contains("web.setup_token"), "{e}");
    assert!(!e.contains("plaintext-token-value"), "{e}");
    let e = err_text(&format!(
        "{BASE}web: {{enabled: true, session: {{idle: 10s}}}}\n"
    ));
    assert!(e.contains("web.session.idle"), "{e}");
    let e = err_text(&format!(
        "{BASE}web: {{enabled: true, password: {{memory_kib: 1024, iterations: 1, parallelism: 1}}}}\n"
    ));
    assert!(e.contains("below the floor"), "{e}");
}

#[test]
fn slack_and_otlp_outputs_are_validated() {
    let egress = "\n  allow:\n    - {host: 127.0.0.1, ports: [9000, 4318], class: loopback}\n";
    let ok = load_text(&with_output(
        "\n  - id: chat\n    type: slack\n    token: secret://slack-bot\n    channel: C0123456789\n    api_base: http://127.0.0.1:9000/api\n    min_severity: high\n  - id: collector\n    type: otlp\n    endpoint: http://127.0.0.1:4318\n    headers: {authorization: secret://collector-auth}\n",
        egress,
    ))
    .expect("slack and otlp outputs load");
    let c = &ok.config;
    assert_eq!(c.outputs.len(), 2);
    assert_eq!(c.outputs[0].kind, "slack");
    assert_eq!(
        c.outputs[0].route.min_severity,
        sfd_contracts::Severity::High
    );
    assert_eq!(c.outputs[1].kind, "otlp");
    // A plaintext token is refused by field, never echoed.
    let e = err_text(&with_output(
        "\n  - id: chat\n    type: slack\n    token: xoxb-plaintext-secret\n    channel: C0123456789\n    api_base: http://127.0.0.1:9000/api\n",
        egress,
    ));
    assert!(
        e.contains("outputs[0] (slack \"chat\"): token must be a secret:// reference"),
        "{e}"
    );
    assert!(!e.contains("xoxb-plaintext-secret"), "{e}");
    let e = err_text(&with_output(
        "\n  - id: collector\n    type: otlp\n    endpoint: http://127.0.0.1:4318\n    headers: {authorization: Bearer-abc123}\n",
        egress,
    ));
    assert!(
        e.contains("headers.authorization must be a secret:// reference"),
        "{e}"
    );
    assert!(!e.contains("Bearer-abc123"), "{e}");
    let e = err_text(&with_output(
        "\n  - id: chat\n    type: slack\n    token: secret://t\n",
        egress,
    ));
    assert!(e.contains("outputs[0] (slack \"chat\")"), "{e}");
    assert!(e.contains("channel"), "{e}");
    let e = err_text(&with_output(
        "\n  - id: collector\n    type: otlp\n    endpoint: http://127.0.0.1:4318\n    colour: blue\n",
        egress,
    ));
    assert!(e.contains("colour"), "{e}");
    let e = err_text(&with_output(
        "\n  - id: collector\n    type: otlp\n    endpoint: http://10.9.9.9:4318\n",
        egress,
    ));
    assert!(e.contains("refused by the egress policy"), "{e}");
}

const PROMETHEUS: &str = r#"
  - id: infra-metrics
    type: prometheus
    mode: federated
    endpoint: http://127.0.0.1:9090
    entity_labels: {host: instance}
"#;

#[test]
fn federated_prometheus_is_a_query_source_not_an_expected_one() {
    let text = format!(
        "{}{}egress:\n  allow: [{{host: 127.0.0.1, ports: [9090], class: loopback}}]\n",
        with_sources(PROMETHEUS),
        common::jsonl_source("events", Path::new("./inputs/x.jsonl"))
    );
    let c = load_text(&text).expect("federated prometheus loads").config;
    assert_eq!(c.sources.len(), 2);
    assert!(matches!(
        c.sources[0].transport,
        SourceTransport::Prometheus(_)
    ));
    assert!(!c.sources[0].is_event_source());
    let p = c.pipeline_config(common::tenant());
    let expected: Vec<String> = p.expected_sources.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        expected,
        vec!["events"],
        "a query provider is never expected to send events"
    );
    let report = sfd_daemon::cli::describe(&load_text(&text).unwrap());
    assert!(report.contains("infra-metrics"), "{report}");
    let e = err_text(&format!(
        "{}egress:\n  allow: [{{host: 127.0.0.1, ports: [9090], class: loopback}}]\n",
        with_sources(&PROMETHEUS.replace("federated", "scrape"))
    ));
    assert!(e.contains("infra-metrics"), "{e}");
    assert!(e.contains("federated"), "{e}");
    let e = err_text(&format!(
        "{}egress:\n  allow: [{{host: 127.0.0.1, ports: [9090], class: loopback}}]\n",
        with_sources(&format!("{PROMETHEUS}    expected: true\n"))
    ));
    assert!(e.contains("expected"), "{e}");
    let e = err_text(&with_sources(PROMETHEUS));
    assert!(e.contains("egress"), "{e}");
}

#[test]
fn api_listener_source_rules() {
    let src = r#"
  - id: api-events
    type: http
    listen: api
    mapping: {kind: a.b, event_time: {field: ts}}
"#;
    let e = err_text(&with_sources(src));
    assert!(e.contains("web.enabled"), "{e}");
    let ok = load_text(&format!("{}web: {{enabled: true}}\n", with_sources(src))).unwrap();
    assert!(ok.config.sources[0].api_listener);
    let e = err_text(&format!(
        "{}web: {{enabled: true}}\n",
        with_sources(&format!(
            "{src}{}",
            src.replace("api-events", "api-events-2")
        ))
    ));
    assert!(e.contains("listen: api"), "{e}");
}

#[test]
fn otlp_presets() {
    let c = load_text(&with_sources(
        "\n  - id: otel\n    type: otlp\n    preset: packs\n",
    ))
    .expect("preset accepted")
    .config;
    let kinds = c.available_kinds_given(&Default::default());
    assert!(
        kinds.len() > 3,
        "the packs preset declares fixed kinds: {kinds:?}"
    );
    let doc = c.to_document();
    assert_eq!(doc["sources"][0]["preset"], "packs");
    assert_eq!(DaemonConfig::from_document(&doc).unwrap(), c);
    let e = err_text(&with_sources(
        "\n  - id: otel\n    type: otlp\n    preset: everything\n",
    ));
    assert!(e.contains("unknown OTLP preset \"everything\""), "{e}");
    assert!(e.contains("packs, ai_operations"), "{e}");
    let e = err_text(&with_sources(
        "\n  - id: j\n    type: jsonl\n    path: /tmp/x\n    preset: packs\n    mapping: {kind: a.b, event_time: {field: ts}}\n",
    ));
    assert!(e.contains("`preset` applies to otlp sources only"), "{e}");
}

#[test]
fn jsonl_source_paths_are_confined() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/key"), "s3cret").unwrap();
    std::fs::write(outside.path().join("other.jsonl"), "{}\n").unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("other.jsonl"),
        dir.path().join("link.jsonl"),
    )
    .unwrap();
    let source = |path: &str| {
        format!(
            "{BASE}secrets: {{directory: ./secrets, env_prefix: null}}\nsources:\n  - id: f\n    type: jsonl\n    path: {path}\n    format: {{json: {{kind: a.b, event_time: {{field: ts}}}}}}\n"
        )
    };
    let load = |text: &str| {
        let p = dir.path().join("sfd.yaml");
        std::fs::write(&p, text).unwrap();
        config::load(&p).map(|_| ()).map_err(|e| e.to_string())
    };
    load(&source("./inputs/a.jsonl")).expect("inside the deployment directory");
    let e = load(&source(
        &outside.path().join("other.jsonl").display().to_string(),
    ))
    .unwrap_err();
    assert!(e.contains("outside the deployment directory"), "{e}");
    let e = load(&source("./secrets/key")).unwrap_err();
    assert!(e.contains("secrets directory"), "{e}");
    let e = load(&source("./link.jsonl")).unwrap_err();
    assert!(e.contains("symbolic link"), "{e}");
    let allowed = source(&outside.path().join("other.jsonl").display().to_string()).replace(
        "tenant: acme",
        &format!(
            "tenant: acme\n  source_directories: [{}]",
            outside.path().display()
        ),
    );
    load(&allowed).expect("listed in runtime.source_directories");
}

#[test]
fn capture_paths_are_checked_on_real_paths() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("data")).unwrap();
    std::fs::write(dir.path().join("data/state.db"), "").unwrap();
    std::os::unix::fs::symlink(dir.path().join("data"), dir.path().join("data/captures")).unwrap();
    let source = |path: &str| {
        format!(
            "{BASE}sources:\n  - id: sl\n    type: syslog\n    expected: false\n    udp: 127.0.0.1:5514\n    capture: {{path: {path}}}\n"
        )
    };
    let load = |text: &str| {
        let p = dir.path().join("sfd.yaml");
        std::fs::write(&p, text).unwrap();
        config::load(&p).map(|_| ()).map_err(|e| e.to_string())
    };
    let e = load(&source("captures/state.db")).unwrap_err();
    assert!(e.contains("capture.path"), "{e}");
    let e = load(&source("state.db")).unwrap_err();
    assert!(
        e.contains("captures/"),
        "the data directory root is not for captures: {e}"
    );
}

#[test]
fn reserved_escalation_roles_are_refused() {
    let e = err_text(&format!(
        "{BASE}inference:\n  providers:\n    local: {{type: superfluid, endpoint: \"http://127.0.0.1:8453\", trust_zone: local, enabled: true}}\n  roles:\n    sfd-esc-deep: {{primary: {{provider: local, model: big}}, requires: [generation]}}\negress: {{allow: [{{host: 127.0.0.1, ports: [8453], class: loopback}}]}}\n"
    ));
    assert!(e.contains("reserved"), "{e}");
}

#[test]
fn config_check_prints_the_needed_secret_grants() {
    let base = format!(
        "{BASE}outputs:\n  - id: hook\n    type: webhook\n    endpoint: http://127.0.0.1:9000/findings\n    signing_secrets: [secret://hook-signing]\negress: {{allow: [{{host: 127.0.0.1, ports: [9000], class: loopback}}]}}\n"
    );
    let loaded = load_text(&format!("{base}secrets: {{directory: ./secrets}}\n")).unwrap();
    let needed = loaded.config.needed_grants();
    assert_eq!(needed.len(), 1, "{needed:?}");
    assert_eq!(needed[0].consumer, "output:hook");
    assert_eq!(
        needed[0].destination.as_deref(),
        Some("http://127.0.0.1:9000")
    );
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(
        report.contains("SECRET GRANTS MISSING")
            && report.contains(
                "- {secret: secret://hook-signing, consumers: [output:hook], destinations: [http://127.0.0.1:9000]}"
            ),
        "{report}"
    );
    let granted = load_text(&format!(
        "{base}secrets:\n  directory: ./secrets\n  grants: [{{secret: secret://hook-signing, consumers: [output:hook], destinations: [http://127.0.0.1:9000]}}]\n"
    ))
    .unwrap();
    assert!(granted.config.missing_grants().is_empty());
    assert!(!sfd_daemon::cli::describe(&granted).contains("SECRET GRANTS MISSING"));
}

#[test]
fn future_skew_budgets_and_id_dedupe_map_to_the_pipeline() {
    let text = format!(
        "{}pipeline:\n  max_future_skew: 2m\n  processor_time_budget: 15s\n  batch_time_budget: none\n",
        with_sources(
            r#"
  - id: push
    type: http
    listen: 127.0.0.1:9000
    max_future_skew: 30s
    mapping: {kind: a.b, event_time: {field: ts}}
  - id: files
    type: jsonl
    path: ./in.jsonl
    format: {json: {kind: a.c, event_time: {field: ts}}}
  - id: files-deduped
    type: jsonl
    path: ./in2.jsonl
    id_dedupe: 6h
    format: {json: {kind: a.c, event_time: {field: ts}}}
  - id: otel
    type: otlp
    http_listen: 127.0.0.1:4318
    grpc_listen: null
    id_dedupe: none
"#
        )
    );
    let loaded = load_text(&text).expect("valid");
    let c = &loaded.config;
    let pc = c.pipeline_config(sfd_contracts::TenantId::new("acme").unwrap());
    let sid = |s: &str| sfd_contracts::SourceId::new(s).unwrap();
    assert_eq!(pc.max_future_skew, std::time::Duration::from_secs(120));
    assert_eq!(
        pc.max_future_skew_per_source.get(&sid("push")),
        Some(&std::time::Duration::from_secs(30))
    );
    assert_eq!(pc.max_future_skew_per_source.get(&sid("files")), None);
    assert_eq!(
        pc.processor_time_budget,
        Some(std::time::Duration::from_secs(15))
    );
    assert_eq!(pc.batch_time_budget, None);
    assert_eq!(
        pc.duplicate_suppression,
        sfd_core::DuplicateSuppression::StreamPosition
    );
    assert_eq!(pc.id_dedupe_default, None);
    assert_eq!(
        pc.id_dedupe_per_source.get(&sid("push")),
        Some(&std::time::Duration::from_secs(3600)),
        "push sources: 1 h by default"
    );
    assert_eq!(
        pc.id_dedupe_per_source.get(&sid("files")),
        None,
        "pull: off"
    );
    assert_eq!(
        pc.id_dedupe_per_source.get(&sid("files-deduped")),
        Some(&std::time::Duration::from_secs(6 * 3600))
    );
    assert_eq!(pc.id_dedupe_per_source.get(&sid("otel")), None, "opted out");
    let push = c.sources[0].clone();
    assert_eq!(push.future_skew(&c.pipeline).as_secs(), 30);
    let files = &c.sources[1];
    assert_eq!(files.future_skew(&c.pipeline).as_secs(), 120);
    let doc = c.to_document();
    assert_eq!(doc["sources"][0]["max_future_skew"], "30s");
    assert_eq!(doc["sources"][3]["id_dedupe"], "none");
    assert!(doc["pipeline"].get("id_dedupe").is_none(), "{doc}");
    let back = config::DaemonConfig::from_document(&doc).unwrap();
    assert_eq!(&back, c);

    let e = err_text(&with_sources(
        r#"
  - id: push
    type: http
    listen: 127.0.0.1:9000
    mapping: {kind: a.b, event_time: {field: ts}, limits: {max_future_skew_secs: 60}}
"#,
    ));
    assert!(
        e.contains("contradicts the deployment's future-event bound"),
        "{e}"
    );
    let e = err_text(&format!("{BASE}pipeline:\n  max_future_skew: 1500ms\n"));
    assert!(e.contains("pipeline.max_future_skew"), "{e}");
    let e = err_text(&format!(
        "{BASE}pipeline:\n  processor_time_budget: 40s\n  batch_time_budget: 30s\n"
    ));
    assert!(e.contains("batch_time_budget"), "{e}");
    let e = err_text(&format!("{BASE}pipeline:\n  processor_time_budget: 5s\n"));
    assert!(e.contains("intelligence stage"), "{e}");
    let e = err_text(&format!("{BASE}pipeline:\n  processor_hard_ceiling: 20s\n"));
    assert!(e.contains("processor_hard_ceiling must exceed"), "{e}");
    let c = load_text(&format!(
        "{BASE}pipeline:\n  processor_hard_ceiling: 300s\n  hard_ceiling_action: report\n"
    ))
    .expect("valid")
    .config;
    let pc = c.pipeline_config(sfd_contracts::TenantId::new("acme").unwrap());
    assert_eq!(
        pc.processor_hard_ceiling,
        Some(std::time::Duration::from_secs(300))
    );
    assert_eq!(pc.hard_ceiling_action, sfd_core::HardCeilingAction::Report);
    let e = err_text(&format!("{BASE}pipeline:\n  id_dedupe: {{push: 90d}}\n"));
    assert!(e.contains("pipeline.id_dedupe.push"), "{e}");
}

#[test]
fn one_future_skew_setting_reaches_ingest_pipeline_and_detection() {
    let packs = common_packs_dir();
    let base = format!(
        "{}packs:\n  directory: {packs}\n  enabled: [{{id: network-security}}]\n",
        with_sources(
            r#"
  - id: dns
    type: jsonl
    path: ./dns.jsonl
    format: {json: {kind: dns.query, event_time: {field: ts}}}
  - id: flows
    type: jsonl
    path: ./conn.jsonl
    max_future_skew: 30s
    format: {json: {kind: network.flow, event_time: {field: ts}}}
"#
        )
    );
    let unset = load_text(&base).expect("valid").config;
    assert_eq!(unset.pipeline.future_skew().get().as_secs(), 300);
    let p = unset.detection_future_skew();
    assert_eq!(p.default, None);
    let flow = sfd_contracts::EventKind::new("network.flow").unwrap();
    assert_eq!(p.per_kind.get(&flow).map(|d| d.0), Some(30_000));
    let loaded = sfd_daemon::packs::load_runtime(&unset);
    assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);

    let set = load_text(&format!("{base}pipeline: {{max_future_skew: 2m}}\n"))
        .expect("valid")
        .config;
    let pc = set.pipeline_config(sfd_contracts::TenantId::new("acme").unwrap());
    assert_eq!(pc.max_future_skew.as_secs(), 120, "pipeline");
    assert_eq!(
        set.sources[0].future_skew(&set.pipeline).as_secs(),
        120,
        "ingest"
    );
    assert_eq!(
        set.sources[1].future_skew(&set.pipeline).as_secs(),
        30,
        "ingest override"
    );
    let p = set.detection_future_skew();
    assert_eq!(p.default.map(|d| d.0), Some(120_000), "detection default");
    let loaded = sfd_daemon::packs::load_runtime(&set);
    assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);
    assert!(
        !loaded.future_skew_version_changes.is_empty(),
        "a deployment bound changes the windowed detectors' versions"
    );

    // A wider deployment bound never loosens a detector (a pack's bound, or detection's default, is
    // kept when smaller): no error, compiled as before.
    let wide = load_text(&format!("{base}pipeline: {{max_future_skew: 7d}}\n"))
        .expect("valid")
        .config;
    let loaded = sfd_daemon::packs::load_runtime(&wide);
    assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);
}

fn common_packs_dir() -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packs")
        .display()
        .to_string()
}

#[test]
fn setup_token_ttl_is_not_mistaken_for_a_credential() {
    let c = load_text(&format!(
        "{BASE}web: {{enabled: true, setup_token_ttl: 24h}}\n"
    ))
    .expect("a duration under setup_token_ttl is accepted");
    assert!(c.config.to_document()["web"].is_object());
    let e = err_text(&format!(
        "{BASE}web: {{enabled: true, setup_token: hunter2}}\n"
    ));
    assert!(e.contains("secret://"), "{e}");
}

fn example_with_rule_limits(
    rule_limits: Option<&str>,
) -> (tempfile::TempDir, config::LoadedConfig) {
    let packs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let mut text = std::fs::read_to_string(example_path()).unwrap().replace(
        "../../../packs",
        &packs.canonicalize().unwrap().display().to_string(),
    );
    if let Some(l) = rule_limits {
        text = text.replace(
            "  recommended_routes: {mode: ignore}",
            &format!("  recommended_routes: {{mode: ignore}}\n  rule_limits: {l}"),
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("sfd.yaml");
    std::fs::write(&p, text).unwrap();
    let loaded = config::load(&p).expect("config loads");
    (dir, loaded)
}

#[tokio::test]
async fn packs_rule_limits_cap_every_pack() {
    let (_d, loaded) = example_with_rule_limits(None);
    let packs = sfd_daemon::packs::load_runtime(&loaded.config);
    assert!(packs.errors.is_empty(), "{:?}", packs.errors);
    assert!(
        loaded.config.to_document()["packs"]
            .get("rule_limits")
            .is_none(),
        "{}",
        loaded.config.to_document()["packs"]
    );
    let (text, _) = sfd_daemon::ops::check_report_with(&loaded, true).await;
    assert!(
        text.contains("rule limits") && text.contains("max_cost"),
        "{text}"
    );
    // A ceiling the network-security pack's CEL conditions do not fit under.
    let (_d, loaded) = example_with_rule_limits(Some("{max_expression_bytes: 10}"));
    assert_eq!(
        loaded.config.to_document()["packs"]["rule_limits"]["max_expression_bytes"],
        10
    );
    let packs = sfd_daemon::packs::load_runtime(&loaded.config);
    assert!(
        packs
            .errors
            .iter()
            .any(|e| e.starts_with("packs.rule_limits:") && e.contains("dns-rules")),
        "{:?}",
        packs.errors
    );
    let (text, problems) = sfd_daemon::ops::check_report_with(&loaded, true).await;
    assert!(text.contains("max_expression_bytes: 10"), "{text}");
    assert!(
        problems.iter().any(|p| p.contains("packs.rule_limits")),
        "{problems:?}"
    );
    let packs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let text = format!(
        "{BASE}packs:\n  directory: {}\n  enabled: []\n  rule_limits: {{max_nesting: 1000}}\n",
        packs.display()
    );
    let Err(e) = load_text(&text) else {
        panic!("a rule limit above the hard ceiling is refused")
    };
    let e = e.to_string();
    assert!(e.contains("packs.rule_limits"), "{e}");
}

#[test]
fn egress_decision_does_not_depend_on_rule_order() {
    for rules in [
        "[{host: 127.0.0.1, ports: [38637], class: loopback}, {host: 127.0.0.1, ports: [8453], class: loopback}]",
        "[{host: 127.0.0.1, ports: [8453], class: loopback}, {host: 127.0.0.1, ports: [38637], class: loopback}]",
    ] {
        let c = load_text(&format!("{BASE}egress: {{allow: {rules}}}\n"))
            .expect("valid")
            .config;
        let guard = sfd_daemon::wiring::egress_guard(&c).unwrap();
        for port in [8453u16, 38637] {
            assert!(
                guard.check(&format!("http://127.0.0.1:{port}/x")).is_ok(),
                "{rules}: port {port}"
            );
        }
        assert!(guard.check("http://127.0.0.1:9/x").is_err(), "{rules}");
    }
}

#[test]
fn one_future_bound_reaches_seven_places_and_a_source_only_tightens_it() {
    let packs = common_packs_dir();
    let sources = |flows_skew: &str| {
        format!(
            "{}packs:\n  directory: {packs}\n  enabled: [{{id: network-security}}]\npipeline: {{max_future_skew: 2m}}\n",
            with_sources(&format!(
                r#"
  - id: dns
    type: jsonl
    path: ./dns.jsonl
    format: {{json: {{kind: dns.query, event_time: {{field: ts}}}}}}
  - id: flows
    type: jsonl
    path: ./conn.jsonl{flows_skew}
    format: {{json: {{kind: network.flow, event_time: {{field: ts}}}}}}
"#
            ))
        )
    };
    let c = load_text(&sources("\n    max_future_skew: 30s"))
        .expect("valid")
        .config;
    let two_min = std::time::Duration::from_secs(120);
    let sid = |s: &str| sfd_contracts::SourceId::new(s).unwrap();
    assert_eq!(c.sources[0].future_skew(&c.pipeline), two_min, "ingest");
    assert_eq!(
        c.sources[1].future_skew(&c.pipeline).as_secs(),
        30,
        "ingest, tightened"
    );
    let pc = c.pipeline_config(sfd_contracts::TenantId::new("acme").unwrap());
    assert_eq!(pc.max_future_skew, two_min, "pipeline");
    assert_eq!(
        pc.max_future_skew_per_source
            .get(&sid("flows"))
            .map(|d| d.as_secs()),
        Some(30)
    );
    let p = c.detection_future_skew();
    assert_eq!(p.default.map(|d| d.0), Some(120_000), "detection and rules");
    let loaded = sfd_daemon::packs::load_runtime(&c);
    assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);
    let compiled = loaded.compiled.clone().expect("compiled packs");
    assert_eq!(
        compiled.correlator_build_options().max_future_skew,
        Some(chrono::Duration::minutes(2)),
        "correlation"
    );
    let engine =
        sfd_daemon::wiring::finding_engine(&loaded, sfd_findings::RoutingPolicy::default(), None)
            .unwrap();
    assert_eq!(
        engine.config().max_future_skew,
        chrono::Duration::minutes(2),
        "findings"
    );
    assert_eq!(
        engine
            .config()
            .max_future_skew_per_source
            .get(&sid("flows")),
        Some(&chrono::Duration::seconds(30)),
        "findings, tightened"
    );
    assert_eq!(
        engine.config().max_future_skew_per_source.get(&sid("dns")),
        None
    );
    let stage = sfd_daemon::wiring::intel_stage(&c, &loaded, Vec::new(), engine).unwrap();
    assert_eq!(
        stage.config().max_future_skew.0,
        chrono::Duration::minutes(2),
        "intel"
    );
    assert_eq!(
        stage.config().source_future_skew.get(&sid("flows")),
        Some(&chrono::Duration::seconds(30)),
        "intel, tightened"
    );

    let e = err_text(&sources("\n    max_future_skew: 10m"));
    assert!(
        e.contains("sources[1]") && e.contains("raise pipeline.max_future_skew instead"),
        "{e}"
    );
    load_text(&sources("\n    max_future_skew: 2m")).expect("equal to the pipeline bound");
}

#[test]
fn egress_rules_approve_syslog_and_smtp_transports() {
    let c = load_text(&format!(
        "{BASE}egress: {{allow: [{{host: 127.0.0.1, ports: [6514], class: loopback, transports: [syslog]}}, {{host: 127.0.0.1, ports: [587], class: loopback, transports: [smtp]}}]}}\n"
    ))
    .expect("valid")
    .config;
    let guard = sfd_daemon::wiring::egress_guard(&c).unwrap();
    use sfd_connectors::egress::Transport;
    let host = "127.0.0.1";
    assert!(
        guard
            .check_host(host, 6514, &Transport::syslog(true))
            .is_ok()
    );
    assert!(guard.check_host(host, 587, &Transport::smtp(true)).is_ok());
    assert!(
        guard
            .check_host(host, 587, &Transport::syslog(true))
            .is_err()
    );
    assert!(
        guard
            .check_host(host, 6514, &Transport::smtp(true))
            .is_err()
    );
}

#[test]
fn grant_destinations_follow_every_output_type() {
    let text = with_output(
        r#"
  - id: tickets
    type: jira
    base_url: http://127.0.0.1:9000
    project_key: SEC
    auth: {type: basic, username: bot, token: secret://jira-token}
  - id: mail
    type: email
    host: 127.0.0.1
    port: 2525
    tls: none
    from: sfd@example.test
    to: [soc@example.test]
"#,
        "\n  allow: [{host: 127.0.0.1, ports: [9000], class: loopback}, {host: 127.0.0.1, ports: [2525], class: loopback, transports: [smtp]}]\n",
    );
    let c = match load_text(&text) {
        Ok(l) => l.config,
        Err(e) => panic!("{e}"),
    };
    let needed = c.needed_grants();
    let jira = needed
        .iter()
        .find(|n| n.consumer == "output:tickets")
        .unwrap_or_else(|| panic!("{needed:?}"));
    assert_eq!(jira.destination.as_deref(), Some("http://127.0.0.1:9000"));
    let wrong = format!(
        "{text}secrets: {{directory: ./secrets, grants: [{{secret: secret://jira-token, consumers: [output:tickets], destinations: [http://127.0.0.1:9999]}}]}}\n"
    );
    let c = load_text(&wrong).map(|l| l.config);
    match c {
        Ok(c) => assert!(
            c.missing_grants()
                .iter()
                .any(|n| n.consumer == "output:tickets"),
            "a grant for another destination does not cover the Jira output"
        ),
        Err(e) => assert!(e.to_string().contains("jira-token"), "{e}"),
    }
}

#[test]
fn a_source_is_trusted_for_context_only_when_the_administrator_says_so() {
    let text = with_sources(
        r#"
  - id: ci
    type: http
    listen: 127.0.0.1:9000
    trusted_for_context: true
    mapping: {kind: {field: event_type, default: ops.change}, event_time: {field: timestamp}}
  - id: app
    type: http
    listen: 127.0.0.1:9001
    mapping: {kind: a.b, event_time: {field: ts}}
"#,
    );
    let loaded = load_text(&text).unwrap();
    let c = &loaded.config;
    assert!(c.sources[0].trusted_for_context);
    assert!(!c.sources[1].trusted_for_context, "default false");
    // Recorded only when set, and read back identically.
    let doc = c.to_document();
    assert_eq!(doc["sources"][0]["trusted_for_context"], true);
    assert!(doc["sources"][1].get("trusted_for_context").is_none());
    assert_eq!(DaemonConfig::from_document(&doc).unwrap(), *c);
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(
        report.contains("WARNING: source \"ci\" is trusted for operational context"),
        "{report}"
    );
    assert!(!report.contains("source \"app\" is trusted"));
    let e = err_text(&text.replace(
        "trusted_for_context: true",
        "trusted_for_context: yes-please",
    ));
    assert!(
        e.contains("`trusted_for_context` must be true or false"),
        "{e}"
    );
}

#[test]
fn outputs_opt_in_to_findings_marked_likely_benign() {
    let loaded = load_text(&with_output(
        &HOOK.replace(
            "    signing_secrets",
            "    min_severity: medium\n    deliver_likely_benign: true\n    signing_secrets",
        ),
        LOOPBACK_9000,
    ))
    .unwrap();
    assert!(loaded.config.outputs[0].route.deliver_likely_benign);
    let doc = loaded.config.to_document();
    assert_eq!(doc["outputs"][0]["deliver_likely_benign"], true);
    assert_eq!(DaemonConfig::from_document(&doc).unwrap(), loaded.config);
    let plain = load_text(&with_output(HOOK, LOOPBACK_9000)).unwrap();
    assert!(!plain.config.outputs[0].route.deliver_likely_benign);
    assert!(
        plain.config.to_document()["outputs"][0]
            .get("deliver_likely_benign")
            .is_none()
    );
}
