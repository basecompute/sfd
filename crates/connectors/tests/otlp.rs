//! OTLP sink against a local OTLP/HTTP receiver.

mod common;

use common::*;
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value::Value as V};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use prost::Message;
use serde_json::json;
use sfd_connectors::egress::{EgressRuleConfig, NetworkMode};
use sfd_connectors::otlp::*;
use sfd_connectors::{AddressClass, OtlpSink, OtlpSinkConfig, OutputSink, SecretRef};
use sfd_contracts::{Classification, SinkId};
use sfd_plugins::{Sink, SinkError};
use std::time::Duration;

fn otlp_env(port: u16) -> Env {
    env_with(
        NetworkMode::LocalOnly,
        vec![EgressRuleConfig {
            host: Some("127.0.0.1".into()),
            cidr: None,
            ports: vec![port],
            class: AddressClass::Loopback,
            allow_plaintext: false,
        }],
    )
}

fn otlp_sink(env: &Env, port: u16, tweak: impl FnOnce(&mut OtlpSinkConfig)) -> OtlpSink {
    let mut c = OtlpSinkConfig::new(
        SinkId::new("hook").unwrap(),
        format!("http://127.0.0.1:{port}"),
    );
    c.timeout = sfd_connectors::ConfigDuration(Duration::from_secs(3));
    c.connect_timeout = sfd_connectors::ConfigDuration(Duration::from_secs(1));
    tweak(&mut c);
    OtlpSink::new(c, env.deps.clone()).unwrap()
}

fn ok_body() -> Vec<u8> {
    ExportLogsServiceResponse::default().encode_to_vec()
}

fn decode(c: &Captured) -> ExportLogsServiceRequest {
    ExportLogsServiceRequest::decode(c.body.as_ref()).unwrap()
}

fn record(req: &ExportLogsServiceRequest) -> &LogRecord {
    assert_eq!(req.resource_logs.len(), 1);
    assert_eq!(req.resource_logs[0].scope_logs.len(), 1);
    let recs = &req.resource_logs[0].scope_logs[0].log_records;
    assert_eq!(recs.len(), 1);
    &recs[0]
}

fn attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a V> {
    attrs
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v| v.value.as_ref())
}

fn s(attrs: &[KeyValue], key: &str) -> String {
    match attr(attrs, key) {
        Some(V::StringValue(v)) => v.clone(),
        other => panic!("{key}: {other:?}"),
    }
}

fn i(attrs: &[KeyValue], key: &str) -> i64 {
    match attr(attrs, key) {
        Some(V::IntValue(v)) => *v,
        other => panic!("{key}: {other:?}"),
    }
}

fn b(attrs: &[KeyValue], key: &str) -> bool {
    match attr(attrs, key) {
        Some(V::BoolValue(v)) => *v,
        other => panic!("{key}: {other:?}"),
    }
}

fn body_str(r: &LogRecord) -> String {
    match r.body.as_ref().and_then(|b| b.value.as_ref()) {
        Some(V::StringValue(s)) => s.clone(),
        other => panic!("body: {other:?}"),
    }
}

fn nanos(t: chrono::DateTime<chrono::Utc>) -> u64 {
    t.timestamp_nanos_opt().unwrap() as u64
}

#[tokio::test]
async fn exports_one_log_record_with_the_documented_schema() {
    let srv =
        server(|_| async { response(200, &[("content-type", CONTENT_TYPE_PROTOBUF)], ok_body()) })
            .await;
    let env = otlp_env(srv.port());
    let sink = otlp_sink(&env, srv.port(), |_| {});
    let r = sink.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.detail.as_deref(), Some("HTTP 200"));

    let c = srv.requests().remove(0);
    assert_eq!(c.path, LOGS_PATH);
    assert_eq!(header(&c, "content-type"), CONTENT_TYPE_PROTOBUF);
    let req = decode(&c);
    let res = req.resource_logs[0].resource.as_ref().unwrap();
    assert_eq!(s(&res.attributes, RES_SERVICE_NAME), DEFAULT_SERVICE_NAME);
    assert_eq!(s(&res.attributes, RES_DEPLOYMENT_ID), "dep-lab-1");
    assert_eq!(s(&res.attributes, RES_TENANT_ID), "tenant_a");
    let scope = req.resource_logs[0].scope_logs[0].scope.as_ref().unwrap();
    assert_eq!(scope.name, SCOPE_NAME);
    assert_eq!(scope.version, "1.0");

    let f = finding();
    let rec = record(&req);
    assert_eq!(rec.time_unix_nano, nanos(f.created_at));
    assert_eq!(rec.observed_time_unix_nano, nanos(now()));
    assert_eq!(rec.severity_number, 17);
    assert_eq!(rec.severity_text, "high");
    assert_eq!(rec.event_name, "sfd.finding.created");
    assert_eq!(
        body_str(rec),
        "Unusual outbound data transfer\n\nOutbound volume materially exceeds the host's baseline."
    );
    let a = &rec.attributes;
    assert_eq!(s(a, ATTR_ORIGIN_DEPLOYMENT_ID), "dep-lab-1");
    assert_eq!(s(a, ATTR_ORIGIN_FINDING_ID), "fnd_001");
    assert_eq!(i(a, ATTR_ORIGIN_REVISION), 1);
    assert_eq!(s(a, ATTR_EVENT_ID), "evt_5f2c9a0d1e");
    assert_eq!(s(a, ATTR_EVENT_TYPE), "finding.created");
    assert_eq!(s(a, ATTR_FINDING_ID), "fnd_001");
    assert_eq!(i(a, ATTR_FINDING_REVISION), 1);
    assert_eq!(
        s(a, ATTR_FINDING_TYPE),
        "security.suspected_data_exfiltration"
    );
    assert_eq!(s(a, ATTR_FINDING_SEVERITY), "high");
    assert_eq!(s(a, ATTR_FINDING_STATUS), "open");
    assert_eq!(s(a, ATTR_FINDING_ANALYSIS_STATE), "pending");
    assert!(!b(a, ATTR_FINDING_MAY_PRESENT_AS_CLEARED));
    assert_eq!(s(a, ATTR_FINDING_PACK_ID), "network-security");
    assert_eq!(
        s(a, ATTR_FINDING_DEDUPE_KEY),
        "network-security:host_042:outbound-volume"
    );
    match attr(a, ATTR_FINDING_ENTITIES) {
        Some(V::ArrayValue(arr)) => assert_eq!(
            arr.values,
            vec![AnyValue {
                value: Some(V::StringValue("host:host_042".into()))
            }]
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(i(a, ATTR_FINDING_EVIDENCE_COUNT), 1);
    assert_eq!(s(a, ATTR_FINDING_CLASSIFICATION), "internal");
    assert!(!b(a, ATTR_REDACTION_APPLIED));
    assert!(!b(a, ATTR_TEST));
    assert!(!b(a, ATTR_TRUNCATED));
}

#[tokio::test]
async fn partial_success_semantics() {
    let resp = |rejected: i64, msg: &str| {
        ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: rejected,
                error_message: msg.to_owned(),
            }),
        }
        .encode_to_vec()
    };
    let rejected = resp(1, "attribute value too long\r\n<script>");
    let srv = server(move |_| {
        let body = rejected.clone();
        async move { response(200, &[], body) }
    })
    .await;
    let env = otlp_env(srv.port());
    let sink = otlp_sink(&env, srv.port(), |_| {});
    match sink.deliver(&request(finding())).await {
        Err(SinkError::Permanent(m)) => {
            assert!(
                m.contains("rejected") && m.contains("attribute value too long"),
                "{m}"
            );
            assert!(!m.contains('\n'), "{m}");
        }
        other => panic!("{other:?}"),
    }

    let warning = resp(0, "deprecated field ignored");
    let srv = server(move |_| {
        let body = warning.clone();
        async move { response(200, &[], body) }
    })
    .await;
    let env = otlp_env(srv.port());
    let sink = otlp_sink(&env, srv.port(), |_| {});
    let r = sink.deliver(&request(finding())).await.unwrap();
    assert!(r.detail.unwrap().contains("deprecated field ignored"));
}

#[tokio::test]
async fn retryable_statuses_follow_the_otlp_spec() {
    use std::sync::atomic::{AtomicU16, Ordering};
    let status = std::sync::Arc::new(AtomicU16::new(200));
    let st = status.clone();
    let srv = server(move |_| {
        let code = st.load(Ordering::SeqCst);
        async move {
            let mut body = vec![0x08, 0x03, 0x12, 11];
            body.extend_from_slice(b"bad\nrequest");
            response(code, &[("retry-after", "5")], body)
        }
    })
    .await;
    let env = otlp_env(srv.port());
    let sink = otlp_sink(&env, srv.port(), |_| {});
    let req = request(finding());
    for code in [429u16, 502, 503, 504] {
        status.store(code, Ordering::SeqCst);
        match sink.deliver(&req).await {
            Err(SinkError::Retryable { retry_after, .. }) => {
                assert_eq!(retry_after, Some(Duration::from_secs(5)), "{code}")
            }
            other => panic!("{code}: {other:?}"),
        }
    }
    for code in [400u16, 401, 403, 404, 413, 500, 501] {
        status.store(code, Ordering::SeqCst);
        match sink.deliver(&req).await {
            Err(SinkError::Permanent(m)) => {
                assert!(m.contains(&format!("HTTP {code}")), "{m}");
                assert!(m.contains("bad\u{FFFD}request"), "{m}");
            }
            other => panic!("{code}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn header_secrets_are_sent_and_never_shown() {
    let srv = server(|_| async { response(200, &[], ok_body()) }).await;
    let env = otlp_env(srv.port());
    let auth = SecretRef::parse("secret://collector-auth").unwrap();
    env.secrets.insert(&auth, "Bearer collector-token-123");
    let sink = otlp_sink(&env, srv.port(), |c| {
        c.headers.insert("authorization".into(), auth.clone());
    });
    sink.deliver(&request(finding())).await.unwrap();
    assert_eq!(
        header(&srv.requests()[0], "authorization"),
        "Bearer collector-token-123"
    );
    for text in [
        format!("{sink:?}"),
        serde_json::to_string(sink.config()).unwrap(),
    ] {
        assert!(!text.contains("collector-token-123"), "{text}");
    }
    env.secrets.insert(&auth, "bad\r\nvalue");
    let e = sink.deliver(&request(finding())).await.unwrap_err();
    assert!(
        matches!(&e, SinkError::Permanent(m) if m.contains("headers.authorization")),
        "{e:?}"
    );
    assert!(!e.to_string().contains("bad\r\nvalue"));
}

#[tokio::test]
async fn attribute_bombs_and_hostile_text_are_bounded() {
    let srv = server(|_| async { response(200, &[], ok_body()) }).await;
    let env = otlp_env(srv.port());
    let sink = otlp_sink(&env, srv.port(), |c| {
        c.max_attribute_chars = 512;
        c.max_entities = 8;
    });
    let mut f = finding();
    f.title = format!(
        "evil\u{202E}txt.exe\u{0}\u{1b}[2J\u{E0041}{}",
        "T".repeat(5000)
    );
    f.summary = format!("line1\r\nline2\u{2028}{}", "S".repeat(50_000));
    f.entities = (0..5000)
        .map(|n| {
            sfd_contracts::EntityRef::new(
                sfd_contracts::EntityType::new("host").unwrap(),
                sfd_contracts::EntityId::new(format!("h{n}\u{2066}{}", "x".repeat(200))).unwrap(),
            )
        })
        .collect();
    sink.deliver(&request(f)).await.unwrap();
    let req = decode(&srv.requests()[0]);
    let rec = record(&req);
    let a = &rec.attributes;
    match attr(a, ATTR_FINDING_ENTITIES) {
        Some(V::ArrayValue(arr)) => assert_eq!(arr.values.len(), 8),
        other => panic!("{other:?}"),
    }
    assert_eq!(i(a, ATTR_FINDING_ENTITIES_TOTAL), 5000);
    assert!(b(a, ATTR_TRUNCATED));
    let mut strings: Vec<String> = vec![body_str(rec)];
    for kv in a {
        if kv.key == ATTR_FINDING_ENTITIES {
            continue;
        }
        match kv.value.as_ref().and_then(|v| v.value.as_ref()) {
            Some(V::StringValue(v)) => strings.push(v.clone()),
            Some(V::ArrayValue(arr)) => {
                for x in &arr.values {
                    if let Some(V::StringValue(v)) = &x.value {
                        strings.push(v.clone());
                    }
                }
            }
            _ => {}
        }
    }
    for st in &strings {
        for bad in [
            '\u{202E}',
            '\u{2066}',
            '\u{0}',
            '\u{1b}',
            '\r',
            '\u{2028}',
            '\u{E0041}',
        ] {
            assert!(!st.contains(bad), "{bad:?} survived");
        }
    }
    let marker = "…[truncated 99999 chars]".chars().count();
    assert!(s(a, ATTR_FINDING_TITLE).chars().count() <= 512 + marker);
    assert!(body_str(rec).chars().count() <= (512 + marker) * 2 + 2);
    assert!(body_str(rec).contains("line1\nline2\u{FFFD}"));
    match attr(a, ATTR_FINDING_ENTITIES) {
        Some(V::ArrayValue(arr)) => assert!(
            matches!(&arr.values[0].value, Some(V::StringValue(v)) if v.starts_with("host:h0\u{2066}"))
        ),
        other => panic!("{other:?}"),
    }
    assert!(srv.requests()[0].body.len() < 64 * 1024);

    let sink = otlp_sink(&env, srv.port(), |c| {
        c.max_attribute_chars = 65_536;
        c.max_body_bytes = 4096;
    });
    let mut f = finding();
    f.summary = "S".repeat(20_000);
    let e = sink.deliver(&request(f)).await.unwrap_err();
    assert!(
        matches!(&e, SinkError::Permanent(m) if m.contains("max_body_bytes")),
        "{e:?}"
    );
    assert_eq!(srv.count(), 1);
}

#[tokio::test]
async fn redaction_applies_to_records() {
    let srv = server(|_| async { response(200, &[], ok_body()) }).await;
    let env = otlp_env(srv.port());
    let sink = otlp_sink(&env, srv.port(), |_| {});
    let mut f = finding();
    f.classification = Classification::Restricted;
    f.summary = "SENSITIVE summary".into();
    let mut req = request(f);
    req.synthetic_test = true;
    sink.deliver(&req).await.unwrap();
    let c = srv.requests().remove(0);
    assert!(!String::from_utf8_lossy(&c.body).contains("SENSITIVE"));
    assert!(!String::from_utf8_lossy(&c.body).contains("host_042"));
    let req = decode(&c);
    let rec = record(&req);
    let a = &rec.attributes;
    assert!(b(a, ATTR_REDACTION_APPLIED));
    assert_eq!(s(a, ATTR_REDACTION_ACTION), "omit");
    assert_eq!(s(a, ATTR_REDACTION_MAX_CLASSIFICATION), "internal");
    assert!(b(a, ATTR_TEST));
    assert!(
        body_str(rec).starts_with("[SFD TEST] "),
        "{}",
        body_str(rec)
    );
    assert!(attr(a, ATTR_FINDING_DEDUPE_KEY).is_none());
    assert_eq!(s(a, ATTR_ORIGIN_FINDING_ID), "fnd_001");
}

#[test]
fn config_validation_names_fields() {
    let env = otlp_env(4318);
    let build = |patch: serde_json::Value| {
        let mut v = json!({"id": "otel", "type": "otlp", "endpoint": "http://127.0.0.1:4318"});
        for (k, val) in patch.as_object().unwrap() {
            v[k] = val.clone();
        }
        OutputSink::from_value(v, env.deps.clone())
    };
    let ok = build(json!({})).unwrap();
    let d = ok.describe();
    assert_eq!(d.kind, "otlp");
    assert_eq!(d.destination, "http://127.0.0.1:4318");
    assert!(!d.leaves_trust_boundary);
    let e = |patch| build(patch).unwrap_err();
    let g = e(json!({"protocol": "grpc"}));
    assert_eq!(g.path(), "outputs[otel].protocol");
    assert!(g.message.contains("4318"), "{g}");
    assert_eq!(
        e(json!({"headers": {"Content-Type": "secret://x"}})).path(),
        "outputs[otel].headers.Content-Type"
    );
    assert_eq!(
        e(json!({"headers": {"content-type": "secret://x"}})).path(),
        "outputs[otel].headers.content-type"
    );
    assert_eq!(
        e(json!({"max_entities": 0})).path(),
        "outputs[otel].max_entities"
    );
    assert_eq!(
        e(json!({"max_attribute_chars": 10})).path(),
        "outputs[otel].max_attribute_chars"
    );
    assert_eq!(
        e(json!({"endpoint": "http://127.0.0.1:9999/v1/logs"})).path(),
        "outputs[otel].endpoint"
    );
    let inline = e(json!({"headers": {"authorization": "Bearer inline-secret"}}));
    assert!(!inline.to_string().contains("inline-secret"), "{inline}");
}
