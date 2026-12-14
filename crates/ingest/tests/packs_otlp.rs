mod common;

use std::collections::BTreeMap;

use common::*;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, ArrayValue, InstrumentationScope, KeyValue, any_value,
};
use opentelemetry_proto::tonic::metrics::v1::{
    Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, metric::Data, number_data_point,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use serde_json::{Value, json};
use sfd_contracts::{Classification, Event, SourceId, TenantId};
use sfd_ingest::otlp::{OtlpRecordContext, decode_otlp_json, presets};
use sfd_ingest::{MappingConfig, Normaliser, OtlpMappingConfig, OtlpNormaliser, RecordContext};

const PACKS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packs");

fn fixture(path: &str, max: usize) -> Vec<Value> {
    let text = std::fs::read_to_string(format!("{PACKS}/{path}")).unwrap();
    text.lines()
        .take(max)
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn tenant() -> TenantId {
    TenantId::new("fixture").unwrap()
}

fn rc_time() -> chrono::DateTime<chrono::Utc> {
    t("2026-12-12T07:00:00Z")
}

fn genai_mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": {"field": "/gen_ai.operation.name", "prefix": "genai."},
        "event_time": {"field": "start_time", "formats": ["rfc3339"]},
        "entities": [
            {"type": "agent", "field": "/gen_ai.agent.id", "required": true},
            {"type": "tool", "field": "/gen_ai.tool.name"},
            {"type": "model", "field": "/gen_ai.request.model"}
        ],
        "attributes": {"exclude": ["trace_id", "span_id", "labels"]},
        "identity": {"basis": "native", "native_id_field": "span_id"},
        "classification": {"field": "labels.classification"}
    }))
    .unwrap()
}

fn inference_mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": {"field": "metric"},
        "event_time": {"field": "ts", "formats": ["rfc3339"]},
        "entities": [{"type": "inference_node", "field": "node", "required": true}],
        "attributes": {"include": ["value", "unit", "model"]},
        "identity": {"basis": "content"}
    }))
    .unwrap()
}

fn gpu_mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": "system.gpu",
        "event_time": {"field": "ts", "formats": ["rfc3339"]},
        "entities": [
            {"type": "inference_node", "field": "node", "required": true},
            {"type": "gpu", "field": "gpu", "required": true}
        ],
        "attributes": {"include": ["temperature_c", "utilization", "memory_used_ratio", "power_w"]},
        "identity": {"basis": "content"}
    }))
    .unwrap()
}

fn normalise(source: &str, m: MappingConfig, records: &[Value]) -> Vec<Event> {
    let n = Normaliser::new(tenant(), SourceId::new(source).unwrap(), m).unwrap();
    let rc = RecordContext {
        ingest_time: rc_time(),
        default_classification: Classification::Internal,
        offset: None,
    };
    records
        .iter()
        .map(|r| n.normalise(r, &rc).unwrap())
        .collect()
}

fn expand(source: &str, cfg: OtlpMappingConfig, line: &str) -> Vec<Event> {
    let n = OtlpNormaliser::new(tenant(), SourceId::new(source).unwrap(), cfg).unwrap();
    let out = n
        .expand(
            &decode_otlp_json(line.as_bytes()).unwrap(),
            &OtlpRecordContext {
                ingest_time: rc_time(),
                default_classification: Classification::Internal,
                line_offset: None,
            },
        )
        .unwrap();
    assert!(out.rejected.is_empty(), "{:?}", out.rejected);
    out.events
}

fn any(v: &Value) -> AnyValue {
    let value = match v {
        Value::String(s) => any_value::Value::StringValue(s.clone()),
        Value::Bool(b) => any_value::Value::BoolValue(*b),
        Value::Number(n) if n.is_i64() || n.is_u64() => {
            any_value::Value::IntValue(n.as_i64().unwrap())
        }
        Value::Number(n) => any_value::Value::DoubleValue(n.as_f64().unwrap()),
        Value::Array(a) => any_value::Value::ArrayValue(ArrayValue {
            values: a.iter().map(any).collect(),
        }),
        other => panic!("unexpected attribute value {other}"),
    };
    AnyValue { value: Some(value) }
}

fn kv(k: &str, v: AnyValue) -> KeyValue {
    KeyValue {
        key: k.into(),
        value: Some(v),
        ..Default::default()
    }
}

fn nanos(s: &str) -> u64 {
    t(s).timestamp_nanos_opt().unwrap() as u64
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_span(r: &Value) -> Span {
    let o = r.as_object().unwrap();
    let attributes = o
        .iter()
        .filter(|(k, _)| k.starts_with("gen_ai.") || k.as_str() == "error.type")
        .map(|(k, v)| kv(k, any(v)))
        .collect();
    let code = match r["status"]["code"].as_str().unwrap() {
        "ok" => 1,
        "error" => 2,
        _ => 0,
    };
    Span {
        trace_id: unhex(r["trace_id"].as_str().unwrap()),
        span_id: unhex(r["span_id"].as_str().unwrap()),
        name: format!("{} x", r["gen_ai.operation.name"].as_str().unwrap()),
        kind: 3,
        start_time_unix_nano: nanos(r["start_time"].as_str().unwrap()),
        end_time_unix_nano: nanos(r["end_time"].as_str().unwrap()),
        attributes,
        status: Some(Status {
            message: String::new(),
            code,
        }),
        ..Default::default()
    }
}

fn comparable(mut e: Event) -> Event {
    e.payload = None;
    e
}

#[test]
fn genai_spans_from_a_collector_match_the_ai_operations_fixtures() {
    let mut records = fixture("ai-operations/fixtures/tool-call-loop.spans.jsonl", 400);
    records.extend(fixture(
        "ai-operations/fixtures/token-spike.spans.jsonl",
        200,
    ));
    records.retain(|r| r.get("labels").is_none());
    let want = normalise("otel-genai", genai_mapping(), &records);

    let req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![kv("service.name", any(&json!("agent-runtime")))],
                ..Default::default()
            }),
            scope_spans: vec![ScopeSpans {
                scope: Some(InstrumentationScope {
                    name: "opentelemetry.instrumentation.genai".into(),
                    ..Default::default()
                }),
                spans: records.iter().map(to_span).collect(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let line = serde_json::to_string(&req).unwrap();
    let got = expand("otel-genai", presets::ai_operations(), &line);

    assert_eq!(got.len(), want.len());
    let mut kinds = BTreeMap::new();
    for (g, w) in got.into_iter().zip(want) {
        *kinds.entry(g.kind.to_string()).or_insert(0) += 1;
        assert_eq!(g, comparable(w));
    }
    assert!(kinds.contains_key("genai.chat"), "{kinds:?}");
    assert!(kinds.contains_key("genai.execute_tool"));
    assert!(kinds.contains_key("genai.invoke_agent"));
}

#[test]
fn a_hand_written_collector_line_reads_at_the_detector_paths() {
    let line = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agent-runtime"}}]},"scopeSpans":[{"spans":[{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174","name":"chat gpt-4o-mini","kind":3,"startTimeUnixNano":"1796101200000000000","endTimeUnixNano":"1796101203000000000","status":{"code":2},"attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"chat"}},{"key":"gen_ai.agent.id","value":{"stringValue":"agent-3"}},{"key":"gen_ai.request.model","value":{"stringValue":"gpt-4o-mini"}},{"key":"gen_ai.usage.output_tokens","value":{"intValue":"256"}},{"key":"error.type","value":{"stringValue":"timeout"}}]}]}]}]}"#;
    let e = &expand("otel-collector", presets::ai_operations(), line)[0];
    assert_eq!(e.kind.as_str(), "genai.chat");
    assert_eq!(e.attributes["gen_ai.usage.output_tokens"], json!(256));
    assert_eq!(e.attributes["status"]["code"], json!("error"));
    assert_eq!(e.attributes["error.type"], json!("timeout"));
    assert_eq!(e.attributes["duration_ms"], json!(3000));
    assert_eq!(e.attributes["start_time"], json!("2026-12-01T05:00:00Z"));
    let ents: Vec<(&str, &str)> = e
        .entities
        .iter()
        .map(|r| (r.entity_type.as_str(), r.id.as_str()))
        .collect();
    assert_eq!(ents, vec![("agent", "agent-3"), ("model", "gpt-4o-mini")]);

    let d = &expand("otel-collector", OtlpMappingConfig::default(), line)[0];
    assert_eq!(d.kind.as_str(), "otel.span");
    assert_eq!(
        d.attributes["attributes"]["gen_ai.usage.output_tokens"],
        json!(256)
    );
}

fn gauge(name: &str, unit: &str, points: Vec<NumberDataPoint>) -> Metric {
    Metric {
        name: name.into(),
        unit: unit.into(),
        data: Some(Data::Gauge(Gauge {
            data_points: points,
        })),
        ..Default::default()
    }
}

fn point(time: &str, v: f64, attrs: Vec<KeyValue>) -> NumberDataPoint {
    NumberDataPoint {
        time_unix_nano: nanos(time),
        value: Some(number_data_point::Value::AsDouble(v)),
        attributes: attrs,
        ..Default::default()
    }
}

fn by_node(records: &[Value], node: &str) -> Vec<Value> {
    records
        .iter()
        .filter(|r| r["node"] == node)
        .cloned()
        .collect()
}

#[test]
fn compute_metrics_from_a_collector_match_the_compute_fixtures() {
    let metrics = fixture(
        "compute-infrastructure/fixtures/throughput-degradation.metrics.jsonl",
        300,
    );
    let gpus = fixture(
        "compute-infrastructure/fixtures/throughput-degradation.gpu.jsonl",
        150,
    );
    let mut nodes: Vec<String> = metrics
        .iter()
        .map(|r| r["node"].as_str().unwrap().to_owned())
        .collect();
    nodes.sort();
    nodes.dedup();

    let mut resource_metrics = Vec::new();
    for node in &nodes {
        let mut ms = Vec::new();
        for r in by_node(&metrics, node) {
            ms.push(gauge(
                r["metric"].as_str().unwrap(),
                r["unit"].as_str().unwrap(),
                vec![point(
                    r["ts"].as_str().unwrap(),
                    r["value"].as_f64().unwrap(),
                    vec![kv("model", any(&r["model"]))],
                )],
            ));
        }
        for r in by_node(&gpus, node) {
            let ts = r["ts"].as_str().unwrap();
            let gpu_id = r["gpu"].as_str().unwrap().rsplit('/').next().unwrap();
            let attrs = || vec![kv("gpu.id", any(&json!(gpu_id)))];
            for (name, unit, field) in [
                ("gpu.temperature", "Cel", "temperature_c"),
                ("gpu.utilization", "1", "utilization"),
                ("gpu.memory.utilization", "1", "memory_used_ratio"),
                ("gpu.power", "W", "power_w"),
            ] {
                ms.push(gauge(
                    name,
                    unit,
                    vec![point(ts, r[field].as_f64().unwrap(), attrs())],
                ));
            }
        }
        resource_metrics.push(ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![
                    kv("host.name", any(&json!(node))),
                    kv("service.name", any(&json!("inference-server"))),
                ],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                metrics: ms,
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    let line = serde_json::to_string(&ExportMetricsServiceRequest { resource_metrics }).unwrap();
    let got = expand("compute", presets::compute_infrastructure(), &line);

    let mut want = normalise("compute", inference_mapping(), &metrics);
    want.extend(normalise("compute", gpu_mapping(), &gpus));
    let key = |e: &Event| {
        (
            e.kind.to_string(),
            e.event_time,
            e.entities.clone(),
            serde_json::to_string(&e.attributes).unwrap(),
            e.classification,
        )
    };
    let mut g: Vec<_> = got.iter().map(key).collect();
    let mut w: Vec<_> = want.iter().map(key).collect();
    g.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    w.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    assert_eq!(g.len(), w.len());
    assert_eq!(g, w);
    let gpu = got
        .iter()
        .find(|e| e.kind.as_str() == "system.gpu")
        .unwrap();
    assert_eq!(gpu.attributes.len(), 4);
    assert!(
        got.iter()
            .any(|e| e.kind.as_str() == "inference.request_rate")
    );
}

#[test]
fn zeek_logs_from_the_filelog_receiver_map_to_network_kinds() {
    let line = r#"{"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"sensor-1"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1796083200945088000","attributes":[{"key":"log.file.name","value":{"stringValue":"conn.log"}},{"key":"uid","value":{"stringValue":"CRbzfmk2c2DVb3Nkon"}},{"key":"id.orig_h","value":{"stringValue":"10.0.0.12"}},{"key":"id.resp_h","value":{"stringValue":"142.250.74.46"}},{"key":"id.resp_p","value":{"intValue":"443"}},{"key":"proto","value":{"stringValue":"tcp"}},{"key":"service","value":{"stringValue":"ssl"}},{"key":"duration","value":{"doubleValue":4.881}},{"key":"orig_bytes","value":{"intValue":"30257"}},{"key":"resp_bytes","value":{"intValue":"57429"}},{"key":"conn_state","value":{"stringValue":"SF"}}]},{"timeUnixNano":"1796083201000000000","attributes":[{"key":"log.file.name","value":{"stringValue":"dns.log"}},{"key":"uid","value":{"stringValue":"Cdns1"}},{"key":"id.orig_h","value":{"stringValue":"10.0.0.12"}},{"key":"proto","value":{"stringValue":"udp"}},{"key":"query","value":{"stringValue":"example.com"}},{"key":"qtype_name","value":{"stringValue":"A"}},{"key":"rcode_name","value":{"stringValue":"NOERROR"}}]}]}]}]}"#;
    let ev = expand("zeek", presets::packs(), line);
    assert_eq!(ev[0].kind.as_str(), "network.flow");
    assert_eq!(
        serde_json::to_value(&ev[0].attributes).unwrap(),
        json!({"proto": "tcp", "service": "ssl", "duration": 4.881, "orig_bytes": 30257,
               "resp_bytes": 57429, "conn_state": "SF", "id.resp_p": 443})
    );
    let ents: Vec<(&str, &str)> = ev[0]
        .entities
        .iter()
        .map(|r| (r.entity_type.as_str(), r.id.as_str()))
        .collect();
    assert_eq!(
        ents,
        vec![("host", "10.0.0.12"), ("destination", "142.250.74.46")]
    );
    assert_eq!(ev[1].kind.as_str(), "dns.query");
    assert_eq!(ev[1].entities.len(), 1);
}

#[test]
fn kind_rules_derivation_fallback_and_first_match() {
    let cfg: OtlpMappingConfig = serde_json::from_value(json!({
        "kind_rules": {"metrics": [
            {"match": {"metric_name": "x.special"}, "kind": "custom.special"},
            {"match": {"metric_name_prefix": "x."}, "kind": {"from": "metric_name", "prefix": "m."}},
            {"match": {"resource_attributes": [{"key": "team", "one_of": ["a", "b"]}]},
             "kind": {"from": {"attribute": "op"}, "prefix": "team.", "fallback": "team.other"}}
        ]}
    }))
    .unwrap();
    let line = |name: &str, team: &str, op: Option<&str>| {
        let attrs: Vec<KeyValue> = op.into_iter().map(|o| kv("op", any(&json!(o)))).collect();
        serde_json::to_string(&ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![kv("team", any(&json!(team)))],
                    ..Default::default()
                }),
                scope_metrics: vec![ScopeMetrics {
                    metrics: vec![gauge(
                        name,
                        "",
                        vec![point("2026-12-01T00:00:00Z", 1.0, attrs)],
                    )],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        })
        .unwrap()
    };
    let kind = |l: String| expand("k", cfg.clone(), &l)[0].kind.to_string();
    assert_eq!(kind(line("x.special", "z", None)), "custom.special");
    assert_eq!(kind(line("x.Foo Bar", "z", None)), "m.x.foo_bar");
    assert_eq!(kind(line("y", "a", Some("Read/Write"))), "team.read_write");
    assert_eq!(kind(line("y", "a", None)), "team.other");
    assert_eq!(kind(line("y", "c", Some("w"))), "otel.metric");

    let bad: OtlpMappingConfig = serde_json::from_value(json!({
        "kind_rules": {"spans": [{"match": {"metric_name": "x"}, "kind": "a.b"}]}
    }))
    .unwrap();
    assert!(bad.validate().is_err());
    let bad: OtlpMappingConfig = serde_json::from_value(json!({
        "kind_rules": {"metrics": [{"kind": "a.b", "merge_by": ["k"]}]}
    }))
    .unwrap();
    assert!(bad.validate().is_err());
    assert!(
        serde_json::from_value::<OtlpMappingConfig>(json!({
            "kind_rules": {"metrics": [{"kind": "a.b", "colour": 1}]}
        }))
        .is_err()
    );
}

#[test]
fn flat_layout_keeps_colliding_attributes_and_merge_rejects_duplicates() {
    let cfg: OtlpMappingConfig = serde_json::from_value(json!({
        "layout": "flat",
        "kind_rules": {"metrics": [
            {"match": {"metric_name": "t"}, "kind": "s.sample", "value_field": "temp", "merge_by": ["dev"]}
        ]}
    }))
    .unwrap();
    let p = |v: f64, dev: &str| point("2026-12-01T00:00:00Z", v, vec![kv("dev", any(&json!(dev)))]);
    let req = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            scope_metrics: vec![ScopeMetrics {
                metrics: vec![
                    gauge(
                        "other",
                        "s",
                        vec![point(
                            "2026-12-01T00:00:00Z",
                            2.0,
                            vec![kv("value", any(&json!("shadow"))), kv("k", any(&json!(1)))],
                        )],
                    ),
                    gauge("t", "", vec![p(1.0, "a"), p(2.0, "b")]),
                    gauge("t", "", vec![p(3.0, "a")]),
                ],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let n = OtlpNormaliser::new(tenant(), SourceId::new("m").unwrap(), cfg).unwrap();
    let out = n
        .expand(
            &sfd_ingest::otlp::OtlpPayload::Metrics(req),
            &OtlpRecordContext {
                ingest_time: rc_time(),
                default_classification: Classification::Internal,
                line_offset: None,
            },
        )
        .unwrap();
    assert_eq!(out.rejected.len(), 1, "duplicate field in sample a");
    assert!(out.rejected[0].1.contains("already has field temp"));
    let other = &out.events[0];
    assert_eq!(other.attributes["value"], json!(2.0));
    assert_eq!(other.attributes["k"], json!(1));
    assert_eq!(other.attributes["attributes"], json!({"value": "shadow"}));
    assert_eq!(other.attributes["unit"], json!("s"));
    let samples: Vec<&Event> = out
        .events
        .iter()
        .filter(|e| e.kind.as_str() == "s.sample")
        .collect();
    assert_eq!(samples.len(), 2);
    assert_eq!(samples[0].attributes["temp"], json!(1.0));
    assert_eq!(samples[0].attributes["dev"], json!("a"));
}
