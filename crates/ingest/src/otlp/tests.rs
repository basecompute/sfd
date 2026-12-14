use chrono::{DateTime, Utc};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, ArrayValue, InstrumentationScope, KeyValue, KeyValueList, any_value,
};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::metrics::v1::{
    Gauge, Histogram, HistogramDataPoint, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics,
    metric::Data, number_data_point,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use serde_json::json;
use sfd_contracts::{Classification, EventId, EventIdBasis, SourceId, TenantId};

use super::*;

const T0: u64 = 1_797_055_200_000_000_000;

fn s(v: &str) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::StringValue(v.into())),
    }
}

fn kv(k: &str, v: AnyValue) -> KeyValue {
    KeyValue {
        key: k.into(),
        value: Some(v),
        ..Default::default()
    }
}

fn resource() -> Option<Resource> {
    Some(Resource {
        attributes: vec![
            kv("service.name", s("checkout")),
            kv("service.namespace", s("shop")),
            kv("host.name", s("web-1")),
            kv("k8s.namespace.name", s("prod")),
            kv("k8s.pod.name", s("checkout-7d9")),
        ],
        ..Default::default()
    })
}

fn scope() -> Option<InstrumentationScope> {
    Some(InstrumentationScope {
        name: "lib".into(),
        version: "1.0".into(),
        ..Default::default()
    })
}

fn logs(records: Vec<LogRecord>) -> OtlpPayload {
    OtlpPayload::Logs(ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: resource(),
            scope_logs: vec![ScopeLogs {
                scope: scope(),
                log_records: records,
                ..Default::default()
            }],
            ..Default::default()
        }],
    })
}

fn norm(cfg: OtlpMappingConfig) -> OtlpNormaliser {
    OtlpNormaliser::new(
        TenantId::new("tenant-a").unwrap(),
        SourceId::new("otel").unwrap(),
        cfg,
    )
    .unwrap()
}

fn rc() -> OtlpRecordContext {
    OtlpRecordContext {
        ingest_time: DateTime::parse_from_rfc3339("2026-12-12T07:00:00Z")
            .unwrap()
            .with_timezone(&Utc),
        default_classification: Classification::Internal,
        line_offset: None,
    }
}

#[test]
fn log_record_mapping() {
    let rec = LogRecord {
        time_unix_nano: T0,
        observed_time_unix_nano: T0 + 5,
        severity_number: 17,
        severity_text: "ERROR".into(),
        body: Some(s("payment failed")),
        attributes: vec![
            kv("user.id", s("u1")),
            kv(
                "nested",
                AnyValue {
                    value: Some(any_value::Value::KvlistValue(KeyValueList {
                        values: vec![kv("a", s("b"))],
                    })),
                },
            ),
            kv(
                "nan",
                AnyValue {
                    value: Some(any_value::Value::DoubleValue(f64::NAN)),
                },
            ),
            kv(
                "bytes",
                AnyValue {
                    value: Some(any_value::Value::BytesValue(vec![0xde, 0xad])),
                },
            ),
        ],
        trace_id: vec![1; 16],
        span_id: vec![2; 8],
        ..Default::default()
    };
    let out = norm(OtlpMappingConfig::default())
        .expand(&logs(vec![rec]), &rc())
        .unwrap();
    assert!(out.rejected.is_empty(), "{:?}", out.rejected);
    let e = &out.events[0];
    assert_eq!(e.kind.as_str(), "otel.log");
    assert_eq!(e.event_time.timestamp_nanos_opt().unwrap() as u64, T0);
    assert_eq!(e.attributes["severity_text"], json!("ERROR"));
    assert_eq!(e.attributes["body"], json!("payment failed"));
    assert_eq!(e.attributes["resource"]["service.name"], json!("checkout"));
    assert_eq!(
        e.attributes["scope"],
        json!({"name": "lib", "version": "1.0"})
    );
    assert_eq!(e.attributes["attributes"]["nested"], json!({"a": "b"}));
    assert_eq!(e.attributes["attributes"]["nan"], json!("NaN"));
    assert_eq!(e.attributes["attributes"]["bytes"], json!("dead"));
    assert_eq!(e.attributes["trace_id"], json!("01".repeat(16)));
    assert_eq!(
        e.attributes["observed_time"],
        json!("2026-12-12T06:00:00.000000005Z")
    );
    let ents: Vec<(String, String)> = e
        .entities
        .iter()
        .map(|r| (r.entity_type.to_string(), r.id.to_string()))
        .collect();
    assert_eq!(
        ents,
        vec![
            ("service".into(), "shop/checkout".into()),
            ("host".into(), "web-1".into()),
            ("k8s.namespace".into(), "prod".into()),
            ("k8s.pod".into(), "prod/checkout-7d9".into()),
        ]
    );
    assert_eq!(e.classification, Classification::Internal);
    assert!(e.payload.is_none() && e.payload_ref.is_none());
    e.validate().unwrap();
    let flat = serde_json::Value::Object(e.attributes.clone());
    let want = EventId::derive(
        &e.tenant_id,
        &e.source_id,
        EventIdBasis::Content {
            payload: &flat,
            event_time: e.event_time,
        },
    )
    .unwrap();
    assert_eq!(e.event_id, want);
}

#[test]
fn log_time_fallback_native_id_and_missing_time() {
    let n = norm(OtlpMappingConfig::default());
    let observed_only = LogRecord {
        observed_time_unix_nano: T0,
        attributes: vec![kv("log.record.uid", s("01HX"))],
        ..Default::default()
    };
    let no_time = LogRecord::default();
    let out = n
        .expand(&logs(vec![observed_only, no_time]), &rc())
        .unwrap();
    assert_eq!(out.events.len(), 1);
    let e = &out.events[0];
    assert_eq!(
        e.attributes["sfd.event_time_source"],
        json!("observed_time")
    );
    assert_eq!(
        e.event_id,
        EventId::derive(
            &e.tenant_id,
            &e.source_id,
            EventIdBasis::NativeRecordId(&format!("log:{}:01HX", producer_of(e)))
        )
        .unwrap()
    );
    assert_eq!(out.rejected.len(), 1);
    assert!(matches!(
        out.rejected[0].0,
        crate::metrics::RecordLocation::Otlp { item: 1, .. }
    ));

    let n = norm(OtlpMappingConfig {
        missing_time: crate::normalise::MissingTimePolicy::IngestTime,
        ..Default::default()
    });
    let out = n.expand(&logs(vec![LogRecord::default()]), &rc()).unwrap();
    assert_eq!(out.events[0].event_time, rc().ingest_time);
}

#[test]
fn span_mapping_and_identity() {
    let span = Span {
        trace_id: (1..=16).collect(),
        span_id: (1..=8).collect(),
        name: "GET /cart".into(),
        kind: 2,
        start_time_unix_nano: T0,
        end_time_unix_nano: T0 + 1_500,
        status: Some(Status {
            message: "boom".into(),
            code: 2,
        }),
        ..Default::default()
    };
    let req = OtlpPayload::Traces(ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: resource(),
            scope_spans: vec![ScopeSpans {
                scope: scope(),
                spans: vec![
                    span.clone(),
                    Span {
                        span_id: vec![0; 8],
                        ..span
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        }],
    });
    let out = norm(OtlpMappingConfig::default())
        .expand(&req, &rc())
        .unwrap();
    assert_eq!(out.events.len(), 2);
    let e = &out.events[0];
    assert_eq!(e.kind.as_str(), "otel.span");
    assert_eq!(e.attributes["kind"], json!("server"));
    assert_eq!(e.attributes["duration_ns"], json!(1500));
    assert_eq!(
        e.attributes["status"],
        json!({"code": "error", "message": "boom"})
    );
    let native = format!(
        "span:{}:{}:{}",
        crate::otlp::mapping::hex(&(1..=16).collect::<Vec<u8>>()),
        "0102030405060708",
        producer_of(e)
    );
    assert_eq!(
        e.event_id,
        EventId::derive(
            &e.tenant_id,
            &e.source_id,
            EventIdBasis::NativeRecordId(&native)
        )
        .unwrap()
    );
    assert_ne!(out.events[1].event_id, e.event_id);
}

fn metrics_req(metrics: Vec<Metric>) -> OtlpPayload {
    OtlpPayload::Metrics(ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: resource(),
            scope_metrics: vec![ScopeMetrics {
                scope: scope(),
                metrics,
                ..Default::default()
            }],
            ..Default::default()
        }],
    })
}

#[test]
fn metric_points_are_one_event_each_and_bounded() {
    let gauge = Metric {
        name: "cpu".into(),
        unit: "1".into(),
        data: Some(Data::Gauge(Gauge {
            data_points: vec![
                NumberDataPoint {
                    time_unix_nano: T0,
                    value: Some(number_data_point::Value::AsDouble(0.5)),
                    attributes: vec![kv("cpu", s("0"))],
                    ..Default::default()
                },
                NumberDataPoint {
                    time_unix_nano: T0,
                    value: Some(number_data_point::Value::AsInt(7)),
                    ..Default::default()
                },
            ],
        })),
        ..Default::default()
    };
    let hist = |buckets: usize| Metric {
        name: "latency".into(),
        data: Some(Data::Histogram(Histogram {
            data_points: vec![HistogramDataPoint {
                time_unix_nano: T0,
                count: buckets as u64,
                bucket_counts: vec![1; buckets],
                explicit_bounds: (1..buckets).map(|b| b as f64).collect(),
                sum: Some(1.5),
                ..Default::default()
            }],
            aggregation_temporality: 2,
        })),
        ..Default::default()
    };
    let n = norm(OtlpMappingConfig::default());
    let out = n
        .expand(&metrics_req(vec![gauge, hist(10), hist(10_000)]), &rc())
        .unwrap();
    assert_eq!(out.items, 4);
    assert_eq!(out.events.len(), 3);
    assert_eq!(out.rejected.len(), 1);
    assert!(out.rejected[0].1.contains("max_histogram_buckets"));
    let g = &out.events[0];
    assert_eq!(g.kind.as_str(), "otel.metric");
    assert_eq!(
        g.attributes["metric"],
        json!({"name": "cpu", "unit": "1", "type": "gauge"})
    );
    assert_eq!(g.attributes["value"], json!(0.5));
    assert_eq!(out.events[1].attributes["value"], json!(7));
    let h = &out.events[2];
    assert_eq!(h.attributes["metric"]["temporality"], json!("cumulative"));
    assert_eq!(h.attributes["bucket_counts"].as_array().unwrap().len(), 10);

    let small = norm(OtlpMappingConfig {
        limits: OtlpLimits {
            max_items_per_request: 3,
            ..Default::default()
        },
        ..Default::default()
    });
    let err = small
        .expand(
            &metrics_req(vec![hist(1), hist(1), hist(1), hist(1)]),
            &rc(),
        )
        .unwrap_err();
    assert_eq!(err.items, 4);
}

#[test]
fn hostile_attribute_nesting_and_strings_are_rejected() {
    let mut v = s("leaf");
    for _ in 0..64 {
        v = AnyValue {
            value: Some(any_value::Value::ArrayValue(ArrayValue { values: vec![v] })),
        };
    }
    let deep = LogRecord {
        time_unix_nano: T0,
        attributes: vec![kv("deep", v)],
        ..Default::default()
    };
    let huge = LogRecord {
        time_unix_nano: T0,
        body: Some(s(&"x".repeat(1_000_000))),
        ..Default::default()
    };
    let bad_entity = LogRecord {
        time_unix_nano: T0,
        ..Default::default()
    };
    let n = norm(OtlpMappingConfig::default());
    let out = n.expand(&logs(vec![deep, huge]), &rc()).unwrap();
    assert_eq!(out.rejected.len(), 2);
    assert!(out.events.is_empty());

    let mut req = logs(vec![bad_entity]);
    if let OtlpPayload::Logs(r) = &mut req {
        r.resource_logs[0].resource = Some(Resource {
            attributes: vec![kv("host.name", s(" padded "))],
            ..Default::default()
        });
    }
    let out = n.expand(&req, &rc()).unwrap();
    assert_eq!(out.rejected.len(), 1);
}

#[test]
fn classification_attribute_is_raise_only() {
    let n = norm(OtlpMappingConfig {
        classification_attribute: Some("sfd.classification".into()),
        ..Default::default()
    });
    let with = |label: &str| LogRecord {
        time_unix_nano: T0,
        attributes: vec![kv("sfd.classification", s(label))],
        ..Default::default()
    };
    let out = n
        .expand(
            &logs(vec![with("restricted"), with("public"), with("bogus")]),
            &rc(),
        )
        .unwrap();
    let c: Vec<Classification> = out.events.iter().map(|e| e.classification).collect();
    assert_eq!(
        c,
        vec![
            Classification::Restricted,
            Classification::Internal,
            Classification::Unknown
        ]
    );
}

#[test]
fn otlp_json_lines_decode() {
    let req = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: resource(),
            scope_logs: vec![ScopeLogs {
                scope: scope(),
                log_records: vec![LogRecord {
                    time_unix_nano: T0,
                    trace_id: vec![0xab; 16],
                    body: Some(s("hi")),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let line = serde_json::to_vec(&req).unwrap();
    assert_eq!(decode_otlp_json(&line).unwrap(), OtlpPayload::Logs(req));
    let text = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]},
      "scopeSpans":[{"spans":[{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174",
      "name":"x","kind":2,"startTimeUnixNano":"1765519200000000000","endTimeUnixNano":"1765519201000000000",
      "attributes":[{"key":"n","value":{"intValue":"42"}}]}]}]}]}"#;
    let p = decode_otlp_json(text.as_bytes()).unwrap();
    let out = norm(OtlpMappingConfig::default())
        .expand(&p, &rc())
        .unwrap();
    assert_eq!(out.events.len(), 1, "{:?}", out.rejected);
    assert_eq!(out.events[0].attributes["attributes"]["n"], json!(42));
    assert!(decode_otlp_json(b"{\"other\": 1}").is_err());
    assert!(decode_otlp_json(b"not json").is_err());
}

fn producer_of(e: &sfd_contracts::Event) -> String {
    let resource = e
        .attributes
        .get("resource")
        .and_then(|r| r.as_object())
        .cloned()
        .unwrap_or_default();
    crate::otlp::mapping::producer_scope(&resource)
}
