//! Sample OTLP requests shared by the OTLP and equivalence tests.

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::metrics::v1::{
    Histogram, HistogramDataPoint, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum,
    metric::Data, number_data_point,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, span};

pub const T0: u64 = 1_797_055_200_000_000_000;

pub fn s(v: &str) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::StringValue(v.into())),
    }
}

pub fn i(v: i64) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::IntValue(v)),
    }
}

pub fn kv(k: &str, v: AnyValue) -> KeyValue {
    KeyValue {
        key: k.into(),
        value: Some(v),
        ..Default::default()
    }
}

pub fn resource() -> Option<Resource> {
    Some(Resource {
        attributes: vec![
            kv("service.name", s("checkout")),
            kv("host.name", s("web-1")),
            kv("k8s.namespace.name", s("prod")),
            kv("k8s.pod.name", s("checkout-1")),
        ],
        ..Default::default()
    })
}

pub fn scope() -> Option<InstrumentationScope> {
    Some(InstrumentationScope {
        name: "io.example".into(),
        version: "2.1".into(),
        ..Default::default()
    })
}

pub fn logs(n: usize, with_bad: bool) -> ExportLogsServiceRequest {
    let mut records: Vec<LogRecord> = (0..n)
        .map(|k| LogRecord {
            time_unix_nano: T0 + k as u64 * 1_000_000,
            observed_time_unix_nano: T0 + k as u64 * 1_000_000 + 7,
            severity_number: 9,
            severity_text: "INFO".into(),
            body: Some(s(&format!("request {k} served"))),
            attributes: vec![kv("http.status_code", i(200)), kv("user.id", s("u1"))],
            trace_id: vec![0xaa; 16],
            span_id: vec![k as u8 + 1; 8],
            ..Default::default()
        })
        .collect();
    if with_bad {
        records[0].time_unix_nano = 0;
        records[0].observed_time_unix_nano = 0;
    }
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: resource(),
            scope_logs: vec![ScopeLogs {
                scope: scope(),
                log_records: records,
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
}

pub fn traces(n: usize) -> ExportTraceServiceRequest {
    let spans = (0..n)
        .map(|k| Span {
            trace_id: vec![0xbb; 16],
            span_id: vec![k as u8 + 1; 8],
            parent_span_id: if k == 0 { vec![] } else { vec![1; 8] },
            name: format!("op-{k}"),
            kind: span::SpanKind::Server as i32,
            start_time_unix_nano: T0 + k as u64,
            end_time_unix_nano: T0 + k as u64 + 2_000,
            attributes: vec![kv("http.route", s("/cart"))],
            events: vec![span::Event {
                time_unix_nano: T0 + 10,
                name: "retry".into(),
                attributes: vec![kv("attempt", i(2))],
                dropped_attributes_count: 0,
            }],
            ..Default::default()
        })
        .collect();
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: resource(),
            scope_spans: vec![ScopeSpans {
                scope: scope(),
                spans,
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
}

pub fn metrics() -> ExportMetricsServiceRequest {
    let sum = Metric {
        name: "http.requests".into(),
        unit: "{request}".into(),
        data: Some(Data::Sum(Sum {
            data_points: (0..2)
                .map(|k| NumberDataPoint {
                    attributes: vec![kv("route", s(&format!("/r{k}")))],
                    start_time_unix_nano: T0 - 60_000_000_000,
                    time_unix_nano: T0,
                    value: Some(number_data_point::Value::AsInt(100 + k)),
                    ..Default::default()
                })
                .collect(),
            aggregation_temporality: 2,
            is_monotonic: true,
        })),
        ..Default::default()
    };
    let hist = Metric {
        name: "http.duration".into(),
        unit: "ms".into(),
        data: Some(Data::Histogram(Histogram {
            data_points: vec![HistogramDataPoint {
                time_unix_nano: T0,
                count: 6,
                sum: Some(42.5),
                bucket_counts: vec![1, 2, 3],
                explicit_bounds: vec![5.0, 10.0],
                min: Some(0.5),
                max: Some(30.0),
                ..Default::default()
            }],
            aggregation_temporality: 1,
        })),
        ..Default::default()
    };
    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: resource(),
            scope_metrics: vec![ScopeMetrics {
                scope: scope(),
                metrics: vec![sum, hist],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
}
