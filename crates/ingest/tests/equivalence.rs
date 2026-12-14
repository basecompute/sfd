mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;

use common::otlp_data::*;
use common::*;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::collector::metrics::v1::metrics_service_client::MetricsServiceClient;
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_client::TraceServiceClient;
use prost::Message;
use serde_json::{Value, json};
use sfd_contracts::{Event, ManualClock};
use sfd_core::source::Source;
use sfd_ingest::jsonl::FileLimits;
use sfd_ingest::{
    HttpIngest, HttpIngestConfig, IngestMetrics, JsonlConfig, JsonlMode, JsonlSource, LoopbackOnly,
    OtlpMappingConfig, OtlpReceiverConfig, OtlpSource, PushContext, RecordFormat, RetryPolicy,
};
use tokio_util::sync::CancellationToken;

fn later_clock() -> ManualClock {
    ManualClock::new(t("2027-03-01T00:00:00Z"))
}

async fn replay_jsonl(lines: &[String], format: RecordFormat) -> Vec<Event> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.jsonl");
    let mut f = std::fs::File::create(&path).unwrap();
    for l in lines {
        writeln!(f, "{l}").unwrap();
    }
    drop(f);
    let cfg = JsonlConfig {
        path,
        mode: JsonlMode::Bounded,
        poll_interval_ms: 10,
        format,
        limits: FileLimits::default(),
        retry: RetryPolicy::default(),
        lines: Default::default(),
        log_type_field: None,
    };
    let src = JsonlSource::new(source_id("feed"), cfg).unwrap();
    let metrics = src.metrics();
    let sink = FakeSink::new();
    Box::new(src)
        .run(ctx(&clock(), vec![]), sink.clone())
        .await
        .unwrap();
    assert_eq!(metrics.snapshot().records_rejected, 0);
    sink.events()
}

fn records() -> Vec<Value> {
    let mut r: Vec<Value> = (0..20).map(record).collect();
    r.push(json!({"ts": 1797055205123_i64, "type": "logout", "user": "user1", "n": 99}));
    r.push(json!({"id": "c1", "ts": "2026-12-12T06:01:00Z", "classification": "restricted"}));
    r
}

#[tokio::test(flavor = "multi_thread")]
async fn mapped_records_jsonl_vs_http() {
    let recs = records();
    let lines: Vec<String> = recs.iter().map(Value::to_string).collect();
    let replayed = replay_jsonl(&lines, RecordFormat::Json(Box::new(mapping()))).await;
    assert_eq!(replayed.len(), recs.len());

    let sink = FakeSink::new();
    let push = PushContext {
        tenant_id: tenant(),
        source_id: source_id("feed"),
        clock: Arc::new(later_clock()),
        default_classification: sfd_contracts::Classification::Internal,
        sink: sink.clone(),
        authorizer: Arc::new(LoopbackOnly),
        metrics: Arc::new(IngestMetrics::new()),
    };
    let ingest = HttpIngest::new(push, HttpIngestConfig::new(mapping())).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/events", listener.local_addr().unwrap());
    let token = CancellationToken::new();
    let t = token.clone();
    tokio::spawn(async move { ingest.serve(listener, t).await });
    let client = reqwest::Client::new();
    let (a, b) = recs.split_at(10);
    let r = client
        .post(&url)
        .header("content-type", "application/json")
        .body(Value::Array(a.to_vec()).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let ndjson: String = b.iter().map(|v| format!("{v}\n")).collect();
    let r = client
        .post(&url)
        .header("content-type", "application/x-ndjson")
        .body(ndjson)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    token.cancel();

    let live = sink.events();
    assert_ne!(live[0].ingest_time, replayed[0].ingest_time);
    assert_eq!(comparable(live), comparable(replayed));
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_jsonl_vs_otlp_http_and_grpc() {
    let (l, tr, m) = (logs(4, false), traces(3), metrics());

    let lines = vec![
        serde_json::to_string(&l).unwrap(),
        serde_json::to_string(&tr).unwrap(),
        serde_json::to_string(&m).unwrap(),
    ];
    let replayed = replay_jsonl(&lines, RecordFormat::OtlpJson(OtlpMappingConfig::default())).await;
    assert_eq!(replayed.len(), 4 + 3 + 3);

    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut live_sets = Vec::new();
    for transport in ["http-protobuf", "http-json", "grpc"] {
        let cfg = OtlpReceiverConfig {
            http_listen: Some(any),
            grpc_listen: Some(any),
            ..Default::default()
        };
        let src = OtlpSource::bind(source_id("feed"), cfg, Arc::new(LoopbackOnly)).unwrap();
        let (http, grpc) = (src.http_addr().unwrap(), src.grpc_addr().unwrap());
        let sink = FakeSink::new();
        let c = ctx(&later_clock(), vec![]);
        let token = c.shutdown.clone();
        let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
        match transport {
            "grpc" => {
                let e = format!("http://{grpc}");
                LogsServiceClient::connect(e.clone())
                    .await
                    .unwrap()
                    .export(l.clone())
                    .await
                    .unwrap();
                TraceServiceClient::connect(e.clone())
                    .await
                    .unwrap()
                    .export(tr.clone())
                    .await
                    .unwrap();
                MetricsServiceClient::connect(e)
                    .await
                    .unwrap()
                    .export(m.clone())
                    .await
                    .unwrap();
            }
            _ => {
                let json = transport == "http-json";
                let client = reqwest::Client::new();
                let bodies: [(&str, Vec<u8>); 3] = if json {
                    [
                        ("/v1/logs", serde_json::to_vec(&l).unwrap()),
                        ("/v1/traces", serde_json::to_vec(&tr).unwrap()),
                        ("/v1/metrics", serde_json::to_vec(&m).unwrap()),
                    ]
                } else {
                    [
                        ("/v1/logs", l.encode_to_vec()),
                        ("/v1/traces", tr.encode_to_vec()),
                        ("/v1/metrics", m.encode_to_vec()),
                    ]
                };
                for (p, body) in bodies {
                    let r = client
                        .post(format!("http://{http}{p}"))
                        .header(
                            "content-type",
                            if json {
                                "application/json"
                            } else {
                                "application/x-protobuf"
                            },
                        )
                        .body(body)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(r.status().as_u16(), 200, "{transport} {p}");
                }
            }
        }
        token.cancel();
        task.await.unwrap().unwrap();
        live_sets.push((transport, sink.events()));
    }

    let want = comparable(replayed);
    for (transport, events) in live_sets {
        assert_eq!(comparable(events), want, "{transport} differs from replay");
    }
}
