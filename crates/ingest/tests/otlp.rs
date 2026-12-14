mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;

use common::otlp_data::*;
use common::*;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceResponse;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceResponse;
use opentelemetry_proto::tonic::collector::metrics::v1::metrics_service_client::MetricsServiceClient;
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_client::TraceServiceClient;
use prost::Message;
use sfd_core::source::Source;
use sfd_ingest::otlp::RpcStatus;
use sfd_ingest::{IngestMetrics, LoopbackOnly, OtlpReceiverConfig, OtlpSource};
use tokio_util::sync::CancellationToken;

struct Running {
    http: SocketAddr,
    grpc: SocketAddr,
    sink: Arc<FakeSink>,
    metrics: Arc<IngestMetrics>,
    token: CancellationToken,
    task: tokio::task::JoinHandle<Result<(), sfd_core::source::SourceError>>,
}

async fn start() -> Running {
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let cfg = OtlpReceiverConfig {
        http_listen: Some(any),
        grpc_listen: Some(any),
        ..Default::default()
    };
    let src = OtlpSource::bind(source_id("otel"), cfg, Arc::new(LoopbackOnly)).unwrap();
    let (http, grpc) = (src.http_addr().unwrap(), src.grpc_addr().unwrap());
    let metrics = src.metrics();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let boxed: Box<dyn Source> = Box::new(src);
    let task = tokio::spawn(boxed.run(c, sink.clone()));
    Running {
        http,
        grpc,
        sink,
        metrics,
        token,
        task,
    }
}

impl Running {
    async fn stop(self) {
        self.token.cancel();
        self.task.await.unwrap().unwrap();
    }
}

async fn post(
    url: String,
    ct: &str,
    gzip: bool,
    body: Vec<u8>,
) -> (u16, Option<String>, String, Vec<u8>) {
    let mut req = reqwest::Client::new().post(url).header("content-type", ct);
    let body = if gzip {
        req = req.header("content-encoding", "gzip");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&body).unwrap();
        gz.finish().unwrap()
    } else {
        body
    };
    let r = req.body(body).send().await.unwrap();
    let status = r.status().as_u16();
    let h = |n: &str| r.headers().get(n).map(|v| v.to_str().unwrap().to_owned());
    let retry = h("retry-after");
    let ct = h("content-type").unwrap_or_default();
    (status, retry, ct, r.bytes().await.unwrap().to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_http_protobuf_json_and_gzip() {
    let s = start().await;
    let url = |p: &str| format!("http://{}{p}", s.http);

    let (st, _, ct, body) = post(
        url("/v1/logs"),
        "application/x-protobuf",
        false,
        logs(3, true).encode_to_vec(),
    )
    .await;
    assert_eq!((st, ct.as_str()), (200, "application/x-protobuf"));
    let resp = ExportLogsServiceResponse::decode(&body[..]).unwrap();
    let partial = resp.partial_success.unwrap();
    assert_eq!(partial.rejected_log_records, 1);
    assert!(
        partial.error_message.contains("missing time"),
        "{}",
        partial.error_message
    );
    assert_eq!(s.sink.unique_ids(), 2);

    let (st, _, ct, body) = post(
        url("/v1/traces"),
        "application/json",
        false,
        serde_json::to_vec(&traces(2)).unwrap(),
    )
    .await;
    assert_eq!((st, ct.as_str()), (200, "application/json"));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v.get("partialSuccess").is_none(), "{v}");
    assert_eq!(s.sink.unique_ids(), 4);

    let (st, _, _, body) = post(
        url("/v1/metrics"),
        "application/x-protobuf",
        true,
        metrics().encode_to_vec(),
    )
    .await;
    assert_eq!(st, 200);
    let resp = ExportMetricsServiceResponse::decode(&body[..]).unwrap();
    assert!(resp.partial_success.is_none());
    assert_eq!(s.sink.unique_ids(), 7);

    let kinds: Vec<String> = s.sink.events().iter().map(|e| e.kind.to_string()).collect();
    assert_eq!(kinds.iter().filter(|k| *k == "otel.metric").count(), 3);
    let snap = s.metrics.snapshot();
    assert_eq!((snap.records_received, snap.records_rejected), (8, 1));
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_http_errors() {
    let s = start().await;
    let url = format!("http://{}/v1/logs", s.http);
    let pb = logs(2, false).encode_to_vec();

    let (st, _, _, body) = post(
        url.clone(),
        "application/x-protobuf",
        false,
        b"\xff\xff".to_vec(),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(RpcStatus::decode(&body[..]).unwrap().code, 3);
    let (st, _, _, _) = post(url.clone(), "text/plain", false, pb.clone()).await;
    assert_eq!(st, 415);

    s.sink
        .script([Step::Overloaded, Step::Unavailable, Step::Rejected]);
    let (st, retry, _, _) = post(url.clone(), "application/x-protobuf", false, pb.clone()).await;
    assert_eq!((st, retry.as_deref()), (429, Some("1")));
    let (st, retry, _, body) = post(
        url.clone(),
        "application/json",
        false,
        serde_json::to_vec(&logs(2, false)).unwrap(),
    )
    .await;
    assert_eq!((st, retry.as_deref()), (503, Some("5")));
    let status: RpcStatus = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.code, 14);
    let (st, retry, _, _) = post(url.clone(), "application/x-protobuf", false, pb.clone()).await;
    assert_eq!((st, retry), (400, None));
    let (st, _, _, _) = post(url, "application/x-protobuf", false, pb).await;
    assert_eq!(st, 200);
    assert_eq!(s.sink.unique_ids(), 2);
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_grpc_round_trip_and_status_codes() {
    let s = start().await;
    let endpoint = format!("http://{}", s.grpc);

    let mut logs_client = LogsServiceClient::connect(endpoint.clone()).await.unwrap();
    let resp = logs_client
        .export(logs(3, true))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.partial_success.unwrap().rejected_log_records, 1);

    let mut traces_client = TraceServiceClient::connect(endpoint.clone())
        .await
        .unwrap()
        .send_compressed(tonic::codec::CompressionEncoding::Gzip);
    let resp = traces_client.export(traces(2)).await.unwrap().into_inner();
    assert!(resp.partial_success.is_none());

    let mut metrics_client = MetricsServiceClient::connect(endpoint).await.unwrap();
    metrics_client.export(metrics()).await.unwrap();
    assert_eq!(s.sink.unique_ids(), 7);

    s.sink
        .script([Step::Overloaded, Step::Unavailable, Step::Rejected]);
    for want in [
        tonic::Code::Unavailable,
        tonic::Code::Unavailable,
        tonic::Code::InvalidArgument,
    ] {
        let err = logs_client.export(logs(1, false)).await.unwrap_err();
        assert_eq!(err.code(), want);
    }
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn large_requests_are_split_into_bounded_sink_batches() {
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let cfg = OtlpReceiverConfig {
        http_listen: Some(any),
        grpc_listen: None,
        max_events_per_sink_batch: 2,
        ..Default::default()
    };
    let src = OtlpSource::bind(source_id("otel"), cfg, Arc::new(LoopbackOnly)).unwrap();
    let addr = src.http_addr().unwrap();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
    let (st, ..) = post(
        format!("http://{addr}/v1/logs"),
        "application/x-protobuf",
        false,
        logs(5, false).encode_to_vec(),
    )
    .await;
    assert_eq!(st, 200);
    let sizes: Vec<usize> = sink.batches().iter().map(|b| b.events.len()).collect();
    assert_eq!(sizes, vec![2, 2, 1]);
    token.cancel();
    task.await.unwrap().unwrap();
}

#[test]
fn non_loopback_without_auth_is_refused() {
    let cfg = OtlpReceiverConfig {
        http_listen: Some(SocketAddr::from(([0, 0, 0, 0], 0))),
        grpc_listen: None,
        ..Default::default()
    };
    assert!(OtlpSource::bind(source_id("otel"), cfg, Arc::new(LoopbackOnly)).is_err());
}
