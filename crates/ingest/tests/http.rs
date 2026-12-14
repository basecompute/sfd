mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use common::*;
use serde_json::{Value, json};
use sfd_core::source::{Source, SourceError};
use sfd_ingest::auth::{AuthRejection, IngestAuthorizer, PushRequestInfo};
use sfd_ingest::{
    HttpIngest, HttpIngestConfig, HttpSource, IngestMetrics, LoopbackOnly, PushContext,
    RecordLocation,
};
use tokio_util::sync::CancellationToken;

struct Server {
    url: String,
    sink: Arc<FakeSink>,
    metrics: Arc<IngestMetrics>,
    token: CancellationToken,
}

async fn start(cfg: HttpIngestConfig, authorizer: sfd_ingest::SharedAuthorizer) -> Server {
    let sink = FakeSink::new();
    let metrics = Arc::new(IngestMetrics::new());
    let push = PushContext {
        tenant_id: tenant(),
        source_id: source_id("webhook"),
        clock: Arc::new(clock()),
        default_classification: sfd_contracts::Classification::Internal,
        sink: sink.clone(),
        authorizer,
        metrics: metrics.clone(),
    };
    let ingest = HttpIngest::new(push, cfg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = CancellationToken::new();
    let t = token.clone();
    tokio::spawn(async move { ingest.serve(listener, t).await.unwrap() });
    Server {
        url: format!("http://{addr}/v1/events"),
        sink,
        metrics,
        token,
    }
}

async fn default_server() -> Server {
    start(HttpIngestConfig::new(mapping()), Arc::new(LoopbackOnly)).await
}

async fn post(url: &str, ct: &str, body: impl Into<reqwest::Body>) -> (u16, Option<String>, Value) {
    let r = reqwest::Client::new()
        .post(url)
        .header("content-type", ct)
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let retry = r
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = r.bytes().await.unwrap();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, retry, v)
}

fn batch(range: std::ops::Range<usize>) -> String {
    Value::Array(range.map(record).collect()).to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn accepts_array_and_events_object_and_reports_duplicates() {
    let s = default_server().await;
    let (st, _, body) = post(&s.url, "application/json", batch(0..3)).await;
    assert_eq!((st, body), (200, json!({"accepted": 3, "duplicates": 0})));
    let wrapped = json!({"events": [record(2), record(3)]}).to_string();
    let (st, _, body) = post(&s.url, "application/json; charset=utf-8", wrapped).await;
    assert_eq!((st, body), (200, json!({"accepted": 1, "duplicates": 1})));
    let (st, _, body) = post(&s.url, "application/json", "[]").await;
    assert_eq!((st, body), (200, json!({"accepted": 0, "duplicates": 0})));
    let b = &s.sink.batches()[0];
    assert!(b.position.is_none());
    assert_eq!(b.source_id.as_str(), "webhook");
    assert_eq!(b.events[0].tenant_id.as_str(), "tenant-a");
    assert_eq!(s.metrics.snapshot().records_received, 5);
    s.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn ndjson_and_gzip() {
    let s = default_server().await;
    let body = format!("{}\n\n{}\r\n", record(0), record(1));
    let (st, _, v) = post(&s.url, "application/x-ndjson", body).await;
    assert_eq!((st, v), (200, json!({"accepted": 2, "duplicates": 0})));

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(batch(2..4).as_bytes()).unwrap();
    let r = reqwest::Client::new()
        .post(&s.url)
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(gz.finish().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(s.sink.unique_ids(), 4);
    s.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn whole_batch_is_validated_before_any_is_accepted() {
    let s = default_server().await;
    let mut records: Vec<Value> = (0..4).map(record).collect();
    records[1]["ts"] = json!("not a time");
    records[3] = json!("not an object");
    let (st, _, v) = post(
        &s.url,
        "application/json",
        Value::Array(records).to_string(),
    )
    .await;
    assert_eq!(st, 422);
    assert_eq!(v["rejected_count"], json!(2));
    let idx: Vec<u64> = v["rejected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["index"].as_u64().unwrap())
        .collect();
    assert_eq!(idx, vec![1, 3]);
    assert_eq!(s.sink.attempts(), 0, "nothing reached the sink");
    let snap = s.metrics.snapshot();
    assert_eq!((snap.records_rejected, snap.push_requests_rejected), (2, 1));
    assert_eq!(
        s.metrics.recent_rejections()[0].location,
        RecordLocation::Request { index: 1 }
    );

    let body = format!("{}\n{{broken\n", record(0));
    let (st, _, v) = post(&s.url, "application/x-ndjson", body).await;
    assert_eq!(st, 422);
    assert_eq!(v["rejected"][0]["index"], json!(1));
    s.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_bodies_and_limits() {
    let mut cfg = HttpIngestConfig::new(mapping());
    cfg.max_body_bytes = 64 * 1024;
    cfg.max_records = 10;
    let s = start(cfg, Arc::new(LoopbackOnly)).await;
    assert_eq!(post(&s.url, "application/json", "{nope").await.0, 400);
    assert_eq!(post(&s.url, "application/json", "{\"a\": 1}").await.0, 400);
    assert_eq!(post(&s.url, "application/json", "42").await.0, 400);
    let deep = format!("[{}1{}]", "[".repeat(5000), "]".repeat(5000));
    assert_eq!(post(&s.url, "application/json", deep).await.0, 400);
    assert_eq!(post(&s.url, "text/plain", batch(0..1)).await.0, 415);
    assert_eq!(post(&s.url, "application/json", batch(0..11)).await.0, 413);
    let big = format!("[\"{}\"]", "x".repeat(100 * 1024));
    assert_eq!(post(&s.url, "application/json", big).await.0, 413);
    let r = reqwest::Client::new()
        .post(&s.url)
        .header("content-type", "application/json")
        .header("content-encoding", "br")
        .body(batch(0..1))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 415);
    assert_eq!(s.sink.attempts(), 0);
    s.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn sink_errors_map_to_status_codes() {
    let s = default_server().await;
    s.sink
        .script([Step::Overloaded, Step::Unavailable, Step::Rejected]);
    let (st, retry, _) = post(&s.url, "application/json", batch(0..2)).await;
    assert_eq!((st, retry.as_deref()), (429, Some("1")));
    let (st, retry, _) = post(&s.url, "application/json", batch(0..2)).await;
    assert_eq!((st, retry.as_deref()), (503, Some("5")));
    let (st, retry, v) = post(&s.url, "application/json", batch(0..2)).await;
    assert_eq!((st, retry), (422, None));
    assert!(v["error"].as_str().unwrap().contains("rejected"));
    let (st, _, v) = post(&s.url, "application/json", batch(0..2)).await;
    assert_eq!((st, v), (200, json!({"accepted": 2, "duplicates": 0})));
    let snap = s.metrics.snapshot();
    assert_eq!((snap.push_retry_responses, snap.sink_rejections), (2, 1));
    s.token.cancel();
}

struct DenyAll;

#[async_trait]
impl IngestAuthorizer for DenyAll {
    async fn authorize(&self, r: &PushRequestInfo<'_>) -> Result<(), AuthRejection> {
        assert_eq!(r.source_id.as_str(), "webhook");
        Err(AuthRejection("no token".into()))
    }
    fn authenticates(&self) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_hook_runs_first() {
    let s = start(HttpIngestConfig::new(mapping()), Arc::new(DenyAll)).await;
    let (st, _, _) = post(&s.url, "application/json", batch(0..1)).await;
    assert_eq!(st, 401);
    assert_eq!(s.sink.attempts(), 0);
    s.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn http_source_runs_under_the_source_trait() {
    let mut cfg = HttpIngestConfig::new(mapping());
    cfg.listen = SocketAddr::from(([127, 0, 0, 1], 0));
    let src = HttpSource::bind(source_id("webhook"), cfg.clone(), Arc::new(LoopbackOnly)).unwrap();
    let addr = src.local_addr().unwrap();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let boxed: Box<dyn Source> = Box::new(src);
    let task = tokio::spawn(boxed.run(c, sink.clone()));
    let (st, _, _) = post(
        &format!("http://{addr}/v1/events"),
        "application/json",
        batch(0..2),
    )
    .await;
    assert_eq!(st, 200);
    token.cancel();
    task.await.unwrap().unwrap();
    assert_eq!(sink.unique_ids(), 2);

    cfg.listen = SocketAddr::from(([0, 0, 0, 0], 0));
    let err = HttpSource::bind(source_id("webhook"), cfg, Arc::new(LoopbackOnly))
        .err()
        .unwrap();
    assert!(matches!(err, SourceError::Config(_)));
}
