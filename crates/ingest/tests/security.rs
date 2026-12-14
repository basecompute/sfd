mod common;

use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use prost::Message;
use serde_json::{Value, json};
use sfd_contracts::Classification;
use sfd_core::source::Source;
use sfd_ingest::auth::{AuthRejection, IngestAuthorizer, PushRequestInfo};
use sfd_ingest::loop_guard::Arrival;
use sfd_ingest::metrics::RecordLocation;
use sfd_ingest::otlp::{OtlpMappingConfig, OtlpNormaliser, OtlpRecordContext, decode_otlp_json};
use sfd_ingest::{
    HttpIngestConfig, JsonlConfig, JsonlMode, JsonlSource, MappingConfig, OtlpReceiverConfig,
    OtlpSource, RecordFormat, RecordInput, RecordPipeline, RetryPolicy, SharedAuthorizer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Token;

#[async_trait]
impl IngestAuthorizer for Token {
    async fn authorize(&self, r: &PushRequestInfo<'_>) -> Result<(), AuthRejection> {
        match r.bearer_token() {
            Some("good") => Ok(()),
            _ => Err(AuthRejection("no token".into())),
        }
    }
    fn authenticates(&self) -> bool {
        true
    }
}

fn token() -> SharedAuthorizer {
    Arc::new(Token)
}

struct Otlp {
    http: SocketAddr,
    grpc: SocketAddr,
    sink: Arc<FakeSink>,
    token: tokio_util::sync::CancellationToken,
}

async fn otlp(cfg: Value) -> Otlp {
    let mut v = json!({"grpc_listen": "127.0.0.1:0", "http_listen": "127.0.0.1:0"});
    for (k, x) in cfg.as_object().unwrap() {
        v[k] = x.clone();
    }
    let cfg: OtlpReceiverConfig = serde_json::from_value(v).unwrap();
    let src = OtlpSource::bind(source_id("otlp"), cfg, token()).unwrap();
    let (http, grpc) = (src.http_addr().unwrap(), src.grpc_addr().unwrap());
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let s = sink.clone();
    tokio::spawn(Box::new(src).run(c, s));
    tokio::time::sleep(Duration::from_millis(100)).await;
    Otlp {
        http,
        grpc,
        sink,
        token,
    }
}

async fn headers_only_http1(addr: SocketAddr, path: &str, ct: &str, auth: &str) -> Option<String> {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {ct}\r\n{auth}Content-Length: 4000000\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&[0x0a, 0x00, 0x0a, 0x00]).await.unwrap();
    let mut buf = vec![0u8; 512];
    match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => Some(
            String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_owned(),
        ),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn h4_otlp_http_refuses_an_unauthenticated_request_before_the_body_arrives() {
    let o = otlp(json!({})).await;
    let status = headers_only_http1(o.http, "/v1/logs", "application/x-protobuf", "").await;
    assert_eq!(status.as_deref(), Some("HTTP/1.1 401 Unauthorized"));
    o.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn l8_http_json_refuses_an_unauthenticated_request_before_the_body_arrives() {
    let cfg: HttpIngestConfig = serde_json::from_value(json!({
        "listen": "127.0.0.1:0",
        "mapping": serde_json::to_value(mapping()).unwrap()
    }))
    .unwrap();
    let src = sfd_ingest::HttpSource::bind(source_id("http"), cfg, token()).unwrap();
    let addr = src.local_addr().unwrap();
    let c = ctx(&clock(), vec![]);
    let stop = c.shutdown.clone();
    tokio::spawn(Box::new(src).run(c, FakeSink::new()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let status = headers_only_http1(addr, "/v1/events", "application/json", "").await;
    assert_eq!(status.as_deref(), Some("HTTP/1.1 401 Unauthorized"));
    stop.cancel();
}

/// An HTTP/2 gRPC call whose body is never sent: the server must answer from the headers.
async fn grpc_headers_only(addr: SocketAddr, auth: Option<&str>) -> Option<(u16, Option<String>)> {
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tcp),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    let (_tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<bytes::Bytes>, std::io::Error>>(1);
    let body = StreamBody::new(tokio_stream_from(rx));
    let mut req = hyper::Request::post(format!(
        "http://{addr}/opentelemetry.proto.collector.logs.v1.LogsService/Export"
    ))
    .header("content-type", "application/grpc")
    .header("te", "trailers");
    if let Some(a) = auth {
        req = req.header("authorization", a);
    }
    let req = req.body(body).unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(2), send.send_request(req))
        .await
        .ok()?
        .ok()?;
    let status = resp.status().as_u16();
    let grpc = resp
        .headers()
        .get("grpc-status")
        .map(|v| v.to_str().unwrap_or("").to_owned());
    Some((status, grpc))
}

fn tokio_stream_from<T: Send + 'static>(
    mut rx: tokio::sync::mpsc::Receiver<T>,
) -> impl futures::Stream<Item = T> {
    futures::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

#[tokio::test(flavor = "multi_thread")]
async fn h4_otlp_grpc_refuses_an_unauthenticated_call_before_decoding() {
    let o = otlp(json!({})).await;
    let got = grpc_headers_only(o.grpc, None).await;
    assert_eq!(got, Some((200, Some("16".to_owned()))));
    o.token.cancel();
}

fn bomb(bytes: usize) -> Vec<u8> {
    std::iter::repeat_n([0x0au8, 0x00], bytes / 2)
        .flatten()
        .collect()
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn h4_an_authenticated_protobuf_bomb_is_refused_without_decoding() {
    let o = otlp(json!({})).await;
    let body = gzip(&bomb(4 * 1024 * 1024));
    let resp = reqwest::Client::new()
        .post(format!("http://{}/v1/logs", o.http))
        .header("content-type", "application/x-protobuf")
        .header("content-encoding", "gzip")
        .header("authorization", "Bearer good")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 413);
    assert!(o.sink.events().is_empty());
    o.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn h4_an_authenticated_grpc_bomb_is_refused_without_decoding() {
    use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
    let o = otlp(json!({})).await;
    let req = opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest::decode(
        &bomb(2 * 1024 * 1024)[..],
    )
    .unwrap();
    let mut client = LogsServiceClient::connect(format!("http://{}", o.grpc))
        .await
        .unwrap()
        .max_encoding_message_size(64 * 1024 * 1024);
    let mut r = tonic::Request::new(req);
    r.metadata_mut()
        .insert("authorization", "Bearer good".parse().unwrap());
    let status = client.export(r).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    o.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn h4_legitimate_requests_still_pass() {
    let o = otlp(json!({})).await;
    let body = r#"{"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"h1"}}]},
      "scopeLogs":[{"logRecords":[{"timeUnixNano":"1765519200000000000","body":{"stringValue":"hello"}}]}]}]}"#;
    let resp = reqwest::Client::new()
        .post(format!("http://{}/v1/logs", o.http))
        .header("content-type", "application/json")
        .header("authorization", "Bearer good")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(o.sink.events().len(), 1);
    let got = grpc_headers_only(o.grpc, Some("Bearer bad")).await;
    assert_eq!(got, Some((200, Some("16".to_owned()))));
    o.token.cancel();
}

fn json_pipeline() -> RecordPipeline {
    RecordPipeline::json(
        tenant(),
        source_id("s"),
        mapping(),
        Classification::Internal,
        None,
    )
    .unwrap()
}

fn input(t0: &str) -> RecordInput<'static> {
    RecordInput {
        ingest_time: t(t0),
        arrival: Arrival::HttpJson,
        location: RecordLocation::Request { index: 0 },
        offset: None,
    }
}

#[tokio::test]
async fn h2_a_far_future_event_time_is_clamped_to_ingest_time_and_flagged() {
    let p = json_pipeline();
    let mut rec = record(1);
    rec["ts"] = json!("2100-01-01T00:00:00Z");
    let out = p
        .finish(p.prepare_record(&rec, &input("2026-12-12T07:00:00Z")), None)
        .await
        .unwrap();
    assert_eq!(out.events.len(), 1);
    let e = &out.events[0];
    assert_eq!(e.event_time, t("2026-12-12T07:00:00Z"));
    assert_eq!(
        e.attributes["sfd.event_time_adjusted"],
        json!({"original": "2100-01-01T00:00:00Z", "reason": "future"})
    );
    assert_eq!(out.counters.event_time_adjusted, 1);

    rec["ts"] = json!("2026-12-12T07:04:00Z");
    let out = p
        .finish(p.prepare_record(&rec, &input("2026-12-12T07:00:00Z")), None)
        .await
        .unwrap();
    assert_eq!(out.events[0].event_time, t("2026-12-12T07:04:00Z"));
    assert!(
        !out.events[0]
            .attributes
            .contains_key("sfd.event_time_adjusted")
    );
}

#[tokio::test]
async fn h2_otlp_far_future_times_are_clamped_too() {
    let p = RecordPipeline::otlp(
        tenant(),
        source_id("o"),
        OtlpMappingConfig::default(),
        Classification::Internal,
        None,
    )
    .unwrap();
    let req = decode_otlp_json(
        br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"4102444800000000000","body":{"stringValue":"x"}}]}]}]}"#,
    )
    .unwrap();
    let prepared = p
        .prepare_otlp(&req, &input("2026-12-12T07:00:00Z"))
        .unwrap();
    let out = p.finish(prepared, None).await.unwrap();
    assert_eq!(out.events[0].event_time, t("2026-12-12T07:00:00Z"));
    assert_eq!(
        out.events[0].attributes["sfd.event_time_adjusted"]["original"],
        json!("2100-01-01T00:00:00Z")
    );
}

#[tokio::test]
async fn m6_a_record_that_grows_under_escaping_is_rejected_by_itself() {
    let p = json_pipeline();
    let s = "\u{1}".repeat(60_000);
    let rec = json!({"id": "x", "ts": "2026-12-12T06:00:00Z", "type": "t", "a": s, "b": s, "c": s});
    let out = p
        .finish(p.prepare_record(&rec, &input("2026-12-12T07:00:00Z")), None)
        .await
        .unwrap();
    assert!(out.events.is_empty());
    assert_eq!(out.rejected.len(), 1);
    assert!(out.rejected[0].1.contains("bytes"), "{:?}", out.rejected);
}

#[tokio::test]
async fn m6_a_sink_rejection_of_one_event_skips_that_event_and_advances() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    let mut f = std::fs::File::create(&path).unwrap();
    for i in 0..5 {
        writeln!(f, "{}", record(i)).unwrap();
    }
    drop(f);
    let sink = FakeSink::new();
    sink.poison(|e| e.attributes.get("n") == Some(&json!(2)));
    let cfg = JsonlConfig {
        path: path.clone(),
        mode: JsonlMode::Bounded,
        format: RecordFormat::Json(Box::new(mapping())),
        poll_interval_ms: 10,
        limits: Default::default(),
        retry: RetryPolicy {
            initial_backoff_ms: 1,
            max_backoff_ms: 5,
        },
        lines: Default::default(),
        log_type_field: None,
    };
    let src = JsonlSource::new(source_id("jsonl"), cfg).unwrap();
    let metrics = src.metrics();
    Box::new(src)
        .run(ctx(&clock(), vec![]), sink.clone())
        .await
        .expect("a rejected event is not fatal");
    let ns: Vec<i64> = sink
        .events()
        .iter()
        .map(|e| e.attributes["n"].as_i64().unwrap())
        .collect();
    assert_eq!(ns, vec![0, 1, 3, 4]);
    assert!(sink.last_position().is_some(), "position advanced past it");
    let m = metrics.snapshot();
    assert!(m.sink_rejections >= 1);
    assert!(m.records_rejected >= 1);
}

fn span_req(service: &str, status: i32) -> String {
    format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"{service}"}}}}]}},
      "scopeSpans":[{{"spans":[{{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174",
      "name":"op","kind":2,"startTimeUnixNano":"1765519200000000000","endTimeUnixNano":"1765519201000000000",
      "status":{{"code":{status}}}}}]}}]}}]}}"#
    )
}

#[test]
fn m7_spans_of_different_producers_never_share_an_id() {
    let n = OtlpNormaliser::new(tenant(), source_id("otlp"), OtlpMappingConfig::default()).unwrap();
    let rc = OtlpRecordContext {
        ingest_time: t("2026-12-12T07:00:00Z"),
        default_classification: Classification::Internal,
        line_offset: None,
    };
    let id = |svc: &str, status: i32| {
        n.expand(
            &decode_otlp_json(span_req(svc, status).as_bytes()).unwrap(),
            &rc,
        )
        .unwrap()
        .events[0]
            .event_id
            .clone()
    };
    assert_ne!(id("payments", 2), id("attacker-svc", 1));
    assert_eq!(id("payments", 2), id("payments", 1));

    let log = |svc: &str| {
        format!(
            r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"{svc}"}}}}]}},
             "scopeLogs":[{{"logRecords":[{{"timeUnixNano":"1765519200000000000","attributes":[{{"key":"log.record.uid","value":{{"stringValue":"u-1"}}}}]}}]}}]}}]}}"#
        )
    };
    let lid = |svc: &str| {
        n.expand(&decode_otlp_json(log(svc).as_bytes()).unwrap(), &rc)
            .unwrap()
            .events[0]
            .event_id
            .clone()
    };
    assert_ne!(lid("payments"), lid("attacker-svc"));
    assert_eq!(lid("payments"), lid("payments"));
}

#[tokio::test(flavor = "multi_thread")]
async fn l7_stalled_tls_handshakes_do_not_take_connection_slots() {
    use sfd_ingest::syslog::{SyslogConfig, SyslogSource};
    use sfd_ingest::test_support::syslog::{Framing, TestPki, send_tls};
    let pki = TestPki::generate(&["localhost"]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let files = pki.write_to(dir.path()).unwrap();
    let secrets = Arc::new(MapSecrets(HashMap::from([(
        "k".to_owned(),
        pki.server_key_pem.clone().into_bytes(),
    )])));
    let cfg: SyslogConfig = serde_json::from_value(json!({
        "tls": {"listen": "127.0.0.1:0", "cert_chain_file": files.server_cert, "private_key": "secret://k"},
        "limits": {"max_connections": 2, "batch_max_delay_ms": 10}
    }))
    .unwrap();
    let src = SyslogSource::bind(source_id("s"), cfg, None, Some(secrets))
        .await
        .unwrap();
    let addr = src.tls_addr().unwrap();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let stop = c.shutdown.clone();
    tokio::spawn(Box::new(src).run(c, sink.clone()));
    // Two peers connect and never start the handshake.
    let _a = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _b = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    send_tls(
        addr,
        &pki.client("localhost", false),
        Framing::Lf,
        &[b"<13>1 2026-12-12T06:00:00Z h a - - - ok"],
    )
    .await
    .unwrap();
    wait_until("event", || sink.events().len() == 1).await;
    stop.cancel();
}

#[tokio::test]
async fn loop_guard_a_marker_inside_a_field_is_not_honoured() {
    let p = json_pipeline().with_loop_guard(Some(sfd_ingest::LoopGuard::new("prod-eu")));
    let ce = json!({
        "specversion": "1.0", "id": "e", "source": "/sfd/deployments/prod-eu/tenants/tenant-a",
        "type": "finding.updated", "subject": "fnd_0123abcd", "time": "2026-12-12T06:00:00Z",
        "sfdtenant": "tenant-a", "sfdrevision": 3,
        "data": {"event_type": "finding.updated", "tenant_id": "tenant-a",
                 "origin": {"deployment_id": "prod-eu", "finding_id": "fnd_0123abcd", "revision": 3}}
    });
    let mut rec = record(1);
    rec["message"] = ce;
    let out = p
        .finish(p.prepare_record(&rec, &input("2026-12-12T07:00:00Z")), None)
        .await
        .unwrap();
    assert_eq!(out.events.len(), 1, "the real event is kept");
    assert!(out.returned.is_empty());
}

#[allow(dead_code)]
fn _unused(_: MappingConfig) {}

async fn capture_run(path: &std::path::Path) -> sfd_ingest::capture::CaptureHealth {
    use sfd_ingest::syslog::{SyslogConfig, SyslogSource};
    let cfg: SyslogConfig = serde_json::from_value(json!({
        "tcp": "127.0.0.1:0", "limits": {"batch_max_delay_ms": 10},
        "capture": {"path": path}
    }))
    .unwrap();
    let src = SyslogSource::bind(source_id("s"), cfg, None, None)
        .await
        .unwrap();
    let (addr, health) = (src.tcp_addr().unwrap(), src.health());
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let stop = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
    sfd_ingest::test_support::syslog::send_tcp(
        addr,
        sfd_ingest::test_support::syslog::Framing::Lf,
        &[b"<13>1 2026-12-12T06:00:00Z h a - - - x"],
    )
    .await
    .unwrap();
    wait_until("event", || sink.events().len() == 1).await;
    stop.cancel();
    task.await.unwrap().unwrap();
    health.snapshot().capture.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn l17_a_capture_path_naming_another_file_never_rotates_it_away() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("state.db");
    std::fs::write(&victim, b"SQLite format 3").unwrap();
    let cap = capture_run(&victim).await;
    assert_eq!(std::fs::read(&victim).unwrap(), b"SQLite format 3");
    assert!(!dir.path().join("state.db.1").exists());
    assert_eq!(cap.records_written, 0);
    assert!(cap.last_error.unwrap().contains("not a capture file"));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn l17_a_symlinked_capture_path_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("state.db");
    std::fs::write(&victim, b"precious").unwrap();
    let link = dir.path().join("capture.jsonl");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let cap = capture_run(&link).await;
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(cap.records_written, 0);
    assert!(cap.last_error.unwrap().contains("not a regular file"));
}

fn bound(
    grants: Value,
    secrets: &[(&str, &[u8])],
) -> Arc<dyn sfd_connectors::secret::SecretResolver> {
    use sfd_connectors::secret::{BoundSecretResolver, SecretGrant, SecretGrants};
    let grants: Vec<SecretGrant> = serde_json::from_value(grants).unwrap();
    let store = MapSecrets(
        secrets
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_vec()))
            .collect(),
    );
    Arc::new(BoundSecretResolver::new(
        Arc::new(store),
        SecretGrants::from_config(&grants).unwrap(),
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn m13_syslog_tls_key_is_resolved_only_for_its_own_source() {
    use sfd_ingest::syslog::{SyslogConfig, SyslogSource};
    use sfd_ingest::test_support::syslog::TestPki;
    let pki = TestPki::generate(&["localhost"]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let files = pki.write_to(dir.path()).unwrap();
    let cfg = || -> SyslogConfig {
        serde_json::from_value(json!({
            "tls": {"listen": "127.0.0.1:0", "cert_chain_file": files.server_cert, "private_key": "secret://syslog-key"}
        }))
        .unwrap()
    };
    let key = pki.server_key_pem.clone().into_bytes();
    let other = bound(
        json!([{"secret": "secret://syslog-key", "consumers": ["source:other"]}]),
        &[("syslog-key", &key)],
    );
    let e = SyslogSource::bind(source_id("edge"), cfg(), None, Some(other))
        .await
        .err()
        .expect("another source's key is refused");
    assert!(e.to_string().contains("not granted"), "{e}");
    let mine = bound(
        json!([{"secret": "secret://syslog-key", "consumers": ["source:edge"]}]),
        &[("syslog-key", &key)],
    );
    assert!(
        SyslogSource::bind(source_id("edge"), cfg(), None, Some(mine))
            .await
            .is_ok()
    );
}

async fn nats_error(secrets: Arc<dyn sfd_connectors::secret::SecretResolver>) -> String {
    use sfd_ingest::nats::{NatsConfig, NatsSource};
    let cfg: NatsConfig = serde_json::from_value(json!({
        "servers": ["nats://127.0.0.1:4999"], "auth": {"token": "secret://nats-token"},
        "core": {"routes": [{"subject": "a", "format": {"otlp_json": {}}}]},
        "retry": {"initial_backoff_ms": 10, "max_backoff_ms": 20}
    }))
    .unwrap();
    let src = NatsSource::new(
        source_id("edge"),
        cfg,
        Arc::new(sfd_ingest::netpolicy::LoopbackOnlyApprover),
        Some(secrets),
    )
    .unwrap();
    let health = src.health();
    let c = ctx(&clock(), vec![]);
    let stop = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, FakeSink::new()));
    wait_until("an error", || health.snapshot().last_error.is_some()).await;
    stop.cancel();
    let _ = task.await;
    health.snapshot().last_error.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn m13_nats_credentials_need_a_grant_for_this_source_and_server() {
    let token: &[u8] = b"t0ken";
    let e = nats_error(bound(
        json!([{"secret": "secret://nats-token", "consumers": ["source:other"], "destinations": ["nats://127.0.0.1:4999"]}]),
        &[("nats-token", token)],
    ))
    .await;
    assert!(e.contains("not granted"), "{e}");
    let e = nats_error(bound(
        json!([{"secret": "secret://nats-token", "consumers": ["source:edge"], "destinations": ["nats://nats.example:4222"]}]),
        &[("nats-token", token)],
    ))
    .await;
    assert!(e.contains("not granted"), "{e}");
    let e = nats_error(bound(
        json!([{"secret": "secret://nats-token", "consumers": ["source:edge"], "destinations": ["nats://127.0.0.1:4999"]}]),
        &[("nats-token", token)],
    ))
    .await;
    assert!(!e.contains("not granted"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn m13_kafka_credentials_need_a_grant_for_this_source_and_broker() {
    use sfd_ingest::kafka::{KafkaConfig, KafkaSource};
    use sfd_ingest::test_support::kafka::TestKafka;
    let kafka = TestKafka::start().await.unwrap();
    kafka.create_topic("events", 1);
    let bootstrap = kafka.bootstrap();
    let run = |secrets: Arc<dyn sfd_connectors::secret::SecretResolver>| {
        let bootstrap = bootstrap.clone();
        async move {
            let cfg: KafkaConfig = serde_json::from_value(json!({
                "bootstrap": [bootstrap], "topics": [{"name": "events", "format": {"otlp_json": {}}}],
                "sasl": {"mechanism": "plain", "username": "u", "password": "secret://kafka-pw"},
                "retry": {"initial_backoff_ms": 10, "max_backoff_ms": 20},
                "limits": {"connect_timeout_ms": 1000, "request_timeout_ms": 1000}
            }))
            .unwrap();
            let src = KafkaSource::new(
                source_id("edge"),
                cfg,
                Arc::new(sfd_ingest::netpolicy::LoopbackOnlyApprover),
                Some(secrets),
            )
            .unwrap();
            let health = src.health();
            let c = ctx(&clock(), vec![]);
            let stop = c.shutdown.clone();
            let task = tokio::spawn(Box::new(src).run(c, FakeSink::new()));
            wait_until("an error", || health.snapshot().last_error.is_some()).await;
            stop.cancel();
            let _ = task.await;
            health.snapshot().last_error.unwrap()
        }
    };
    let pw: &[u8] = b"pw";
    let e = run(bound(
        json!([{"secret": "secret://kafka-pw", "consumers": ["source:other"], "destinations": [format!("kafka://{bootstrap}")]}]),
        &[("kafka-pw", pw)],
    ))
    .await;
    assert!(e.contains("not granted"), "{e}");
    let e = run(bound(
        json!([{"secret": "secret://kafka-pw", "consumers": ["source:edge"], "destinations": ["kafka://kafka.example:9093"]}]),
        &[("kafka-pw", pw)],
    ))
    .await;
    assert!(e.contains("not granted"), "{e}");
    kafka.shutdown();
}
