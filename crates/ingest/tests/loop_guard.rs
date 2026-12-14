//! Alert-loop prevention through every source and record shape.

mod common;

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::*;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::resource::v1::Resource;
use prost::Message;
use serde_json::{Value, json};
use sfd_contracts::{EventKind, FindingId};
use sfd_core::source::Source;
use sfd_ingest::auth::{AuthRejection, IngestAuthorizer, PushRequestInfo};
use sfd_ingest::jsonl::FileLimits;
use sfd_ingest::loop_guard::{Arrival, ExternalRefMatch, ORIGIN_FLAG_ATTR, ReturnedShape, marker};
use sfd_ingest::{
    ExternalRefLookup, HttpIngest, HttpIngestConfig, IngestMetrics, JsonlConfig, JsonlMode,
    JsonlSource, LoopGuard, LoopbackOnly, MappingConfig, OtlpMappingConfig, OtlpReceiverConfig,
    OtlpSource, PushContext, ReconcileError, ReconciliationSink, RecordFormat, RetryPolicy,
    ReturnedFinding, SharedAuthorizer,
};
use tokio_util::sync::CancellationToken;

const ME: &str = "prod-eu";
const FID: &str = "fnd_0123abcd";

#[derive(Default)]
struct Reconciler {
    got: Mutex<Vec<ReturnedFinding>>,
    fail: Mutex<VecDeque<ReconcileError>>,
}

#[async_trait]
impl ReconciliationSink for Reconciler {
    async fn reconcile(&self, r: ReturnedFinding) -> Result<(), ReconcileError> {
        if let Some(e) = self.fail.lock().unwrap().pop_front() {
            return Err(e);
        }
        self.got.lock().unwrap().push(r);
        Ok(())
    }
}

impl Reconciler {
    fn got(&self) -> Vec<ReturnedFinding> {
        self.got.lock().unwrap().clone()
    }
}

#[derive(Default)]
struct Lookup {
    known: HashMap<String, ExternalRefMatch>,
    fail: Mutex<VecDeque<ReconcileError>>,
}

#[async_trait]
impl ExternalRefLookup for Lookup {
    async fn find_by_external_ref(
        &self,
        tenant: &sfd_contracts::TenantId,
        external_ref: &str,
    ) -> Result<Option<ExternalRefMatch>, ReconcileError> {
        assert_eq!(tenant.as_str(), "tenant-a");
        if let Some(e) = self.fail.lock().unwrap().pop_front() {
            return Err(e);
        }
        Ok(self.known.get(external_ref).cloned())
    }
}

fn lookup() -> Arc<Lookup> {
    let mut known = HashMap::new();
    known.insert(
        "JIRA-7".to_owned(),
        ExternalRefMatch {
            finding_id: FindingId::new(FID).unwrap(),
            revision: Some(2),
        },
    );
    Arc::new(Lookup {
        known,
        fail: Mutex::default(),
    })
}

fn guard(rec: &Arc<Reconciler>) -> LoopGuard {
    LoopGuard::new(ME)
        .with_reconciliation(rec.clone())
        .with_external_refs(lookup())
}

fn cloud_event(deployment: &str, tenant: &str) -> Value {
    let enc: String = deployment
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    json!({
        "specversion": "1.0",
        "id": "evt-webhook-1",
        "source": format!("/sfd/deployments/{enc}/tenants/{tenant}"),
        "type": "finding.updated",
        "subject": FID,
        "time": "2026-12-12T06:00:00Z",
        "datacontenttype": "application/json",
        "sfdschemaversion": "1.0",
        "sfdtenant": tenant,
        "sfdrevision": 3,
        "sfdtest": false,
        "data": {
            "schema_version": "1.0", "event_id": "evt-webhook-1", "event_type": "finding.updated",
            "tenant_id": tenant,
            "origin": {"deployment_id": deployment, "finding_id": FID, "revision": 3},
            "idempotency_key": "k", "test": false,
            "finding": {"finding_id": FID, "status": "resolved"}
        }
    })
}

fn ordinary(i: usize) -> Value {
    json!({"id": format!("o{i}"), "time": "2026-12-12T06:00:01Z", "type": "login", "user": "u"})
}

fn mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": {"field": "type", "prefix": "app.", "default": "app.other"},
        "event_time": {"field": "time", "formats": ["rfc3339"]},
        "identity": {"native_id_field": "id"},
        "external_ref_field": "ticket.id"
    }))
    .unwrap()
}

fn s(v: &str) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::StringValue(v.into())),
    }
}

fn int(v: i64) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::IntValue(v)),
    }
}

fn kv(k: &str, v: AnyValue) -> KeyValue {
    KeyValue {
        key: k.into(),
        value: Some(v),
        ..Default::default()
    }
}

const T0: u64 = 1_797_055_200_000_000_000;

fn finding_record(deployment: &str) -> (Resource, InstrumentationScope, LogRecord) {
    let resource = Resource {
        attributes: vec![
            kv("service.name", s("superfluid-defence")),
            kv(marker::OTLP_RESOURCE_DEPLOYMENT_ID, s(deployment)),
            kv(marker::OTLP_RESOURCE_TENANT_ID, s("tenant-a")),
        ],
        ..Default::default()
    };
    let scope = InstrumentationScope {
        name: marker::OTLP_SCOPE_NAME.into(),
        version: "1.0".into(),
        ..Default::default()
    };
    let record = LogRecord {
        time_unix_nano: T0,
        observed_time_unix_nano: T0 + 1,
        severity_number: 17,
        severity_text: "high".into(),
        body: Some(s("Suspected exfiltration")),
        event_name: "sfd.finding.created".into(),
        attributes: vec![
            kv("sfd.event.id", s("evt-otlp-1")),
            kv(marker::OTLP_EVENT_TYPE_ATTR, s("finding.created")),
            kv(marker::OTLP_FINDING_ID_ATTR, s(FID)),
            kv(marker::OTLP_FINDING_REVISION_ATTR, int(1)),
            kv(marker::OTLP_DEPLOYMENT_ID, s(deployment)),
            kv(marker::OTLP_FINDING_ID, s(FID)),
            kv(marker::OTLP_REVISION, int(1)),
        ],
        ..Default::default()
    };
    (resource, scope, record)
}

fn ordinary_log(attrs: Vec<KeyValue>) -> (Resource, InstrumentationScope, LogRecord) {
    (
        Resource {
            attributes: vec![kv("service.name", s("checkout"))],
            ..Default::default()
        },
        InstrumentationScope::default(),
        LogRecord {
            time_unix_nano: T0,
            body: Some(s("hello")),
            attributes: attrs,
            ..Default::default()
        },
    )
}

fn logs_req(items: Vec<(Resource, InstrumentationScope, LogRecord)>) -> ExportLogsServiceRequest {
    ExportLogsServiceRequest {
        resource_logs: items
            .into_iter()
            .map(|(r, sc, lr)| ResourceLogs {
                resource: Some(r),
                scope_logs: vec![ScopeLogs {
                    scope: Some(sc),
                    log_records: vec![lr],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect(),
    }
}

#[test]
fn marker_names_match_the_sinks() {
    let origin = include_str!("../../connectors/src/origin.rs");
    for (name, value) in [
        ("DEPLOYMENT_ID", marker::OTLP_DEPLOYMENT_ID),
        ("FINDING_ID", marker::OTLP_FINDING_ID),
        ("REVISION", marker::OTLP_REVISION),
        (
            "RESOURCE_DEPLOYMENT_ID",
            marker::OTLP_RESOURCE_DEPLOYMENT_ID,
        ),
        ("DEPLOYMENT_ID", marker::WEBHOOK_DEPLOYMENT_ID),
        ("FINDING_ID", marker::WEBHOOK_FINDING_ID),
        ("REVISION", marker::WEBHOOK_REVISION),
        ("SOURCE_PREFIX", marker::WEBHOOK_SOURCE_PREFIX),
    ] {
        let line = format!("pub const {name}: &str = \"{value}\";");
        assert!(origin.contains(&line), "{line}");
    }
    let otlp = include_str!("../../connectors/src/otlp.rs");
    for line in [
        "pub const SCOPE_NAME: &str = \"sfd.findings\";",
        "pub const RES_TENANT_ID: &str = \"sfd.tenant.id\";",
        "pub const ATTR_EVENT_TYPE: &str = \"sfd.event.type\";",
        "pub const ATTR_FINDING_ID: &str = \"sfd.finding.id\";",
        "pub const ATTR_FINDING_REVISION: &str = \"sfd.finding.revision\";",
    ] {
        assert!(otlp.contains(line), "{line}");
    }
}

struct Http {
    url: String,
    sink: Arc<FakeSink>,
    metrics: Arc<IngestMetrics>,
    token: CancellationToken,
}

async fn http(guard: Option<LoopGuard>) -> Http {
    let sink = FakeSink::new();
    let metrics = Arc::new(IngestMetrics::new());
    let push = PushContext {
        tenant_id: tenant(),
        source_id: source_id("webhook-in"),
        clock: Arc::new(clock()),
        default_classification: sfd_contracts::Classification::Internal,
        sink: sink.clone(),
        authorizer: Arc::new(LoopbackOnly),
        metrics: metrics.clone(),
    };
    let mut ingest = HttpIngest::new(push, HttpIngestConfig::new(mapping())).unwrap();
    if let Some(g) = guard {
        ingest = ingest.with_loop_guard(g);
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/events", listener.local_addr().unwrap());
    let token = CancellationToken::new();
    let t = token.clone();
    tokio::spawn(async move { ingest.serve(listener, t).await });
    Http {
        url,
        sink,
        metrics,
        token,
    }
}

async fn post(url: &str, ct: &str, body: String) -> (u16, Value) {
    let r = reqwest::Client::new()
        .post(url)
        .header("content-type", ct)
        .body(body)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (
        st,
        serde_json::from_slice(&r.bytes().await.unwrap()).unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn http_suppresses_own_findings_and_flags_the_rest() {
    let rec = Arc::new(Reconciler::default());
    let h = http(Some(guard(&rec))).await;

    let (st, v) = post(
        &h.url,
        "application/cloudevents+json",
        cloud_event(ME, "tenant-a").to_string(),
    )
    .await;
    assert_eq!(
        (st, v),
        (
            200,
            json!({"accepted": 0, "duplicates": 0, "loop_suppressed": 1})
        )
    );
    let got = rec.got();
    assert_eq!(got.len(), 1);
    assert_eq!(
        (
            got[0].arrival,
            got[0].shape,
            got[0].finding_id.as_str(),
            got[0].revision
        ),
        (Arrival::HttpJson, ReturnedShape::CloudEvent, FID, Some(3))
    );
    assert!(got[0].suppressed);
    assert_eq!(got[0].record["subject"], json!(FID));
    assert_eq!(got[0].source_id.as_str(), "webhook-in");

    // A batch: ordinary, own, foreign, forged (wrong subject), other tenant.
    let mut forged = cloud_event(ME, "tenant-a");
    forged["subject"] = json!("fnd_other");
    forged["id"] = json!("forged-1");
    let mut foreign = cloud_event("prod-us", "tenant-a");
    foreign["id"] = json!("foreign-1");
    let mut other_tenant = cloud_event(ME, "tenant-b");
    other_tenant["id"] = json!("tenant-b-1");
    let batch = json!([
        ordinary(1),
        cloud_event(ME, "tenant-a"),
        foreign,
        forged,
        other_tenant
    ]);
    let (st, v) = post(&h.url, "application/json", batch.to_string()).await;
    assert_eq!(
        (st, v),
        (
            200,
            json!({"accepted": 4, "duplicates": 0, "loop_suppressed": 1})
        )
    );
    let events = h.sink.events();
    let flag = |id: &str| {
        events
            .iter()
            .find(|e| e.payload.as_ref().unwrap()["id"] == id)
            .and_then(|e| e.attributes.get(ORIGIN_FLAG_ATTR).cloned())
    };
    assert_eq!(flag("o1"), None);
    assert_eq!(flag("foreign-1").unwrap()["status"], json!("foreign"));
    assert_eq!(
        flag("foreign-1").unwrap()["deployment_id"],
        json!("prod-us")
    );
    assert_eq!(flag("forged-1").unwrap()["status"], json!("unverified"));
    assert_eq!(flag("tenant-b-1").unwrap()["status"], json!("unverified"));
    let m = h.metrics.snapshot();
    assert_eq!(
        (
            m.loop_suppressed,
            m.loop_foreign,
            m.loop_unverified,
            m.reconciled
        ),
        (2, 1, 2, 2)
    );
    h.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn http_never_suppresses_a_protected_kind() {
    let rec = Arc::new(Reconciler::default());
    let g = guard(&rec).protect_kinds([EventKind::new("app.finding.updated").unwrap()]);
    let h = http(Some(g)).await;
    let (st, v) = post(
        &h.url,
        "application/json",
        json!([cloud_event(ME, "tenant-a")]).to_string(),
    )
    .await;
    assert_eq!((st, v), (200, json!({"accepted": 1, "duplicates": 0})));
    let e = &h.sink.events()[0];
    assert_eq!(e.kind.as_str(), "app.finding.updated");
    assert_eq!(
        e.attributes[ORIGIN_FLAG_ATTR]["status"],
        json!("own_protected_kind")
    );
    let got = rec.got();
    assert_eq!(got.len(), 1);
    assert!(!got[0].suppressed);
    assert_eq!(h.metrics.snapshot().loop_protected, 1);
    h.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn http_without_reconciliation_sink_still_suppresses() {
    let h = http(Some(LoopGuard::new(ME))).await;
    let (st, v) = post(
        &h.url,
        "application/json",
        json!([cloud_event(ME, "tenant-a")]).to_string(),
    )
    .await;
    assert_eq!(
        (st, v),
        (
            200,
            json!({"accepted": 0, "duplicates": 0, "loop_suppressed": 1})
        )
    );
    let m = h.metrics.snapshot();
    assert_eq!((m.loop_suppressed, m.reconciled), (1, 0));
    h.token.cancel();

    let h = http(None).await;
    let (st, _) = post(
        &h.url,
        "application/json",
        json!([cloud_event(ME, "tenant-a")]).to_string(),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!h.sink.events()[0].attributes.contains_key(ORIGIN_FLAG_ATTR));
    h.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn http_external_reference_hook_and_retry() {
    let rec = Arc::new(Reconciler::default());
    let lk = lookup();
    lk.fail
        .lock()
        .unwrap()
        .push_back(ReconcileError::Retryable("store down".into()));
    let g = LoopGuard::new(ME)
        .with_reconciliation(rec.clone())
        .with_external_refs(lk.clone());
    let h = http(Some(g)).await;
    let mut ticket = ordinary(2);
    ticket["ticket"] = json!({"id": "JIRA-7", "status": "done"});
    let mut unknown = ordinary(3);
    unknown["ticket"] = json!({"id": "JIRA-999"});
    let body = json!([ordinary(1), ticket, unknown]).to_string();
    let (st, _) = post(&h.url, "application/json", body.clone()).await;
    assert_eq!(st, 503);
    assert_eq!(h.sink.attempts(), 0);
    let (st, v) = post(&h.url, "application/json", body).await;
    assert_eq!(
        (st, v),
        (
            200,
            json!({"accepted": 2, "duplicates": 0, "loop_suppressed": 1})
        )
    );
    let got = rec.got();
    assert_eq!(got.len(), 1);
    assert_eq!(
        (
            got[0].shape,
            got[0].external_ref.as_deref(),
            got[0].revision
        ),
        (ReturnedShape::ExternalRef, Some("JIRA-7"), Some(2))
    );
    assert_eq!(h.metrics.snapshot().external_ref_matches, 1);

    rec.fail
        .lock()
        .unwrap()
        .push_back(ReconcileError::Retryable("busy".into()));
    let r = reqwest::Client::new()
        .post(&h.url)
        .header("content-type", "application/json")
        .body(json!([cloud_event(ME, "tenant-a")]).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 503);
    assert!(r.headers().get("retry-after").is_some());
    let (st, _) = post(
        &h.url,
        "application/json",
        json!([cloud_event(ME, "tenant-a")]).to_string(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rec.got().len(), 2);
    h.token.cancel();
}

fn jsonl_cfg(path: &std::path::Path, format: RecordFormat) -> JsonlConfig {
    JsonlConfig {
        path: path.to_owned(),
        mode: JsonlMode::Bounded,
        poll_interval_ms: 10,
        format,
        limits: FileLimits::default(),
        retry: RetryPolicy {
            initial_backoff_ms: 1,
            max_backoff_ms: 5,
        },
        lines: Default::default(),
        log_type_field: None,
    }
}

#[tokio::test]
async fn jsonl_suppresses_reconciles_and_checkpoints_past_own_findings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("siem-export.jsonl");
    let mut forged = cloud_event(ME, "tenant-a");
    forged["specversion"] = json!("0.3");
    forged["id"] = json!("forged-1");
    let mut f = std::fs::File::create(&path).unwrap();
    for v in [
        ordinary(1),
        cloud_event(ME, "tenant-a"),
        forged,
        cloud_event(ME, "tenant-a"),
    ] {
        writeln!(f, "{v}").unwrap();
    }
    drop(f);
    let rec = Arc::new(Reconciler::default());
    rec.fail
        .lock()
        .unwrap()
        .push_back(ReconcileError::Retryable("busy".into()));
    let src = JsonlSource::new(
        source_id("siem"),
        jsonl_cfg(&path, RecordFormat::Json(Box::new(mapping()))),
    )
    .unwrap()
    .with_loop_guard(guard(&rec));
    let metrics = src.metrics();
    let sink = FakeSink::new();
    Box::new(src)
        .run(ctx(&clock(), vec![]), sink.clone())
        .await
        .unwrap();
    assert_eq!(sink.events().len(), 2, "ordinary + forged");
    let got = rec.got();
    assert_eq!(got.len(), 2);
    assert!(
        got.iter()
            .all(|r| r.arrival == Arrival::JsonlFile && r.suppressed)
    );
    let m = metrics.snapshot();
    assert_eq!(
        (m.loop_suppressed, m.loop_unverified, m.reconciled),
        (2, 1, 2)
    );
    let pos = sfd_ingest::FilePosition::decode(&sink.last_position().unwrap()).unwrap();
    assert_eq!(pos.offset, std::fs::metadata(&path).unwrap().len());
}

#[tokio::test]
async fn jsonl_otlp_lines_recognise_the_otlp_sink_shape() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("collector.jsonl");
    let mut forged = finding_record(ME);
    forged.1.name = "not-sfd".into();
    let req = logs_req(vec![
        finding_record(ME),
        finding_record("prod-us"),
        forged,
        ordinary_log(vec![]),
    ]);
    std::fs::write(&path, format!("{}\n", serde_json::to_string(&req).unwrap())).unwrap();
    let rec = Arc::new(Reconciler::default());
    let src = JsonlSource::new(
        source_id("collector"),
        jsonl_cfg(&path, RecordFormat::OtlpJson(OtlpMappingConfig::default())),
    )
    .unwrap()
    .with_loop_guard(guard(&rec));
    let sink = FakeSink::new();
    let metrics = src.metrics();
    Box::new(src)
        .run(ctx(&clock(), vec![]), sink.clone())
        .await
        .unwrap();
    let events = sink.events();
    assert_eq!(events.len(), 3);
    let statuses: Vec<Option<Value>> = events
        .iter()
        .map(|e| {
            e.attributes
                .get(ORIGIN_FLAG_ATTR)
                .map(|f| f["status"].clone())
        })
        .collect();
    assert_eq!(
        statuses,
        vec![Some(json!("foreign")), Some(json!("unverified")), None]
    );
    let got = rec.got();
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].shape, got[0].revision),
        (ReturnedShape::OtlpLog, Some(1))
    );
    assert_eq!(
        got[0].record["attributes"][marker::OTLP_FINDING_ID],
        json!(FID)
    );
    assert_eq!(metrics.snapshot().loop_suppressed, 1);
}

struct Otlp {
    http: SocketAddr,
    grpc: SocketAddr,
    sink: Arc<FakeSink>,
    metrics: Arc<IngestMetrics>,
    token: CancellationToken,
}

fn otlp_with(guard: LoopGuard, mapping: OtlpMappingConfig, authorizer: SharedAuthorizer) -> Otlp {
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let cfg = OtlpReceiverConfig {
        http_listen: Some(any),
        grpc_listen: Some(any),
        mapping,
        ..Default::default()
    };
    let src = OtlpSource::bind(source_id("otel"), cfg, authorizer)
        .unwrap()
        .with_loop_guard(guard);
    let (http, grpc) = (src.http_addr().unwrap(), src.grpc_addr().unwrap());
    let metrics = src.metrics();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    tokio::spawn(Box::new(src).run(c, sink.clone()));
    Otlp {
        http,
        grpc,
        sink,
        metrics,
        token,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_http_and_grpc_suppress_own_finding_logs() {
    let rec = Arc::new(Reconciler::default());
    let mapping = OtlpMappingConfig {
        external_ref_attribute: Some("ticket.id".into()),
        ..Default::default()
    };
    let o = otlp_with(guard(&rec), mapping, Arc::new(LoopbackOnly));
    let req = logs_req(vec![
        finding_record(ME),
        ordinary_log(vec![kv("ticket.id", s("JIRA-7"))]),
        ordinary_log(vec![kv("ticket.id", s("JIRA-1"))]),
    ]);
    let r = reqwest::Client::new()
        .post(format!("http://{}/v1/logs", o.http))
        .header("content-type", "application/x-protobuf")
        .body(req.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(
        o.sink.events().len(),
        1,
        "own finding and the JIRA-7 match suppressed"
    );
    let got = rec.got();
    assert_eq!(
        got.iter().map(|r| (r.arrival, r.shape)).collect::<Vec<_>>(),
        vec![
            (Arrival::OtlpHttp, ReturnedShape::OtlpLog),
            (Arrival::OtlpHttp, ReturnedShape::ExternalRef)
        ]
    );

    let mut client = LogsServiceClient::connect(format!("http://{}", o.grpc))
        .await
        .unwrap();
    client
        .export(logs_req(vec![finding_record(ME)]))
        .await
        .unwrap();
    assert_eq!(rec.got().last().unwrap().arrival, Arrival::OtlpGrpc);
    assert_eq!(o.sink.events().len(), 1);
    let m = o.metrics.snapshot();
    assert_eq!(
        (m.loop_suppressed, m.reconciled, m.external_ref_matches),
        (3, 3, 1)
    );

    rec.fail
        .lock()
        .unwrap()
        .push_back(ReconcileError::Retryable("busy".into()));
    let err = client
        .export(logs_req(vec![finding_record(ME)]))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    o.token.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn spans_and_metrics_with_marker_attributes_are_never_suppressed() {
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use opentelemetry_proto::tonic::collector::trace::v1::trace_service_client::TraceServiceClient;
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};
    let rec = Arc::new(Reconciler::default());
    let o = otlp_with(
        guard(&rec),
        OtlpMappingConfig::default(),
        Arc::new(LoopbackOnly),
    );
    let (resource, scope, lr) = finding_record(ME);
    let req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(resource),
            scope_spans: vec![ScopeSpans {
                scope: Some(scope),
                spans: vec![Span {
                    trace_id: vec![1; 16],
                    span_id: vec![2; 8],
                    name: "x".into(),
                    start_time_unix_nano: T0,
                    attributes: lr.attributes,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let mut client = TraceServiceClient::connect(format!("http://{}", o.grpc))
        .await
        .unwrap();
    client.export(req).await.unwrap();
    assert_eq!(o.sink.events().len(), 1);
    assert!(rec.got().is_empty());
    o.token.cancel();
}

#[tokio::test]
async fn injected_metrics_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    let mut f = std::fs::File::create(&path).unwrap();
    for i in 0..3 {
        writeln!(f, "{}", ordinary(i)).unwrap();
    }
    writeln!(f, "{{bad").unwrap();
    drop(f);
    let shared = Arc::new(IngestMetrics::new());
    let sink = FakeSink::new();
    for _ in 0..2 {
        let src = JsonlSource::new(
            source_id("a"),
            jsonl_cfg(&path, RecordFormat::Json(Box::new(mapping()))),
        )
        .unwrap()
        .with_metrics(shared.clone());
        assert!(Arc::ptr_eq(&src.metrics(), &shared));
        Box::new(src)
            .run(ctx(&clock(), vec![]), sink.clone())
            .await
            .unwrap();
    }
    let m = shared.snapshot();
    assert_eq!(
        (
            m.records_received,
            m.records_rejected,
            m.events_accepted,
            m.events_duplicate
        ),
        (8, 2, 3, 3)
    );

    let http = sfd_ingest::HttpSource::bind(
        source_id("h"),
        {
            let mut c = HttpIngestConfig::new(mapping());
            c.listen = SocketAddr::from(([127, 0, 0, 1], 0));
            c
        },
        Arc::new(LoopbackOnly),
    )
    .unwrap()
    .with_metrics(shared.clone());
    assert!(Arc::ptr_eq(&http.metrics(), &shared));
}

struct TokenCheck {
    seen: Mutex<Vec<(sfd_ingest::auth::PushTransport, String)>>,
}

#[async_trait]
impl IngestAuthorizer for TokenCheck {
    async fn authorize(&self, r: &PushRequestInfo<'_>) -> Result<(), AuthRejection> {
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("s3cret") && !dbg.contains("wrong"), "{dbg}");
        let token = r.bearer_token().unwrap_or("").to_owned();
        self.seen
            .lock()
            .unwrap()
            .push((r.transport, r.source_id.to_string()));
        if token == "s3cret" {
            Ok(())
        } else {
            Err(AuthRejection(format!("bad token {token}")))
        }
    }
    fn authenticates(&self) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn service_token_reaches_the_authorizer_on_every_transport_and_is_never_echoed() {
    let auth = Arc::new(TokenCheck {
        seen: Mutex::default(),
    });
    let o = otlp_with(
        LoopGuard::new(ME),
        OtlpMappingConfig::default(),
        auth.clone(),
    );
    let pb = logs_req(vec![ordinary_log(vec![])]).encode_to_vec();
    for (token, want) in [
        ("Bearer s3cret", 200),
        ("bearer  s3cret ", 200),
        ("Bearer wrong", 401),
    ] {
        let r = reqwest::Client::new()
            .post(format!("http://{}/v1/logs", o.http))
            .header("content-type", "application/x-protobuf")
            .header("authorization", token)
            .body(pb.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), want);
        let body = r.bytes().await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("wrong"));
    }
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", o.grpc))
        .unwrap()
        .connect()
        .await
        .unwrap();
    for (token, ok) in [("Bearer s3cret", true), ("Bearer wrong", false)] {
        let mut client = LogsServiceClient::new(channel.clone());
        let mut req = tonic::Request::new(logs_req(vec![ordinary_log(vec![])]));
        req.metadata_mut()
            .insert("authorization", token.parse().unwrap());
        match client.export(req).await {
            Ok(_) => assert!(ok),
            Err(e) => {
                assert!(!ok);
                assert_eq!(e.code(), tonic::Code::Unauthenticated);
                assert!(!e.message().contains("wrong"));
            }
        }
    }
    let seen = auth.seen.lock().unwrap().clone();
    use sfd_ingest::auth::PushTransport::*;
    assert_eq!(
        seen.iter().map(|s| s.0).collect::<Vec<_>>(),
        vec![OtlpHttp, OtlpHttp, OtlpHttp, OtlpGrpc, OtlpGrpc]
    );
    assert!(seen.iter().all(|s| s.1 == "otel"));
    o.token.cancel();
}
