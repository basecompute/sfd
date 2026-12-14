mod common;
#[path = "common/nats_server.rs"]
mod nats_server;

use std::sync::Arc;
use std::time::Duration;

use async_nats::jetstream;
use common::*;
use nats_server::NatsServer;
use serde_json::{Value, json};
use sfd_core::source::{Source, SourceError};
use sfd_ingest::nats::{NatsConfig, NatsSource};
use sfd_ingest::netpolicy::{
    ConnectDenied, ConnectRequest, ConnectionApprover, LoopbackOnlyApprover,
};

fn text_mapping() -> Value {
    json!({"kind": "app.line", "event_time": {"field": "time", "missing": "ingest_time"}})
}

fn cfg(url: &str, mode: Value) -> NatsConfig {
    let mut v = json!({
        "servers": [url],
        "limits": {"batch_max_delay_ms": 20, "fetch_expires_ms": 200, "progress_interval_ms": 300},
        "retry": {"initial_backoff_ms": 20, "max_backoff_ms": 200}
    });
    for (k, x) in mode.as_object().unwrap() {
        if k == "limits" {
            for (lk, lv) in x.as_object().unwrap() {
                v["limits"][lk] = lv.clone();
            }
        } else {
            v[k] = x.clone();
        }
    }
    serde_json::from_value(v).unwrap()
}

struct Running {
    sink: Arc<FakeSink>,
    metrics: Arc<sfd_ingest::IngestMetrics>,
    token: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<Result<(), SourceError>>,
}

fn start(cfg: NatsConfig, sink: Arc<FakeSink>) -> Running {
    let src =
        NatsSource::new(source_id("nats"), cfg, Arc::new(LoopbackOnlyApprover), None).unwrap();
    let metrics = src.metrics();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    sink.crash_token(token.clone());
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
    Running {
        sink,
        metrics,
        token,
        task,
    }
}

impl Running {
    async fn stop(self) -> Result<(), SourceError> {
        self.token.cancel();
        self.task.await.unwrap()
    }
}

async fn publish(url: &str, subject: &str, payloads: &[String]) {
    let c = async_nats::connect(url).await.unwrap();
    for p in payloads {
        c.publish(subject.to_owned(), p.clone().into())
            .await
            .unwrap();
    }
    c.flush().await.unwrap();
}

async fn js_publish(url: &str, subject: &str, payloads: &[String]) {
    let js = jetstream::new(async_nats::connect(url).await.unwrap());
    for p in payloads {
        js.publish(subject.to_owned(), p.clone().into())
            .await
            .unwrap()
            .await
            .unwrap();
    }
}

async fn create_stream(url: &str) {
    let js = jetstream::new(async_nats::connect(url).await.unwrap());
    js.create_stream(jetstream::stream::Config {
        name: "TELEMETRY".into(),
        subjects: vec!["zeek.>".into()],
        ..Default::default()
    })
    .await
    .unwrap();
}

fn records(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| record(i).to_string()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn core_subjects_route_by_pattern() {
    let Some(server) = NatsServer::start("core_subjects_route_by_pattern").await else {
        return;
    };
    let r = start(
        cfg(
            &server.url,
            json!({"core": {"routes": [
                {"subject": "zeek.conn", "format": {"json": serde_json::to_value(mapping()).unwrap()}},
                {"subject": "app.>", "format": {"text": text_mapping()}}
            ]}, "metadata_field": "@nats"}),
        ),
        FakeSink::new(),
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    publish(&server.url, "zeek.conn", &records(0..3)).await;
    publish(&server.url, "app.web.access", &["GET /".to_string()]).await;
    publish(&server.url, "other", &["ignored".to_string()]).await;
    wait_until("four events", || r.sink.events().len() == 4).await;
    let sink = r.sink.clone();
    r.stop().await.unwrap();
    let line = sink
        .events()
        .into_iter()
        .find(|e| e.kind.as_str() == "app.line")
        .unwrap();
    assert_eq!(line.attributes["message"], json!("GET /"));
    assert_eq!(line.attributes["@nats"]["subject"], json!("app.web.access"));
    assert_eq!(sink.events().len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn jetstream_survives_a_server_crash_without_loss() {
    let Some(mut server) = NatsServer::start("jetstream_survives_a_server_crash").await else {
        return;
    };
    create_stream(&server.url).await;
    js_publish(&server.url, "zeek.conn", &records(0..50)).await;
    let r = start(
        cfg(
            &server.url,
            json!({"jetstream": {"stream": "TELEMETRY", "consumer": "sfd", "create_consumer": true,
                    "routes": [{"subject": "zeek.>", "format": {"json": serde_json::to_value(mapping()).unwrap()}}]}}),
        ),
        FakeSink::new(),
    );
    wait_until("first fifty", || r.sink.unique_ids() == 50).await;
    server.kill();
    tokio::time::sleep(Duration::from_millis(300)).await;
    server.restart().await;
    js_publish(&server.url, "zeek.conn", &records(50..100)).await;
    wait_until("all hundred", || r.sink.unique_ids() == 100).await;
    let sink = r.sink.clone();
    r.stop().await.unwrap();
    let want = sfd_contracts::EventId::derive(
        &tenant(),
        &source_id("nats"),
        sfd_contracts::EventIdBasis::Offset {
            partition: "nats:TELEMETRY",
            offset: 77,
        },
    )
    .unwrap();
    assert!(sink.events().iter().any(|e| e.event_id == want));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_crash_before_the_ack_redelivers() {
    let Some(server) = NatsServer::start("a_source_crash_before_the_ack_redelivers").await else {
        return;
    };
    create_stream(&server.url).await;
    let js = jetstream::new(async_nats::connect(&server.url).await.unwrap());
    js.create_consumer_on_stream(
        jetstream::consumer::pull::Config {
            durable_name: Some("sfd".into()),
            ack_policy: jetstream::consumer::AckPolicy::Explicit,
            ack_wait: Duration::from_secs(1),
            ..Default::default()
        },
        "TELEMETRY",
    )
    .await
    .unwrap();
    js_publish(&server.url, "zeek.conn", &records(0..20)).await;
    let mode = json!({"jetstream": {"stream": "TELEMETRY", "consumer": "sfd",
        "routes": [{"subject": "zeek.>", "format": {"json": serde_json::to_value(mapping()).unwrap()}}]}});
    let sink = FakeSink::new();
    sink.script([Step::AcceptThenCrash]);
    let r = start(cfg(&server.url, mode.clone()), sink.clone());
    wait_until("crash", || r.token.is_cancelled()).await;
    r.task.await.unwrap().unwrap();
    let first = sink.unique_ids();
    assert!(first > 0);
    let r = start(cfg(&server.url, mode), sink.clone());
    wait_until("unacked messages redelivered", || {
        sink.events().len() >= 20 + first
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    r.stop().await.unwrap();
    assert_eq!(sink.unique_ids(), 20);
    let mut c: jetstream::consumer::PullConsumer = js
        .get_consumer_from_stream("sfd", "TELEMETRY")
        .await
        .unwrap();
    let info = c.info().await.unwrap();
    assert_eq!(info.num_pending, 0);
    assert_eq!(info.num_ack_pending, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_consumer_without_explicit_acks_is_refused() {
    let Some(server) = NatsServer::start("a_consumer_without_explicit_acks").await else {
        return;
    };
    create_stream(&server.url).await;
    let js = jetstream::new(async_nats::connect(&server.url).await.unwrap());
    js.create_consumer_on_stream(
        jetstream::consumer::pull::Config {
            durable_name: Some("fire-and-forget".into()),
            ack_policy: jetstream::consumer::AckPolicy::None,
            ..Default::default()
        },
        "TELEMETRY",
    )
    .await
    .unwrap();
    let r = start(
        cfg(
            &server.url,
            json!({"jetstream": {"stream": "TELEMETRY", "consumer": "fire-and-forget",
                    "routes": [{"subject": "zeek.>", "format": {"json": serde_json::to_value(mapping()).unwrap()}}]}}),
        ),
        FakeSink::new(),
    );
    let err = r.task.await.unwrap().unwrap_err();
    assert!(matches!(err, SourceError::Config(_)), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn core_slow_consumer_drops_are_counted() {
    let Some(server) = NatsServer::start("core_slow_consumer_drops_are_counted").await else {
        return;
    };
    let sink = FakeSink::new();
    sink.script(std::iter::repeat_n(Step::Overloaded, 1_000_000));
    let r = start(
        cfg(
            &server.url,
            json!({"core": {"routes": [{"subject": "zeek.>", "format": {"json": serde_json::to_value(mapping()).unwrap()}}]},
                   "limits": {"subscription_capacity": 8, "batch_max_events": 1}}),
        ),
        sink.clone(),
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    publish(&server.url, "zeek.conn", &records(0..2000)).await;
    wait_until("drops counted", || {
        r.metrics.snapshot().dropped_buffer_full > 0
    })
    .await;
    sink.clear_script();
    let m = r.metrics.clone();
    tokio::time::sleep(Duration::from_millis(500)).await;
    r.stop().await.unwrap();
    let delivered = sink.events().len() as u64;
    let dropped = m.snapshot().dropped_buffer_full;
    assert!(delivered < 2000 && dropped > 0);
    assert!(delivered + dropped <= 2000, "{delivered} + {dropped}");
}

struct PinTo {
    to: std::net::SocketAddr,
    seen: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl ConnectionApprover for PinTo {
    async fn approve(
        &self,
        r: &ConnectRequest<'_>,
    ) -> Result<Vec<std::net::SocketAddr>, ConnectDenied> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("{}:{}", r.host, r.port));
        Ok(vec![self.to])
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_go_only_where_the_approver_said() {
    let Some(a) = NatsServer::start("connections_go_only_where_the_approver_said_a").await else {
        return;
    };
    let Some(b) = NatsServer::start("connections_go_only_where_the_approver_said_b").await else {
        return;
    };
    let port = |u: &str| u.rsplit(':').next().unwrap().parse::<u16>().unwrap();
    let (pa, pb) = (port(&a.url), port(&b.url));
    let approver = Arc::new(PinTo {
        to: std::net::SocketAddr::from(([127, 0, 0, 1], pb)),
        seen: Default::default(),
    });
    let c = cfg(
        &format!("nats://localhost:{pa}"),
        json!({"core": {"routes": [{"subject": "zeek.>", "format": {"json": serde_json::to_value(mapping()).unwrap()}}]}}),
    );
    let src = NatsSource::new(source_id("nats"), c, approver.clone(), None).unwrap();
    let health = src.health();
    let sink = FakeSink::new();
    let cx = ctx(&clock(), vec![]);
    let token = cx.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(cx, sink.clone()));
    wait_until("connected", || health.snapshot().connections == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    publish(&a.url, "zeek.conn", &records(0..3)).await;
    publish(&b.url, "zeek.conn", &records(10..12)).await;
    wait_until("events from B", || sink.events().len() == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    token.cancel();
    task.await.unwrap().unwrap();
    assert_eq!(
        sink.events().len(),
        2,
        "nothing from A: the client never dialled it"
    );
    assert_eq!(approver.seen.lock().unwrap()[0], format!("localhost:{pa}"));
    assert_eq!(
        health.snapshot().endpoints,
        vec![format!("nats://localhost:{pa} -> 127.0.0.1:{pb}")]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pinned_tls_connections_verify_the_host_name() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let w = |n: &str, pem: String| {
        let p = dir.path().join(n);
        std::fs::write(&p, pem).unwrap();
        p
    };
    let (cert_f, key_f, ca_f) = (
        w("cert.pem", cert.pem()),
        w("key.pem", key.serialize_pem()),
        w("ca.pem", ca.pem()),
    );
    let Some(server) = nats_server::TlsNatsServer::start("pinned_tls", &cert_f, &key_f).await
    else {
        return;
    };
    let mode = |name: Option<&str>| {
        let mut tls = json!({"ca_file": ca_f});
        if let Some(n) = name {
            tls["server_name"] = json!(n);
        }
        json!({"tls": tls, "core": {"routes": [{"subject": "zeek.>",
            "format": {"json": serde_json::to_value(mapping()).unwrap()}}]}})
    };
    let run = |c: NatsConfig| async move {
        let src =
            NatsSource::new(source_id("nats"), c, Arc::new(LoopbackOnlyApprover), None).unwrap();
        let health = src.health();
        let cx = ctx(&clock(), vec![]);
        let token = cx.shutdown.clone();
        let task = tokio::spawn(Box::new(src).run(cx, FakeSink::new()));
        for _ in 0..200 {
            let h = health.snapshot();
            if h.connections == 1 || h.last_error.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let h = health.snapshot();
        token.cancel();
        task.await.unwrap().unwrap();
        h
    };
    // (The server is given by IP because `localhost` also resolves to ::1 here, where an unrelated
    // listener may hold the same port.)
    let ok = run(cfg(
        &format!("tls://127.0.0.1:{}", server.port),
        mode(Some("localhost")),
    ))
    .await;
    assert_eq!(ok.connections, 1, "{ok:?}");
    assert_eq!(
        ok.endpoints,
        vec![format!("tls://127.0.0.1:{0} -> 127.0.0.1:{0}", server.port)]
    );
    let bad = run(cfg(
        &format!("tls://127.0.0.1:{}", server.port),
        mode(Some("nats.example.com")),
    ))
    .await;
    assert_eq!(bad.connections, 0);
    assert!(bad.last_error.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn recorded_jetstream_messages_replay_to_the_live_events() {
    use sfd_ingest::nats::{NatsMessage, nats_record, route_pipelines};
    let Some(server) = NatsServer::start("recorded_jetstream_messages").await else {
        return;
    };
    create_stream(&server.url).await;
    let mut payloads = records(0..5);
    payloads.push("{broken".into());
    js_publish(&server.url, "zeek.conn", &payloads).await;
    let c = cfg(
        &server.url,
        json!({"jetstream": {"stream": "TELEMETRY", "consumer": "sfd", "create_consumer": true,
                "routes": [{"subject": "zeek.>", "format": {"json": serde_json::to_value(mapping()).unwrap()}}]},
               "metadata_field": "@nats", "time_fallback": "message_timestamp"}),
    );
    let r = start(c.clone(), FakeSink::new());
    wait_until("live", || r.sink.events().len() == 5).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let live = r.sink.events();
    r.stop().await.unwrap();

    let pipelines = route_pipelines(
        &c,
        tenant(),
        source_id("nats"),
        sfd_contracts::Classification::Internal,
        None,
    )
    .unwrap();
    let js = jetstream::new(async_nats::connect(&server.url).await.unwrap());
    let stream = js.get_stream("TELEMETRY").await.unwrap();
    let mut items = Vec::new();
    for seq in 1..=payloads.len() as u64 {
        let m = stream.get_raw_message(seq).await.unwrap();
        let published = i64::try_from(m.time.unix_timestamp_nanos())
            .ok()
            .map(chrono::DateTime::<chrono::Utc>::from_timestamp_nanos);
        let headers = sfd_ingest::nats::header_pairs(Some(&m.headers));
        let (route, record) = nats_record(
            &c,
            &NatsMessage {
                subject: &m.subject,
                payload: &m.payload,
                headers: &headers,
                stream: Some(("TELEMETRY", seq)),
                published,
                receive_sequence: seq,
            },
            t("2026-12-12T07:00:00Z"),
        );
        items.push((pipelines[route.unwrap_or(0)].clone(), record));
    }
    assert_eq!(replay_records(items).await, live);
}
