//! The `test-support` harnesses used the way a dependant (the daemon) uses them: only
//! `sfd_ingest::test_support` and public source APIs, no Kafka client types.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::*;
use serde_json::{Value, json};
use sfd_core::source::{Source, SourcePosition};
use sfd_ingest::kafka::{KafkaConfig, KafkaPosition, KafkaSource, kafka_record, topic_pipeline};
use sfd_ingest::netpolicy::{ConnectDenied, ConnectRequest, ConnectionApprover};
use sfd_ingest::syslog::SyslogSource;
use sfd_ingest::test_support::kafka::{TestKafka, TestRecord};
use sfd_ingest::test_support::nats::NatsServer;
use sfd_ingest::test_support::syslog::{Framing, TestPki, send_tcp, send_tls, send_udp};

struct Only {
    allowed: Vec<SocketAddr>,
    seen: Mutex<Vec<String>>,
}

#[async_trait]
impl ConnectionApprover for Only {
    async fn approve(&self, r: &ConnectRequest<'_>) -> Result<Vec<SocketAddr>, ConnectDenied> {
        let target = format!("{}:{}", r.host, r.port);
        self.seen.lock().unwrap().push(target.clone());
        let addr: Option<SocketAddr> = target.parse().ok();
        match addr {
            Some(a) if self.allowed.contains(&a) => Ok(vec![a]),
            _ => Err(ConnectDenied {
                target,
                reason: "not in the egress allowlist".into(),
                retryable: false,
            }),
        }
    }
}

fn kafka_cfg(kafka: &TestKafka, extra: Value) -> KafkaConfig {
    let mut v = json!({
        "bootstrap": kafka.bootstrap().split(',').collect::<Vec<_>>(),
        "topics": [{"name": "events", "format": {"json": serde_json::to_value(mapping()).unwrap()}}],
        "limits": {"poll_timeout_ms": 100, "metadata_refresh_ms": 500, "connect_timeout_ms": 2000, "request_timeout_ms": 5000},
        "retry": {"initial_backoff_ms": 10, "max_backoff_ms": 200}
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    serde_json::from_value(v).unwrap()
}

async fn run_kafka(
    cfg: KafkaConfig,
    approver: Arc<dyn ConnectionApprover>,
    resume: Vec<SourcePosition>,
    done: impl Fn(&FakeSink, &sfd_ingest::health::SourceHealth) -> bool,
) -> (
    Arc<FakeSink>,
    Arc<sfd_ingest::IngestMetrics>,
    Arc<sfd_ingest::health::SourceHealth>,
) {
    let src = KafkaSource::new(source_id("kafka"), cfg, approver, None).unwrap();
    let (metrics, health) = (src.metrics(), src.health());
    let sink = FakeSink::new();
    let c = ctx(&clock(), resume);
    let token = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
    for _ in 0..1000 {
        if done(&sink, &health) || task.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    token.cancel();
    task.await.unwrap().unwrap();
    (sink, metrics, health)
}

fn loopback_ok(kafka: &TestKafka) -> Arc<Only> {
    Arc::new(Only {
        allowed: vec![kafka.broker_addr(0).unwrap()],
        seen: Mutex::new(Vec::new()),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn kafka_end_to_end_with_keys_headers_and_timestamps() {
    let kafka = TestKafka::start().await.unwrap();
    assert!(kafka.create_topic("events", 1));
    let records: Vec<TestRecord> = (0..3)
        .map(|i| {
            TestRecord::json(&record(i))
                .key(format!("k{i}"))
                .header("trace", "abc")
                .null_header("empty")
                .timestamp_ms(1_765_519_200_000 + i as i64)
        })
        .chain([TestRecord::tombstone().key("gone")])
        .collect();
    let offsets = kafka.produce("events", 0, &records).await.unwrap();
    assert_eq!(offsets, vec![0, 1, 2, 3]);
    assert_eq!(kafka.next_offset("events", 0), Some(4));

    let cfg = kafka_cfg(&kafka, json!({"metadata_field": "@kafka"}));
    let (sink, metrics, _) = run_kafka(cfg.clone(), loopback_ok(&kafka), vec![], |s, _| {
        s.batches()
            .iter()
            .filter_map(|b| b.position.clone())
            .any(|p| KafkaPosition::decode(&p).unwrap().next_offset == 4)
    })
    .await;
    let live = sink.events();
    assert_eq!(live.len(), 3);
    assert_eq!(metrics.snapshot().records_rejected, 1, "the tombstone");
    let meta = &live[0].attributes["@kafka"];
    assert_eq!(meta["key"], json!("k0"));
    assert_eq!(meta["timestamp"], json!("2025-12-12T06:00:00Z"));
    assert_eq!(meta["headers"], json!({"trace": "abc", "empty": null}));

    let pipeline = topic_pipeline(
        &cfg,
        "events",
        tenant(),
        source_id("kafka"),
        sfd_contracts::Classification::Internal,
        None,
    )
    .unwrap()
    .unwrap();
    let stored = kafka.records("events").unwrap();
    assert_eq!(stored.len(), 4);
    assert_eq!(stored[0].headers[1], ("empty".to_owned(), None));
    let items = stored.iter().map(|r| {
        (
            pipeline.clone(),
            kafka_record(&cfg, &r.message(), t("2026-12-12T07:00:00Z")),
        )
    });
    assert_eq!(replay_records(items).await, live);
    kafka.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn kafka_retention_gap_with_the_wrapper() {
    let kafka = TestKafka::start().await.unwrap();
    kafka.create_topic("events", 1);
    let values: Vec<TestRecord> = (0..10).map(|i| TestRecord::json(&record(i))).collect();
    kafka.produce("events", 0, &values).await.unwrap();
    assert!(kafka.truncate_log_start("events", 0, 6));
    let resume = vec![KafkaPosition::encode("events", 0, 2)];
    let (sink, metrics, _) = run_kafka(
        kafka_cfg(&kafka, json!({})),
        loopback_ok(&kafka),
        resume,
        |s, _| s.events().len() == 4,
    )
    .await;
    let m = metrics.snapshot();
    assert_eq!((m.records_lost_to_retention, m.data_gaps), (4, 1));
    assert_eq!(sink.events().len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn kafka_advertised_listener_is_refused_with_the_wrapper() {
    let kafka = TestKafka::start().await.unwrap();
    kafka.create_topic("events", 1);
    kafka
        .produce("events", 0, &[TestRecord::json(&record(0))])
        .await
        .unwrap();
    let elsewhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    kafka.advertise(0, elsewhere);
    let approver = loopback_ok(&kafka);
    let (sink, _, health) = run_kafka(
        kafka_cfg(&kafka, json!({})),
        approver.clone(),
        vec![],
        |_, h| {
            h.snapshot()
                .last_error
                .is_some_and(|e| e.contains("not approved"))
        },
    )
    .await;
    assert!(
        approver
            .seen
            .lock()
            .unwrap()
            .contains(&elsewhere.to_string()),
        "the advertised address was put to the approver"
    );
    let h = health.snapshot();
    assert!(h.last_error.unwrap().contains(&elsewhere.to_string()));
    assert_eq!(h.endpoints, vec![format!("kafka://{}", kafka.bootstrap())]);
    assert!(sink.events().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn syslog_over_udp_tcp_and_tls_with_the_wrapper() {
    let pki = TestPki::generate(&["localhost"]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let files = pki.write_to(dir.path()).unwrap();
    let secrets = Arc::new(MapSecrets(HashMap::from([(
        "syslog-key".to_owned(),
        pki.server_key_pem.clone().into_bytes(),
    )])));
    let cfg = serde_json::from_value(json!({
        "udp": "127.0.0.1:0", "tcp": "127.0.0.1:0",
        "tls": {"listen": "127.0.0.1:0", "cert_chain_file": files.server_cert,
                "private_key": "secret://syslog-key", "client_ca_file": files.ca,
                "require_client_cert": true},
        "limits": {"batch_max_delay_ms": 10}
    }))
    .unwrap();
    let src = SyslogSource::bind(source_id("syslog"), cfg, None, Some(secrets))
        .await
        .unwrap();
    let (udp, tcp, tls) = (
        src.udp_addr().unwrap(),
        src.tcp_addr().unwrap(),
        src.tls_addr().unwrap(),
    );
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));

    let m = |s: &str| format!("<13>1 2026-12-12T06:00:00Z h app - - - {s}");
    send_udp(udp, &[m("udp").as_bytes()]).await.unwrap();
    send_tcp(
        tcp,
        Framing::OctetCounting,
        &[m("tcp-1").as_bytes(), m("tcp-2").as_bytes()],
    )
    .await
    .unwrap();
    send_tcp(tcp, Framing::Lf, &[m("tcp-3").as_bytes()])
        .await
        .unwrap();
    send_tls(
        tls,
        &pki.client("localhost", true),
        Framing::Lf,
        &[m("tls").as_bytes()],
    )
    .await
    .unwrap();
    wait_until("five events", || sink.events().len() == 5).await;
    let _ = send_tls(
        tls,
        &pki.client("localhost", false),
        Framing::Lf,
        &[m("no").as_bytes()],
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    token.cancel();
    task.await.unwrap().unwrap();
    let mut got: Vec<String> = sink
        .events()
        .iter()
        .map(|e| e.attributes["message"].as_str().unwrap().to_owned())
        .collect();
    got.sort();
    assert_eq!(got, ["tcp-1", "tcp-2", "tcp-3", "tls", "udp"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn nats_server_launcher_with_the_wrapper() {
    let Some(server) = NatsServer::start("nats_server_launcher_with_the_wrapper").await else {
        return;
    };
    let client = async_nats::connect(&server.url).await.unwrap();
    let js = async_nats::jetstream::new(client);
    assert!(js.query_account().await.is_ok(), "JetStream is enabled");
}
