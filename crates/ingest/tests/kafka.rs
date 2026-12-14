mod common;

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::*;
use krafka::testing::FakeBroker;
use serde_json::{Value, json};
use sfd_core::source::{Source, SourcePosition};
use sfd_ingest::kafka::{KafkaConfig, KafkaPosition, KafkaSource};
use sfd_ingest::netpolicy::{
    ConnectDenied, ConnectRequest, ConnectionApprover, LoopbackOnlyApprover,
};
use sfd_ingest::{JsonlConfig, JsonlMode, JsonlSource, RecordFormat, RetryPolicy};

#[derive(Default)]
struct Approver {
    only: Option<Vec<SocketAddr>>,
    seen: Mutex<Vec<String>>,
}

#[async_trait]
impl ConnectionApprover for Approver {
    async fn approve(&self, r: &ConnectRequest<'_>) -> Result<Vec<SocketAddr>, ConnectDenied> {
        let target = format!("{}:{}", r.host, r.port);
        self.seen.lock().unwrap().push(target.clone());
        let addrs = LoopbackOnlyApprover.approve(r).await?;
        match &self.only {
            Some(only) if !addrs.iter().any(|a| only.contains(a)) => Err(ConnectDenied {
                target,
                reason: "not in the egress allowlist".into(),
                retryable: false,
            }),
            _ => Ok(addrs),
        }
    }
}

fn cfg(bootstrap: &str, topic: &str, extra: Value) -> KafkaConfig {
    let mut v = json!({
        "bootstrap": bootstrap.split(',').collect::<Vec<_>>(),
        "topics": [{"name": topic, "format": {"json": serde_json::to_value(mapping()).unwrap()}}],
        "limits": {"poll_timeout_ms": 100, "metadata_refresh_ms": 500, "connect_timeout_ms": 2000, "request_timeout_ms": 5000},
        "retry": {"initial_backoff_ms": 10, "max_backoff_ms": 200}
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    serde_json::from_value(v).unwrap()
}

async fn produce(broker_bootstrap: &str, topic: &str, partition: i32, values: &[Value]) {
    let kafka = krafka::Kafka::builder(broker_bootstrap)
        .connect()
        .await
        .unwrap();
    let producer = kafka.producer().build().await.unwrap();
    for v in values {
        let _ = producer
            .send(
                krafka::producer::Record::new(topic, v.to_string().into_bytes())
                    .partition(partition),
            )
            .await
            .unwrap();
    }
}

struct Run {
    sink: Arc<FakeSink>,
    source: (
        Arc<sfd_ingest::IngestMetrics>,
        Arc<sfd_ingest::health::SourceHealth>,
    ),
}

async fn run(
    cfg: KafkaConfig,
    approver: Arc<dyn ConnectionApprover>,
    resume: Vec<SourcePosition>,
    sink: Arc<FakeSink>,
    done: impl Fn(&FakeSink, &sfd_ingest::health::SourceHealth) -> bool,
) -> Run {
    let src = KafkaSource::new(source_id("kafka"), cfg, approver, None).unwrap();
    let (metrics, health) = (src.metrics(), src.health());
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
    Run {
        sink,
        source: (metrics, health),
    }
}

fn last_positions(sink: &FakeSink) -> Vec<SourcePosition> {
    let mut m = std::collections::BTreeMap::new();
    for b in sink.batches() {
        if let Some(p) = b.position {
            m.insert(p.partition.clone(), p);
        }
    }
    m.into_values().collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn round_trip_through_the_egress_gate() {
    let broker = FakeBroker::start().await.unwrap();
    broker.create_topic("events", 2);
    let bs = broker.bootstrap_servers();
    produce(&bs, "events", 0, &[record(0), record(1), record(2)]).await;
    produce(&bs, "events", 1, &[record(3), record(4), record(5)]).await;
    let approver = Arc::new(Approver::default());
    let r = run(
        cfg(&bs, "events", json!({})),
        approver.clone(),
        vec![],
        FakeSink::new(),
        |s, _| s.events().len() == 6,
    )
    .await;
    assert_eq!(r.sink.unique_ids(), 6);
    let mut pos: Vec<(String, i64)> = last_positions(&r.sink)
        .iter()
        .map(|p| {
            (
                p.partition.clone(),
                KafkaPosition::decode(p).unwrap().next_offset,
            )
        })
        .collect();
    pos.sort();
    assert_eq!(
        pos,
        vec![("kafka:events:0".into(), 3), ("kafka:events:1".into(), 3)]
    );
    let seen = approver.seen.lock().unwrap().clone();
    assert!(seen.contains(&bs), "{seen:?}");
    let h = r.source.1.snapshot();
    assert!(
        h.endpoints.contains(&format!("kafka://{bs}")),
        "{:?}",
        h.endpoints
    );
    assert_eq!(h.lag.get("kafka:events:0"), Some(&0), "{:?}", h.lag);
    let want = sfd_contracts::EventId::derive(
        &tenant(),
        &source_id("kafka"),
        sfd_contracts::EventIdBasis::Offset {
            partition: "kafka:events:1",
            offset: 2,
        },
    )
    .unwrap();
    assert!(r.sink.events().iter().any(|e| e.event_id == want));
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_from_the_sink_checkpoint_loses_and_repeats_nothing() {
    let broker = FakeBroker::start().await.unwrap();
    broker.create_topic("events", 1);
    let bs = broker.bootstrap_servers();
    produce(&bs, "events", 0, &(0..20).map(record).collect::<Vec<_>>()).await;
    let c = cfg(&bs, "events", json!({}));
    let first = run(
        c.clone(),
        Arc::new(Approver::default()),
        vec![],
        FakeSink::new(),
        |s, _| s.events().len() == 20,
    )
    .await;
    let checkpoint = last_positions(&first.sink);
    let seen1 = first.sink.events().len();
    assert_eq!(
        KafkaPosition::decode(&checkpoint[0]).unwrap().next_offset,
        20
    );
    produce(&bs, "events", 0, &(20..25).map(record).collect::<Vec<_>>()).await;
    let second = run(
        c,
        Arc::new(Approver::default()),
        checkpoint,
        FakeSink::new(),
        |s, _| s.events().len() + seen1 >= 25,
    )
    .await;
    let mut ids: Vec<String> = first
        .sink
        .events()
        .iter()
        .chain(second.sink.events().iter())
        .map(|e| e.event_id.to_string())
        .collect();
    let n = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!((n, ids.len()), (25, 25));
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_gap_over_the_wire() {
    let broker = FakeBroker::start().await.unwrap();
    broker.create_topic("events", 1);
    let bs = broker.bootstrap_servers();
    produce(&bs, "events", 0, &(0..10).map(record).collect::<Vec<_>>()).await;
    broker.with_state(|s| {
        s.partition_mut("events", 0).unwrap().log_start_offset = 6;
    });
    let resume = vec![KafkaPosition::encode("events", 0, 2)];
    let r = run(
        cfg(&bs, "events", json!({})),
        Arc::new(Approver::default()),
        resume,
        FakeSink::new(),
        |s, _| s.events().len() == 4,
    )
    .await;
    let m = r.source.0.snapshot();
    assert_eq!((m.records_lost_to_retention, m.data_gaps), (4, 1));
    let ns: Vec<i64> = r
        .sink
        .events()
        .iter()
        .map(|e| e.attributes["n"].as_i64().unwrap())
        .collect();
    assert_eq!(ns, vec![6, 7, 8, 9]);
}

#[tokio::test(flavor = "multi_thread")]
async fn advertised_listeners_are_approved_one_by_one() {
    let broker = FakeBroker::start_cluster(2).await.unwrap();
    broker.create_topic("events", 2);
    broker.set_leader("events", 0, 0);
    broker.set_leader("events", 1, 1);
    let node0 = broker.broker_addr(0).unwrap();
    let node1 = broker.broker_addr(1).unwrap();
    produce(&broker.bootstrap_servers(), "events", 0, &[record(0)]).await;
    produce(&broker.bootstrap_servers(), "events", 1, &[record(1)]).await;
    let approver = Arc::new(Approver {
        only: Some(vec![node0]),
        ..Default::default()
    });
    let r = run(
        cfg(&node0.to_string(), "events", json!({})),
        approver.clone(),
        vec![],
        FakeSink::new(),
        |_, h| {
            h.snapshot()
                .last_error
                .is_some_and(|e| e.contains("not approved"))
        },
    )
    .await;
    let seen = approver.seen.lock().unwrap().clone();
    assert!(
        seen.contains(&node1.to_string()),
        "advertised listener asked for: {seen:?}"
    );
    let h = r.source.1.snapshot();
    // The unapproved broker was never dialled, and the source says why it is stuck.
    assert_eq!(h.endpoints, vec![format!("kafka://{node0}")]);
    assert!(h.last_error.unwrap().contains(&node1.to_string()));
    // Positions cannot be established for every partition, so nothing is consumed (rather than some
    // partitions silently not being read).
    assert!(r.sink.events().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn kafka_values_match_a_jsonl_fixture_with_mapping_identity() {
    let broker = FakeBroker::start().await.unwrap();
    broker.create_topic("events", 1);
    let bs = broker.bootstrap_servers();
    let values: Vec<Value> = (0..5).map(record).collect();
    produce(&bs, "events", 0, &values).await;
    let r = run(
        cfg(&bs, "events", json!({"identity": "mapping"})),
        Arc::new(Approver::default()),
        vec![],
        FakeSink::new(),
        |s, _| s.events().len() == 5,
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f.jsonl");
    let mut f = std::fs::File::create(&path).unwrap();
    for v in &values {
        writeln!(f, "{v}").unwrap();
    }
    drop(f);
    let src = JsonlSource::new(
        source_id("kafka"),
        JsonlConfig {
            path,
            mode: JsonlMode::Bounded,
            poll_interval_ms: 10,
            format: RecordFormat::Json(Box::new(mapping())),
            limits: Default::default(),
            retry: RetryPolicy::default(),
            lines: Default::default(),
            log_type_field: None,
        },
    )
    .unwrap();
    let sink = FakeSink::new();
    Box::new(src)
        .run(ctx(&clock(), vec![]), sink.clone())
        .await
        .unwrap();
    assert_eq!(comparable(r.sink.events()), comparable(sink.events()));
}

#[tokio::test(flavor = "multi_thread")]
async fn real_broker_when_configured() {
    let Ok(bs) = std::env::var("SFD_KAFKA_BOOTSTRAP") else {
        let mut err = std::io::stderr();
        let _ = writeln!(
            err,
            "SKIPPED kafka::real_broker_when_configured: set SFD_KAFKA_BOOTSTRAP=host:port to run \
             against a real Kafka broker (the wire path against Apache Kafka is otherwise unverified)"
        );
        return;
    };
    let kafka = krafka::Kafka::builder(bs.clone()).connect().await.unwrap();
    let topic = format!("sfd-ingest-test-{}", std::process::id());
    let _ = kafka
        .admin()
        .create_topics(
            [krafka::admin::NewTopic::new(&topic, 1, 1).unwrap()],
            Default::default(),
        )
        .await
        .unwrap();
    produce(&bs, &topic, 0, &(0..10).map(record).collect::<Vec<_>>()).await;
    let r = run(
        cfg(&bs, &topic, json!({})),
        Arc::new(Approver::default()),
        vec![],
        FakeSink::new(),
        |s, _| s.events().len() == 10,
    )
    .await;
    assert_eq!(r.sink.unique_ids(), 10);
    let _ = kafka
        .admin()
        .delete_topics([topic.as_str()], Default::default())
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recorded_kafka_records_replay_to_the_live_events() {
    use sfd_ingest::kafka::{KafkaMessage, kafka_record, topic_pipeline};
    let broker = FakeBroker::start().await.unwrap();
    broker.create_topic("events", 2);
    let bs = broker.bootstrap_servers();
    let mut values: Vec<Value> = (0..6).map(record).collect();
    values.push(json!("not an object"));
    produce(&bs, "events", 0, &values[..4]).await;
    produce(&bs, "events", 1, &values[4..]).await;
    let c = cfg(
        &bs,
        "events",
        json!({"metadata_field": "@kafka", "time_fallback": "message_timestamp"}),
    );
    let r = run(
        c.clone(),
        Arc::new(Approver::default()),
        vec![],
        FakeSink::new(),
        |s, _| {
            last_positions(s).len() == 2
                && last_positions(s)
                    .iter()
                    .map(|p| KafkaPosition::decode(p).unwrap().next_offset)
                    .sum::<i64>()
                    == 7
        },
    )
    .await;
    let live = r.sink.events();
    assert_eq!(live.len(), 6);

    let pipeline = topic_pipeline(
        &c,
        "events",
        tenant(),
        source_id("kafka"),
        sfd_contracts::Classification::Internal,
        None,
    )
    .unwrap()
    .unwrap();
    let recorded = broker.all_records("events").unwrap();
    let mut items = Vec::new();
    for rec in &recorded {
        let headers: Vec<(String, Option<Vec<u8>>)> = rec
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.as_ref().map(|b| b.to_vec())))
            .collect();
        let msg = KafkaMessage {
            topic: &rec.topic,
            partition: rec.partition,
            offset: rec.offset,
            key: rec.key.as_deref(),
            value: rec.value.as_deref(),
            headers: &headers,
            timestamp_ms: rec.timestamp,
        };
        items.push((
            pipeline.clone(),
            kafka_record(&c, &msg, t("2026-12-12T07:00:00Z")),
        ));
    }
    let replayed = replay_records(items).await;
    let sort = |mut v: Vec<sfd_contracts::Event>| {
        v.sort_by(|a, b| a.event_id.cmp(&b.event_id));
        v
    };
    assert_eq!(sort(replayed), sort(live));
}
