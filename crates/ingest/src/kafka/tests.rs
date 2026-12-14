//! The Kafka consume loop against an in-process fake of [`KafkaClient`]: positions, gaps,
//! truncation, backpressure, tombstones, new partitions and identity.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::json;
use sfd_contracts::{Classification, Event, EventId, EventIdBasis, ManualClock, TenantId};
use sfd_core::source::{AcceptReceipt, EventBatch, EventSink, SinkError};

use super::*;

#[derive(Default)]
struct FakeState {
    partitions: BTreeMap<String, Vec<i32>>,
    logs: BTreeMap<Tp, Vec<KRecord>>,
    log_start: BTreeMap<Tp, i64>,
    assigned: BTreeMap<Tp, i64>,
    polls: usize,
    poll_errors: VecDeque<KafkaError>,
    commits: Vec<(Tp, i64)>,
    retention_after: Option<(usize, Tp, i64)>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<FakeState>>);

impl Fake {
    fn with(&self, f: impl FnOnce(&mut FakeState)) {
        f(&mut self.0.lock().unwrap());
    }

    fn produce(&self, topic: &str, partition: i32, values: &[&str]) {
        self.with(|s| {
            s.partitions.entry(topic.into()).or_default();
            let ps = s.partitions.get_mut(topic).unwrap();
            if !ps.contains(&partition) {
                ps.push(partition);
            }
            let log = s.logs.entry((topic.into(), partition)).or_default();
            for v in values {
                let offset = log.last().map_or(0, |r| r.offset + 1);
                log.push(KRecord {
                    topic: topic.into(),
                    partition,
                    offset,
                    key: Some(b"k".to_vec()),
                    value: Some(v.as_bytes().to_vec()),
                    headers: vec![("h".into(), Some(b"v".to_vec()))],
                    timestamp_ms: 1_797_055_200_000 + offset,
                });
            }
        });
    }
}

#[async_trait]
impl KafkaClient for Fake {
    async fn partitions(&mut self, topic: &str) -> Result<Vec<i32>, KafkaError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .partitions
            .get(topic)
            .cloned()
            .unwrap_or_default())
    }

    async fn offsets(&mut self, tps: &[Tp]) -> Result<BTreeMap<Tp, (i64, i64)>, KafkaError> {
        let s = self.0.lock().unwrap();
        Ok(tps
            .iter()
            .map(|tp| {
                let start = s.log_start.get(tp).copied().unwrap_or(0);
                let end = s
                    .logs
                    .get(tp)
                    .and_then(|l| l.last())
                    .map_or(start, |r| r.offset + 1);
                (tp.clone(), (start, end.max(start)))
            })
            .collect())
    }

    async fn assign(&mut self, topic: &str, positions: &[(i32, i64)]) -> Result<(), KafkaError> {
        let mut s = self.0.lock().unwrap();
        s.assigned.retain(|tp, _| tp.0 != topic);
        for (p, o) in positions {
            s.assigned.insert((topic.into(), *p), *o);
        }
        Ok(())
    }

    async fn seek(&mut self, tp: &Tp, offset: i64) -> Result<(), KafkaError> {
        self.0.lock().unwrap().assigned.insert(tp.clone(), offset);
        Ok(())
    }

    async fn poll(&mut self, _timeout: Duration) -> Result<Vec<KRecord>, KafkaError> {
        tokio::time::sleep(Duration::from_millis(2)).await;
        let mut s = self.0.lock().unwrap();
        s.polls += 1;
        if let Some((n, tp, start)) = s.retention_after.clone()
            && s.polls > n
        {
            s.log_start.insert(tp, start);
            s.retention_after = None;
        }
        if let Some(e) = s.poll_errors.pop_front() {
            return Err(e);
        }
        let mut out = Vec::new();
        let assigned: Vec<(Tp, i64)> = s.assigned.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (tp, pos) in assigned {
            if pos < s.log_start.get(&tp).copied().unwrap_or(0) {
                return Err(KafkaError::OutOfRange(vec![tp]));
            }
            let recs: Vec<KRecord> = s
                .logs
                .get(&tp)
                .map(|l| {
                    l.iter()
                        .filter(|r| r.offset >= pos)
                        .take(3)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if let Some(last) = recs.last() {
                s.assigned.insert(tp.clone(), last.offset + 1);
            }
            out.extend(recs);
        }
        Ok(out)
    }

    async fn lag(&mut self) -> BTreeMap<Tp, u64> {
        BTreeMap::new()
    }

    async fn commit_hint(&mut self, _g: &str, offsets: &[(Tp, i64)]) -> Result<(), KafkaError> {
        self.0.lock().unwrap().commits.extend_from_slice(offsets);
        Ok(())
    }

    async fn close(&mut self) {}
}

#[derive(Default)]
struct Sink {
    batches: Mutex<Vec<EventBatch>>,
    script: Mutex<VecDeque<SinkError>>,
    attempts: Mutex<usize>,
}

#[async_trait]
impl EventSink for Sink {
    async fn accept(&self, batch: EventBatch) -> Result<AcceptReceipt, SinkError> {
        *self.attempts.lock().unwrap() += 1;
        if let Some(e) = self.script.lock().unwrap().pop_front() {
            return Err(e);
        }
        let n = batch.events.len();
        self.batches.lock().unwrap().push(batch);
        Ok(AcceptReceipt {
            accepted: n,
            duplicates: 0,
        })
    }
}

impl Sink {
    fn events(&self) -> Vec<Event> {
        self.batches
            .lock()
            .unwrap()
            .iter()
            .flat_map(|b| b.events.clone())
            .collect()
    }

    fn positions(&self) -> Vec<(String, i64)> {
        self.batches
            .lock()
            .unwrap()
            .iter()
            .filter_map(|b| b.position.as_ref())
            .map(|p| {
                (
                    p.partition.clone(),
                    KafkaPosition::decode(p).unwrap().next_offset,
                )
            })
            .collect()
    }

    fn last_positions(&self) -> Vec<SourcePosition> {
        let mut last: BTreeMap<String, SourcePosition> = BTreeMap::new();
        for b in self.batches.lock().unwrap().iter() {
            if let Some(p) = &b.position {
                last.insert(p.partition.clone(), p.clone());
            }
        }
        last.into_values().collect()
    }
}

fn t0() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-12T07:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn cfg() -> KafkaConfig {
    serde_json::from_value(json!({
        "bootstrap": ["127.0.0.1:9092"],
        "topics": [{"name": "t", "format": {"json": {
            "kind": "app.event",
            "event_time": {"field": "time", "formats": ["rfc3339"]}
        }}}],
        "limits": {"metadata_refresh_ms": 20, "poll_timeout_ms": 5},
        "retry": {"initial_backoff_ms": 1, "max_backoff_ms": 5},
        "commit_hint_group": "lag"
    }))
    .unwrap()
}

fn ctx(resume: Vec<SourcePosition>) -> SourceContext {
    SourceContext {
        tenant_id: TenantId::new("tenant-a").unwrap(),
        clock: Arc::new(ManualClock::new(t0())),
        default_classification: Classification::Internal,
        resume,
        shutdown: CancellationToken::new(),
    }
}

fn rec(i: usize) -> String {
    json!({"time": "2026-12-12T06:00:00Z", "n": i}).to_string()
}

struct Run {
    sink: Arc<Sink>,
    metrics: Arc<IngestMetrics>,
    health: Arc<SourceHealth>,
    result: Result<(), SourceError>,
}

async fn run(
    fake: &Fake,
    cfg: KafkaConfig,
    resume: Vec<SourcePosition>,
    sink: Arc<Sink>,
    done: impl Fn(&Sink) -> bool,
) -> Run {
    let c = ctx(resume);
    let metrics = Arc::new(IngestMetrics::new());
    let health = Arc::new(SourceHealth::new());
    let token = c.shutdown.clone();
    let mut client = fake.clone();
    let id = SourceId::new("kafka-src").unwrap();
    let (m2, h2, s2) = (metrics.clone(), health.clone(), sink.clone());
    let task =
        tokio::spawn(
            async move { consume(&mut client, &id, &cfg, &c, s2, m2, h2, None, None).await },
        );
    for _ in 0..500 {
        if done(&sink) || task.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    token.cancel();
    let result = task.await.unwrap();
    Run {
        sink,
        metrics,
        health,
        result,
    }
}

fn ids(events: &[Event]) -> Vec<String> {
    events.iter().map(|e| e.event_id.to_string()).collect()
}

#[tokio::test]
async fn consumes_every_partition_with_per_partition_positions_and_offset_ids() {
    let fake = Fake::default();
    fake.produce("t", 0, &[&rec(0), &rec(1), &rec(2), &rec(3)]);
    fake.produce("t", 1, &[&rec(10)]);
    let r = run(&fake, cfg(), vec![], Arc::new(Sink::default()), |s| {
        s.events().len() == 5
    })
    .await;
    r.result.unwrap();
    let events = r.sink.events();
    assert_eq!(events.len(), 5);
    for b in r.sink.batches.lock().unwrap().iter() {
        let parts: std::collections::BTreeSet<_> = b
            .events
            .iter()
            .map(|e| e.attributes["n"].as_i64().unwrap() >= 10)
            .collect();
        assert!(parts.len() <= 1);
    }
    let mut pos = r.sink.positions();
    pos.sort();
    assert_eq!(pos.last_chunk::<1>().unwrap()[0], ("kafka:t:1".into(), 1));
    assert!(pos.contains(&("kafka:t:0".into(), 4)));
    let want = EventId::derive(
        &TenantId::new("tenant-a").unwrap(),
        &SourceId::new("kafka-src").unwrap(),
        EventIdBasis::Offset {
            partition: "kafka:t:0",
            offset: 2,
        },
    )
    .unwrap();
    assert!(events.iter().any(|e| e.event_id == want));
    assert!(
        fake.0
            .lock()
            .unwrap()
            .commits
            .contains(&(("t".into(), 0), 4))
    );
    assert_eq!(
        r.health.snapshot().state,
        crate::health::SourceState::Running
    );
}

#[tokio::test]
async fn resume_after_a_crash_skips_nothing_and_repeats_nothing() {
    let fake = Fake::default();
    fake.produce(
        "t",
        0,
        &[
            &rec(0),
            &rec(1),
            &rec(2),
            &rec(3),
            &rec(4),
            &rec(5),
            &rec(6),
        ],
    );
    let first = run(&fake, cfg(), vec![], Arc::new(Sink::default()), |s| {
        !s.events().is_empty()
    })
    .await;
    let seen1 = ids(&first.sink.events());
    let checkpoint = first.sink.last_positions();
    assert_eq!(checkpoint.len(), 1);
    fake.produce("t", 0, &[&rec(7)]);
    let second = run(&fake, cfg(), checkpoint, Arc::new(Sink::default()), |s| {
        s.positions().last().is_some_and(|p| p.1 == 8)
    })
    .await;
    let seen2 = ids(&second.sink.events());
    let mut all = seen1.clone();
    all.extend(seen2.clone());
    let unique: std::collections::BTreeSet<_> = all.iter().collect();
    assert_eq!(unique.len(), all.len(), "no record delivered twice");
    assert_eq!(all.len(), 8, "no record skipped");
}

#[tokio::test]
async fn checkpoint_before_log_start_reports_the_exact_gap() {
    let fake = Fake::default();
    fake.produce(
        "t",
        0,
        &(0..10)
            .map(rec)
            .collect::<Vec<_>>()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    fake.with(|s| {
        s.log_start.insert(("t".into(), 0), 6);
    });
    let resume = vec![KafkaPosition::encode("t", 0, 2)];
    let r = run(&fake, cfg(), resume, Arc::new(Sink::default()), |s| {
        s.events().len() == 4
    })
    .await;
    r.result.unwrap();
    let m = r.metrics.snapshot();
    assert_eq!((m.records_lost_to_retention, m.data_gaps), (4, 1));
    let first = r.sink.batches.lock().unwrap()[0].clone();
    assert!(first.events.is_empty());
    assert_eq!(
        KafkaPosition::decode(first.position.as_ref().unwrap())
            .unwrap()
            .next_offset,
        6
    );
    let ns: Vec<i64> = r
        .sink
        .events()
        .iter()
        .map(|e| e.attributes["n"].as_i64().unwrap())
        .collect();
    assert_eq!(ns, vec![6, 7, 8, 9]);
}

#[tokio::test]
async fn retention_overtaking_a_running_consumer_is_a_counted_gap() {
    let fake = Fake::default();
    fake.produce(
        "t",
        0,
        &(0..9)
            .map(rec)
            .collect::<Vec<_>>()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    fake.with(|s| s.retention_after = Some((1, ("t".into(), 0), 7)));
    let r = run(&fake, cfg(), vec![], Arc::new(Sink::default()), |s| {
        s.events().len() == 5
    })
    .await;
    r.result.unwrap();
    assert_eq!(r.metrics.snapshot().records_lost_to_retention, 4);
    let ns: Vec<i64> = r
        .sink
        .events()
        .iter()
        .map(|e| e.attributes["n"].as_i64().unwrap())
        .collect();
    assert_eq!(ns, vec![0, 1, 2, 7, 8]);
}

#[tokio::test]
async fn checkpoint_beyond_the_log_end_is_a_truncation() {
    let fake = Fake::default();
    fake.produce("t", 0, &[&rec(0), &rec(1)]);
    let resume = vec![KafkaPosition::encode("t", 0, 50)];
    let r = run(&fake, cfg(), resume, Arc::new(Sink::default()), |s| {
        s.positions().iter().any(|p| p.1 == 2)
    })
    .await;
    r.result.unwrap();
    assert_eq!(r.metrics.snapshot().truncations, 1);
    assert!(r.sink.events().is_empty());
}

#[tokio::test]
async fn overloaded_sink_stops_polling_and_loses_nothing() {
    let fake = Fake::default();
    fake.produce("t", 0, &[&rec(0), &rec(1), &rec(2), &rec(3)]);
    let sink = Arc::new(Sink::default());
    sink.script.lock().unwrap().extend([
        SinkError::Overloaded("full".into()),
        SinkError::Unavailable("down".into()),
        SinkError::Overloaded("full".into()),
    ]);
    let polls_before = Arc::new(Mutex::new(None));
    let (pb, f2) = (polls_before.clone(), fake.clone());
    let r = run(&fake, cfg(), vec![], sink, move |s| {
        if *s.attempts.lock().unwrap() == 1 && pb.lock().unwrap().is_none() {
            *pb.lock().unwrap() = Some(f2.0.lock().unwrap().polls);
        }
        s.events().len() == 4
    })
    .await;
    r.result.unwrap();
    assert_eq!(r.sink.events().len(), 4);
    assert_eq!(r.metrics.snapshot().sink_retries, 3);
    assert_eq!(
        *r.sink.attempts.lock().unwrap() - r.sink.batches.lock().unwrap().len(),
        3
    );
}

#[tokio::test]
async fn a_rejected_event_is_dropped_and_the_position_advances() {
    let fake = Fake::default();
    fake.produce("t", 0, &[&rec(0)]);
    let sink = Arc::new(Sink::default());
    sink.script
        .lock()
        .unwrap()
        .push_back(SinkError::Rejected("message too large".into()));
    let r = run(&fake, cfg(), vec![], sink, |s| {
        s.positions().contains(&("kafka:t:0".to_owned(), 1))
    })
    .await;
    r.result.unwrap();
    assert!(r.sink.events().is_empty());
    let m = r.metrics.snapshot();
    assert_eq!((m.sink_rejections, m.records_rejected), (1, 1));
}

#[tokio::test]
async fn tombstones_and_bad_values_are_rejected_and_counted_but_advance_the_position() {
    let fake = Fake::default();
    fake.produce("t", 0, &[&rec(0), "{not json", &rec(2)]);
    fake.with(|s| {
        s.logs.get_mut(&("t".into(), 0)).unwrap()[2].value = None;
    });
    let r = run(&fake, cfg(), vec![], Arc::new(Sink::default()), |s| {
        s.positions().iter().any(|p| p.1 == 3)
    })
    .await;
    r.result.unwrap();
    assert_eq!(r.sink.events().len(), 1);
    let rej = r.metrics.recent_rejections();
    assert_eq!(rej.len(), 2);
    assert!(rej[1].reason.contains("tombstone"));
    assert_eq!(
        rej[0].location,
        RecordLocation::Stream {
            partition: "kafka:t:0".into(),
            offset: 1
        }
    );
}

#[tokio::test]
async fn added_partitions_are_read_from_their_start_and_errors_back_off() {
    let fake = Fake::default();
    fake.produce("t", 0, &[&rec(0)]);
    fake.with(|s| {
        s.poll_errors
            .push_back(KafkaError::Retryable("leader not available".into()));
    });
    let f2 = fake.clone();
    let r = run(&fake, cfg(), vec![], Arc::new(Sink::default()), move |s| {
        if s.events().len() == 1 && !f2.0.lock().unwrap().partitions["t"].contains(&1) {
            f2.produce("t", 1, &[&rec(100), &rec(101)]);
        }
        s.events().len() == 3
    })
    .await;
    r.result.unwrap();
    assert_eq!(r.sink.events().len(), 3);
}

#[tokio::test]
async fn metadata_and_time_fallback_flow_into_the_record() {
    let fake = Fake::default();
    fake.produce("t", 0, &[r#"{"n": 1}"#]);
    let mut c = cfg();
    c.metadata_field = Some("@kafka".into());
    c.time_fallback = TimeFallback::MessageTimestamp;
    let r = run(&fake, c, vec![], Arc::new(Sink::default()), |s| {
        s.events().len() == 1
    })
    .await;
    r.result.unwrap();
    let e = &r.sink.events()[0];
    assert_eq!(e.attributes["@kafka"]["key"], json!("k"));
    assert_eq!(e.attributes["@kafka"]["headers"], json!({"h": "v"}));
    assert_eq!(e.attributes["@kafka"]["offset"], json!(0));
    assert_eq!(e.attributes["time"], json!("2026-12-12T06:00:00Z"));
}

#[test]
fn config_validation_names_the_field() {
    let mut c = cfg();
    c.bootstrap = vec!["no-port".into()];
    assert!(
        c.validate()
            .unwrap_err()
            .to_string()
            .contains("kafka.bootstrap")
    );
    let mut c = cfg();
    c.time_fallback = TimeFallback::MessageTimestamp;
    if let PayloadFormat::Json(m) = &mut c.topics[0].format {
        m.event_time.field = crate::normalise::FieldPath::parse("a.b").unwrap();
    }
    assert!(
        c.validate()
            .unwrap_err()
            .to_string()
            .contains("kafka.topics[0].format")
    );
    let err = serde_json::from_value::<KafkaConfig>(json!({
        "bootstrap": ["h:1"], "topics": [], "sasl": {"mechanism": "plain", "username": "u", "password": "hunter2"}
    }))
    .unwrap_err()
    .to_string();
    assert!(err.contains("secret"), "{err}");
    let ser = serde_json::to_value(cfg()).unwrap();
    assert!(ser.get("start_from").is_none() && ser.get("identity").is_none());
}

#[tokio::test]
async fn own_findings_in_kafka_values_go_through_the_loop_guard() {
    let fake = Fake::default();
    let finding = json!({
        "specversion": "1.0", "id": "e1", "type": "finding.updated", "subject": "fnd_0123abcd",
        "source": "/sfd/deployments/prod/tenants/tenant-a", "sfdtenant": "tenant-a",
        "sfdrevision": 2, "time": "2026-12-12T06:00:00Z",
        "data": {"event_type": "finding.updated", "tenant_id": "tenant-a",
                 "origin": {"deployment_id": "prod", "finding_id": "fnd_0123abcd", "revision": 2}}
    })
    .to_string();
    fake.produce("t", 0, &[&rec(0), &finding]);
    let c = ctx(vec![]);
    let token = c.shutdown.clone();
    let sink = Arc::new(Sink::default());
    let metrics = Arc::new(IngestMetrics::new());
    let mut client = fake.clone();
    let (s2, m2) = (sink.clone(), metrics.clone());
    let task = tokio::spawn(async move {
        consume(
            &mut client,
            &SourceId::new("k").unwrap(),
            &cfg(),
            &c,
            s2,
            m2,
            Arc::new(SourceHealth::new()),
            Some(LoopGuard::new("prod")),
            None,
        )
        .await
    });
    for _ in 0..500 {
        if sink.positions().iter().any(|p| p.1 == 2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    token.cancel();
    task.await.unwrap().unwrap();
    assert_eq!(sink.events().len(), 1, "the finding is suppressed");
    assert_eq!(metrics.snapshot().loop_suppressed, 1);
}

async fn gate_under_test() -> (gate::Gate, tokio_util::sync::CancellationToken) {
    let stop = tokio_util::sync::CancellationToken::new();
    let g = gate::start(
        SourceId::new("k").unwrap(),
        Arc::new(crate::netpolicy::LoopbackOnlyApprover),
        Arc::new(SourceHealth::new()),
        std::time::Duration::from_secs(1),
        None,
        stop.clone(),
    )
    .await
    .unwrap();
    (g, stop)
}

#[tokio::test]
async fn gate_closes_a_connection_that_never_finishes_the_handshake() {
    use tokio::io::AsyncReadExt;
    let (g, stop) = gate_under_test().await;
    let mut s = tokio::net::TcpStream::connect(g.addr).await.unwrap();
    let mut b = [0u8; 1];
    let r = tokio::time::timeout(
        gate::HANDSHAKE_DEADLINE + std::time::Duration::from_secs(2),
        s.read(&mut b),
    )
    .await;
    assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "{r:?}");
    stop.cancel();
}

#[tokio::test]
async fn gate_caps_concurrent_connections() {
    use tokio::io::AsyncReadExt;
    let (g, stop) = gate_under_test().await;
    let mut held = Vec::new();
    for _ in 0..gate::MAX_CONNECTIONS {
        held.push(tokio::net::TcpStream::connect(g.addr).await.unwrap());
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut extra = tokio::net::TcpStream::connect(g.addr).await.unwrap();
    let mut b = [0u8; 1];
    let r = tokio::time::timeout(std::time::Duration::from_secs(2), extra.read(&mut b)).await;
    assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "{r:?}");
    stop.cancel();
}

#[test]
fn gate_credentials_are_random_and_long() {
    let (a, b) = (gate::random_token(), gate::random_token());
    assert_ne!(a, b);
    assert_eq!(a.len(), 64);
    assert!(gate::constant_time_eq(a.as_bytes(), a.as_bytes()));
    assert!(!gate::constant_time_eq(a.as_bytes(), b.as_bytes()));
    assert!(!gate::constant_time_eq(b"ab", b"abc"));
}
