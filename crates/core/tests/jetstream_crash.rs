mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use common::nats::NatsServer;
use common::*;
use sfd_contracts::{EventId, ManualClock, SharedClock};
use sfd_core::source::EventSink;
use sfd_core::{
    Backoff, EntityActivity, EventPipeline, EventProcessor, LatenessPolicy, PipelineConfig,
    PipelineMetrics, StreamEventSink, Timeliness, WatermarkConfig,
};
use sfd_state::Store;
use sfd_stream::{ConsumerName, EventStream, JetStreamConfig, JetStreamStream};

type Seen = Vec<(EventId, Timeliness, Option<DateTime<Utc>>)>;

const TOTAL: u64 = 40;
const FIRST: u64 = 10;

fn events(range: std::ops::Range<u64>) -> Vec<sfd_contracts::Event> {
    range
        .map(|n| {
            event(
                "okta",
                n,
                n as i64 * 10,
                n as i64 * 10,
                "a.b",
                &[("user", "u")],
            )
        })
        .collect()
}

async fn run(crash: bool, without_recover: bool) -> Option<(Seen, String, u64, bool)> {
    let server = NatsServer::start("jetstream_crash").await?;
    let js = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    let stream: Arc<dyn EventStream> = if without_recover {
        Arc::new(NoRecover(js))
    } else {
        Arc::new(js)
    };
    let clock = ManualClock::new(t0());
    let shared: SharedClock = Arc::new(clock.clone());
    let store = Store::open_temporary(shared.clone()).await.unwrap();
    let metrics = Arc::new(PipelineMetrics::new());
    let mut config = PipelineConfig::new(tenant(), ConsumerName::new(CONSUMER).unwrap());
    config.watermarks = WatermarkConfig {
        default: LatenessPolicy {
            allowed_lateness: Duration::from_secs(60),
            idle_timeout: None,
        },
        ..WatermarkConfig::default()
    };
    config.ack_wait = Duration::from_secs(1);
    config.max_batch = 16;
    config.max_ack_pending = 16;
    config.fetch_wait = Duration::from_millis(50);
    config.backoff = Backoff::NONE;
    config.health_check_interval = Duration::ZERO;
    let sink = StreamEventSink::new(
        tenant(),
        stream.clone(),
        store.clone(),
        Some(&config.events_stream),
        metrics.clone(),
    )
    .await
    .unwrap();
    let pipeline = |procs: Vec<Arc<dyn EventProcessor>>| {
        let (config, stream, store, shared, metrics) = (
            config.clone(),
            stream.clone(),
            store.clone(),
            shared.clone(),
            metrics.clone(),
        );
        async move {
            let mut all: Vec<Arc<dyn EventProcessor>> = vec![Arc::new(EntityActivity::new())];
            all.extend(procs);
            EventPipeline::new(config, stream, store, shared, all, metrics)
                .await
                .unwrap()
        }
    };

    sink.accept(batch("okta", events(0..FIRST), None))
        .await
        .unwrap();
    if crash {
        let blocking = Arc::new(Blocking {
            entered: tokio::sync::Notify::new(),
        });
        let mut first = pipeline(vec![blocking.clone()]).await;
        // Killed mid-batch: the transaction never commits, nothing is acked.
        let cut = tokio::time::timeout(Duration::from_millis(300), first.step()).await;
        assert!(cut.is_err(), "the first pipeline was cut off mid-batch");
        drop(first);
    }
    sink.accept(batch("okta", events(FIRST..TOTAL), None))
        .await
        .unwrap();

    let rec = Arc::new(Recorder::default());
    let mut p = pipeline(vec![rec.clone()]).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut max_held = 0;
    let mut waited_on_recovery = false;
    while metrics.snapshot().events_processed < TOTAL {
        assert!(
            Instant::now() < deadline,
            "stalled: {:?}",
            metrics.snapshot()
        );
        let r = p.step().await.unwrap();
        max_held = max_held.max(r.held as u64);
        let oh = metrics.order_health();
        if oh.recovering.is_some()
            && oh
                .held_by_source
                .iter()
                .any(|h| matches!(h.waiting_on, Some(sfd_core::WaitingOn::Recovery { .. })))
        {
            waited_on_recovery = true;
        }
    }
    let seen = rec
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|c| (c.event.event_id.clone(), c.timeliness, c.watermark))
        .collect();
    let digest = sfd_core::namespace_digest(&store, &tenant(), EntityActivity::NAMESPACE)
        .await
        .unwrap();
    Some((seen, digest, max_held, waited_on_recovery))
}

struct NoRecover(JetStreamStream);

struct NoRecoverConsumer(Box<dyn sfd_stream::StreamConsumer>);

#[async_trait::async_trait]
impl sfd_stream::StreamConsumer for NoRecoverConsumer {
    fn config(&self) -> &sfd_stream::ConsumerConfig {
        self.0.config()
    }
    async fn fetch(
        &self,
        max_wait: Duration,
    ) -> Result<sfd_stream::Batch, sfd_stream::StreamError> {
        self.0.fetch(max_wait).await
    }
    async fn stats(&self) -> Result<sfd_stream::ConsumerStats, sfd_stream::StreamError> {
        self.0.stats().await
    }
    fn incarnation(&self) -> Option<sfd_stream::StreamIncarnation> {
        self.0.incarnation()
    }
}

#[async_trait::async_trait]
impl EventStream for NoRecover {
    async fn ensure_stream(
        &self,
        spec: &sfd_stream::StreamSpec,
    ) -> Result<(), sfd_stream::StreamError> {
        self.0.ensure_stream(spec).await
    }
    async fn publish(
        &self,
        message: sfd_stream::OutboundMessage,
    ) -> Result<sfd_stream::PublishOutcome, sfd_stream::StreamError> {
        self.0.publish(message).await
    }
    async fn consumer(
        &self,
        config: sfd_stream::ConsumerConfig,
    ) -> Result<Box<dyn sfd_stream::StreamConsumer>, sfd_stream::StreamError> {
        Ok(Box::new(NoRecoverConsumer(self.0.consumer(config).await?)))
    }
    async fn stream_stats(
        &self,
        address: &sfd_stream::StreamAddress,
    ) -> Result<sfd_stream::StreamStats, sfd_stream::StreamError> {
        self.0.stream_stats(address).await
    }
    fn metrics(&self) -> sfd_stream::TransportMetrics {
        self.0.metrics()
    }
}

#[tokio::test]
async fn killed_mid_batch_then_restarted_matches_an_uninterrupted_run() {
    let Some((clean, clean_digest, _, _)) = run(false, false).await else {
        return;
    };
    let Some((crashed, crashed_digest, _, _)) = run(true, false).await else {
        return;
    };
    assert_eq!(clean.len() as u64, TOTAL);
    assert!(clean.iter().all(|(_, t, _)| *t == Timeliness::OnTime));
    assert_eq!(
        crashed, clean,
        "same classification and processor inputs, in order"
    );
    assert_eq!(crashed_digest, clean_digest);
}

#[tokio::test]
async fn killed_mid_batch_without_stream_recovery_the_order_gate_holds_newer_messages() {
    let Some((clean, clean_digest, _, _)) = run(false, true).await else {
        return;
    };
    let Some((crashed, crashed_digest, held, waited)) = run(true, true).await else {
        return;
    };
    assert_eq!(clean.len() as u64, TOTAL);
    assert!(
        clean.iter().all(|(_, t, _)| *t == Timeliness::OnTime),
        "the clean run has no late events"
    );
    assert_eq!(
        crashed, clean,
        "same classification and processor inputs, in order"
    );
    assert_eq!(crashed_digest, clean_digest);
    assert!(
        held > 0,
        "the restarted consumer was handed newer messages first and held them"
    );
    assert!(
        waited,
        "health reported the hold as waiting on in-order recovery"
    );
}

#[tokio::test]
async fn limits_retention_recovery_duplicates_are_skipped() {
    let Some(server) = NatsServer::start("limits_recovery").await else {
        return;
    };
    let stream: Arc<dyn EventStream> = Arc::new(
        JetStreamStream::connect(&server.url, JetStreamConfig::default())
            .await
            .unwrap(),
    );
    let shared: SharedClock = Arc::new(ManualClock::new(t0()));
    let store = Store::open_temporary(shared.clone()).await.unwrap();
    let metrics = Arc::new(PipelineMetrics::new());
    let mut config = PipelineConfig::new(tenant(), ConsumerName::new(CONSUMER).unwrap());
    config.events_stream = sfd_stream::StreamSpec::new(sfd_core::codec::events_address(&tenant()));
    config.ack_wait = Duration::from_secs(1);
    config.max_batch = 16;
    config.max_ack_pending = 16;
    config.fetch_wait = Duration::from_millis(50);
    config.backoff = Backoff::NONE;
    config.health_check_interval = Duration::ZERO;
    let sink = StreamEventSink::new(
        tenant(),
        stream.clone(),
        store.clone(),
        Some(&config.events_stream),
        metrics.clone(),
    )
    .await
    .unwrap();
    let a0 = event("alpha", 0, 0, 0, "a.b", &[("user", "a")]);
    let bs: Vec<_> = (0..5)
        .map(|n| event("beta", n, n as i64, 0, "c.d", &[("user", "b")]))
        .collect();
    sink.accept(batch("alpha", vec![a0.clone()], None))
        .await
        .unwrap();
    sink.accept(batch("beta", bs.clone(), None)).await.unwrap();

    let make = |procs: Vec<Arc<dyn EventProcessor>>| {
        let (config, stream, store, shared, metrics) = (
            config.clone(),
            stream.clone(),
            store.clone(),
            shared.clone(),
            metrics.clone(),
        );
        async move {
            let mut all: Vec<Arc<dyn EventProcessor>> = vec![Arc::new(EntityActivity::new())];
            all.extend(procs);
            EventPipeline::new(config, stream, store, shared, all, metrics)
                .await
                .unwrap()
        }
    };
    let failing = Arc::new(Failing::new([a0.event_id.clone()], u32::MAX));
    let mut first = make(vec![failing]).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while metrics.snapshot().events_processed < 5 {
        assert!(Instant::now() < deadline, "{:?}", metrics.snapshot());
        first.step().await.unwrap();
    }
    drop(first);

    let mut second = make(vec![]).await;
    assert!(metrics.snapshot().recovered_outstanding >= 1);
    let deadline = Instant::now() + Duration::from_secs(30);
    while metrics.snapshot().events_processed < 6 {
        assert!(Instant::now() < deadline, "{:?}", metrics.snapshot());
        second.step().await.unwrap();
    }
    for _ in 0..5 {
        second.step().await.unwrap();
    }
    let m = metrics.snapshot();
    assert_eq!(m.events_processed, 6, "nothing processed twice");
    assert!(
        m.duplicates_skipped >= 5,
        "reset redelivered the acked ones: {m:?}"
    );
    let b = EntityActivity::new()
        .get(
            &mut store.read().await.unwrap(),
            &tenant(),
            &entity("user", "b"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b.event_count, 5);
    let a = EntityActivity::new()
        .get(
            &mut store.read().await.unwrap(),
            &tenant(),
            &entity("user", "a"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.event_count, 1);
}

#[tokio::test]
async fn a_recreated_and_refilled_stream_is_processed_not_skipped() {
    let Some(first) = NatsServer::start("recreated_stream").await else {
        return;
    };
    let shared: SharedClock = Arc::new(ManualClock::new(t0()));
    let store = Store::open_temporary(shared.clone()).await.unwrap();
    let metrics = Arc::new(PipelineMetrics::new());
    let mut config = PipelineConfig::new(tenant(), ConsumerName::new(CONSUMER).unwrap());
    config.fetch_wait = Duration::from_millis(50);
    config.backoff = Backoff::NONE;
    config.health_check_interval = Duration::ZERO;
    let run = |url: String, evs: Vec<sfd_contracts::Event>, expect_total: u64| {
        let (config, store, shared, metrics) = (
            config.clone(),
            store.clone(),
            shared.clone(),
            metrics.clone(),
        );
        async move {
            let stream: Arc<dyn EventStream> = Arc::new(
                JetStreamStream::connect(&url, JetStreamConfig::default())
                    .await
                    .unwrap(),
            );
            let sink = StreamEventSink::new(
                tenant(),
                stream.clone(),
                store.clone(),
                Some(&config.events_stream),
                metrics.clone(),
            )
            .await
            .unwrap();
            sink.accept(batch("okta", evs, None)).await.unwrap();
            let mut p = EventPipeline::new(
                config,
                stream,
                store,
                shared,
                vec![Arc::new(EntityActivity::new()) as Arc<dyn EventProcessor>],
                metrics.clone(),
            )
            .await
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            while metrics.snapshot().events_processed < expect_total {
                assert!(Instant::now() < deadline, "{:?}", metrics.snapshot());
                p.step().await.unwrap();
            }
        }
    };
    run(first.url.clone(), events(0..5), 5).await;
    run(first.url.clone(), vec![], 5).await;
    assert_eq!(metrics.snapshot().dedupe_position_resets, 0);
    drop(first);
    let second = NatsServer::start("recreated_stream").await.unwrap();
    run(second.url.clone(), events(100..108), 13).await;
    let m = metrics.snapshot();
    assert_eq!(m.dedupe_position_resets, 1);
    assert_eq!(m.events_processed, 13, "all 8 new events processed: {m:?}");
}
