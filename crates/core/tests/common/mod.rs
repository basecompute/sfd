//! Test harness: an in-process stream behind a fault-injecting wrapper, a temporary store, a manual
//! clock, and a few test processors.
#![allow(dead_code)]

pub mod nats;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use sfd_contracts::{
    EntityId, EntityRef, EntityType, Event, EventId, EventIdBasis, EventKind, ManualClock,
    SchemaVersion, SharedClock, SourceId, TenantId,
};
use sfd_core::codec::dead_letter_kind;
use sfd_core::source::{EventBatch, SourcePosition};
use sfd_core::{
    Backoff, ClassifiedEvent, DataGap, EntityActivity, EventPipeline, EventProcessor,
    PipelineConfig, PipelineMetrics, ProcessContext, ProcessorError, StreamEventSink,
    WatermarkTracker, namespace_digest,
};
use sfd_state::{KvExpect, KvState, ProcessedIds, Store, WriteTx};
use sfd_stream::{
    Acknowledger, Batch, ConsumerConfig, ConsumerName, ConsumerStats, Delivery, EventStream,
    FullReason, InProcessStream, OutboundMessage, PublishOutcome, Settlement, StreamAddress,
    StreamConsumer, StreamError, StreamSpec, StreamStats, TransportMetrics,
};

pub const CONSUMER: &str = "detectors";

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

pub fn at(secs: i64) -> DateTime<Utc> {
    t0() + chrono::Duration::seconds(secs)
}

pub fn tenant() -> TenantId {
    TenantId::new("tenant_a").unwrap()
}

pub fn source(name: &str) -> SourceId {
    SourceId::new(name).unwrap()
}

pub fn entity(ty: &str, id: &str) -> EntityRef {
    EntityRef::new(EntityType::new(ty).unwrap(), EntityId::new(id).unwrap())
}

pub fn event(
    src: &str,
    n: u64,
    event_secs: i64,
    ingest_secs: i64,
    kind: &str,
    entities: &[(&str, &str)],
) -> Event {
    let tenant = tenant();
    let source_id = source(src);
    let event_id = EventId::derive(
        &tenant,
        &source_id,
        EventIdBasis::Offset {
            partition: "p0",
            offset: n,
        },
    )
    .unwrap();
    Event {
        schema_version: SchemaVersion::CURRENT,
        event_id,
        tenant_id: tenant,
        source_id,
        kind: EventKind::new(kind).unwrap(),
        event_time: at(event_secs),
        ingest_time: at(ingest_secs),
        entities: entities.iter().map(|(t, i)| entity(t, i)).collect(),
        attributes: Default::default(),
        payload: None,
        payload_ref: None,
        classification: Default::default(),
        corrects: None,
    }
}

pub fn batch(src: &str, events: Vec<Event>, position: Option<u64>) -> EventBatch {
    EventBatch {
        source_id: source(src),
        events,
        position: position.map(|p| SourcePosition {
            partition: "p0".into(),
            value: p.to_be_bytes().to_vec(),
        }),
    }
}

#[derive(Debug, Default)]
pub struct Faults {
    pub drop_acks: AtomicBool,
    pub dropped_acks: AtomicU64,
    pub fail_dead_letter: AtomicBool,
    pub fail_publishes: AtomicU32,
    pub settle_fault: Mutex<Option<SettleFault>>,
    pub faulted_settlements: AtomicU64,
    pub fail_fetches: AtomicU32,
    pub publish_faults: Mutex<HashMap<String, PublishFault>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleFault {
    Stale,
    Timeout,
    Hang,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishFault {
    Full,
    Transport,
}

impl Faults {
    pub fn set_settle_fault(&self, fault: Option<SettleFault>) {
        *self.settle_fault.lock().unwrap() = fault;
    }

    pub fn fail_publish_of(&self, id: &EventId, fault: PublishFault) {
        self.publish_faults
            .lock()
            .unwrap()
            .insert(id.as_str().to_owned(), fault);
    }
}

impl FaultyStream {
    fn injected(&self, message: &OutboundMessage) -> Option<StreamError> {
        if message.address.kind == dead_letter_kind()
            && self.faults.fail_dead_letter.load(Ordering::SeqCst)
        {
            return Some(StreamError::Transport(
                "injected dead-letter failure".into(),
            ));
        }
        if self
            .faults
            .fail_publishes
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Some(StreamError::Transport("injected publish failure".into()));
        }
        match self
            .faults
            .publish_faults
            .lock()
            .unwrap()
            .remove(message.message_id.as_str())
        {
            Some(PublishFault::Full) => Some(StreamError::Full {
                address: message.address.clone(),
                reason: FullReason::Messages,
            }),
            Some(PublishFault::Transport) => {
                Some(StreamError::Transport("injected publish failure".into()))
            }
            None => None,
        }
    }
}

pub struct FaultyStream {
    pub inner: InProcessStream,
    pub faults: Arc<Faults>,
}

#[async_trait]
impl EventStream for FaultyStream {
    async fn ensure_stream(&self, spec: &StreamSpec) -> Result<(), StreamError> {
        self.inner.ensure_stream(spec).await
    }

    async fn publish(&self, message: OutboundMessage) -> Result<PublishOutcome, StreamError> {
        if let Some(e) = self.injected(&message) {
            return Err(e);
        }
        self.inner.publish(message).await
    }

    async fn publish_batch(
        &self,
        messages: Vec<OutboundMessage>,
    ) -> Vec<Result<PublishOutcome, StreamError>> {
        let mut results: Vec<Option<Result<PublishOutcome, StreamError>>> =
            Vec::with_capacity(messages.len());
        let mut passed = Vec::new();
        for m in messages {
            match self.injected(&m) {
                Some(e) => results.push(Some(Err(e))),
                None => {
                    results.push(None);
                    passed.push(m);
                }
            }
        }
        let mut inner = self.inner.publish_batch(passed).await.into_iter();
        results
            .into_iter()
            .map(|r| r.unwrap_or_else(|| inner.next().expect("one result per message")))
            .collect()
    }

    async fn consumer(
        &self,
        config: ConsumerConfig,
    ) -> Result<Box<dyn StreamConsumer>, StreamError> {
        let inner = self.inner.consumer(config).await?;
        Ok(Box::new(FaultyConsumer {
            inner,
            faults: Arc::clone(&self.faults),
        }))
    }

    async fn stream_stats(&self, address: &StreamAddress) -> Result<StreamStats, StreamError> {
        self.inner.stream_stats(address).await
    }

    fn metrics(&self) -> TransportMetrics {
        self.inner.metrics()
    }
}

pub struct FaultyConsumer {
    inner: Box<dyn StreamConsumer>,
    faults: Arc<Faults>,
}

#[async_trait]
impl StreamConsumer for FaultyConsumer {
    fn config(&self) -> &ConsumerConfig {
        self.inner.config()
    }

    async fn fetch(&self, max_wait: Duration) -> Result<Batch, StreamError> {
        if self
            .faults
            .fail_fetches
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(StreamError::Transport("injected fetch failure".into()));
        }
        let batch = self.inner.fetch(max_wait).await?;
        let wrap = |d: Delivery| {
            Delivery::new(
                d.message().clone(),
                d.delivery_count(),
                d.max_deliver(),
                Box::new(FaultyAcker {
                    inner: d,
                    faults: Arc::clone(&self.faults),
                }),
            )
        };
        Ok(Batch {
            deliveries: batch.deliveries.into_iter().map(wrap).collect(),
            exhausted: batch.exhausted.into_iter().map(wrap).collect(),
        })
    }

    async fn stats(&self) -> Result<ConsumerStats, StreamError> {
        self.inner.stats().await
    }

    async fn recover_in_order(&self) -> Result<sfd_stream::Recovery, StreamError> {
        self.inner.recover_in_order().await
    }

    fn incarnation(&self) -> Option<sfd_stream::StreamIncarnation> {
        self.inner.incarnation()
    }
}

struct FaultyAcker {
    inner: Delivery,
    faults: Arc<Faults>,
}

#[async_trait]
impl Acknowledger for FaultyAcker {
    async fn settle(self: Box<Self>, settlement: Settlement) -> Result<(), StreamError> {
        let fault = *self.faults.settle_fault.lock().unwrap();
        if let Some(fault) = fault {
            self.faults
                .faulted_settlements
                .fetch_add(1, Ordering::SeqCst);
            drop(self.inner);
            return match fault {
                SettleFault::Stale => Err(StreamError::StaleDelivery(
                    "injected: fetched before reconnect".into(),
                )),
                SettleFault::Timeout => Err(StreamError::Timeout("injected settle timeout".into())),
                SettleFault::Hang => std::future::pending().await,
            };
        }
        if settlement == Settlement::Ack && self.faults.drop_acks.load(Ordering::SeqCst) {
            self.faults.dropped_acks.fetch_add(1, Ordering::SeqCst);
            drop(self.inner); // never settled: redelivered after ack_wait
            return Ok(());
        }
        self.inner.settle(settlement).await
    }

    async fn progress(&self) -> Result<(), StreamError> {
        self.inner.progress().await
    }
}

pub struct Harness {
    pub clock: ManualClock,
    pub shared_clock: SharedClock,
    pub stream: Arc<FaultyStream>,
    pub faults: Arc<Faults>,
    pub store: Store,
    pub metrics: Arc<PipelineMetrics>,
    pub config: PipelineConfig,
}

impl Harness {
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    pub async fn with_config(adjust: impl FnOnce(&mut PipelineConfig)) -> Self {
        let clock = ManualClock::new(t0());
        let shared_clock: SharedClock = Arc::new(clock.clone());
        let faults = Arc::new(Faults::default());
        let stream = Arc::new(FaultyStream {
            inner: InProcessStream::new(shared_clock.clone()),
            faults: Arc::clone(&faults),
        });
        let store = Store::open_temporary(shared_clock.clone()).await.unwrap();
        let mut config = PipelineConfig::new(tenant(), ConsumerName::new(CONSUMER).unwrap());
        config.fetch_wait = Duration::ZERO;
        config.backoff = Backoff::NONE;
        config.health_check_interval = Duration::ZERO;
        config.shutdown_grace = Duration::from_millis(20);
        config.max_deliver = 3;
        config.max_batch = 64;
        config.max_future_skew = Duration::from_secs(1 << 40);
        config.max_ack_pending = 64;
        adjust(&mut config);
        Self {
            clock,
            shared_clock,
            stream,
            faults,
            store,
            metrics: Arc::new(PipelineMetrics::new()),
            config,
        }
    }

    pub fn dyn_stream(&self) -> Arc<dyn EventStream> {
        self.stream.clone()
    }

    pub async fn sink(&self) -> StreamEventSink {
        self.sink_with_store(self.store.clone()).await
    }

    pub async fn sink_with_store(&self, store: Store) -> StreamEventSink {
        StreamEventSink::new(
            tenant(),
            self.dyn_stream(),
            store,
            Some(&self.config.events_stream),
            Arc::clone(&self.metrics),
        )
        .await
        .unwrap()
    }

    pub async fn pipeline(&self, extra: Vec<Arc<dyn EventProcessor>>) -> EventPipeline {
        let mut processors: Vec<Arc<dyn EventProcessor>> = vec![Arc::new(EntityActivity::new())];
        processors.extend(extra);
        EventPipeline::new(
            self.config.clone(),
            self.dyn_stream(),
            self.store.clone(),
            self.shared_clock.clone(),
            processors,
            Arc::clone(&self.metrics),
        )
        .await
        .unwrap()
    }

    pub async fn entity_digest(&self) -> String {
        namespace_digest(&self.store, &tenant(), EntityActivity::NAMESPACE)
            .await
            .unwrap()
    }

    pub async fn watermark_digest(&self) -> String {
        namespace_digest(
            &self.store,
            &tenant(),
            &WatermarkTracker::namespace_for(CONSUMER),
        )
        .await
        .unwrap()
    }

    pub async fn kv_len(&self, namespace: &str) -> usize {
        let mut conn = self.store.read().await.unwrap();
        KvState::scan(&mut conn, &tenant(), namespace, "", None, 1000)
            .await
            .unwrap()
            .entries
            .len()
    }

    pub async fn is_processed(&self, id: &EventId) -> bool {
        let mut conn = self.store.read().await.unwrap();
        ProcessedIds::get(&mut conn, &tenant(), CONSUMER, id.as_str())
            .await
            .unwrap()
            .is_some()
    }

    pub async fn is_committed_seq(&self, seq: u64) -> bool {
        let mut conn = self.store.read().await.unwrap();
        sfd_core::PositionDedupe::load(
            &mut conn,
            &tenant(),
            &sfd_core::PositionDedupe::namespace_for(CONSUMER),
        )
        .await
        .unwrap()
        .is_some_and(|p| p.contains(seq))
    }

    pub async fn consumer_stats(&self) -> ConsumerStats {
        let c = self
            .stream
            .inner
            .consumer(self.config.consumer_config())
            .await
            .unwrap();
        c.stats().await.unwrap()
    }

    pub fn expire_ack_wait(&self) {
        self.clock.advance_by(
            chrono::Duration::from_std(self.config.ack_wait).unwrap()
                + chrono::Duration::seconds(1),
        );
    }

    pub async fn dead_letters(&self) -> Vec<sfd_stream::ReceivedMessage> {
        let mut cfg = ConsumerConfig::new(
            self.config.dead_letter_stream.address.clone(),
            ConsumerName::new("dlq-inspector").unwrap(),
        );
        cfg.max_batch = 1000;
        let c = self.stream.inner.consumer(cfg).await.unwrap();
        let batch = c.fetch(Duration::ZERO).await.unwrap();
        batch
            .deliveries
            .into_iter()
            .map(|d| d.message().clone())
            .collect()
    }
}

pub async fn reference_digests(batches: Vec<EventBatch>) -> (String, String) {
    let h = Harness::new().await;
    let sink = h.sink().await;
    for b in batches {
        sfd_core::source::EventSink::accept(&sink, b).await.unwrap();
    }
    let mut p = h.pipeline(vec![]).await;
    p.run_until_idle(1000).await.unwrap();
    (h.entity_digest().await, h.watermark_digest().await)
}

#[derive(Debug, Clone, PartialEq)]
pub struct CtxRecord {
    pub events: Vec<EventId>,
    pub gaps: Vec<DataGap>,
    pub low_watermark: Option<DateTime<Utc>>,
    pub idle_check_at: Option<DateTime<Utc>>,
    pub clock_now: DateTime<Utc>,
}

#[derive(Default)]
pub struct Recorder {
    pub events: Mutex<Vec<ClassifiedEvent>>,
    pub gaps: Mutex<Vec<DataGap>>,
    pub contexts: Mutex<Vec<CtxRecord>>,
    pub calls: AtomicU32,
}

impl Recorder {
    pub fn contexts(&self) -> Vec<CtxRecord> {
        self.contexts.lock().unwrap().clone()
    }
}

pub struct Advancer(pub ManualClock);

#[async_trait]
impl EventProcessor for Advancer {
    fn name(&self) -> &str {
        "advancer"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        _tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        if ctx.idle_check_at.is_some() {
            self.0.advance_by(chrono::Duration::seconds(1));
        }
        Ok(())
    }
}

#[async_trait]
impl EventProcessor for Recorder {
    fn name(&self) -> &str {
        "recorder"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        _tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.contexts.lock().unwrap().push(CtxRecord {
            events: ctx
                .events
                .iter()
                .map(|e| e.event.event_id.clone())
                .collect(),
            gaps: ctx.gaps.to_vec(),
            low_watermark: ctx.low_watermark,
            idle_check_at: ctx.idle_check_at,
            clock_now: ctx.clock.now(),
        });
        self.events
            .lock()
            .unwrap()
            .extend(ctx.events.iter().cloned());
        self.gaps.lock().unwrap().extend(ctx.gaps.iter().cloned());
        Ok(())
    }
}

pub struct Failing {
    pub poison: HashSet<EventId>,
    pub budget: AtomicU32,
    pub failures: AtomicU32,
}

impl Failing {
    pub fn new(poison: impl IntoIterator<Item = EventId>, budget: u32) -> Self {
        Self {
            poison: poison.into_iter().collect(),
            budget: AtomicU32::new(budget),
            failures: AtomicU32::new(0),
        }
    }
}

pub const MARKER_NAMESPACE: &str = "test.failing";

#[async_trait]
impl EventProcessor for Failing {
    fn name(&self) -> &str {
        "failing"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let hit = ctx
            .events
            .iter()
            .any(|e| self.poison.contains(&e.event.event_id));
        if hit
            && self
                .budget
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            KvState::put(
                tx,
                ctx.tenant,
                MARKER_NAMESPACE,
                "marker",
                b"x",
                KvExpect::Any,
            )
            .await?;
            self.failures.fetch_add(1, Ordering::SeqCst);
            return Err(ProcessorError::Failed("injected failure".into()));
        }
        Ok(())
    }
}

/// Writes through the transaction, signals `entered`, then never finishes.
pub struct Blocking {
    pub entered: tokio::sync::Notify,
}

#[async_trait]
impl EventProcessor for Blocking {
    fn name(&self) -> &str {
        "blocking"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        KvState::put(
            tx,
            ctx.tenant,
            MARKER_NAMESPACE,
            "blocked",
            b"x",
            KvExpect::Any,
        )
        .await?;
        self.entered.notify_one();
        std::future::pending::<()>().await;
        Ok(())
    }
}
