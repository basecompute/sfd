//! In-process implementation of [`EventStream`], for tests and replay.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use sfd_contracts::SharedClock;
use tokio::sync::Notify;

use crate::error::{FullReason, StreamError};
use crate::names::{ConsumerName, Headers, MessageId, PartitionKey, StreamAddress};
use crate::transport::{
    Acknowledger, Batch, ConsumerConfig, ConsumerStats, Counters, Delivery, EventStream, OnFull,
    OutboundMessage, PublishOutcome, ReceivedMessage, Recovery, Retention, Settlement,
    StreamConsumer, StreamIncarnation, StreamSpec, StreamStats, TransportMetrics,
};

/// Options for [`InProcessStream`].
#[derive(Debug, Clone, Copy)]
pub struct InProcessConfig {
    pub on_full: OnFull,
    pub wait_tick: Duration,
}

impl Default for InProcessConfig {
    fn default() -> Self {
        Self {
            on_full: OnFull::Reject,
            wait_tick: Duration::from_millis(5),
        }
    }
}

#[derive(Clone)]
pub struct InProcessStream {
    inner: Arc<Inner>,
    config: InProcessConfig,
}

struct Inner {
    clock: SharedClock,
    streams: Mutex<HashMap<StreamAddress, StreamState>>,
    changed: Notify,
    counters: Counters,
}

struct StreamState {
    spec: StreamSpec,
    incarnation: StreamIncarnation,
    messages: BTreeMap<u64, Stored>,
    last_seq: u64,
    bytes: u64,
    dedupe: HashMap<MessageId, (u64, DateTime<Utc>)>,
    dedupe_order: VecDeque<(DateTime<Utc>, MessageId)>,
    consumers: HashMap<ConsumerName, ConsumerState>,
}

struct Stored {
    partition: PartitionKey,
    message_id: MessageId,
    headers: Headers,
    payload: Bytes,
    stored_at: DateTime<Utc>,
    size: u64,
}

struct ConsumerState {
    config: ConsumerConfig,
    next_seq: u64,
    delivered_seq: u64,
    pending: BTreeMap<u64, Pending>,
}

struct Pending {
    deliveries: u32,
    due: DateTime<Utc>,
}

fn chrono_dur(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

impl StreamState {
    fn first_seq(&self) -> u64 {
        self.messages
            .keys()
            .next()
            .copied()
            .unwrap_or(self.last_seq + 1)
    }

    fn maintain(&mut self, now: DateTime<Utc>) {
        if let Some(max_age) = self.spec.limits.max_age {
            let max_age = chrono_dur(max_age);
            let mut removed = Vec::new();
            while let Some(entry) = self.messages.first_entry() {
                if entry.get().stored_at + max_age > now {
                    break;
                }
                let (seq, stored) = entry.remove_entry();
                self.bytes -= stored.size;
                removed.push(seq);
            }
            if !removed.is_empty() {
                let first = self.first_seq();
                for c in self.consumers.values_mut() {
                    for seq in &removed {
                        c.pending.remove(seq);
                    }
                    c.next_seq = c.next_seq.max(first);
                }
            }
        }
        let window = chrono_dur(self.spec.dedupe_window);
        while let Some((at, _)) = self.dedupe_order.front() {
            if *at + window > now {
                break;
            }
            let (at, id) = self.dedupe_order.pop_front().expect("front exists");
            if self.dedupe.get(&id).is_some_and(|(_, t)| *t == at) {
                self.dedupe.remove(&id);
            }
        }
    }
}

enum Attempt {
    Done(PublishOutcome),
    Full(FullReason),
}

impl InProcessStream {
    pub fn new(clock: SharedClock) -> Self {
        Self::with_config(clock, InProcessConfig::default())
    }

    pub fn with_config(clock: SharedClock, config: InProcessConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                clock,
                streams: Mutex::new(HashMap::new()),
                changed: Notify::new(),
                counters: Counters::default(),
            }),
            config,
        }
    }

    pub fn with_on_full(&self, on_full: OnFull) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            config: InProcessConfig {
                on_full,
                ..self.config
            },
        }
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, HashMap<StreamAddress, StreamState>> {
        // A panic while holding the lock cannot leave the maps half-updated in a way that breaks
        // invariants we rely on, so recover from poisoning.
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn wait_for_change(&self, deadline: tokio::time::Instant, wait_tick: Duration) {
        let tick = tokio::time::Instant::now() + wait_tick;
        tokio::select! {
            _ = self.changed.notified() => {}
            _ = tokio::time::sleep_until(tick.min(deadline)) => {}
        }
    }

    fn attempt_locked(
        streams: &mut HashMap<StreamAddress, StreamState>,
        now: DateTime<Utc>,
        msg: &OutboundMessage,
    ) -> Result<Attempt, StreamError> {
        let size = msg.size();
        let s = streams
            .get_mut(&msg.address)
            .ok_or_else(|| StreamError::StreamNotFound(msg.address.clone()))?;
        if let Some(limit) = s.spec.limits.max_message_bytes
            && size > limit as usize
        {
            return Err(StreamError::MessageTooLarge {
                size,
                limit: limit as usize,
            });
        }
        let size = size as u64;
        s.maintain(now);
        if let Some((seq, _)) = s.dedupe.get(&msg.message_id) {
            return Ok(Attempt::Done(PublishOutcome::Duplicate { sequence: *seq }));
        }
        let limits = &s.spec.limits;
        if limits
            .max_messages
            .is_some_and(|m| s.messages.len() as u64 >= m)
        {
            return Ok(Attempt::Full(FullReason::Messages));
        }
        if limits.max_bytes.is_some_and(|b| s.bytes + size > b) {
            return Ok(Attempt::Full(FullReason::Bytes));
        }
        s.last_seq += 1;
        let seq = s.last_seq;
        s.bytes += size;
        s.messages.insert(
            seq,
            Stored {
                partition: msg.partition.clone(),
                message_id: msg.message_id.clone(),
                headers: msg.headers.clone(),
                payload: msg.payload.clone(),
                stored_at: now,
                size,
            },
        );
        s.dedupe.insert(msg.message_id.clone(), (seq, now));
        s.dedupe_order.push_back((now, msg.message_id.clone()));
        Ok(Attempt::Done(PublishOutcome::Stored { sequence: seq }))
    }

    fn try_publish(&self, msg: &OutboundMessage) -> Result<Attempt, StreamError> {
        let now = self.clock.now();
        let mut streams = self.lock();
        Self::attempt_locked(&mut streams, now, msg)
    }

    fn full(msg: &OutboundMessage, reason: FullReason) -> StreamError {
        StreamError::Full {
            address: msg.address.clone(),
            reason,
        }
    }

    async fn publish_until(
        &self,
        msg: &OutboundMessage,
        deadline: Option<tokio::time::Instant>,
        wait_tick: Duration,
    ) -> Result<PublishOutcome, StreamError> {
        loop {
            match self.try_publish(msg)? {
                Attempt::Done(outcome) => {
                    if !outcome.is_duplicate() {
                        self.changed.notify_waiters();
                    }
                    return Ok(outcome);
                }
                Attempt::Full(reason) => match deadline {
                    Some(d) if tokio::time::Instant::now() < d => {
                        self.wait_for_change(d, wait_tick).await
                    }
                    _ => return Err(Self::full(msg, reason)),
                },
            }
        }
    }

    fn deadline(config: InProcessConfig) -> Option<tokio::time::Instant> {
        match config.on_full {
            OnFull::Reject => None,
            OnFull::Wait { timeout } => Some(tokio::time::Instant::now() + timeout),
        }
    }

    async fn publish_inner(
        &self,
        msg: &OutboundMessage,
        config: InProcessConfig,
    ) -> Result<PublishOutcome, StreamError> {
        self.publish_until(msg, Self::deadline(config), config.wait_tick)
            .await
    }

    async fn publish_batch_inner(
        &self,
        messages: &[OutboundMessage],
        config: InProcessConfig,
    ) -> Vec<Result<PublishOutcome, StreamError>> {
        let deadline = Self::deadline(config);
        let mut results: Vec<Result<PublishOutcome, StreamError>> = {
            let now = self.clock.now();
            let mut streams = self.lock();
            messages
                .iter()
                .map(|m| match Self::attempt_locked(&mut streams, now, m) {
                    Ok(Attempt::Done(outcome)) => Ok(outcome),
                    Ok(Attempt::Full(reason)) => Err(Self::full(m, reason)),
                    Err(e) => Err(e),
                })
                .collect()
        };
        self.changed.notify_waiters();
        if deadline.is_some() {
            for (i, m) in messages.iter().enumerate() {
                if matches!(results[i], Err(StreamError::Full { .. })) {
                    results[i] = self.publish_until(m, deadline, config.wait_tick).await;
                }
            }
        }
        results
    }

    fn try_fetch(self: &Arc<Self>, config: &ConsumerConfig) -> Result<Batch, StreamError> {
        let now = self.clock.now();
        let mut streams = self.lock();
        let s = streams
            .get_mut(&config.address)
            .ok_or_else(|| StreamError::StreamNotFound(config.address.clone()))?;
        s.maintain(now);
        let StreamState {
            messages,
            consumers,
            spec,
            ..
        } = s;
        let c = consumers
            .get_mut(&config.name)
            .ok_or_else(|| StreamError::Protocol(format!("consumer {} vanished", config.name)))?;
        let cfg = c.config.clone();
        let ack_wait = chrono_dur(cfg.ack_wait);
        let mut out: Vec<(u64, u32)> = Vec::new();

        let due: Vec<u64> = c
            .pending
            .iter()
            .filter(|(_, p)| p.due <= now)
            .map(|(seq, _)| *seq)
            .collect();
        for seq in due {
            if out.len() >= cfg.max_batch {
                break;
            }
            if !messages.contains_key(&seq) {
                c.pending.remove(&seq);
                continue;
            }
            let p = c.pending.get_mut(&seq).expect("pending entry exists");
            p.deliveries = p.deliveries.saturating_add(1);
            p.due = now + ack_wait;
            out.push((seq, p.deliveries));
        }

        while out.len() < cfg.max_batch && c.pending.len() < cfg.max_ack_pending {
            let Some((&seq, _)) = messages.range(c.next_seq..).next() else {
                break;
            };
            c.next_seq = seq + 1;
            c.delivered_seq = seq;
            c.pending.insert(
                seq,
                Pending {
                    deliveries: 1,
                    due: now + ack_wait,
                },
            );
            out.push((seq, 1));
        }

        let mut batch = Batch::default();
        let state_view = StreamStateView { spec, messages };
        for (seq, count) in out {
            let stored = &state_view.messages[&seq];
            let message = state_view.received(seq, stored);
            let exhausted = count > cfg.max_deliver;
            self.counters.record_delivery(count, exhausted);
            let delivery = Delivery::new(
                message,
                count,
                cfg.max_deliver,
                Box::new(MemAcker {
                    inner: Arc::clone(self),
                    address: cfg.address.clone(),
                    consumer: cfg.name.clone(),
                    seq,
                    delivery_count: count,
                }),
            );
            if exhausted {
                batch.exhausted.push(delivery);
            } else {
                batch.deliveries.push(delivery);
            }
        }
        Ok(batch)
    }

    fn settle(
        &self,
        address: &StreamAddress,
        consumer: &ConsumerName,
        seq: u64,
        delivery_count: u32,
        settlement: Settlement,
    ) -> Result<(), StreamError> {
        let now = self.clock.now();
        let mut streams = self.lock();
        let s = streams
            .get_mut(address)
            .ok_or_else(|| StreamError::StreamNotFound(address.clone()))?;
        let Some(c) = s.consumers.get_mut(consumer) else {
            return Ok(());
        };
        match settlement {
            Settlement::Ack | Settlement::Term => {
                if c.pending.remove(&seq).is_some()
                    && s.spec.retention == Retention::WorkQueue
                    && let Some(stored) = s.messages.remove(&seq)
                {
                    s.bytes -= stored.size;
                }
            }
            Settlement::Nak { delay } => {
                if let Some(p) = c.pending.get_mut(&seq)
                    && p.deliveries == delivery_count
                {
                    p.due = now + chrono_dur(delay.unwrap_or(Duration::ZERO));
                }
            }
        }
        drop(streams);
        self.changed.notify_waiters();
        Ok(())
    }

    fn progress(
        &self,
        address: &StreamAddress,
        consumer: &ConsumerName,
        seq: u64,
        delivery_count: u32,
    ) -> Result<(), StreamError> {
        let now = self.clock.now();
        let mut streams = self.lock();
        let s = streams
            .get_mut(address)
            .ok_or_else(|| StreamError::StreamNotFound(address.clone()))?;
        if let Some(c) = s.consumers.get_mut(consumer) {
            let ack_wait = chrono_dur(c.config.ack_wait);
            if let Some(p) = c.pending.get_mut(&seq)
                && p.deliveries == delivery_count
            {
                p.due = now + ack_wait;
            }
        }
        Ok(())
    }
}

pub(crate) fn retention_change_error(
    address: &StreamAddress,
    from: Retention,
    to: Retention,
) -> StreamError {
    StreamError::InvalidConfig(format!(
        "stream {address} has retention {from:?}; changing it to {to:?} is not supported \
         (delete and recreate the stream)"
    ))
}

pub(crate) fn work_queue_consumer_error(
    address: &StreamAddress,
    existing: &ConsumerName,
    requested: &ConsumerName,
) -> StreamError {
    StreamError::InvalidConfig(format!(
        "work-queue stream {address} already has durable consumer {existing:?}; it allows \
         exactly one consumer, so {requested:?} cannot be opened"
    ))
}

struct StreamStateView<'a> {
    spec: &'a StreamSpec,
    messages: &'a BTreeMap<u64, Stored>,
}

impl StreamStateView<'_> {
    fn received(&self, seq: u64, stored: &Stored) -> ReceivedMessage {
        ReceivedMessage {
            address: self.spec.address.clone(),
            partition: stored.partition.clone(),
            message_id: stored.message_id.clone(),
            headers: stored.headers.clone(),
            payload: stored.payload.clone(),
            stream_sequence: seq,
        }
    }
}

struct MemAcker {
    inner: Arc<Inner>,
    address: StreamAddress,
    consumer: ConsumerName,
    seq: u64,
    delivery_count: u32,
}

#[async_trait]
impl Acknowledger for MemAcker {
    async fn settle(self: Box<Self>, settlement: Settlement) -> Result<(), StreamError> {
        let result = self.inner.settle(
            &self.address,
            &self.consumer,
            self.seq,
            self.delivery_count,
            settlement,
        );
        self.inner.counters.record_settle(settlement, &result);
        result
    }

    async fn progress(&self) -> Result<(), StreamError> {
        self.inner
            .progress(&self.address, &self.consumer, self.seq, self.delivery_count)
    }
}

struct MemConsumer {
    inner: Arc<Inner>,
    config: ConsumerConfig,
    wait_tick: Duration,
    incarnation: StreamIncarnation,
}

#[async_trait]
impl StreamConsumer for MemConsumer {
    fn config(&self) -> &ConsumerConfig {
        &self.config
    }

    fn incarnation(&self) -> Option<StreamIncarnation> {
        Some(self.incarnation)
    }

    async fn fetch(&self, max_wait: Duration) -> Result<Batch, StreamError> {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            let batch = self.inner.try_fetch(&self.config)?;
            if !batch.is_empty() || tokio::time::Instant::now() >= deadline {
                return Ok(batch);
            }
            self.inner.wait_for_change(deadline, self.wait_tick).await;
        }
    }

    async fn recover_in_order(&self) -> Result<Recovery, StreamError> {
        let now = self.inner.clock.now();
        let recovery = {
            let mut streams = self.inner.lock();
            let s = streams
                .get_mut(&self.config.address)
                .ok_or_else(|| StreamError::StreamNotFound(self.config.address.clone()))?;
            s.maintain(now);
            let c = s.consumers.get_mut(&self.config.name).ok_or_else(|| {
                StreamError::Protocol(format!("consumer {} vanished", self.config.name))
            })?;
            let floor = match c.pending.keys().next() {
                Some(first) => first - 1,
                None => c.delivered_seq,
            };
            for p in c.pending.values_mut() {
                p.due = p.due.min(now);
            }
            Recovery {
                outstanding: c.pending.len() as u64,
                from_sequence: floor + 1,
                to_sequence: c.delivered_seq,
                repositioned: !c.pending.is_empty(),
            }
        };
        self.inner.changed.notify_waiters();
        Ok(recovery)
    }

    async fn stats(&self) -> Result<ConsumerStats, StreamError> {
        let now = self.inner.clock.now();
        let mut streams = self.inner.lock();
        let s = streams
            .get_mut(&self.config.address)
            .ok_or_else(|| StreamError::StreamNotFound(self.config.address.clone()))?;
        s.maintain(now);
        let first = s.first_seq();
        let c = s.consumers.get(&self.config.name).ok_or_else(|| {
            StreamError::Protocol(format!("consumer {} vanished", self.config.name))
        })?;
        let ack_floor = match c.pending.keys().next() {
            Some(first_pending) => first_pending - 1,
            None => c.delivered_seq,
        };
        Ok(ConsumerStats {
            pending: s.messages.range(c.next_seq..).count() as u64,
            ack_pending: c.pending.len() as u64,
            redelivered: c.pending.values().filter(|p| p.deliveries > 1).count() as u64,
            delivered_stream_sequence: c.delivered_seq,
            ack_floor_stream_sequence: ack_floor,
            stream_first_sequence: first,
        })
    }
}

#[async_trait]
impl EventStream for InProcessStream {
    async fn ensure_stream(&self, spec: &StreamSpec) -> Result<(), StreamError> {
        spec.validate()?;
        let mut streams = self.inner.lock();
        match streams.get_mut(&spec.address) {
            Some(existing) => {
                if existing.spec.retention != spec.retention {
                    return Err(retention_change_error(
                        &spec.address,
                        existing.spec.retention,
                        spec.retention,
                    ));
                }
                existing.spec = spec.clone();
            }
            None => {
                streams.insert(
                    spec.address.clone(),
                    StreamState {
                        spec: spec.clone(),
                        incarnation: StreamIncarnation::random(),
                        messages: BTreeMap::new(),
                        last_seq: 0,
                        bytes: 0,
                        dedupe: HashMap::new(),
                        dedupe_order: VecDeque::new(),
                        consumers: HashMap::new(),
                    },
                );
            }
        }
        Ok(())
    }

    async fn publish(&self, message: OutboundMessage) -> Result<PublishOutcome, StreamError> {
        let result = self.inner.publish_inner(&message, self.config).await;
        self.inner.counters.record_publish(&result);
        result
    }

    async fn publish_batch(
        &self,
        messages: Vec<OutboundMessage>,
    ) -> Vec<Result<PublishOutcome, StreamError>> {
        let results = self.inner.publish_batch_inner(&messages, self.config).await;
        for r in &results {
            self.inner.counters.record_publish(r);
        }
        results
    }

    async fn consumer(
        &self,
        config: ConsumerConfig,
    ) -> Result<Box<dyn StreamConsumer>, StreamError> {
        config.validate()?;
        let now = self.inner.clock.now();
        let incarnation = {
            let mut streams = self.inner.lock();
            let s = streams
                .get_mut(&config.address)
                .ok_or_else(|| StreamError::StreamNotFound(config.address.clone()))?;
            s.maintain(now);
            if s.spec.retention == Retention::WorkQueue
                && let Some(other) = s.consumers.keys().find(|n| **n != config.name)
            {
                return Err(work_queue_consumer_error(
                    &config.address,
                    other,
                    &config.name,
                ));
            }
            let first = s.first_seq();
            s.consumers
                .entry(config.name.clone())
                .and_modify(|c| c.config = config.clone())
                .or_insert_with(|| ConsumerState {
                    config: config.clone(),
                    next_seq: first,
                    delivered_seq: first - 1,
                    pending: BTreeMap::new(),
                });
            s.incarnation
        };
        Ok(Box::new(MemConsumer {
            inner: Arc::clone(&self.inner),
            config,
            wait_tick: self.config.wait_tick,
            incarnation,
        }))
    }

    async fn stream_stats(&self, address: &StreamAddress) -> Result<StreamStats, StreamError> {
        let now = self.inner.clock.now();
        let mut streams = self.inner.lock();
        let s = streams
            .get_mut(address)
            .ok_or_else(|| StreamError::StreamNotFound(address.clone()))?;
        s.maintain(now);
        Ok(StreamStats {
            messages: s.messages.len() as u64,
            bytes: s.bytes,
            first_sequence: s.first_seq(),
            last_sequence: s.last_seq,
            consumers: s.consumers.len() as u64,
            incarnation: Some(s.incarnation),
        })
    }

    fn metrics(&self) -> TransportMetrics {
        self.inner.counters.snapshot()
    }
}
