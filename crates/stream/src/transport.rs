//! The transport interface shared by [`crate::InProcessStream`] and [`crate::JetStreamStream`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::{FutureExt, StreamExt, stream::FuturesUnordered};

use crate::error::StreamError;
use crate::names::{ConsumerName, Headers, MessageId, PartitionKey, StreamAddress};

/// Size and age bounds of a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionLimits {
    pub max_age: Option<Duration>,
    pub max_bytes: Option<u64>,
    pub max_messages: Option<u64>,
    pub max_message_bytes: Option<u32>,
}

impl Default for RetentionLimits {
    fn default() -> Self {
        Self {
            max_age: Some(Duration::from_secs(7 * 24 * 3600)),
            max_bytes: Some(1 << 30),
            max_messages: Some(1_000_000),
            max_message_bytes: Some(1 << 20),
        }
    }
}

/// When stored messages leave a stream (besides `max_age`, which applies to both modes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Retention {
    #[default]
    Limits,
    WorkQueue,
}

/// Declares a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSpec {
    pub address: StreamAddress,
    pub retention: Retention,
    pub limits: RetentionLimits,
    pub dedupe_window: Duration,
}

impl StreamSpec {
    pub const DEFAULT_DEDUPE_WINDOW: Duration = Duration::from_secs(120);

    /// A [`Retention::Limits`] stream with default limits.
    pub fn new(address: StreamAddress) -> Self {
        Self {
            address,
            retention: Retention::Limits,
            limits: RetentionLimits::default(),
            dedupe_window: Self::DEFAULT_DEDUPE_WINDOW,
        }
    }

    /// A [`Retention::WorkQueue`] stream with default limits.
    pub fn work_queue(address: StreamAddress) -> Self {
        Self {
            retention: Retention::WorkQueue,
            ..Self::new(address)
        }
    }

    pub fn validate(&self) -> Result<(), StreamError> {
        let l = &self.limits;
        if l.max_messages.is_none() && l.max_bytes.is_none() {
            return Err(StreamError::InvalidConfig(
                "a stream must be bounded: set max_messages and/or max_bytes".into(),
            ));
        }
        if l.max_messages == Some(0) || l.max_bytes == Some(0) || l.max_message_bytes == Some(0) {
            return Err(StreamError::InvalidConfig("limits must be non-zero".into()));
        }
        if l.max_messages.is_some_and(|m| m > i64::MAX as u64)
            || l.max_bytes.is_some_and(|b| b > i64::MAX as u64)
            || l.max_message_bytes.is_some_and(|b| b > i32::MAX as u32)
        {
            return Err(StreamError::InvalidConfig("limit too large".into()));
        }
        if l.max_age == Some(Duration::ZERO) {
            return Err(StreamError::InvalidConfig(
                "max_age must be non-zero (use None for no age limit)".into(),
            ));
        }
        if self.dedupe_window.is_zero() {
            return Err(StreamError::InvalidConfig(
                "dedupe_window must be non-zero".into(),
            ));
        }
        if let Some(age) = l.max_age
            && self.dedupe_window > age
        {
            return Err(StreamError::InvalidConfig(
                "dedupe_window must not exceed max_age".into(),
            ));
        }
        Ok(())
    }
}

/// What `publish` does when the stream is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFull {
    Reject,
    Wait { timeout: Duration },
}

/// A message to publish.
#[derive(Debug, Clone)]
pub struct OutboundMessage {
    pub address: StreamAddress,
    pub partition: PartitionKey,
    pub message_id: MessageId,
    pub headers: Headers,
    pub payload: Bytes,
}

impl OutboundMessage {
    pub fn new(
        address: StreamAddress,
        partition: PartitionKey,
        message_id: MessageId,
        payload: impl Into<Bytes>,
    ) -> Self {
        Self {
            address,
            partition,
            message_id,
            headers: Headers::new(),
            payload: payload.into(),
        }
    }

    pub fn with_headers(mut self, headers: Headers) -> Self {
        self.headers = headers;
        self
    }

    pub fn subject(&self) -> String {
        self.address.subject(&self.partition)
    }

    /// Size used for byte limits: subject, headers and payload.
    pub(crate) fn size(&self) -> usize {
        self.subject().len()
            + self.message_id.as_str().len()
            + self.headers.encoded_len()
            + self.payload.len()
    }
}

/// Result of a successful publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    Stored { sequence: u64 },
    Duplicate { sequence: u64 },
}

impl PublishOutcome {
    pub fn sequence(&self) -> u64 {
        match self {
            Self::Stored { sequence } | Self::Duplicate { sequence } => *sequence,
        }
    }

    pub fn is_duplicate(&self) -> bool {
        matches!(self, Self::Duplicate { .. })
    }
}

/// A message as read from the stream.
#[derive(Debug, Clone)]
pub struct ReceivedMessage {
    pub address: StreamAddress,
    pub partition: PartitionKey,
    pub message_id: MessageId,
    pub headers: Headers,
    pub payload: Bytes,
    pub stream_sequence: u64,
}

/// Durable pull-consumer configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerConfig {
    pub address: StreamAddress,
    pub name: ConsumerName,
    pub ack_wait: Duration,
    pub max_deliver: u32,
    pub max_batch: usize,
    pub max_ack_pending: usize,
}

impl ConsumerConfig {
    pub fn new(address: StreamAddress, name: ConsumerName) -> Self {
        Self {
            address,
            name,
            ack_wait: Duration::from_secs(30),
            max_deliver: 5,
            max_batch: 100,
            max_ack_pending: 1000,
        }
    }

    pub fn validate(&self) -> Result<(), StreamError> {
        if self.ack_wait < Duration::from_millis(1) {
            return Err(StreamError::InvalidConfig("ack_wait must be >= 1ms".into()));
        }
        if self.max_deliver == 0 || self.max_batch == 0 || self.max_ack_pending == 0 {
            return Err(StreamError::InvalidConfig(
                "max_deliver, max_batch and max_ack_pending must be >= 1".into(),
            ));
        }
        if self.max_batch > i32::MAX as usize || self.max_ack_pending > i32::MAX as usize {
            return Err(StreamError::InvalidConfig(
                "max_batch / max_ack_pending too large".into(),
            ));
        }
        Ok(())
    }
}

/// How a delivery is settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    /// Processed; never deliver again.
    Ack,
    Nak {
        delay: Option<Duration>,
    },
    /// Give up (poison message); never deliver again.
    Term,
}

/// Backend hook that settles one delivery.
#[async_trait]
pub trait Acknowledger: Send + Sync {
    async fn settle(self: Box<Self>, settlement: Settlement) -> Result<(), StreamError>;
    /// Resets the ack-wait timer of the delivery ("still working").
    async fn progress(&self) -> Result<(), StreamError>;
}

/// One delivery of a message to a durable consumer.
pub struct Delivery {
    message: ReceivedMessage,
    delivery_count: u32,
    max_deliver: u32,
    acker: Box<dyn Acknowledger>,
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("message", &self.message)
            .field("delivery_count", &self.delivery_count)
            .field("max_deliver", &self.max_deliver)
            .finish_non_exhaustive()
    }
}

impl Delivery {
    pub fn new(
        message: ReceivedMessage,
        delivery_count: u32,
        max_deliver: u32,
        acker: Box<dyn Acknowledger>,
    ) -> Self {
        Self {
            message,
            delivery_count,
            max_deliver,
            acker,
        }
    }

    pub fn message(&self) -> &ReceivedMessage {
        &self.message
    }

    pub fn payload(&self) -> &Bytes {
        &self.message.payload
    }

    /// 1 on first delivery, incremented on every redelivery (ack-wait expiry or nak).
    pub fn delivery_count(&self) -> u32 {
        self.delivery_count
    }

    pub fn is_redelivery(&self) -> bool {
        self.delivery_count > 1
    }

    /// The consumer's `max_deliver` at the time of this delivery.
    pub fn max_deliver(&self) -> u32 {
        self.max_deliver
    }

    /// True if this is the last processing attempt before the message is exhausted.
    pub fn is_last_attempt(&self) -> bool {
        self.delivery_count == self.max_deliver
    }

    /// True if the message has used up `max_deliver` attempts.
    pub fn is_exhausted(&self) -> bool {
        self.delivery_count > self.max_deliver
    }

    pub async fn ack(self) -> Result<(), StreamError> {
        self.acker.settle(Settlement::Ack).await
    }

    pub async fn nak(self, delay: Option<Duration>) -> Result<(), StreamError> {
        self.acker.settle(Settlement::Nak { delay }).await
    }

    pub async fn term(self) -> Result<(), StreamError> {
        self.acker.settle(Settlement::Term).await
    }

    pub async fn settle(self, settlement: Settlement) -> Result<(), StreamError> {
        self.acker.settle(settlement).await
    }

    pub async fn progress(&self) -> Result<(), StreamError> {
        self.acker.progress().await
    }

    pub async fn settle_all(
        deliveries: Vec<Delivery>,
        settlement: Settlement,
    ) -> Vec<Result<(), StreamError>> {
        let n = deliveries.len();
        let mut results: Vec<Option<Result<(), StreamError>>> = (0..n).map(|_| None).collect();
        let mut pending: FuturesUnordered<_> = deliveries
            .into_iter()
            .enumerate()
            .map(|(i, d)| async move { (i, d.settle(settlement).await) })
            .collect();
        let is_fatal = |r: &Result<(), StreamError>| {
            matches!(
                r,
                Err(StreamError::Timeout(_)
                    | StreamError::Transport(_)
                    | StreamError::StaleDelivery(_))
            )
        };
        let mut failure: Option<String> = None;
        while let Some((i, r)) = pending.next().await {
            if is_fatal(&r) {
                failure = r.as_ref().err().map(ToString::to_string);
            }
            results[i] = Some(r);
            if failure.is_some() {
                break;
            }
        }
        while let Some(Some((i, r))) = pending.next().now_or_never() {
            results[i] = Some(r);
        }
        drop(pending);
        results
            .into_iter()
            .map(|r| {
                r.unwrap_or_else(|| {
                    Err(StreamError::Transport(format!(
                        "not confirmed: settlement abandoned after an earlier failure in the \
                         batch ({})",
                        failure.as_deref().unwrap_or("unknown")
                    )))
                })
            })
            .collect()
    }
}

/// The result of one fetch.
#[derive(Debug, Default)]
pub struct Batch {
    pub deliveries: Vec<Delivery>,
    pub exhausted: Vec<Delivery>,
}

impl Batch {
    pub fn is_empty(&self) -> bool {
        self.deliveries.is_empty() && self.exhausted.is_empty()
    }

    pub fn len(&self) -> usize {
        self.deliveries.len() + self.exhausted.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamIncarnation(u128);

impl StreamIncarnation {
    pub fn from_u128(value: u128) -> Self {
        Self(value)
    }

    pub fn as_u128(&self) -> u128 {
        self.0
    }

    pub(crate) fn random() -> Self {
        Self(uuid::Uuid::now_v7().as_u128())
    }

    /// FNV-1a, 128 bit: a stable hash (unlike `std`'s hasher) of the incarnation inputs.
    pub(crate) fn hash_of(parts: &[&str]) -> Self {
        const OFFSET: u128 = 0x6c62272e07bb014262b821756295c58d;
        const PRIME: u128 = 0x0000000001000000000000000000013b;
        let mut h = OFFSET;
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                h ^= u128::from(b'|');
                h = h.wrapping_mul(PRIME);
            }
            for b in part.bytes() {
                h ^= u128::from(b);
                h = h.wrapping_mul(PRIME);
            }
        }
        Self(h)
    }
}

impl std::fmt::Display for StreamIncarnation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl std::str::FromStr for StreamIncarnation {
    type Err = StreamError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 32 {
            return Err(StreamError::InvalidName(format!(
                "stream incarnation {s:?}"
            )));
        }
        u128::from_str_radix(s, 16)
            .map(Self)
            .map_err(|_| StreamError::InvalidName(format!("stream incarnation {s:?}")))
    }
}

/// Point-in-time view of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamStats {
    pub messages: u64,
    pub bytes: u64,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub consumers: u64,
    pub incarnation: Option<StreamIncarnation>,
}

/// Point-in-time view of a durable consumer, for lag and health metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConsumerStats {
    pub pending: u64,
    pub ack_pending: u64,
    pub redelivered: u64,
    pub delivered_stream_sequence: u64,
    pub ack_floor_stream_sequence: u64,
    pub stream_first_sequence: u64,
}

impl ConsumerStats {
    /// Delivered but not yet settled (alias of `ack_pending`, for health views).
    pub fn outstanding(&self) -> u64 {
        self.ack_pending
    }

    pub fn lag(&self) -> u64 {
        self.pending + self.ack_pending
    }

    pub fn expired_undelivered(&self) -> u64 {
        let seen = self
            .delivered_stream_sequence
            .max(self.ack_floor_stream_sequence);
        self.stream_first_sequence
            .saturating_sub(seen.saturating_add(1))
    }
}

/// Result of [`StreamConsumer::recover_in_order`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Recovery {
    pub outstanding: u64,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub repositioned: bool,
}

/// Client-side counters of one transport instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransportMetrics {
    pub published: u64,
    pub duplicates: u64,
    /// Publishes refused because the stream was full (overload signal; nothing was stored).
    pub rejected_full: u64,
    pub publish_errors: u64,
    pub delivered: u64,
    pub redelivered: u64,
    pub exhausted_surfaced: u64,
    pub acks: u64,
    pub naks: u64,
    pub terms: u64,
    pub settle_errors: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub published: AtomicU64,
    pub duplicates: AtomicU64,
    pub rejected_full: AtomicU64,
    pub publish_errors: AtomicU64,
    pub delivered: AtomicU64,
    pub redelivered: AtomicU64,
    pub exhausted_surfaced: AtomicU64,
    pub acks: AtomicU64,
    pub naks: AtomicU64,
    pub terms: AtomicU64,
    pub settle_errors: AtomicU64,
}

impl Counters {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_publish(&self, result: &Result<PublishOutcome, StreamError>) {
        match result {
            Ok(PublishOutcome::Stored { .. }) => Self::inc(&self.published),
            Ok(PublishOutcome::Duplicate { .. }) => Self::inc(&self.duplicates),
            Err(StreamError::Full { .. }) => Self::inc(&self.rejected_full),
            Err(_) => Self::inc(&self.publish_errors),
        }
    }

    pub fn record_delivery(&self, delivery_count: u32, exhausted: bool) {
        Self::inc(&self.delivered);
        if delivery_count > 1 {
            Self::inc(&self.redelivered);
        }
        if exhausted {
            Self::inc(&self.exhausted_surfaced);
        }
    }

    pub fn record_settle(&self, settlement: Settlement, result: &Result<(), StreamError>) {
        if result.is_err() {
            Self::inc(&self.settle_errors);
            return;
        }
        match settlement {
            Settlement::Ack => Self::inc(&self.acks),
            Settlement::Nak { .. } => Self::inc(&self.naks),
            Settlement::Term => Self::inc(&self.terms),
        }
    }

    pub fn snapshot(&self) -> TransportMetrics {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        TransportMetrics {
            published: g(&self.published),
            duplicates: g(&self.duplicates),
            rejected_full: g(&self.rejected_full),
            publish_errors: g(&self.publish_errors),
            delivered: g(&self.delivered),
            redelivered: g(&self.redelivered),
            exhausted_surfaced: g(&self.exhausted_surfaced),
            acks: g(&self.acks),
            naks: g(&self.naks),
            terms: g(&self.terms),
            settle_errors: g(&self.settle_errors),
        }
    }
}

/// A bounded, durable, at-least-once event transport.
#[async_trait]
pub trait EventStream: Send + Sync + 'static {
    /// Creates the stream or updates its limits.
    async fn ensure_stream(&self, spec: &StreamSpec) -> Result<(), StreamError>;

    async fn publish(&self, message: OutboundMessage) -> Result<PublishOutcome, StreamError>;

    /// Opens (creating or updating) the durable consumer `config.name` on `config.address`.
    async fn consumer(
        &self,
        config: ConsumerConfig,
    ) -> Result<Box<dyn StreamConsumer>, StreamError>;

    async fn stream_stats(&self, address: &StreamAddress) -> Result<StreamStats, StreamError>;

    fn metrics(&self) -> TransportMetrics;

    /// Publishes `messages` in order and returns one result per message, in batch order.
    async fn publish_batch(
        &self,
        messages: Vec<OutboundMessage>,
    ) -> Vec<Result<PublishOutcome, StreamError>> {
        let mut out = Vec::with_capacity(messages.len());
        for m in messages {
            out.push(self.publish(m).await);
        }
        out
    }

    fn connection_epoch(&self) -> u64 {
        0
    }
}

/// A handle on a durable pull consumer.
#[async_trait]
pub trait StreamConsumer: Send + Sync {
    fn config(&self) -> &ConsumerConfig;

    async fn fetch(&self, max_wait: Duration) -> Result<Batch, StreamError>;

    async fn stats(&self) -> Result<ConsumerStats, StreamError>;

    fn incarnation(&self) -> Option<StreamIncarnation> {
        None
    }

    async fn recover_in_order(&self) -> Result<Recovery, StreamError> {
        Err(StreamError::InvalidConfig(
            "this StreamConsumer does not implement recover_in_order; a wrapping consumer \
             must delegate it to the inner consumer"
                .into(),
        ))
    }
}
