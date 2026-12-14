//! NATS JetStream implementation of [`EventStream`] (spec sections 13.2, 24, 24.1).

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_nats::connection::State as ConnectionState;
use async_nats::jetstream::context::PublishAckFuture;
use async_nats::jetstream::response::Response;

use async_nats::jetstream::{
    self, AckKind, ErrorCode,
    consumer::{AckPolicy, DeliverPolicy, PullConsumer, pull},
    context::PublishErrorKind,
    message::{Acker, PublishMessage},
    stream::{self, DiscardPolicy, RetentionPolicy, StorageType},
};
use async_trait::async_trait;
use futures::StreamExt;

use crate::connect::ConnectionSettings;
use crate::error::{FullReason, StreamError};
use crate::ledger::{Ledger, Memo};
use crate::memory::{retention_change_error, work_queue_consumer_error};
use crate::names::ConsumerName;
use crate::names::{Headers, MessageId, StreamAddress};
use crate::transport::{
    Acknowledger, Batch, ConsumerConfig, ConsumerStats, Counters, Delivery, EventStream, OnFull,
    OutboundMessage, PublishOutcome, ReceivedMessage, Recovery, Retention, Settlement,
    StreamConsumer, StreamIncarnation, StreamSpec, StreamStats, TransportMetrics,
};

/// Storage backend for streams created by [`JetStreamStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    File,
    Memory,
}

#[derive(Debug, Clone, Copy)]
pub struct JetStreamConfig {
    pub on_full: OnFull,
    pub request_timeout: Duration,
    pub full_retry_interval: Duration,
    pub storage: Storage,
    pub replicas: usize,
    pub settle_timeout: Duration,
}

impl Default for JetStreamConfig {
    fn default() -> Self {
        Self {
            on_full: OnFull::Reject,
            request_timeout: Duration::from_secs(5),
            full_retry_interval: Duration::from_millis(50),
            storage: Storage::File,
            replicas: 1,
            settle_timeout: Duration::from_secs(2),
        }
    }
}

/// Stream metadata key holding the random part of the stream's incarnation.
pub const INCARNATION_KEY: &str = "sfd_incarnation";

#[derive(Debug, serde::Deserialize)]
struct RawStreamInfo {
    created: String,
    config: RawStreamConfig,
    state: RawStreamState,
}

#[derive(Debug, serde::Deserialize)]
struct RawStreamConfig {
    #[serde(default)]
    metadata: HashMap<String, String>,
    #[serde(default)]
    max_age: u64,
    #[serde(default)]
    retention: String,
}

#[derive(Debug, serde::Deserialize)]
struct RawStreamState {
    #[serde(default)]
    messages: u64,
    #[serde(default)]
    bytes: u64,
    #[serde(default)]
    first_seq: u64,
    #[serde(default)]
    last_seq: u64,
    #[serde(default)]
    consumer_count: u64,
}

impl RawStreamInfo {
    fn incarnation(&self) -> Option<StreamIncarnation> {
        self.config
            .metadata
            .get(INCARNATION_KEY)
            .map(|id| StreamIncarnation::hash_of(&[id, &self.created]))
    }
}

type MemoHandle = Arc<Mutex<Memo>>;

const PUBLISH_WINDOW: usize = 256;

#[derive(Clone)]
pub struct JetStreamStream {
    context: jetstream::Context,
    client: async_nats::Client,
    config: JetStreamConfig,
    counters: Arc<Counters>,
    memos: Arc<Mutex<HashMap<(StreamAddress, ConsumerName), MemoHandle>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn transport_err(e: impl std::fmt::Display) -> StreamError {
    StreamError::Transport(e.to_string())
}

fn find_js_error<'a>(err: &'a (dyn std::error::Error + 'static)) -> Option<&'a jetstream::Error> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(js) = e.downcast_ref::<jetstream::Error>() {
            return Some(js);
        }
        cur = e.source();
    }
    None
}

impl JetStreamStream {
    pub async fn connect(url: &str, config: JetStreamConfig) -> Result<Self, StreamError> {
        let mut settings = ConnectionSettings::new([url]);
        settings.allow_plaintext_remote = true;
        Self::connect_with(&settings, config).await
    }

    pub async fn connect_with(
        settings: &ConnectionSettings,
        config: JetStreamConfig,
    ) -> Result<Self, StreamError> {
        Ok(Self::new(settings.connect().await?, config))
    }

    pub fn new(client: async_nats::Client, config: JetStreamConfig) -> Self {
        let context = jetstream::ContextBuilder::new()
            .timeout(config.request_timeout)
            .build(client.clone());
        Self {
            context,
            client,
            config,
            counters: Arc::new(Counters::default()),
            memos: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn context(&self) -> &jetstream::Context {
        &self.context
    }

    pub fn connection_epoch(&self) -> u64 {
        self.client.statistics().connects.load(Ordering::Relaxed)
    }

    fn memo_for(&self, address: &StreamAddress, name: &ConsumerName) -> MemoHandle {
        Arc::clone(
            lock(&self.memos)
                .entry((address.clone(), name.clone()))
                .or_default(),
        )
    }

    fn storage_type(&self) -> StorageType {
        match self.config.storage {
            Storage::File => StorageType::File,
            Storage::Memory => StorageType::Memory,
        }
    }

    fn map_publish_error(
        address: &StreamAddress,
        size: usize,
        err: jetstream::context::PublishError,
    ) -> StreamError {
        match err.kind() {
            PublishErrorKind::StreamNotFound => StreamError::StreamNotFound(address.clone()),
            PublishErrorKind::TimedOut => StreamError::Timeout(err.to_string()),
            PublishErrorKind::MaxPayloadExceeded => StreamError::MessageTooLarge { size, limit: 0 },
            _ => {
                let Some(js) = find_js_error(&err) else {
                    return transport_err(err);
                };
                let text = js.to_string().to_ascii_lowercase();
                if text.contains("maximum messages") {
                    StreamError::Full {
                        address: address.clone(),
                        reason: FullReason::Messages,
                    }
                } else if text.contains("maximum bytes") {
                    StreamError::Full {
                        address: address.clone(),
                        reason: FullReason::Bytes,
                    }
                } else if js.error_code() == ErrorCode::STREAM_MESSAGE_EXCEEDS_MAXIMUM
                    || text.contains("message size exceeds")
                {
                    StreamError::MessageTooLarge { size, limit: 0 }
                } else if js.error_code() == ErrorCode::STREAM_NOT_MATCH {
                    StreamError::Protocol(format!(
                        "subject of {address} is bound to another stream: {js}"
                    ))
                } else {
                    transport_err(js)
                }
            }
        }
    }

    async fn send(&self, message: &OutboundMessage) -> Result<PublishAckFuture, StreamError> {
        let mut headers = async_nats::HeaderMap::new();
        for (k, v) in message.headers.iter() {
            headers.insert(k, v);
        }
        let publish = PublishMessage::build()
            .payload(message.payload.clone())
            .headers(headers)
            .message_id(message.message_id.as_str())
            .expected_stream(message.address.stream_name());
        self.context
            .send_publish(message.subject(), publish)
            .await
            .map_err(|e| Self::map_publish_error(&message.address, message.size(), e))
    }

    async fn await_ack(
        message: &OutboundMessage,
        sent: Result<PublishAckFuture, StreamError>,
    ) -> Result<PublishOutcome, StreamError> {
        let ack = sent?
            .await
            .map_err(|e| Self::map_publish_error(&message.address, message.size(), e))?;
        Ok(if ack.duplicate {
            PublishOutcome::Duplicate {
                sequence: ack.sequence,
            }
        } else {
            PublishOutcome::Stored {
                sequence: ack.sequence,
            }
        })
    }

    async fn publish_once(&self, message: &OutboundMessage) -> Result<PublishOutcome, StreamError> {
        let sent = self.send(message).await;
        Self::await_ack(message, sent).await
    }

    fn deadline(&self) -> Option<tokio::time::Instant> {
        match self.config.on_full {
            OnFull::Reject => None,
            OnFull::Wait { timeout } => Some(tokio::time::Instant::now() + timeout),
        }
    }

    async fn publish_inner(
        &self,
        message: &OutboundMessage,
    ) -> Result<PublishOutcome, StreamError> {
        self.publish_until(message, self.deadline()).await
    }

    async fn publish_batch_inner(
        &self,
        messages: &[OutboundMessage],
    ) -> Vec<Result<PublishOutcome, StreamError>> {
        let deadline = self.deadline();
        let mut results = Vec::with_capacity(messages.len());
        for window in messages.chunks(PUBLISH_WINDOW) {
            let mut sent = Vec::with_capacity(window.len());
            for m in window {
                sent.push(self.send(m).await);
            }
            let acks = window.iter().zip(sent).map(|(m, s)| Self::await_ack(m, s));
            results.extend(futures::future::join_all(acks).await);
        }
        if deadline.is_some() {
            for (i, m) in messages.iter().enumerate() {
                if matches!(results[i], Err(StreamError::Full { .. })) {
                    results[i] = self.publish_until(m, deadline).await;
                }
            }
        }
        results
    }

    async fn publish_until(
        &self,
        message: &OutboundMessage,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<PublishOutcome, StreamError> {
        loop {
            match self.publish_once(message).await {
                Err(StreamError::Full { .. })
                    if deadline.is_some_and(|d| tokio::time::Instant::now() < d) =>
                {
                    let d = deadline.expect("checked");
                    let next = tokio::time::Instant::now() + self.config.full_retry_interval;
                    tokio::time::sleep_until(next.min(d)).await;
                }
                other => return other,
            }
        }
    }

    async fn other_consumer(
        &self,
        address: &StreamAddress,
        name: &ConsumerName,
    ) -> Option<ConsumerName> {
        let stream = self.get_stream(address).await.ok()?;
        let mut names = stream.consumer_names();
        while let Some(Ok(n)) = names.next().await {
            if n != name.as_str() {
                return ConsumerName::new(n).ok();
            }
        }
        None
    }

    async fn raw_stream_info(&self, address: &StreamAddress) -> Result<RawStreamInfo, StreamError> {
        let response: Response<RawStreamInfo> = self
            .context
            .request(
                format!("STREAM.INFO.{}", address.stream_name()),
                &serde_json::json!({}),
            )
            .await
            .map_err(transport_err)?;
        match response {
            Response::Ok(info) => Ok(info),
            Response::Err { error } if error.error_code() == ErrorCode::STREAM_NOT_FOUND => {
                Err(StreamError::StreamNotFound(address.clone()))
            }
            Response::Err { error } => Err(transport_err(error)),
        }
    }

    async fn get_stream(&self, address: &StreamAddress) -> Result<stream::Stream, StreamError> {
        self.context
            .get_stream(address.stream_name())
            .await
            .map_err(|e| match e.kind() {
                jetstream::context::GetStreamErrorKind::JetStream(js)
                    if js.error_code() == ErrorCode::STREAM_NOT_FOUND =>
                {
                    StreamError::StreamNotFound(address.clone())
                }
                _ => transport_err(e),
            })
    }
}

#[async_trait]
impl EventStream for JetStreamStream {
    async fn ensure_stream(&self, spec: &StreamSpec) -> Result<(), StreamError> {
        spec.validate()?;
        let retention = match spec.retention {
            Retention::Limits => RetentionPolicy::Limits,
            Retention::WorkQueue => RetentionPolicy::WorkQueue,
        };
        let mut metadata = HashMap::new();
        match self.raw_stream_info(&spec.address).await {
            Ok(existing) => {
                let current = if existing.config.retention == "workqueue" {
                    Retention::WorkQueue
                } else {
                    Retention::Limits
                };
                if current != spec.retention {
                    return Err(retention_change_error(
                        &spec.address,
                        current,
                        spec.retention,
                    ));
                }
                metadata = existing
                    .config
                    .metadata
                    .into_iter()
                    .filter(|(k, _)| !k.starts_with("_nats."))
                    .collect();
            }
            Err(StreamError::StreamNotFound(_)) => {
                let _ = self
                    .context
                    .delete_key_value(Ledger::bucket_name(&spec.address))
                    .await;
            }
            Err(e) => return Err(e),
        }
        let l = &spec.limits;
        let config = stream::Config {
            name: spec.address.stream_name(),
            subjects: vec![spec.address.subject_filter()],
            retention,
            discard: DiscardPolicy::New,
            max_age: l.max_age.unwrap_or(Duration::ZERO),
            max_bytes: l.max_bytes.map_or(-1, |b| b as i64),
            max_messages: l.max_messages.map_or(-1, |m| m as i64),
            max_message_size: l.max_message_bytes.map_or(-1, |m| m as i32),
            max_messages_per_subject: -1,
            max_consumers: -1,
            metadata: {
                metadata
                    .entry(INCARNATION_KEY.to_owned())
                    .or_insert_with(|| StreamIncarnation::random().to_string());
                metadata
            },
            duplicate_window: spec.dedupe_window,
            storage: self.storage_type(),
            num_replicas: self.config.replicas,
            description: Some(format!("SFD {} stream", spec.address)),
            ..Default::default()
        };
        self.context
            .create_or_update_stream(config)
            .await
            .map_err(transport_err)?;
        Ok(())
    }

    async fn publish(&self, message: OutboundMessage) -> Result<PublishOutcome, StreamError> {
        let result = self.publish_inner(&message).await;
        self.counters.record_publish(&result);
        result
    }

    async fn publish_batch(
        &self,
        messages: Vec<OutboundMessage>,
    ) -> Vec<Result<PublishOutcome, StreamError>> {
        let results = self.publish_batch_inner(&messages).await;
        for r in &results {
            self.counters.record_publish(r);
        }
        results
    }

    fn connection_epoch(&self) -> u64 {
        JetStreamStream::connection_epoch(self)
    }

    async fn consumer(
        &self,
        config: ConsumerConfig,
    ) -> Result<Box<dyn StreamConsumer>, StreamError> {
        config.validate()?;
        let pull_config = pull::Config {
            durable_name: Some(config.name.as_str().to_owned()),
            description: Some(format!(
                "SFD consumer {} on {}",
                config.name, config.address
            )),
            deliver_policy: DeliverPolicy::All,
            ack_policy: AckPolicy::Explicit,
            ack_wait: config.ack_wait,
            max_deliver: -1,
            filter_subject: config.address.subject_filter(),
            max_ack_pending: config.max_ack_pending as i64,
            max_batch: config.max_batch as i64,
            ..Default::default()
        };
        let created = self
            .context
            .create_consumer_on_stream(pull_config, config.address.stream_name())
            .await;
        let consumer: PullConsumer = match created {
            Ok(c) => c,
            Err(e) => {
                return Err(match e.kind() {
                    jetstream::stream::ConsumerErrorKind::JetStream(js)
                        if js.error_code() == ErrorCode::STREAM_NOT_FOUND =>
                    {
                        StreamError::StreamNotFound(config.address.clone())
                    }
                    jetstream::stream::ConsumerErrorKind::JetStream(js)
                        if js.error_code() == ErrorCode::CONSUMER_WQ_MULTIPLE_UNFILTERED
                            || js.error_code() == ErrorCode::CONSUMER_WQ_CONSUMER_NOT_UNIQUE =>
                    {
                        let existing = self
                            .other_consumer(&config.address, &config.name)
                            .await
                            .unwrap_or_else(|| ConsumerName::new("unknown").expect("valid"));
                        work_queue_consumer_error(&config.address, &existing, &config.name)
                    }
                    _ => transport_err(e),
                });
            }
        };
        let sinfo = self.raw_stream_info(&config.address).await?;
        let ledger = Ledger::open(
            &self.context,
            &config.address,
            &config.name,
            Duration::from_nanos(sinfo.config.max_age),
            self.storage_type(),
            self.config.replicas,
        )
        .await?;
        let (recorded, markers) = ledger.load().await?;
        let memo = self.memo_for(&config.address, &config.name);
        let prunable = {
            let mut m = lock(&memo);
            for (seq, count) in recorded {
                let e = m.recorded.entry(seq).or_insert(count);
                *e = (*e).max(count);
            }
            m.markers = markers;
            m.prune(
                &ledger,
                consumer.cached_info().ack_floor.stream_sequence,
                sinfo.state.first_seq,
            )
        };
        ledger.remove(prunable).await;
        Ok(Box::new(JsConsumer {
            outer: self.clone(),
            consumer,
            memo,
            ledger,
            incarnation: sinfo.incarnation(),
            config,
        }))
    }

    async fn stream_stats(&self, address: &StreamAddress) -> Result<StreamStats, StreamError> {
        let info = self.raw_stream_info(address).await?;
        let s = &info.state;
        Ok(StreamStats {
            messages: s.messages,
            bytes: s.bytes,
            first_sequence: s.first_seq,
            last_sequence: s.last_seq,
            consumers: s.consumer_count,
            incarnation: info.incarnation(),
        })
    }

    fn metrics(&self) -> TransportMetrics {
        self.counters.snapshot()
    }
}

const NO_WAIT_EXPIRY: Duration = Duration::from_millis(100);

struct JsConsumer {
    outer: JetStreamStream,
    consumer: PullConsumer,
    config: ConsumerConfig,
    memo: MemoHandle,
    ledger: Ledger,
    incarnation: Option<StreamIncarnation>,
}

impl JsConsumer {
    async fn pull(
        &self,
        max: usize,
        wait: Option<Duration>,
    ) -> Result<Vec<jetstream::Message>, StreamError> {
        let mut batch = match wait {
            None => {
                self.consumer
                    .fetch()
                    .max_messages(max)
                    .expires(NO_WAIT_EXPIRY)
                    .messages()
                    .await
            }
            Some(w) => {
                self.consumer
                    .batch()
                    .max_messages(max)
                    .expires(w)
                    .messages()
                    .await
            }
        }
        .map_err(transport_err)?;
        let mut out = Vec::new();
        while let Some(item) = batch.next().await {
            match item {
                Ok(m) => out.push(m),
                Err(e) => {
                    let text = e.to_string();
                    if text.contains("409") || !out.is_empty() {
                        tracing::debug!(error = %text, "pull request ended");
                        break;
                    }
                    return Err(StreamError::Transport(text));
                }
            }
        }
        Ok(out)
    }

    fn to_delivery(&self, msg: jetstream::Message, epoch: u64) -> Result<Delivery, StreamError> {
        let info = msg
            .info()
            .map_err(|e| StreamError::Protocol(e.to_string()))?;
        let broker_count = u32::try_from(info.delivered.max(1)).unwrap_or(u32::MAX);
        let stream_sequence = info.stream_sequence;
        let delivery_count = lock(&self.memo).count(stream_sequence, broker_count);
        let (m, acker) = msg.split();
        let (address, partition) = StreamAddress::parse_subject(m.subject.as_str())?;
        if address != self.config.address {
            return Err(StreamError::Protocol(format!(
                "consumer bound to {} received a message for {}",
                self.config.address, address
            )));
        }
        let mut headers = Headers::new();
        let mut message_id = None;
        if let Some(h) = &m.headers {
            for (name, values) in h.iter() {
                let name: &str = name.as_ref();
                let Some(value) = values.last() else { continue };
                if name == "Nats-Msg-Id" {
                    message_id = Some(MessageId::new(value.as_str())?);
                } else if Headers::validate_name(name).is_err() {
                    continue;
                } else if let Err(e) = headers.insert(name, value.as_str()) {
                    tracing::warn!(header = name, error = %e, "dropping invalid header");
                }
            }
        }
        let message_id = message_id.ok_or_else(|| {
            StreamError::Protocol(format!(
                "message {stream_sequence} on {address} has no Nats-Msg-Id"
            ))
        })?;
        Ok(Delivery::new(
            ReceivedMessage {
                address,
                partition,
                message_id,
                headers,
                payload: m.payload,
                stream_sequence,
            },
            delivery_count,
            self.config.max_deliver,
            Box::new(JsAcker {
                acker,
                counters: Arc::clone(&self.outer.counters),
                client: self.outer.client.clone(),
                epoch,
                settle_timeout: self.outer.config.settle_timeout,
                memo: Arc::clone(&self.memo),
                ledger: self.ledger.clone(),
                recorded: delivery_count >= 2,
                stream_sequence,
            }),
        ))
    }
}

#[async_trait]
impl StreamConsumer for JsConsumer {
    fn config(&self) -> &ConsumerConfig {
        &self.config
    }

    fn incarnation(&self) -> Option<StreamIncarnation> {
        self.incarnation
    }

    async fn fetch(&self, max_wait: Duration) -> Result<Batch, StreamError> {
        let max = self.config.max_batch;
        let mut msgs = self.pull(max, None).await?;
        if msgs.is_empty() && !max_wait.is_zero() {
            // Wait for a single message only, so no outstanding pull request is left behind that
            // could take deliveries this call never returns.
            msgs = self.pull(1, Some(max_wait)).await?;
            if !msgs.is_empty() && max > 1 {
                msgs.extend(self.pull(max - 1, None).await?);
            }
        }
        // Read after the pull: deliveries received on a newer connection must not be reported stale
        // (a reconnect during the pull at worst costs a settle timeout).
        let epoch = self.outer.connection_epoch();
        let mut batch = Batch::default();
        let mut records = Vec::new();
        for m in msgs {
            let d = self.to_delivery(m, epoch)?;
            if d.delivery_count() >= 2 {
                records.push((d.message().stream_sequence, d.delivery_count()));
            }
            let exhausted = d.is_exhausted();
            self.outer
                .counters
                .record_delivery(d.delivery_count(), exhausted);
            if exhausted {
                batch.exhausted.push(d);
            } else {
                batch.deliveries.push(d);
            }
        }
        // Persist redelivery counts before the caller processes them, so a crash during processing
        // cannot make the count go backwards.
        let written = futures::future::join_all(
            records
                .iter()
                .map(|(seq, count)| self.ledger.record(*seq, *count)),
        )
        .await;
        for (r, (seq, _)) in written.into_iter().zip(&records) {
            if let Err(e) = r {
                tracing::warn!(sequence = seq, error = %e, "could not persist delivery count");
            }
        }
        Ok(batch)
    }

    async fn recover_in_order(&self) -> Result<Recovery, StreamError> {
        let stream = self.outer.get_stream(&self.config.address).await?;
        let mut info = self.consumer.get_info().await.map_err(transport_err)?;
        let first = stream
            .get_info()
            .await
            .map_err(transport_err)?
            .state
            .first_sequence;
        let floor = info.ack_floor.stream_sequence;
        let prunable = lock(&self.memo).prune(&self.ledger, floor, first);
        self.ledger.remove(prunable).await;
        let to = info.delivered.stream_sequence;
        if info.num_ack_pending == 0 {
            return Ok(Recovery {
                outstanding: 0,
                from_sequence: floor + 1,
                to_sequence: to,
                repositioned: false,
            });
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while info.num_waiting > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
            info = self.consumer.get_info().await.map_err(transport_err)?;
        }
        let marker = self.ledger.add_marker(floor + 1, to).await?;
        lock(&self.memo).markers.push(marker);
        stream
            .reset_consumer(self.config.name.as_str(), None)
            .await
            .map_err(|e| {
                StreamError::Transport(format!(
                    "consumer reset failed (requires nats-server 2.14+): {e}"
                ))
            })?;
        Ok(Recovery {
            outstanding: info.num_ack_pending as u64,
            from_sequence: floor + 1,
            to_sequence: to,
            repositioned: true,
        })
    }

    async fn stats(&self) -> Result<ConsumerStats, StreamError> {
        let info = self.consumer.get_info().await.map_err(transport_err)?;
        let stream = self.outer.get_stream(&self.config.address).await?;
        let sinfo = stream.get_info().await.map_err(transport_err)?;
        let prunable = lock(&self.memo).prune(
            &self.ledger,
            info.ack_floor.stream_sequence,
            sinfo.state.first_sequence,
        );
        self.ledger.remove(prunable).await;
        Ok(ConsumerStats {
            pending: info.num_pending,
            ack_pending: info.num_ack_pending as u64,
            redelivered: info.num_redelivered as u64,
            delivered_stream_sequence: info.delivered.stream_sequence,
            ack_floor_stream_sequence: info.ack_floor.stream_sequence,
            stream_first_sequence: sinfo.state.first_sequence,
        })
    }
}

struct JsAcker {
    acker: Acker,
    counters: Arc<Counters>,
    client: async_nats::Client,
    epoch: u64,
    settle_timeout: Duration,
    memo: MemoHandle,
    ledger: Ledger,
    recorded: bool,
    stream_sequence: u64,
}

impl JsAcker {
    async fn settle_inner(&self, settlement: Settlement) -> Result<(), StreamError> {
        let kind = match settlement {
            Settlement::Ack => AckKind::Ack,
            Settlement::Nak { delay } => AckKind::Nak(delay),
            Settlement::Term => AckKind::Term,
        };
        let now = self.client.statistics().connects.load(Ordering::Relaxed);
        if now != self.epoch {
            // The broker may have lost this delivery and would then never answer a double ack.
            let sent = self.acker.ack_with(kind).await;
            return Err(StreamError::StaleDelivery(format!(
                "stream sequence {} was fetched on broker connection {}, now {}; \
                 settlement sent without confirmation ({})",
                self.stream_sequence,
                self.epoch,
                now,
                if sent.is_ok() { "sent" } else { "send failed" }
            )));
        }
        if self.client.connection_state() != ConnectionState::Connected {
            return Err(StreamError::Transport(format!(
                "not connected to the broker; settlement of stream sequence {} not sent",
                self.stream_sequence
            )));
        }
        match tokio::time::timeout(self.settle_timeout, self.acker.double_ack_with(kind)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(StreamError::Transport(format!("settle failed: {e}"))),
            Err(_) => Err(StreamError::Timeout(format!(
                "settlement of stream sequence {} not confirmed within {:?}",
                self.stream_sequence, self.settle_timeout
            ))),
        }
    }
}

#[async_trait]
impl Acknowledger for JsAcker {
    async fn settle(self: Box<Self>, settlement: Settlement) -> Result<(), StreamError> {
        let result = self.settle_inner(settlement).await;
        if result.is_ok() && matches!(settlement, Settlement::Ack | Settlement::Term) {
            let had_record = lock(&self.memo).settled(self.stream_sequence);
            if had_record || self.recorded {
                self.ledger
                    .remove(vec![self.ledger.entry_key(self.stream_sequence)])
                    .await;
            }
        }
        self.counters.record_settle(settlement, &result);
        result
    }

    async fn progress(&self) -> Result<(), StreamError> {
        self.acker
            .ack_with(AckKind::Progress)
            .await
            .map_err(|e| StreamError::Transport(format!("progress failed: {e}")))
    }
}
