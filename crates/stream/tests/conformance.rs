mod support;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::TimeZone;
use sfd_contracts::{ManualClock, SharedClock};
use sfd_stream::{
    Batch, ConsumerConfig, ConsumerName, Delivery, EventStream, FullReason, Headers,
    InProcessStream, JetStreamConfig, JetStreamStream, MessageId, OnFull, OutboundMessage,
    PartitionKey, PublishOutcome, Retention, RetentionLimits, StreamAddress, StreamConsumer,
    StreamError, StreamKind, StreamSpec, TenantId,
};

#[async_trait]
pub trait Harness: Send + Sync {
    fn stream(&self) -> Arc<dyn EventStream>;
    async fn advance(&self, d: Duration);
    fn ack_wait(&self) -> Duration;
    fn margin(&self) -> Duration;
    fn expect_wait(&self) -> Duration;
    fn quiet_wait(&self) -> Duration;
    async fn waiting_stream(&self, timeout: Duration) -> Arc<dyn EventStream>;
    async fn new_session(&self) -> Arc<dyn EventStream>;
}

struct InProcHarness {
    clock: ManualClock,
    inproc: InProcessStream,
    stream: Arc<dyn EventStream>,
}

impl InProcHarness {
    fn new() -> Self {
        let clock = ManualClock::new(chrono::Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap());
        let shared: SharedClock = Arc::new(clock.clone());
        let inproc = InProcessStream::new(shared);
        Self {
            clock,
            stream: Arc::new(inproc.clone()),
            inproc,
        }
    }
}

#[async_trait]
impl Harness for InProcHarness {
    fn stream(&self) -> Arc<dyn EventStream> {
        Arc::clone(&self.stream)
    }
    async fn advance(&self, d: Duration) {
        self.clock
            .advance_by(chrono::Duration::from_std(d).unwrap());
    }
    fn ack_wait(&self) -> Duration {
        Duration::from_secs(30)
    }
    fn margin(&self) -> Duration {
        Duration::from_millis(1)
    }
    fn expect_wait(&self) -> Duration {
        Duration::ZERO
    }
    fn quiet_wait(&self) -> Duration {
        Duration::ZERO
    }
    async fn waiting_stream(&self, timeout: Duration) -> Arc<dyn EventStream> {
        Arc::new(self.inproc.with_on_full(OnFull::Wait { timeout }))
    }
    async fn new_session(&self) -> Arc<dyn EventStream> {
        Arc::new(self.inproc.clone())
    }
}

struct JsHarness {
    _server: support::NatsServer,
    stream: Arc<dyn EventStream>,
}

impl JsHarness {
    async fn start(test: &str) -> Option<Self> {
        let server = support::NatsServer::start(test).await?;
        let stream = JetStreamStream::connect(&server.url, JetStreamConfig::default())
            .await
            .expect("connect to nats-server");
        Some(Self {
            _server: server,
            stream: Arc::new(stream),
        })
    }
}

#[async_trait]
impl Harness for JsHarness {
    fn stream(&self) -> Arc<dyn EventStream> {
        Arc::clone(&self.stream)
    }
    async fn advance(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }
    fn ack_wait(&self) -> Duration {
        Duration::from_millis(600)
    }
    fn margin(&self) -> Duration {
        Duration::from_millis(250)
    }
    fn expect_wait(&self) -> Duration {
        Duration::from_secs(3)
    }
    fn quiet_wait(&self) -> Duration {
        Duration::from_millis(300)
    }
    async fn waiting_stream(&self, timeout: Duration) -> Arc<dyn EventStream> {
        let config = JetStreamConfig {
            on_full: OnFull::Wait { timeout },
            ..Default::default()
        };
        Arc::new(
            JetStreamStream::connect(&self._server.url, config)
                .await
                .unwrap(),
        )
    }
    async fn new_session(&self) -> Arc<dyn EventStream> {
        Arc::new(
            JetStreamStream::connect(&self._server.url, JetStreamConfig::default())
                .await
                .unwrap(),
        )
    }
}

fn addr(tenant: &str, kind: &str) -> StreamAddress {
    StreamAddress::new(
        TenantId::new(tenant).unwrap(),
        StreamKind::new(kind).unwrap(),
    )
}

fn spec(address: &StreamAddress) -> StreamSpec {
    StreamSpec::new(address.clone())
}

fn msg(address: &StreamAddress, partition: &str, id: &str, payload: &str) -> OutboundMessage {
    OutboundMessage::new(
        address.clone(),
        PartitionKey::new(partition).unwrap(),
        MessageId::new(id).unwrap(),
        payload.as_bytes().to_vec(),
    )
}

fn consumer_cfg(h: &dyn Harness, address: &StreamAddress, name: &str) -> ConsumerConfig {
    let mut c = ConsumerConfig::new(address.clone(), ConsumerName::new(name).unwrap());
    c.ack_wait = h.ack_wait();
    c.max_deliver = 5;
    c.max_batch = 50;
    c
}

async fn publish_stored(stream: &dyn EventStream, m: OutboundMessage) -> u64 {
    match stream.publish(m).await.expect("publish") {
        PublishOutcome::Stored { sequence } => sequence,
        other => panic!("expected Stored, got {other:?}"),
    }
}

async fn fetch_n(h: &dyn Harness, c: &dyn StreamConsumer, n: usize) -> Batch {
    let mut all = Batch::default();
    let deadline = tokio::time::Instant::now() + h.expect_wait();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let b = c.fetch(remaining).await.expect("fetch");
        all.deliveries.extend(b.deliveries);
        all.exhausted.extend(b.exhausted);
        if all.len() >= n || tokio::time::Instant::now() >= deadline {
            return all;
        }
    }
}

async fn fetch_quiet(h: &dyn Harness, c: &dyn StreamConsumer) -> Batch {
    c.fetch(h.quiet_wait()).await.expect("fetch")
}

async fn publish_eventually(h: &dyn Harness, stream: &dyn EventStream, m: OutboundMessage) -> u64 {
    let deadline = tokio::time::Instant::now() + h.expect_wait();
    loop {
        match stream.publish(m.clone()).await {
            Ok(PublishOutcome::Stored { sequence }) => return sequence,
            Err(StreamError::Full { .. }) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            other => panic!("expected Stored, got {other:?}"),
        }
    }
}

fn assert_full(r: Result<PublishOutcome, StreamError>) {
    assert!(
        matches!(r, Err(StreamError::Full { .. })),
        "expected Full, got {r:?}"
    );
}

fn wq_spec(address: &StreamAddress, max_messages: u64) -> StreamSpec {
    let mut sp = StreamSpec::work_queue(address.clone());
    assert_eq!(sp.retention, Retention::WorkQueue);
    sp.limits.max_messages = Some(max_messages);
    sp
}

fn payload(d: &Delivery) -> String {
    String::from_utf8(d.payload().to_vec()).unwrap()
}

fn ids(ds: &[Delivery]) -> Vec<String> {
    ds.iter().map(payload).collect()
}

mod suite {
    use super::*;

    pub async fn publish_consume_ack(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        s.ensure_stream(&spec(&a)).await.unwrap();

        let mut headers = Headers::new();
        headers.insert("Content-Type", "application/json").unwrap();
        let first = publish_stored(
            &*s,
            msg(&a, "zeek-office", "evt_1", "one").with_headers(headers),
        )
        .await;
        publish_stored(&*s, msg(&a, "zeek-office", "evt_2", "two")).await;
        publish_stored(&*s, msg(&a, "edr", "evt_3", "three")).await;

        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let b = fetch_n(h, &*c, 3).await;
        assert!(b.exhausted.is_empty());
        assert_eq!(ids(&b.deliveries), ["one", "two", "three"]);
        let d0 = &b.deliveries[0];
        let m = d0.message();
        assert_eq!(m.address, a);
        assert_eq!(m.partition.as_str(), "zeek-office");
        assert_eq!(m.message_id.as_str(), "evt_1");
        assert_eq!(m.headers.get("Content-Type"), Some("application/json"));
        assert_eq!(m.headers.len(), 1, "broker headers must not leak");
        assert_eq!(m.stream_sequence, first);
        assert!(b.deliveries.iter().all(|d| d.delivery_count() == 1));

        let stats = c.stats().await.unwrap();
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.ack_pending, 3);

        for d in b.deliveries {
            d.ack().await.unwrap();
        }
        let stats = c.stats().await.unwrap();
        assert_eq!(stats.lag(), 0);
        assert_eq!(stats.ack_floor_stream_sequence, first + 2);

        h.advance(h.ack_wait() * 2 + h.margin()).await;
        assert!(
            fetch_quiet(h, &*c).await.is_empty(),
            "acked messages came back"
        );

        let m = s.metrics();
        assert_eq!(m.published, 3);
        assert_eq!(m.acks, 3);
        let st = s.stream_stats(&a).await.unwrap();
        assert_eq!(st.messages, 3);
        assert_eq!(st.last_sequence, first + 2);
    }

    pub async fn duplicate_publish_is_deduplicated(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        let seq = publish_stored(&*s, msg(&a, "p", "evt_dup", "original")).await;
        let again = s.publish(msg(&a, "p", "evt_dup", "retry")).await.unwrap();
        assert_eq!(again, PublishOutcome::Duplicate { sequence: seq });
        let other = publish_stored(&*s, msg(&a, "p", "evt_other", "x")).await;
        assert_eq!(other, seq + 1);

        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let b = fetch_n(h, &*c, 2).await;
        assert_eq!(ids(&b.deliveries), ["original", "x"]);
        assert!(fetch_quiet(h, &*c).await.is_empty());
        assert_eq!(s.stream_stats(&a).await.unwrap().messages, 2);
        let m = s.metrics();
        assert_eq!((m.published, m.duplicates), (2, 1));
    }

    pub async fn dedupe_window_expires(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let mut sp = spec(&a);
        sp.dedupe_window = Duration::from_secs(1);
        s.ensure_stream(&sp).await.unwrap();
        let first = publish_stored(&*s, msg(&a, "p", "evt_1", "a")).await;
        h.advance(Duration::from_millis(1500)).await;
        let second = s.publish(msg(&a, "p", "evt_1", "a")).await.unwrap();
        assert_eq!(
            second,
            PublishOutcome::Stored {
                sequence: first + 1
            }
        );
    }

    pub async fn unacked_is_redelivered(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(b.deliveries.len(), 1);
        let seq = b.deliveries[0].message().stream_sequence;
        drop(b);

        assert!(
            fetch_quiet(h, &*c).await.is_empty(),
            "redelivered before ack-wait"
        );
        h.advance(h.ack_wait() + h.margin()).await;
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(b.deliveries.len(), 1);
        let d = &b.deliveries[0];
        assert_eq!(d.message().stream_sequence, seq);
        assert_eq!(d.delivery_count(), 2);
        assert!(d.is_redelivery());
        assert_eq!(c.stats().await.unwrap().redelivered, 1);
        for d in b.deliveries {
            d.ack().await.unwrap();
        }
    }

    pub async fn durable_consumer_resumes_after_handle_drop(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        publish_stored(&*s, msg(&a, "p", "evt_2", "two")).await;

        {
            let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
            let mut b = fetch_n(h, &*c, 2).await;
            assert_eq!(ids(&b.deliveries), ["one", "two"]);
            let two = b.deliveries.pop().unwrap();
            b.deliveries.pop().unwrap().ack().await.unwrap();
            drop(two);
            drop(c);
        }
        publish_stored(&*s, msg(&a, "p", "evt_3", "three")).await;

        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["three"]);
        assert_eq!(b.deliveries[0].delivery_count(), 1);
        for d in b.deliveries {
            d.ack().await.unwrap();
        }

        h.advance(h.ack_wait() + h.margin()).await;
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["two"]);
        assert_eq!(b.deliveries[0].delivery_count(), 2);
        assert_eq!(b.deliveries[0].message().message_id.as_str(), "evt_2");
        for d in b.deliveries {
            d.ack().await.unwrap();
        }
        h.advance(h.ack_wait() + h.margin()).await;
        assert!(fetch_quiet(h, &*c).await.is_empty());
        assert_eq!(c.stats().await.unwrap().lag(), 0);
    }

    pub async fn nak_redelivers(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();

        let mut b = fetch_n(h, &*c, 1).await;
        b.deliveries.pop().unwrap().nak(None).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        assert_eq!(
            b.deliveries.len(),
            1,
            "nak without delay redelivers at once"
        );
        assert_eq!(b.deliveries[0].delivery_count(), 2);

        let delay = h.ack_wait() * 2;
        b.deliveries.pop().unwrap().nak(Some(delay)).await.unwrap();
        assert!(
            fetch_quiet(h, &*c).await.is_empty(),
            "redelivered before nak delay"
        );
        h.advance(delay + h.margin()).await;
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(b.deliveries.len(), 1);
        assert_eq!(b.deliveries[0].delivery_count(), 3);
        assert_eq!(s.metrics().naks, 2);
    }

    pub async fn term_is_not_redelivered(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_poison", "poison")).await;
        publish_stored(&*s, msg(&a, "p", "evt_ok", "ok")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut b = fetch_n(h, &*c, 2).await;
        let ok = b.deliveries.pop().unwrap();
        b.deliveries.pop().unwrap().term().await.unwrap();
        ok.ack().await.unwrap();
        h.advance(h.ack_wait() * 2 + h.margin()).await;
        assert!(fetch_quiet(h, &*c).await.is_empty());
        assert_eq!(c.stats().await.unwrap().lag(), 0);
        assert_eq!(s.metrics().terms, 1);
    }

    pub async fn max_deliver_surfaces_exhausted(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_bad", "bad")).await;
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_deliver = 2;
        let c = s.consumer(cfg).await.unwrap();

        let mut b = fetch_n(h, &*c, 1).await;
        let d = b.deliveries.pop().unwrap();
        assert!(!d.is_last_attempt());
        d.nak(None).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        let d = b.deliveries.pop().unwrap();
        assert!(d.is_last_attempt());
        drop(d);
        h.advance(h.ack_wait() + h.margin()).await;

        let mut b = fetch_n(h, &*c, 1).await;
        assert!(
            b.deliveries.is_empty(),
            "processing attempts exceeded max_deliver"
        );
        assert_eq!(b.exhausted.len(), 1);
        let e = b.exhausted.pop().unwrap();
        assert!(e.is_exhausted());
        assert_eq!(e.delivery_count(), 3);
        assert_eq!(e.message().message_id.as_str(), "evt_bad");
        // Caller crashes before recording it: it is surfaced again, never silently lost.
        drop(e);
        h.advance(h.ack_wait() + h.margin()).await;
        let mut b = fetch_n(h, &*c, 1).await;
        assert!(b.deliveries.is_empty());
        let e = b.exhausted.pop().expect("exhausted message surfaced again");
        assert_eq!(e.delivery_count(), 4);
        e.term().await.unwrap();

        h.advance(h.ack_wait() * 2 + h.margin()).await;
        assert!(fetch_quiet(h, &*c).await.is_empty());
        let m = s.metrics();
        assert_eq!(m.exhausted_surfaced, 2);
        assert_eq!(m.terms, 1);
        assert_eq!(c.stats().await.unwrap().lag(), 0);
    }

    pub async fn tenant_isolation(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let b_addr = addr("tenant_b", "events");
        let a_obs = addr("tenant_a", "observations");
        for x in [&a, &b_addr, &a_obs] {
            s.ensure_stream(&spec(x)).await.unwrap();
        }
        publish_stored(&*s, msg(&a, "p", "evt_1", "a-event")).await;
        publish_stored(&*s, msg(&b_addr, "p", "evt_1", "b-event")).await;
        publish_stored(&*s, msg(&a_obs, "p", "evt_1", "a-obs")).await;

        let ca = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let cb = s.consumer(consumer_cfg(h, &b_addr, "core")).await.unwrap();
        let co = s.consumer(consumer_cfg(h, &a_obs, "core")).await.unwrap();
        let ba = fetch_n(h, &*ca, 1).await;
        let bb = fetch_n(h, &*cb, 1).await;
        let bo = fetch_n(h, &*co, 1).await;
        assert_eq!(ids(&ba.deliveries), ["a-event"]);
        assert_eq!(ids(&bb.deliveries), ["b-event"]);
        assert_eq!(ids(&bo.deliveries), ["a-obs"]);
        assert_eq!(bb.deliveries[0].message().address, b_addr);
        for d in ba
            .deliveries
            .into_iter()
            .chain(bb.deliveries)
            .chain(bo.deliveries)
        {
            d.ack().await.unwrap();
        }
        assert!(fetch_quiet(h, &*ca).await.is_empty());
        assert!(fetch_quiet(h, &*cb).await.is_empty());
        assert_eq!(s.stream_stats(&b_addr).await.unwrap().messages, 1);

        // A tenant without a declared stream cannot be published to.
        let c_addr = addr("tenant_c", "events");
        let err = s
            .publish(msg(&c_addr, "p", "evt_1", "x"))
            .await
            .unwrap_err();
        assert!(matches!(err, StreamError::StreamNotFound(_)), "{err:?}");
        let err = s
            .consumer(consumer_cfg(h, &c_addr, "core"))
            .await
            .err()
            .expect("consumer on missing stream");
        assert!(matches!(err, StreamError::StreamNotFound(_)), "{err:?}");
    }

    pub async fn ordering_per_partition(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        for i in 0..20 {
            let p = if i % 3 == 0 { "p1" } else { "p2" };
            publish_stored(&*s, msg(&a, p, &format!("evt_{i}"), &format!("{p}:{i}"))).await;
        }
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_batch = 7;
        let c = s.consumer(cfg).await.unwrap();
        let mut got = Vec::new();
        while got.len() < 20 {
            let b = fetch_n(h, &*c, 1).await;
            assert!(!b.is_empty(), "stalled after {}", got.len());
            assert!(b.deliveries.len() <= 7, "max_batch exceeded");
            for d in b.deliveries {
                got.push((payload(&d), d.message().stream_sequence));
                d.ack().await.unwrap();
            }
        }
        let seqs: Vec<u64> = got.iter().map(|(_, s)| *s).collect();
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
        let expected: Vec<String> = (0..20)
            .map(|i| format!("{}:{i}", if i % 3 == 0 { "p1" } else { "p2" }))
            .collect();
        assert_eq!(
            got.into_iter().map(|(p, _)| p).collect::<Vec<_>>(),
            expected
        );
    }

    pub async fn strict_order_with_single_in_flight(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        for i in 1..=3 {
            publish_stored(&*s, msg(&a, "p", &format!("evt_{i}"), &format!("m{i}"))).await;
        }
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_ack_pending = 1;
        let c = s.consumer(cfg).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["m1"]);
        assert!(
            fetch_quiet(h, &*c).await.is_empty(),
            "second message while one in flight"
        );
        b.deliveries.pop().unwrap().nak(None).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["m1"], "retry must come before m2");
        assert_eq!(b.deliveries[0].delivery_count(), 2);
        b.deliveries.pop().unwrap().ack().await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["m2"]);
        b.deliveries.pop().unwrap().ack().await.unwrap();
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["m3"]);
    }

    pub async fn late_and_repeated_acks_are_harmless(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        let first = b.deliveries.pop().unwrap();
        h.advance(h.ack_wait() + h.margin()).await;
        let mut b = fetch_n(h, &*c, 1).await;
        let second = b.deliveries.pop().unwrap();
        assert_eq!(second.delivery_count(), 2);
        first.ack().await.unwrap();
        second.ack().await.unwrap();
        h.advance(h.ack_wait() * 2 + h.margin()).await;
        assert!(fetch_quiet(h, &*c).await.is_empty());
        assert_eq!(c.stats().await.unwrap().lag(), 0);
    }

    pub async fn progress_extends_ack_wait(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        let d = b.deliveries.pop().unwrap();
        h.advance(h.ack_wait() / 2).await;
        d.progress().await.unwrap();
        h.advance(h.ack_wait() / 2 + h.margin() / 4).await;
        assert!(
            c.fetch(Duration::ZERO).await.unwrap().is_empty(),
            "redelivered although progress was reported"
        );
        h.advance(h.ack_wait()).await;
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(b.deliveries.len(), 1);
        assert_eq!(b.deliveries[0].delivery_count(), 2);
        drop(d);
    }

    pub async fn reopen_with_new_settings_keeps_position(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        publish_stored(&*s, msg(&a, "p", "evt_2", "two")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut b = fetch_n(h, &*c, 2).await;
        b.deliveries.remove(0).ack().await.unwrap();
        b.deliveries.remove(0).ack().await.unwrap();
        drop(c);
        publish_stored(&*s, msg(&a, "p", "evt_3", "three")).await;
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.ack_wait = h.ack_wait() * 2;
        cfg.max_batch = 10;
        cfg.max_ack_pending = 10;
        cfg.max_deliver = 3;
        let c = s.consumer(cfg).await.unwrap();
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["three"]);
    }

    pub async fn independent_consumers_fan_out(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        let c1 = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let c2 = s.consumer(consumer_cfg(h, &a, "archive")).await.unwrap();
        let b1 = fetch_n(h, &*c1, 1).await;
        let b2 = fetch_n(h, &*c2, 1).await;
        assert_eq!(ids(&b1.deliveries), ["one"]);
        assert_eq!(ids(&b2.deliveries), ["one"]);
        assert_eq!(s.stream_stats(&a).await.unwrap().consumers, 2);
    }

    pub async fn consumer_lag_stats(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_batch = 2;
        let c = s.consumer(cfg).await.unwrap();
        for i in 1..=5 {
            publish_stored(&*s, msg(&a, "p", &format!("evt_{i}"), "x")).await;
        }
        let st = c.stats().await.unwrap();
        assert_eq!((st.pending, st.ack_pending, st.lag()), (5, 0, 5));
        let b = fetch_n(h, &*c, 2).await;
        assert_eq!(b.deliveries.len(), 2);
        let st = c.stats().await.unwrap();
        assert_eq!((st.pending, st.ack_pending, st.lag()), (3, 2, 5));
        assert_eq!(st.delivered_stream_sequence, 2);
        assert_eq!(st.ack_floor_stream_sequence, 0);
        for d in b.deliveries {
            d.ack().await.unwrap();
        }
        let st = c.stats().await.unwrap();
        assert_eq!((st.pending, st.ack_pending, st.lag()), (3, 0, 3));
        assert_eq!(st.ack_floor_stream_sequence, 2);
        assert_eq!(st.expired_undelivered(), 0);
    }

    pub async fn full_stream_refuses_and_recovers_after_age(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let mut sp = spec(&a);
        sp.limits = RetentionLimits {
            max_age: Some(Duration::from_secs(1)),
            max_bytes: None,
            max_messages: Some(2),
            max_message_bytes: Some(4096),
        };
        sp.dedupe_window = Duration::from_millis(500);
        s.ensure_stream(&sp).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        publish_stored(&*s, msg(&a, "p", "evt_2", "two")).await;
        let err = s.publish(msg(&a, "p", "evt_3", "three")).await.unwrap_err();
        assert!(
            matches!(
                err,
                StreamError::Full {
                    reason: FullReason::Messages,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(s.metrics().rejected_full, 1);
        assert_eq!(s.stream_stats(&a).await.unwrap().messages, 2);

        let err = s
            .publish(msg(&a, "p", "evt_big", &"x".repeat(8192)))
            .await
            .unwrap_err();
        assert!(
            matches!(err, StreamError::MessageTooLarge { .. }),
            "{err:?}"
        );

        h.advance(Duration::from_millis(1000) + h.margin() * 2)
            .await;
        let deadline = tokio::time::Instant::now() + h.expect_wait();
        loop {
            match s.publish(msg(&a, "p", "evt_3", "three")).await {
                Ok(PublishOutcome::Stored { .. }) => break,
                Err(StreamError::Full { .. }) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let st = s.stream_stats(&a).await.unwrap();
        assert_eq!(st.messages, 1);
        assert_eq!(st.first_sequence, 3);
    }

    pub async fn wq_settled_messages_free_space(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&wq_spec(&a, 3)).await.unwrap();
        for i in 1..=3 {
            publish_stored(&*s, msg(&a, "p", &format!("evt_{i}"), &format!("m{i}"))).await;
        }
        assert_full(s.publish(msg(&a, "p", "evt_4", "m4")).await);

        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut b = fetch_n(h, &*c, 3).await;
        assert_eq!(ids(&b.deliveries), ["m1", "m2", "m3"]);
        assert_full(s.publish(msg(&a, "p", "evt_4", "m4")).await);

        let m3 = b.deliveries.pop().unwrap();
        let m2 = b.deliveries.pop().unwrap();
        b.deliveries.pop().unwrap().ack().await.unwrap();
        publish_eventually(h, &*s, msg(&a, "p", "evt_4", "m4")).await;
        m2.term().await.unwrap();
        publish_eventually(h, &*s, msg(&a, "p", "evt_5", "m5")).await;
        assert_full(s.publish(msg(&a, "p", "evt_6", "m6")).await);

        let st = s.stream_stats(&a).await.unwrap();
        let cs = c.stats().await.unwrap();
        assert_eq!(st.messages, 3);
        assert_eq!(
            cs.lag(),
            st.messages,
            "work-queue lag is the stream backlog"
        );
        assert_eq!((cs.pending, cs.ack_pending), (2, 1));
        assert_eq!(st.first_sequence, 3);
        assert_eq!(st.last_sequence, 5);

        m3.ack().await.unwrap();
        let b = fetch_n(h, &*c, 2).await;
        assert_eq!(ids(&b.deliveries), ["m4", "m5"]);
        for d in b.deliveries {
            d.ack().await.unwrap();
        }
        let deadline = tokio::time::Instant::now() + h.expect_wait();
        while s.stream_stats(&a).await.unwrap().messages > 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "acked messages not removed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(c.stats().await.unwrap().lag(), 0);
        assert!(fetch_quiet(h, &*c).await.is_empty());
    }

    pub async fn wq_exhausted_unsettled_still_counts(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&wq_spec(&a, 1)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_bad", "bad")).await;
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_deliver = 1;
        let c = s.consumer(cfg).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        b.deliveries.pop().unwrap().nak(None).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        let e = b.exhausted.pop().expect("exhausted");
        assert_eq!(e.max_deliver(), 1);
        assert_full(s.publish(msg(&a, "p", "evt_next", "next")).await);
        drop(e);
        h.advance(h.ack_wait() + h.margin()).await;
        assert_full(s.publish(msg(&a, "p", "evt_next", "next")).await);
        let mut b = fetch_n(h, &*c, 1).await;
        b.exhausted
            .pop()
            .expect("surfaced again")
            .term()
            .await
            .unwrap();
        publish_eventually(h, &*s, msg(&a, "p", "evt_next", "next")).await;
    }

    pub async fn wq_wait_publish_unblocks_on_ack(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&wq_spec(&a, 1)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "m1")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        let d = b.deliveries.pop().unwrap();

        let waiting = h.waiting_stream(Duration::from_secs(10)).await;
        let a2 = a.clone();
        let blocked =
            tokio::spawn(async move { waiting.publish(msg(&a2, "p", "evt_2", "m2")).await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !blocked.is_finished(),
            "publish must wait while the work queue is full"
        );

        let started = std::time::Instant::now();
        d.ack().await.unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(5), blocked)
            .await
            .expect("publish resumed after ack")
            .unwrap()
            .unwrap();
        assert!(
            matches!(outcome, PublishOutcome::Stored { .. }),
            "{outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["m2"]);
    }

    pub async fn wq_dedupe_survives_removal(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let mut sp = wq_spec(&a, 10);
        sp.dedupe_window = Duration::from_secs(1);
        s.ensure_stream(&sp).await.unwrap();
        let seq = publish_stored(&*s, msg(&a, "p", "evt_1", "m1")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        b.deliveries.pop().unwrap().ack().await.unwrap();
        let deadline = tokio::time::Instant::now() + h.expect_wait();
        while s.stream_stats(&a).await.unwrap().messages > 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let again = s.publish(msg(&a, "p", "evt_1", "m1")).await.unwrap();
        assert_eq!(again, PublishOutcome::Duplicate { sequence: seq });
        assert!(fetch_quiet(h, &*c).await.is_empty());

        h.advance(Duration::from_millis(1500)).await;
        let later = s.publish(msg(&a, "p", "evt_1", "m1")).await.unwrap();
        assert_eq!(later, PublishOutcome::Stored { sequence: seq + 1 });
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(b.deliveries[0].message().message_id.as_str(), "evt_1");
    }

    pub async fn wq_durable_resume_and_redelivery(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&wq_spec(&a, 10)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "evt_1", "one")).await;
        publish_stored(&*s, msg(&a, "p", "evt_2", "two")).await;
        {
            let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
            let mut b = fetch_n(h, &*c, 2).await;
            let two = b.deliveries.pop().unwrap();
            b.deliveries.pop().unwrap().ack().await.unwrap();
            drop(two);
        }
        publish_stored(&*s, msg(&a, "p", "evt_3", "three")).await;
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["three"]);
        for d in b.deliveries {
            d.ack().await.unwrap();
        }
        h.advance(h.ack_wait() + h.margin()).await;
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(ids(&b.deliveries), ["two"]);
        assert_eq!(b.deliveries[0].delivery_count(), 2);
        for d in b.deliveries {
            d.ack().await.unwrap();
        }
        let deadline = tokio::time::Instant::now() + h.expect_wait();
        while s.stream_stats(&a).await.unwrap().messages > 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn wq_single_consumer_enforced(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&wq_spec(&a, 10)).await.unwrap();
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let err = s
            .consumer(consumer_cfg(h, &a, "other"))
            .await
            .err()
            .expect("second consumer on a work queue");
        match &err {
            StreamError::InvalidConfig(m) => {
                assert!(m.contains("work-queue") && m.contains("\"core\""), "{m}")
            }
            other => panic!("expected InvalidConfig, got {other:?}"),
        }
        drop(c);
        s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let obs = addr("tenant_a", "observations");
        s.ensure_stream(&spec(&obs)).await.unwrap();
        s.consumer(consumer_cfg(h, &obs, "other")).await.unwrap();
    }

    pub async fn retention_change_refused(h: &dyn Harness) {
        let s = h.stream();
        let limits = addr("tenant_a", "events");
        let wq = addr("tenant_a", "observations");
        s.ensure_stream(&spec(&limits)).await.unwrap();
        s.ensure_stream(&wq_spec(&wq, 10)).await.unwrap();
        for (address, to) in [(&limits, wq_spec(&limits, 10)), (&wq, spec(&wq))] {
            match s.ensure_stream(&to).await {
                Err(StreamError::InvalidConfig(m)) => assert!(
                    m.contains("retention")
                        && m.contains("recreate")
                        && m.contains(&address.to_string()),
                    "{m}"
                ),
                other => panic!("expected InvalidConfig, got {other:?}"),
            }
        }
        publish_stored(&*s, msg(&limits, "p", "evt_1", "x")).await;
        publish_stored(&*s, msg(&wq, "p", "evt_1", "x")).await;
        let c1 = s.consumer(consumer_cfg(h, &limits, "a")).await.unwrap();
        let _c2 = s.consumer(consumer_cfg(h, &limits, "b")).await.unwrap();
        let _ = fetch_n(h, &*c1, 1).await;
        s.consumer(consumer_cfg(h, &wq, "a")).await.unwrap();
        assert!(s.consumer(consumer_cfg(h, &wq, "b")).await.is_err());
    }

    pub async fn wq_age_expiry_is_reported(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let mut sp = wq_spec(&a, 10);
        sp.limits.max_age = Some(Duration::from_secs(1));
        sp.dedupe_window = Duration::from_millis(500);
        s.ensure_stream(&sp).await.unwrap();
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_batch = 1;
        cfg.ack_wait = Duration::from_secs(30);
        let c = s.consumer(cfg).await.unwrap();
        for i in 1..=3 {
            publish_stored(&*s, msg(&a, "p", &format!("evt_{i}"), "x")).await;
        }
        let mut b = fetch_n(h, &*c, 1).await;
        b.deliveries.pop().unwrap().ack().await.unwrap();
        let _unacked = fetch_n(h, &*c, 1).await;
        h.advance(Duration::from_millis(1000) + h.margin() * 2)
            .await;
        let deadline = tokio::time::Instant::now() + h.expect_wait();
        while s.stream_stats(&a).await.unwrap().messages > 0 {
            assert!(tokio::time::Instant::now() < deadline, "not expired");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let st = c.stats().await.unwrap();
        assert_eq!(st.lag(), 0);
        assert_eq!(st.stream_first_sequence, 4);
        assert_eq!(st.expired_undelivered(), 1);
    }

    fn stored_seq(r: &Result<PublishOutcome, StreamError>) -> u64 {
        match r {
            Ok(PublishOutcome::Stored { sequence }) => *sequence,
            other => panic!("expected Stored, got {other:?}"),
        }
    }

    pub async fn batch_publish_preserves_order(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        let batch: Vec<_> = (0..30)
            .map(|i| {
                let p = ["p1", "p2", "p3"][i % 3];
                msg(&a, p, &format!("evt_{i}"), &format!("{p}:{i}"))
            })
            .collect();
        let expected: Vec<String> = batch
            .iter()
            .map(|m| String::from_utf8(m.payload.to_vec()).unwrap())
            .collect();
        let results = s.publish_batch(batch).await;
        assert_eq!(results.len(), 30);
        let seqs: Vec<u64> = results.iter().map(stored_seq).collect();
        assert_eq!(seqs, (seqs[0]..seqs[0] + 30).collect::<Vec<_>>());
        assert_eq!(s.metrics().published, 30);
        assert!(s.publish_batch(Vec::new()).await.is_empty());

        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_batch = 30;
        let c = s.consumer(cfg).await.unwrap();
        let b = fetch_n(h, &*c, 30).await;
        assert_eq!(ids(&b.deliveries), expected);
    }

    pub async fn batch_duplicates_within_and_across_batches(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        let r = s
            .publish_batch(vec![
                msg(&a, "p", "a", "a"),
                msg(&a, "p", "b", "b"),
                msg(&a, "p", "a", "a-again"),
                msg(&a, "p", "c", "c"),
            ])
            .await;
        let first = stored_seq(&r[0]);
        assert_eq!(stored_seq(&r[1]), first + 1);
        assert_eq!(
            r[2].as_ref().unwrap(),
            &PublishOutcome::Duplicate { sequence: first }
        );
        assert_eq!(stored_seq(&r[3]), first + 2);

        let r = s
            .publish_batch(vec![
                msg(&a, "p", "a", "a"),
                msg(&a, "p", "b", "b"),
                msg(&a, "p", "c", "c"),
                msg(&a, "p", "d", "d"),
            ])
            .await;
        assert!(r[..3].iter().all(|x| x.as_ref().unwrap().is_duplicate()));
        assert_eq!(stored_seq(&r[3]), first + 3);
        let m = s.metrics();
        assert_eq!((m.published, m.duplicates), (4, 4));
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        assert_eq!(
            ids(&fetch_n(h, &*c, 4).await.deliveries),
            ["a", "b", "c", "d"]
        );
    }

    pub async fn batch_partial_failure_reporting(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let mut sp = spec(&a);
        sp.limits.max_message_bytes = Some(1024);
        s.ensure_stream(&sp).await.unwrap();
        let r = s
            .publish_batch(vec![
                msg(&a, "p", "m1", "one"),
                msg(&a, "p", "m2", &"x".repeat(4096)),
                msg(&a, "p", "m3", "three"),
            ])
            .await;
        let s1 = stored_seq(&r[0]);
        assert!(
            matches!(r[1], Err(StreamError::MessageTooLarge { .. })),
            "{:?}",
            r[1]
        );
        assert_eq!(stored_seq(&r[2]), s1 + 1);
        assert_eq!(s.metrics().publish_errors, 1);

        let r = s
            .publish_batch(vec![
                msg(&a, "p", "m1", "one"),
                msg(&a, "p", "m2", "two"),
                msg(&a, "p", "m3", "three"),
            ])
            .await;
        assert!(r[0].as_ref().unwrap().is_duplicate());
        assert_eq!(
            stored_seq(&r[1]),
            s1 + 2,
            "resent member lands after later ones"
        );
        assert!(r[2].as_ref().unwrap().is_duplicate());
    }

    pub async fn batch_larger_than_capacity_rejects_the_rest(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let mut sp = spec(&a);
        sp.limits.max_messages = Some(3);
        s.ensure_stream(&sp).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "m0", "zero")).await;
        let r = s
            .publish_batch(
                (1..=4)
                    .map(|i| msg(&a, "p", &format!("m{i}"), &format!("m{i}")))
                    .collect(),
            )
            .await;
        assert_eq!(stored_seq(&r[1]), stored_seq(&r[0]) + 1);
        assert!(matches!(
            r[2],
            Err(StreamError::Full {
                reason: FullReason::Messages,
                ..
            })
        ));
        assert!(matches!(
            r[3],
            Err(StreamError::Full {
                reason: FullReason::Messages,
                ..
            })
        ));
        assert_eq!(s.metrics().rejected_full, 2);
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        assert_eq!(
            ids(&fetch_n(h, &*c, 3).await.deliveries),
            ["zero", "m1", "m2"]
        );
    }

    pub async fn batch_larger_than_capacity_waits_in_order(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&wq_spec(&a, 2)).await.unwrap();
        let waiting = h.waiting_stream(Duration::from_secs(20)).await;
        let batch: Vec<_> = (1..=6)
            .map(|i| msg(&a, "p", &format!("m{i}"), &format!("m{i}")))
            .collect();
        let publisher = tokio::spawn(async move { waiting.publish_batch(batch).await });

        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while got.len() < 6 {
            assert!(tokio::time::Instant::now() < deadline, "stalled at {got:?}");
            let b = c
                .fetch(h.expect_wait().min(Duration::from_millis(200)))
                .await
                .unwrap();
            for d in b.deliveries {
                got.push(payload(&d));
                d.ack().await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let results = tokio::time::timeout(Duration::from_secs(10), publisher)
            .await
            .expect("batch completed")
            .unwrap();
        let seqs: Vec<u64> = results.iter().map(stored_seq).collect();
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
        assert_eq!(got, ["m1", "m2", "m3", "m4", "m5", "m6"]);
    }

    pub async fn settle_all_matches_one_by_one(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&spec(&a)).await.unwrap();
        for i in 1..=6 {
            publish_stored(&*s, msg(&a, "p", &format!("m{i}"), &format!("m{i}"))).await;
        }
        let c = s.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        let mut b = fetch_n(h, &*c, 6).await;
        let nak = b.deliveries.split_off(4);
        let term = b.deliveries.split_off(2);
        let acks = Delivery::settle_all(b.deliveries, sfd_stream::Settlement::Ack).await;
        assert!(acks.iter().all(Result::is_ok), "{acks:?}");
        let terms = Delivery::settle_all(term, sfd_stream::Settlement::Term).await;
        assert!(terms.iter().all(Result::is_ok), "{terms:?}");
        let naks = Delivery::settle_all(nak, sfd_stream::Settlement::Nak { delay: None }).await;
        assert!(naks.iter().all(Result::is_ok), "{naks:?}");
        assert!(
            Delivery::settle_all(Vec::new(), sfd_stream::Settlement::Ack)
                .await
                .is_empty()
        );

        let b = fetch_n(h, &*c, 2).await;
        assert_eq!(ids(&b.deliveries), ["m5", "m6"]);
        assert!(b.deliveries.iter().all(|d| d.delivery_count() == 2));
        let r = Delivery::settle_all(b.deliveries, sfd_stream::Settlement::Ack).await;
        assert!(r.iter().all(Result::is_ok));
        h.advance(h.ack_wait() * 2 + h.margin()).await;
        assert!(fetch_quiet(h, &*c).await.is_empty());
        let m = s.metrics();
        assert_eq!((m.acks, m.terms, m.naks), (4, 2, 2));
        assert_eq!(c.stats().await.unwrap().lag(), 0);
    }

    fn seq_counts(ds: &[Delivery]) -> Vec<(String, u32)> {
        ds.iter()
            .map(|d| (payload(d), d.delivery_count()))
            .collect()
    }

    pub async fn recover_in_order_redelivers_outstanding_first(h: &dyn Harness) {
        let a = addr("tenant_a", "events");
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_batch = 4;
        cfg.ack_wait = Duration::from_secs(30);
        let parts = ["p1", "p2", "p3"];
        {
            let dead = h.new_session().await;
            dead.ensure_stream(&wq_spec(&a, 100)).await.unwrap();
            let r = dead
                .publish_batch(
                    (1..=6)
                        .map(|i| msg(&a, parts[i % 3], &format!("m{i}"), &format!("m{i}")))
                        .collect(),
                )
                .await;
            assert!(r.iter().all(Result::is_ok));
            let c = dead.consumer(cfg.clone()).await.unwrap();
            let mut b = fetch_n(h, &*c, 4).await;
            assert_eq!(ids(&b.deliveries), ["m1", "m2", "m3", "m4"]);
            b.deliveries.remove(1).ack().await.unwrap();
            let r = dead
                .publish_batch(
                    (7..=10)
                        .map(|i| msg(&a, parts[i % 3], &format!("m{i}"), &format!("m{i}")))
                        .collect(),
                )
                .await;
            assert!(r.iter().all(Result::is_ok));
            std::mem::forget(b);
        }
        let s = h.new_session().await;
        let c = s.consumer(cfg).await.unwrap();
        assert_eq!(c.stats().await.unwrap().outstanding(), 3);
        let rec = c.recover_in_order().await.unwrap();
        assert_eq!(rec.outstanding, 3);
        assert!(rec.repositioned);
        assert_eq!((rec.from_sequence, rec.to_sequence), (1, 4));

        let mut got = Vec::new();
        while got.len() < 9 {
            let b = fetch_n(h, &*c, 1).await;
            assert!(b.exhausted.is_empty());
            assert!(!b.deliveries.is_empty(), "stalled after {got:?}");
            got.extend(seq_counts(&b.deliveries));
            for d in b.deliveries {
                d.ack().await.unwrap();
            }
        }
        let names: Vec<&str> = got.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            names,
            ["m1", "m3", "m4", "m5", "m6", "m7", "m8", "m9", "m10"]
        );
        let counts: Vec<u32> = got.iter().map(|(_, c)| *c).collect();
        assert_eq!(counts, [2, 2, 2, 1, 1, 1, 1, 1, 1]);
        assert!(fetch_quiet(h, &*c).await.is_empty());
        assert_eq!(c.stats().await.unwrap().lag(), 0);
    }

    pub async fn recover_preserves_delivery_count_bound(h: &dyn Harness) {
        let a = addr("tenant_a", "events");
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_deliver = 4;
        cfg.max_batch = 1;
        cfg.ack_wait = Duration::from_secs(30);
        {
            let s1 = h.new_session().await;
            s1.ensure_stream(&wq_spec(&a, 100)).await.unwrap();
            publish_stored(&*s1, msg(&a, "p", "poison", "poison")).await;
            publish_stored(&*s1, msg(&a, "p", "good", "good")).await;
            let c = s1.consumer(cfg.clone()).await.unwrap();
            let mut b = fetch_n(h, &*c, 1).await;
            assert_eq!(seq_counts(&b.deliveries), [("poison".to_string(), 1)]);
            b.deliveries.pop().unwrap().nak(None).await.unwrap();
            let b = fetch_n(h, &*c, 1).await;
            assert_eq!(seq_counts(&b.deliveries), [("poison".to_string(), 2)]);
            std::mem::forget(b);
        }
        {
            let s2 = h.new_session().await;
            let c = s2.consumer(cfg.clone()).await.unwrap();
            assert_eq!(c.recover_in_order().await.unwrap().outstanding, 1);
            let b = fetch_n(h, &*c, 1).await;
            assert_eq!(seq_counts(&b.deliveries), [("poison".to_string(), 3)]);
            std::mem::forget(b);
        }
        {
            let s3 = h.new_session().await;
            let c = s3.consumer(cfg.clone()).await.unwrap();
            c.recover_in_order().await.unwrap();
            let b = fetch_n(h, &*c, 1).await;
            assert_eq!(seq_counts(&b.deliveries), [("poison".to_string(), 4)]);
            assert!(b.deliveries[0].is_last_attempt());
            std::mem::forget(b);
        }
        let s4 = h.new_session().await;
        let c = s4.consumer(cfg.clone()).await.unwrap();
        c.recover_in_order().await.unwrap();
        let mut b = fetch_n(h, &*c, 1).await;
        assert!(b.deliveries.is_empty(), "poison message processed again");
        let e = b.exhausted.pop().expect("surfaced as exhausted");
        assert_eq!((payload(&e), e.delivery_count()), ("poison".to_string(), 5));
        e.term().await.unwrap();
        let b = fetch_n(h, &*c, 1).await;
        assert_eq!(seq_counts(&b.deliveries), [("good".to_string(), 1)]);
        for d in b.deliveries {
            d.ack().await.unwrap();
        }
        let rec = c.recover_in_order().await.unwrap();
        assert_eq!((rec.outstanding, rec.repositioned), (0, false));
    }

    pub async fn recover_after_abandoned_settlement(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        s.ensure_stream(&wq_spec(&a, 100)).await.unwrap();
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_batch = 3;
        cfg.ack_wait = Duration::from_secs(30);
        let r = s
            .publish_batch(
                (1..=6)
                    .map(|i| msg(&a, "p", &format!("m{i}"), &format!("m{i}")))
                    .collect(),
            )
            .await;
        assert!(r.iter().all(Result::is_ok));
        let c = s.consumer(cfg).await.unwrap();
        let b = fetch_n(h, &*c, 3).await;
        assert_eq!(ids(&b.deliveries), ["m1", "m2", "m3"]);
        drop(b);
        let rec = c.recover_in_order().await.unwrap();
        assert_eq!(rec.outstanding, 3);
        let b = fetch_n(h, &*c, 3).await;
        assert_eq!(
            seq_counts(&b.deliveries),
            [("m1".into(), 2), ("m2".into(), 2), ("m3".into(), 2)]
        );
        let r = Delivery::settle_all(b.deliveries, sfd_stream::Settlement::Ack).await;
        assert!(r.iter().all(Result::is_ok));
        let b = fetch_n(h, &*c, 3).await;
        assert_eq!(ids(&b.deliveries), ["m4", "m5", "m6"]);
    }

    pub async fn incarnation_reported_and_stable(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let b = addr("tenant_b", "events");
        s.ensure_stream(&wq_spec(&a, 10)).await.unwrap();
        s.ensure_stream(&spec(&b)).await.unwrap();
        let inc_a = s
            .stream_stats(&a)
            .await
            .unwrap()
            .incarnation
            .expect("incarnation");
        let inc_b = s
            .stream_stats(&b)
            .await
            .unwrap()
            .incarnation
            .expect("incarnation");
        assert_ne!(inc_a, inc_b);
        assert_eq!(
            inc_a
                .to_string()
                .parse::<sfd_stream::StreamIncarnation>()
                .unwrap(),
            inc_a
        );
        s.ensure_stream(&wq_spec(&a, 20)).await.unwrap();
        publish_stored(&*s, msg(&a, "p", "m1", "m1")).await;
        assert_eq!(s.stream_stats(&a).await.unwrap().incarnation, Some(inc_a));
        let other = h.new_session().await;
        assert_eq!(
            other.stream_stats(&a).await.unwrap().incarnation,
            Some(inc_a)
        );
        let c = other.consumer(consumer_cfg(h, &a, "core")).await.unwrap();
        assert_eq!(c.incarnation(), Some(inc_a));
    }

    pub async fn invalid_config_rejected(h: &dyn Harness) {
        let s = h.stream();
        let a = addr("tenant_a", "events");
        let mut sp = spec(&a);
        sp.limits.max_messages = None;
        sp.limits.max_bytes = None;
        assert!(matches!(
            s.ensure_stream(&sp).await,
            Err(StreamError::InvalidConfig(_))
        ));
        let mut sp = spec(&a);
        sp.limits.max_age = Some(Duration::from_secs(10));
        sp.dedupe_window = Duration::from_secs(60);
        assert!(matches!(
            s.ensure_stream(&sp).await,
            Err(StreamError::InvalidConfig(_))
        ));
        s.ensure_stream(&spec(&a)).await.unwrap();
        let mut cfg = consumer_cfg(h, &a, "core");
        cfg.max_deliver = 0;
        assert!(matches!(
            s.consumer(cfg).await.err(),
            Some(StreamError::InvalidConfig(_))
        ));
    }
}

macro_rules! conformance {
    ($($name:ident),* $(,)?) => {
        mod in_process {
            $(
                #[tokio::test]
                async fn $name() {
                    let h = super::InProcHarness::new();
                    super::suite::$name(&h).await;
                }
            )*
        }
        mod jetstream {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn $name() {
                    let Some(h) = super::JsHarness::start(stringify!($name)).await else {
                        return;
                    };
                    super::suite::$name(&h).await;
                }
            )*
        }
    };
}

conformance!(
    publish_consume_ack,
    duplicate_publish_is_deduplicated,
    dedupe_window_expires,
    unacked_is_redelivered,
    durable_consumer_resumes_after_handle_drop,
    nak_redelivers,
    term_is_not_redelivered,
    max_deliver_surfaces_exhausted,
    tenant_isolation,
    ordering_per_partition,
    strict_order_with_single_in_flight,
    independent_consumers_fan_out,
    late_and_repeated_acks_are_harmless,
    progress_extends_ack_wait,
    reopen_with_new_settings_keeps_position,
    consumer_lag_stats,
    full_stream_refuses_and_recovers_after_age,
    invalid_config_rejected,
    wq_settled_messages_free_space,
    wq_exhausted_unsettled_still_counts,
    wq_wait_publish_unblocks_on_ack,
    wq_dedupe_survives_removal,
    wq_durable_resume_and_redelivery,
    wq_single_consumer_enforced,
    retention_change_refused,
    wq_age_expiry_is_reported,
    batch_publish_preserves_order,
    batch_duplicates_within_and_across_batches,
    batch_partial_failure_reporting,
    batch_larger_than_capacity_rejects_the_rest,
    batch_larger_than_capacity_waits_in_order,
    settle_all_matches_one_by_one,
    recover_in_order_redelivers_outstanding_first,
    recover_preserves_delivery_count_bound,
    recover_after_abandoned_settlement,
    incarnation_reported_and_stable,
);
