//! Behaviour specific to `InProcessStream`: clock-driven semantics and real-time waiting.

use std::sync::Arc;
use std::time::Duration;

use chrono::TimeZone;
use sfd_contracts::{ManualClock, SharedClock};
use sfd_stream::{
    ConsumerConfig, ConsumerName, EventStream, FullReason, InProcessConfig, InProcessStream,
    MessageId, OnFull, OutboundMessage, PartitionKey, PublishOutcome, RetentionLimits,
    StreamAddress, StreamError, StreamKind, StreamSpec, TenantId,
};

fn setup(config: InProcessConfig) -> (ManualClock, InProcessStream, StreamAddress) {
    let clock = ManualClock::new(chrono::Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap());
    let shared: SharedClock = Arc::new(clock.clone());
    let address = StreamAddress::new(TenantId::new("tenant_a").unwrap(), StreamKind::events());
    (clock, InProcessStream::with_config(shared, config), address)
}

fn msg(address: &StreamAddress, id: &str) -> OutboundMessage {
    OutboundMessage::new(
        address.clone(),
        PartitionKey::new("p").unwrap(),
        MessageId::new(id).unwrap(),
        id.as_bytes().to_vec(),
    )
}

fn small_spec(address: &StreamAddress) -> StreamSpec {
    let mut spec = StreamSpec::new(address.clone());
    spec.limits = RetentionLimits {
        max_age: Some(Duration::from_secs(10)),
        max_bytes: None,
        max_messages: Some(1),
        max_message_bytes: None,
    };
    spec.dedupe_window = Duration::from_secs(5);
    spec
}

#[tokio::test]
async fn wait_on_full_resumes_when_virtual_time_frees_room() {
    let (clock, stream, a) = setup(InProcessConfig {
        on_full: OnFull::Wait {
            timeout: Duration::from_secs(10),
        },
        ..Default::default()
    });
    stream.ensure_stream(&small_spec(&a)).await.unwrap();
    stream.publish(msg(&a, "evt_1")).await.unwrap();

    let s2 = stream.clone();
    let a2 = a.clone();
    let blocked = tokio::spawn(async move { s2.publish(msg(&a2, "evt_2")).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !blocked.is_finished(),
        "publish must wait while the stream is full"
    );

    clock.advance_by(chrono::Duration::seconds(11));
    let outcome = tokio::time::timeout(Duration::from_secs(2), blocked)
        .await
        .expect("publish resumed")
        .unwrap()
        .unwrap();
    assert_eq!(outcome, PublishOutcome::Stored { sequence: 2 });
    assert_eq!(stream.metrics().rejected_full, 0);
}

#[tokio::test]
async fn wait_on_full_times_out_with_full_error() {
    let (_clock, stream, a) = setup(InProcessConfig {
        on_full: OnFull::Wait {
            timeout: Duration::from_millis(50),
        },
        ..Default::default()
    });
    stream.ensure_stream(&small_spec(&a)).await.unwrap();
    stream.publish(msg(&a, "evt_1")).await.unwrap();
    let started = std::time::Instant::now();
    let err = stream.publish(msg(&a, "evt_2")).await.unwrap_err();
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(matches!(
        err,
        StreamError::Full {
            reason: FullReason::Messages,
            ..
        }
    ));
    assert_eq!(stream.metrics().rejected_full, 1);
}

#[tokio::test]
async fn full_by_bytes() {
    let (_clock, stream, a) = setup(InProcessConfig::default());
    let mut spec = StreamSpec::new(a.clone());
    spec.limits.max_messages = None;
    spec.limits.max_bytes = Some(200);
    stream.ensure_stream(&spec).await.unwrap();
    let big = |id: &str| msg(&a, id).with_headers(Default::default());
    let mut stored = 0;
    loop {
        let mut m = big(&format!("evt_{stored}"));
        m.payload = vec![b'x'; 60].into();
        match stream.publish(m).await {
            Ok(_) => stored += 1,
            Err(StreamError::Full {
                reason: FullReason::Bytes,
                ..
            }) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(stored, 2);
    assert!(stream.stream_stats(&a).await.unwrap().bytes <= 200);
}

#[tokio::test]
async fn fetch_wakes_up_on_publish() {
    let (_clock, stream, a) = setup(InProcessConfig::default());
    stream
        .ensure_stream(&StreamSpec::new(a.clone()))
        .await
        .unwrap();
    let consumer = stream
        .consumer(ConsumerConfig::new(
            a.clone(),
            ConsumerName::new("core").unwrap(),
        ))
        .await
        .unwrap();
    let waiter = tokio::spawn(async move {
        let started = std::time::Instant::now();
        let batch = consumer.fetch(Duration::from_secs(10)).await.unwrap();
        (batch.deliveries.len(), started.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    stream.publish(msg(&a, "evt_1")).await.unwrap();
    let (n, elapsed) = waiter.await.unwrap();
    assert_eq!(n, 1);
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[tokio::test]
async fn fetch_with_zero_wait_returns_immediately() {
    let (_clock, stream, a) = setup(InProcessConfig::default());
    stream
        .ensure_stream(&StreamSpec::new(a.clone()))
        .await
        .unwrap();
    let consumer = stream
        .consumer(ConsumerConfig::new(
            a.clone(),
            ConsumerName::new("core").unwrap(),
        ))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    assert!(consumer.fetch(Duration::ZERO).await.unwrap().is_empty());
    assert!(started.elapsed() < Duration::from_millis(50));
}

#[tokio::test]
async fn virtual_time_runs_faster_than_real_time() {
    let (clock, stream, a) = setup(InProcessConfig::default());
    stream
        .ensure_stream(&StreamSpec::new(a.clone()))
        .await
        .unwrap();
    stream.publish(msg(&a, "evt_1")).await.unwrap();
    let mut cfg = ConsumerConfig::new(a.clone(), ConsumerName::new("core").unwrap());
    cfg.ack_wait = Duration::from_secs(3600);
    let consumer = stream.consumer(cfg).await.unwrap();
    let d = consumer
        .fetch(Duration::ZERO)
        .await
        .unwrap()
        .deliveries
        .pop()
        .unwrap();
    d.nak(Some(Duration::from_secs(6 * 3600))).await.unwrap();
    clock.advance_by(chrono::Duration::hours(6) - chrono::Duration::seconds(1));
    assert!(consumer.fetch(Duration::ZERO).await.unwrap().is_empty());
    clock.advance_by(chrono::Duration::seconds(1));
    let b = consumer.fetch(Duration::ZERO).await.unwrap();
    assert_eq!(b.deliveries[0].delivery_count(), 2);
}

/// Age retention removing messages a consumer never received is visible in its stats.
#[tokio::test]
async fn expiry_before_ack_is_reported() {
    let (clock, stream, a) = setup(InProcessConfig::default());
    let mut spec = StreamSpec::new(a.clone());
    spec.limits.max_age = Some(Duration::from_secs(60));
    spec.dedupe_window = Duration::from_secs(30);
    stream.ensure_stream(&spec).await.unwrap();
    let consumer = stream
        .consumer(ConsumerConfig::new(
            a.clone(),
            ConsumerName::new("core").unwrap(),
        ))
        .await
        .unwrap();
    for i in 1..=3 {
        stream.publish(msg(&a, &format!("evt_{i}"))).await.unwrap();
    }
    let mut cfg = consumer.config().clone();
    cfg.max_batch = 1;
    let consumer = stream.consumer(cfg).await.unwrap();
    let d = consumer
        .fetch(Duration::ZERO)
        .await
        .unwrap()
        .deliveries
        .pop()
        .unwrap();
    d.ack().await.unwrap();
    // Second message delivered but never acked; third never delivered.
    let _unacked = consumer.fetch(Duration::ZERO).await.unwrap();
    clock.advance_by(chrono::Duration::seconds(61));
    let stats = consumer.stats().await.unwrap();
    assert_eq!(stats.lag(), 0);
    assert_eq!(stats.stream_first_sequence, 4);
    assert_eq!(stats.expired_undelivered(), 1);
    assert!(consumer.fetch(Duration::ZERO).await.unwrap().is_empty());
    let st = stream.stream_stats(&a).await.unwrap();
    assert_eq!((st.messages, st.bytes), (0, 0));
}

#[tokio::test]
async fn too_large_message_is_rejected_before_storage() {
    let (_clock, stream, a) = setup(InProcessConfig::default());
    let mut spec = StreamSpec::new(a.clone());
    spec.limits.max_message_bytes = Some(100);
    stream.ensure_stream(&spec).await.unwrap();
    let mut m = msg(&a, "evt_1");
    m.payload = vec![0; 200].into();
    assert!(matches!(
        stream.publish(m).await,
        Err(StreamError::MessageTooLarge { .. })
    ));
    assert_eq!(stream.stream_stats(&a).await.unwrap().messages, 0);
    assert_eq!(stream.metrics().publish_errors, 1);
}

#[tokio::test]
async fn incarnation_is_per_instance() {
    let (_c1, s1, a) = setup(InProcessConfig::default());
    let (_c2, s2, _) = setup(InProcessConfig::default());
    s1.ensure_stream(&StreamSpec::new(a.clone())).await.unwrap();
    s2.ensure_stream(&StreamSpec::new(a.clone())).await.unwrap();
    let i1 = s1.stream_stats(&a).await.unwrap().incarnation.unwrap();
    let i2 = s2.stream_stats(&a).await.unwrap().incarnation.unwrap();
    assert_ne!(i1, i2);
    let shared = s1.with_on_full(OnFull::Wait {
        timeout: Duration::from_secs(1),
    });
    assert_eq!(shared.stream_stats(&a).await.unwrap().incarnation, Some(i1));
}
