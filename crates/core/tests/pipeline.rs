//! End-to-end delivery-guarantee tests for the sink and the event pipeline.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use sfd_core::codec::{
    HEADER_DLQ_DELIVERY_COUNT, HEADER_DLQ_ORIGINAL_SEQUENCE, HEADER_DLQ_REASON, events_address,
};
use sfd_core::source::{EventSink, SinkError};
use sfd_core::{
    EntityActivity, EventProcessor, LatenessPolicy, Timeliness, WatermarkConfig,
    load_resume_positions,
};
use sfd_state::Store;
use sfd_stream::{EventStream, MessageId, OutboundMessage, PartitionKey, Retention};
use tokio_util::sync::CancellationToken;

fn sample_events() -> Vec<sfd_contracts::Event> {
    (0..10)
        .map(|n| {
            let src = if n % 2 == 0 { "zeek-office" } else { "okta" };
            let host = format!("host_{:03}", n % 3);
            let kind = if n % 3 == 0 {
                "network.flow"
            } else {
                "auth.login"
            };
            event(
                src,
                n,
                n as i64,
                n as i64,
                kind,
                &[("host", host.as_str()), ("user", "alice")],
            )
        })
        .collect()
}

fn by_source(events: &[sfd_contracts::Event]) -> Vec<sfd_core::source::EventBatch> {
    let mut batches = Vec::new();
    for src in ["zeek-office", "okta"] {
        let evs: Vec<_> = events
            .iter()
            .filter(|e| e.source_id.as_str() == src)
            .cloned()
            .collect();
        batches.push(batch(src, evs, Some(1)));
    }
    batches
}

#[tokio::test]
async fn happy_path_processes_once_and_is_durable() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    let events = sample_events();
    let mut accepted = 0;
    for b in by_source(&events) {
        let r = sink.accept(b).await.unwrap();
        assert_eq!(r.duplicates, 0);
        accepted += r.accepted;
    }
    assert_eq!(accepted, 10);

    let mut p = h.pipeline(vec![]).await;
    let report = p.run_until_idle(10).await.unwrap();
    assert_eq!(report.processed, 10);
    assert_eq!(report.duplicates, 0);

    let m = h.metrics.snapshot();
    assert_eq!(m.sink_accepted, 10);
    assert_eq!(m.checkpoints_written, 2);
    assert_eq!(m.events_processed, 10);
    assert_eq!(m.acks, 10);
    assert_eq!(m.duplicates_skipped + m.dead_lettered + m.late_events, 0);
    assert_eq!(m.naks, 0);
    assert_eq!(m.consumer_lag, 0);
    let stats = h.consumer_stats().await;
    assert_eq!(stats.lag(), 0, "everything acked");
    assert_eq!(
        events_in_stream(&h).await,
        0,
        "acked messages left the work queue"
    );

    let other = Store::open(h.store.path(), h.shared_clock.clone())
        .await
        .unwrap();
    let positions = load_resume_positions(&other, &tenant(), &source("okta"))
        .await
        .unwrap();
    assert_eq!(positions.len(), 1);
    assert_eq!(positions[0].partition, "p0");
    assert_eq!(positions[0].value, 1u64.to_be_bytes().to_vec());
    let alice = EntityActivity::new()
        .get(
            &mut other.read().await.unwrap(),
            &tenant(),
            &entity("user", "alice"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice.event_count, 10);
    assert_eq!(alice.first_seen, Some(at(0)));
    assert_eq!(alice.last_seen, Some(at(9)));
    assert_eq!(alice.kinds.get("network.flow"), Some(&4));
    assert_eq!(alice.kinds.get("auth.login"), Some(&6));
    assert_eq!(
        namespace_digest_of(&other, EntityActivity::NAMESPACE).await,
        h.entity_digest().await
    );
    for seq in 1..=10 {
        assert!(h.is_committed_seq(seq).await, "sequence {seq}");
    }
    assert_eq!(h.metrics.snapshot().id_dedupe_rows, 0);
}

async fn namespace_digest_of(store: &Store, ns: &str) -> String {
    sfd_core::namespace_digest(store, &tenant(), ns)
        .await
        .unwrap()
}

#[tokio::test]
async fn crash_after_commit_before_ack_redelivers_and_skips() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    for b in by_source(&sample_events()) {
        sink.accept(b).await.unwrap();
    }

    h.faults.drop_acks.store(true, Ordering::SeqCst);
    let mut first = h.pipeline(vec![]).await;
    let r = first.step().await.unwrap();
    assert_eq!((r.processed, r.commits), (10, 1));
    assert_eq!(h.faults.dropped_acks.load(Ordering::SeqCst), 10);
    let entity_digest = h.entity_digest().await;
    let watermark_digest = h.watermark_digest().await;
    assert_eq!(
        h.consumer_stats().await.ack_pending,
        10,
        "broker never saw the acks"
    );
    drop(first);

    h.faults.drop_acks.store(false, Ordering::SeqCst);
    h.expire_ack_wait();
    let recorder = Arc::new(Recorder::default());
    let mut second = h.pipeline(vec![recorder.clone()]).await;
    let r = second.run_until_idle(10).await.unwrap();
    assert_eq!(r.fetched, 10, "whole batch redelivered");
    assert_eq!(r.duplicates, 10, "every redelivery skipped by ProcessedIds");
    assert_eq!(r.processed, 0);
    assert!(
        recorder.events.lock().unwrap().is_empty(),
        "no processor saw a committed event twice"
    );

    assert_eq!(
        h.entity_digest().await,
        entity_digest,
        "detector state unchanged"
    );
    assert_eq!(h.watermark_digest().await, watermark_digest);
    assert_eq!(h.stream.metrics().redelivered, 10);
    let m = h.metrics.snapshot();
    assert_eq!(m.events_processed, 10);
    assert_eq!(m.duplicates_skipped, 10);
    assert_eq!(h.consumer_stats().await.lag(), 0, "redeliveries acked");
}

#[tokio::test]
async fn crash_before_commit_persists_nothing_and_processes_once() {
    let events = sample_events();
    let reference = reference_digests(by_source(&events)).await;

    let h = Harness::new().await;
    let sink = h.sink().await;
    for b in by_source(&events) {
        sink.accept(b).await.unwrap();
    }
    let blocking = Arc::new(Blocking {
        entered: tokio::sync::Notify::new(),
    });
    let mut first = h.pipeline(vec![blocking.clone()]).await;
    let crashed = tokio::time::timeout(Duration::from_millis(200), first.step()).await;
    assert!(crashed.is_err(), "step was cut off");
    drop(first);

    assert_eq!(h.kv_len(EntityActivity::NAMESPACE).await, 0);
    assert_eq!(h.kv_len(MARKER_NAMESPACE).await, 0);
    assert_eq!(
        h.kv_len(&sfd_core::WatermarkTracker::namespace_for(CONSUMER))
            .await,
        0
    );
    for seq in 1..=10 {
        assert!(
            !h.is_committed_seq(seq).await,
            "no committed position survived"
        );
    }
    assert_eq!(h.consumer_stats().await.ack_pending, 10, "nothing acked");

    h.expire_ack_wait();
    let mut second = h.pipeline(vec![]).await;
    let r = second.run_until_idle(10).await.unwrap();
    assert_eq!(r.processed, 10);
    assert_eq!(r.duplicates, 0);
    assert_eq!(h.metrics.snapshot().events_processed, 10);
    assert_eq!(
        (h.entity_digest().await, h.watermark_digest().await),
        reference
    );
}

#[tokio::test]
async fn processor_error_rolls_back_everything_then_retry_matches_reference() {
    let events = sample_events();
    let reference = reference_digests(by_source(&events)).await;

    let h = Harness::new().await;
    let sink = h.sink().await;
    for b in by_source(&events) {
        sink.accept(b).await.unwrap();
    }
    let failing = Arc::new(Failing::new([events[6].event_id.clone()], 1));
    let mut p = h.pipeline(vec![failing.clone()]).await;

    let r = p.step().await.unwrap();
    assert_eq!((r.failures, r.commits, r.processed), (1, 0, 0));
    assert_eq!(
        h.kv_len(EntityActivity::NAMESPACE).await,
        0,
        "processor state rolled back"
    );
    assert_eq!(h.kv_len(MARKER_NAMESPACE).await, 0);
    assert_eq!(
        h.kv_len(p.watermark_namespace()).await,
        0,
        "watermark state rolled back"
    );
    assert!(
        p.watermarks().partitions().next().is_none(),
        "in-memory watermarks too"
    );
    for seq in 1..=10 {
        assert!(!h.is_committed_seq(seq).await, "dedupe state rolled back");
    }
    let m = h.metrics.snapshot();
    assert_eq!(
        (m.processing_failures, m.naks, m.events_processed),
        (1, 10, 0)
    );

    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!(r.processed, 10);
    assert_eq!(r.failures, 0);
    assert_eq!(failing.failures.load(Ordering::SeqCst), 1);
    assert_eq!(
        (h.entity_digest().await, h.watermark_digest().await),
        reference
    );
    let m = h.metrics.snapshot();
    assert_eq!(m.events_processed, 10);
    assert_eq!(m.duplicates_skipped, 0);
}

#[tokio::test]
async fn duplicate_publish_within_and_beyond_dedupe_window_updates_state_once() {
    let h = Harness::with_config(|c| c.id_dedupe_default = Some(Duration::from_secs(3600))).await;
    let sink = h.sink().await;
    let e = event("okta", 1, 0, 0, "auth.login", &[("user", "bob")]);

    let r = sink
        .accept(batch("okta", vec![e.clone()], None))
        .await
        .unwrap();
    assert_eq!((r.accepted, r.duplicates), (1, 0));
    let r = sink
        .accept(batch("okta", vec![e.clone()], None))
        .await
        .unwrap();
    assert_eq!((r.accepted, r.duplicates), (0, 1));
    h.clock.advance_by(
        chrono::Duration::from_std(h.config.events_stream.dedupe_window).unwrap()
            + chrono::Duration::seconds(1),
    );
    let r = sink
        .accept(batch("okta", vec![e.clone()], None))
        .await
        .unwrap();
    assert_eq!((r.accepted, r.duplicates), (1, 0));
    let stats = h
        .stream
        .stream_stats(&events_address(&tenant()))
        .await
        .unwrap();
    assert_eq!(stats.messages, 2);

    let mut p = h.pipeline(vec![]).await;
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!((r.processed, r.duplicates), (1, 1));
    let bob = EntityActivity::new()
        .get(
            &mut h.store.read().await.unwrap(),
            &tenant(),
            &entity("user", "bob"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bob.event_count, 1);
    let m = h.metrics.snapshot();
    assert_eq!((m.sink_accepted, m.sink_duplicates), (2, 1));
    assert_eq!((m.events_processed, m.duplicates_skipped), (1, 1));
}

#[tokio::test]
async fn sink_crash_between_publish_and_checkpoint() {
    let h = Harness::with_config(|c| c.id_dedupe_default = Some(Duration::from_secs(3600))).await;
    let events: Vec<_> = (0..4)
        .map(|n| event("okta", n, n as i64, 0, "auth.login", &[("user", "carol")]))
        .collect();

    // A sink whose store "dies" after the publishes: the checkpoint write cannot happen.
    let doomed = Store::open(h.store.path(), h.shared_clock.clone())
        .await
        .unwrap();
    let sink = h.sink_with_store(doomed.clone()).await;
    doomed.close().await;
    let err = sink
        .accept(batch("okta", events.clone(), Some(4)))
        .await
        .unwrap_err();
    assert!(matches!(err, SinkError::Unavailable(_)), "{err:?}");
    assert!(err.is_retryable());
    assert!(
        load_resume_positions(&h.store, &tenant(), &source("okta"))
            .await
            .unwrap()
            .is_empty(),
        "position not advanced"
    );
    let stats = h
        .stream
        .stream_stats(&events_address(&tenant()))
        .await
        .unwrap();
    assert_eq!(stats.messages, 4, "the events themselves are durable");

    let mut p = h.pipeline(vec![]).await;
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 4);
    let digest = h.entity_digest().await;

    h.clock.advance_by(chrono::Duration::minutes(5));
    let sink = h.sink().await;
    let r = sink
        .accept(batch("okta", events.clone(), Some(4)))
        .await
        .unwrap();
    assert_eq!(r.accepted, 4);
    let positions = load_resume_positions(&h.store, &tenant(), &source("okta"))
        .await
        .unwrap();
    assert_eq!(positions[0].value, 4u64.to_be_bytes().to_vec());

    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!((r.processed, r.duplicates), (0, 4), "no double processing");
    assert_eq!(h.entity_digest().await, digest);
    let m = h.metrics.snapshot();
    assert_eq!(m.sink_unavailable, 1);
    assert_eq!(m.events_processed, 4);
}

#[tokio::test]
async fn full_stream_is_overload_then_accepts_once_the_consumer_catches_up() {
    let h = Harness::with_config(|c| {
        c.events_stream.limits.max_messages = Some(4);
    })
    .await;
    assert_eq!(h.config.events_stream.retention, Retention::WorkQueue);
    let sink = h.sink().await;
    let first: Vec<_> = (0..3)
        .map(|n| event("okta", n, n as i64, 0, "auth.login", &[("user", "dave")]))
        .collect();
    let second: Vec<_> = (3..6)
        .map(|n| event("okta", n, n as i64, 0, "auth.login", &[("user", "dave")]))
        .collect();
    sink.accept(batch("okta", first, Some(3))).await.unwrap();
    let err = sink
        .accept(batch("okta", second.clone(), Some(6)))
        .await
        .unwrap_err();
    assert!(matches!(err, SinkError::Overloaded(_)), "{err:?}");
    assert_eq!(
        load_resume_positions(&h.store, &tenant(), &source("okta"))
            .await
            .unwrap()[0]
            .value,
        3u64.to_be_bytes().to_vec(),
        "position of the refused batch not written"
    );
    assert_eq!(h.stream.metrics().rejected_full, 2);
    assert_eq!(
        h.metrics.snapshot().sink_out_of_order,
        0,
        "the failures were a suffix"
    );
    assert_eq!(
        events_in_stream(&h).await,
        4,
        "nothing lost, nothing evicted"
    );

    let mut p = h.pipeline(vec![]).await;
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 4);
    assert_eq!(events_in_stream(&h).await, 0);

    let r = sink
        .accept(batch("okta", second.clone(), Some(6)))
        .await
        .unwrap();
    assert_eq!((r.accepted, r.duplicates), (2, 1));
    assert_eq!(
        load_resume_positions(&h.store, &tenant(), &source("okta"))
            .await
            .unwrap()[0]
            .value,
        6u64.to_be_bytes().to_vec()
    );
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!((r.processed, r.duplicates), (2, 0));
    let dave = EntityActivity::new()
        .get(
            &mut h.store.read().await.unwrap(),
            &tenant(),
            &entity("user", "dave"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dave.event_count, 6, "every event exactly once");
    assert_eq!(events_in_stream(&h).await, 0);
    let m = h.metrics.snapshot();
    assert_eq!(m.sink_overloaded, 1);
    assert_eq!(m.events_processed, 6);
    assert_eq!(m.retention_gap_messages, 0);
}

async fn events_in_stream(h: &Harness) -> u64 {
    h.stream
        .stream_stats(&events_address(&tenant()))
        .await
        .unwrap()
        .messages
}

#[tokio::test]
async fn messages_expiring_unprocessed_are_counted_as_retention_gap() {
    let h = Harness::with_config(|c| {
        c.events_stream.limits.max_age = Some(Duration::from_secs(3600));
        c.dedupe_horizon = Duration::from_secs(3600);
    })
    .await;
    let sink = h.sink().await;
    let mut p = h.pipeline(vec![]).await;
    sink.accept(batch(
        "okta",
        vec![event("okta", 0, 0, 0, "auth.login", &[("user", "gus")])],
        None,
    ))
    .await
    .unwrap();
    p.run_until_idle(10).await.unwrap();
    drop(p);

    let lost: Vec<_> = (1..4)
        .map(|n| event("okta", n, n as i64, 0, "auth.login", &[("user", "gus")]))
        .collect();
    sink.accept(batch("okta", lost, None)).await.unwrap();
    h.clock.advance_by(chrono::Duration::seconds(3601));
    let later: Vec<_> = (4..6)
        .map(|n| event("okta", n, 3601, 3601, "auth.login", &[("user", "gus")]))
        .collect();
    sink.accept(batch("okta", later, None)).await.unwrap();

    let mut p = h.pipeline(vec![]).await;
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!(r.processed, 2);
    let m = h.metrics.snapshot();
    assert_eq!(m.retention_gap_messages, 3, "{m:?}");
    assert_eq!(m.events_processed, 3);
    assert_eq!(events_in_stream(&h).await, 0);
}

#[tokio::test]
async fn sustained_ingestion_beyond_stream_capacity_loses_nothing() {
    const TOTAL: u64 = 600;
    let h = Harness::with_config(|c| {
        c.events_stream.limits.max_messages = Some(20);
        c.max_batch = 8;
        c.max_ack_pending = 8;
        c.fetch_wait = Duration::from_millis(2);
    })
    .await;
    let sink = h.sink().await;
    let mut p = h.pipeline(vec![]).await;
    let token = CancellationToken::new();
    let pipeline = tokio::spawn({
        let token = token.clone();
        async move {
            let r = p.run(token).await;
            (p, r)
        }
    });

    let sources = ["zeek-office", "okta", "cloudtrail"];
    let mut next = [0u64; 3];
    let mut sent = 0u64;
    let mut overloaded = 0u64;
    let mut turn = 0usize;
    let feed = async {
        while sent < TOTAL {
            let s = turn % 3;
            turn += 1;
            if next[s] * 3 >= TOTAL {
                continue;
            }
            let src = sources[s];
            let events: Vec<_> = (0..7)
                .map(|i| next[s] + i)
                .take_while(|n| *n * 3 < TOTAL)
                .map(|n| {
                    let host = format!("host_{}", n % 5);
                    event(
                        src,
                        n,
                        n as i64,
                        0,
                        "network.flow",
                        &[("host", host.as_str())],
                    )
                })
                .collect();
            let n = events.len() as u64;
            let b = batch(src, events, Some(next[s] + n));
            loop {
                match sink.accept(b.clone()).await {
                    Ok(_) => break,
                    Err(SinkError::Overloaded(_)) => {
                        overloaded += 1;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
            next[s] += n;
            sent += n;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), feed)
        .await
        .expect("ingestion stalled");
    tokio::time::timeout(Duration::from_secs(60), async {
        while h.metrics.snapshot().events_processed < TOTAL {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("pipeline stalled");
    token.cancel();
    let (_p, r) = pipeline.await.unwrap();
    r.unwrap();

    assert!(
        overloaded > 0,
        "the test must actually exceed the stream's capacity"
    );
    let m = h.metrics.snapshot();
    assert_eq!(m.events_processed, TOTAL, "{m:?}");
    assert_eq!(
        m.sink_accepted, TOTAL,
        "re-sent parts deduplicated at publish"
    );
    assert_eq!(m.duplicates_skipped, 0);
    assert_eq!(
        m.dead_lettered + m.dead_letter_failures + m.retention_gap_messages,
        0
    );
    assert_eq!(events_in_stream(&h).await, 0, "work queue drained");
    assert_eq!(h.consumer_stats().await.lag(), 0);
    let mut conn = h.store.read().await.unwrap();
    let mut total = 0;
    for i in 0..5 {
        let host = format!("host_{i}");
        total += EntityActivity::new()
            .get(&mut conn, &tenant(), &entity("host", &host))
            .await
            .unwrap()
            .unwrap()
            .event_count;
    }
    assert_eq!(total, TOTAL);
    for (s, src) in sources.iter().enumerate() {
        let pos = load_resume_positions(&h.store, &tenant(), &source(src))
            .await
            .unwrap();
        assert_eq!(pos[0].value, next[s].to_be_bytes().to_vec());
    }
}

#[tokio::test]
async fn sink_handles_every_batch_shape() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    let pos = |src: &str| {
        let h = &h;
        let src = source(src);
        async move {
            load_resume_positions(&h.store, &tenant(), &src)
                .await
                .unwrap()
                .first()
                .map(|p| p.value.clone())
        }
    };
    let ev = |n: u64| event("okta", n, n as i64, 0, "auth.login", &[("user", "hal")]);

    let r = sink
        .accept(batch("okta", vec![ev(0), ev(1)], Some(2)))
        .await
        .unwrap();
    assert_eq!((r.accepted, r.duplicates), (2, 0));
    assert_eq!(pos("okta").await, Some(2u64.to_be_bytes().to_vec()));
    let r = sink.accept(batch("okta", vec![ev(2)], None)).await.unwrap();
    assert_eq!((r.accepted, r.duplicates), (1, 0));
    assert_eq!(
        pos("okta").await,
        Some(2u64.to_be_bytes().to_vec()),
        "unchanged"
    );
    let r = sink.accept(batch("okta", vec![], Some(9))).await.unwrap();
    assert_eq!((r.accepted, r.duplicates), (0, 0));
    let other = Store::open(h.store.path(), h.shared_clock.clone())
        .await
        .unwrap();
    assert_eq!(
        load_resume_positions(&other, &tenant(), &source("okta"))
            .await
            .unwrap()[0]
            .value,
        9u64.to_be_bytes().to_vec(),
        "durable"
    );
    // ... also for a source that never sent an event
    let r = sink
        .accept(batch("cloudtrail", vec![], Some(5)))
        .await
        .unwrap();
    assert_eq!((r.accepted, r.duplicates), (0, 0));
    assert_eq!(pos("cloudtrail").await, Some(5u64.to_be_bytes().to_vec()));
    let r = sink.accept(batch("okta", vec![], None)).await.unwrap();
    assert_eq!((r.accepted, r.duplicates), (0, 0));
    assert_eq!(pos("okta").await, Some(9u64.to_be_bytes().to_vec()));

    assert_eq!(events_in_stream(&h).await, 3);
    let m = h.metrics.snapshot();
    assert_eq!((m.sink_accepted, m.checkpoints_written), (3, 3));
    assert_eq!(m.sink_rejected, 0);
    let mut p = h.pipeline(vec![]).await;
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 3);
}

#[tokio::test]
async fn config_validation() {
    let h = Harness::new().await;
    let try_config = |adjust: &dyn Fn(&mut sfd_core::PipelineConfig)| {
        let mut c = h.config.clone();
        adjust(&mut c);
        c.validate()
    };
    assert!(try_config(&|_| {}).is_ok());
    assert!(try_config(&|c| c.dedupe_horizon = Duration::from_secs(60)).is_err());
    assert!(try_config(&|c| c.events_stream.limits.max_age = None).is_ok());
    // The dead-letter stream must keep history.
    assert!(try_config(&|c| c.dead_letter_stream.retention = Retention::WorkQueue).is_err());
    assert!(try_config(&|c| c.max_ack_pending = c.max_batch - 1).is_err());
}

#[tokio::test]
async fn lateness_idle_gaps_and_restart() {
    let policy = LatenessPolicy {
        allowed_lateness: Duration::from_secs(60),
        idle_timeout: Some(Duration::from_secs(300)),
    };
    let h = Harness::with_config(|c| {
        c.watermarks = WatermarkConfig {
            default: policy,
            ..WatermarkConfig::default()
        };
    })
    .await;
    let sink = h.sink().await;
    let recorder = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![recorder.clone()]).await;

    let times = [100, 50, 90, 41, 40, 120, 59];
    let events: Vec<_> = times
        .iter()
        .enumerate()
        .map(|(i, s)| {
            event(
                "zeek-office",
                i as u64,
                *s,
                0,
                "network.flow",
                &[("host", "h1")],
            )
        })
        .collect();
    sink.accept(batch("zeek-office", events.clone(), None))
        .await
        .unwrap();
    p.run_until_idle(10).await.unwrap();
    let seen: Vec<_> = recorder
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|c| (c.event.event_time, c.timeliness, c.watermark))
        .collect();
    use Timeliness::*;
    assert_eq!(
        seen,
        vec![
            (at(100), OnTime, None),
            (at(50), OnTime, Some(at(40))),
            (at(90), OnTime, Some(at(40))),
            (at(41), OnTime, Some(at(40))),
            (at(40), OnTime, Some(at(40))),
            (at(120), OnTime, Some(at(40))),
            (at(59), Late, Some(at(60))),
        ]
    );
    assert_eq!(h.metrics.snapshot().late_events, 1);

    let mut correction = event(
        "zeek-office",
        100,
        45,
        10,
        "network.flow",
        &[("host", "h1")],
    );
    correction.corrects = Some(events[0].event_id.clone());
    sink.accept(batch("zeek-office", vec![correction], None))
        .await
        .unwrap();
    p.run_until_idle(10).await.unwrap();
    {
        let evs = recorder.events.lock().unwrap();
        let last = evs.last().unwrap();
        assert!(last.is_correction() && last.is_late());
    }
    assert_eq!(h.metrics.snapshot().corrections, 1);

    h.clock.advance_to(at(309));
    p.run_until_idle(10).await.unwrap();
    assert!(recorder.gaps.lock().unwrap().is_empty(), "not yet");
    h.clock.advance_to(at(310));
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!(r.gaps, 1);
    let gap = recorder.gaps.lock().unwrap()[0].clone();
    assert!(gap.is_open());
    assert_eq!(gap.source_id, source("zeek-office"));
    assert_eq!(gap.last_ingest_time, at(10));
    assert_eq!(gap.idle_deadline, at(310));
    assert_eq!(
        (gap.watermark_before, gap.watermark_after),
        (at(60), at(120))
    );
    assert_eq!(h.metrics.snapshot().data_gaps, 1);
    assert_eq!(
        p.watermarks()
            .get(&source("zeek-office"))
            .unwrap()
            .watermark,
        at(420)
    );
    assert_eq!(r.idle_flushes, 1);
    h.clock.advance_to(at(900));
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!((r.gaps, r.idle_flushes), (0, 1));
    let before_restart = p.watermarks().get(&source("zeek-office")).cloned().unwrap();
    assert_eq!(before_restart.watermark, at(1010));
    drop(p);

    let recorder2 = Arc::new(Recorder::default());
    let mut p2 = h.pipeline(vec![recorder2.clone()]).await;
    assert_eq!(
        p2.watermarks().get(&source("zeek-office")),
        Some(&before_restart)
    );
    let resumed = vec![
        event(
            "zeek-office",
            200,
            119,
            900,
            "network.flow",
            &[("host", "h1")],
        ),
        event(
            "zeek-office",
            201,
            130,
            900,
            "network.flow",
            &[("host", "h1")],
        ),
    ];
    sink.accept(batch("zeek-office", resumed, None))
        .await
        .unwrap();
    p2.run_until_idle(10).await.unwrap();
    let evs = recorder2.events.lock().unwrap().clone();
    assert_eq!(
        evs[0].timeliness, Late,
        "behind the restored (flushed) watermark"
    );
    assert_eq!(evs[0].watermark, Some(at(1010)));
    assert_eq!(evs[1].timeliness, Late, "130 is behind 1010 too");
    let gaps = recorder2.gaps.lock().unwrap().clone();
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps[0].resumed_at,
        Some(at(900)),
        "gap closed by the restored state"
    );
    assert_eq!(gaps[0].idle_deadline, gap.idle_deadline);
    let m = h.metrics.snapshot();
    assert_eq!((m.data_gaps, m.data_gaps_closed, m.late_events), (1, 1, 4));
}

#[tokio::test]
async fn determinism_across_batching_and_redeliveries() {
    let mut events = Vec::new();
    for n in 0..60u64 {
        let src = ["zeek-office", "okta", "cloudtrail"][(n % 3) as usize];
        let jitter = [0i64, -30, 15, -200, 5][(n % 5) as usize];
        let kinds = ["network.flow", "auth.login", "auth.logout", "api.call"];
        let host = format!("host_{}", n % 7);
        let user = format!("user_{}", n % 4);
        let mut e = event(
            src,
            n,
            (n as i64) * 10 + jitter,
            n as i64,
            kinds[(n % 4) as usize],
            &[("host", host.as_str()), ("user", user.as_str())],
        );
        if n == 42 {
            let corrected: &sfd_contracts::Event = &events[3];
            e.corrects = Some(corrected.event_id.clone());
        }
        events.push(e);
    }
    let batches = |size: usize, dup: bool| {
        let mut out = Vec::new();
        for src in ["zeek-office", "okta", "cloudtrail"] {
            let evs: Vec<_> = events
                .iter()
                .filter(|e| e.source_id.as_str() == src)
                .cloned()
                .collect();
            for chunk in evs.chunks(size) {
                out.push(batch(src, chunk.to_vec(), None));
                if dup {
                    out.push(batch(src, chunk[..1].to_vec(), None));
                }
            }
        }
        out
    };

    let a = Harness::with_config(|c| {
        c.max_batch = 5;
        c.max_ack_pending = 5;
    })
    .await;
    let sink = a.sink().await;
    for b in batches(7, false) {
        sink.accept(b).await.unwrap();
    }
    let mut pa = a.pipeline(vec![]).await;
    pa.run_until_idle(1000).await.unwrap();
    assert_eq!(a.metrics.snapshot().events_processed, 60);

    let b = Harness::with_config(|c| {
        c.max_batch = 16;
        c.max_ack_pending = 16;
    })
    .await;
    let sink = b.sink().await;
    for bt in batches(3, true) {
        sink.accept(bt).await.unwrap();
    }
    b.faults.drop_acks.store(true, Ordering::SeqCst);
    let mut pb = b.pipeline(vec![]).await;
    assert_eq!(pb.step().await.unwrap().processed, 16);
    drop(pb);
    b.faults.drop_acks.store(false, Ordering::SeqCst);
    b.expire_ack_wait();
    let failing: Arc<dyn EventProcessor> = Arc::new(Failing::new([events[31].event_id.clone()], 2));
    let mut pb = b.pipeline(vec![failing]).await;
    pb.run_until_idle(1000).await.unwrap();
    let mb = b.metrics.snapshot();
    assert_eq!(mb.events_processed, 60);
    assert!(mb.duplicates_skipped >= 16, "{mb:?}");
    assert!(mb.processing_failures >= 1, "{mb:?}");
    assert!(b.stream.metrics().redelivered >= 16);

    assert_eq!(a.entity_digest().await, b.entity_digest().await);
    assert_eq!(a.watermark_digest().await, b.watermark_digest().await);

    let reference = reference_digests(batches(100, false)).await;
    assert_eq!(
        (a.entity_digest().await, a.watermark_digest().await),
        reference
    );
}

#[tokio::test]
async fn poison_messages_are_dead_lettered_terminated_and_counted() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    let p_events: Vec<_> = (0..3)
        .map(|n| event("okta", n, n as i64, 0, "auth.login", &[("user", "erin")]))
        .collect();
    let address = events_address(&tenant());
    h.stream
        .publish(OutboundMessage::new(
            address.clone(),
            PartitionKey::new("okta").unwrap(),
            MessageId::new("garbage-1").unwrap(),
            &b"{not json"[..],
        ))
        .await
        .unwrap();
    sink.accept(batch("okta", p_events.clone(), None))
        .await
        .unwrap();

    let failing = Arc::new(Failing::new([p_events[1].event_id.clone()], u32::MAX));
    h.faults.fail_dead_letter.store(true, Ordering::SeqCst);
    let mut p = h.pipeline(vec![failing.clone()]).await;
    p.step().await.unwrap();
    let m = h.metrics.snapshot();
    assert_eq!(m.dead_letter_failures, 1);
    assert_eq!(m.dead_lettered, 0);
    h.faults.fail_dead_letter.store(false, Ordering::SeqCst);

    for _ in 0..5 {
        p.run_until_idle(20).await.unwrap();
        h.expire_ack_wait();
    }
    p.run_until_idle(20).await.unwrap();

    let m = h.metrics.snapshot();
    assert_eq!(m.dead_lettered, 2, "{m:?}");
    assert_eq!(m.poison_undecodable, 1);
    assert_eq!(m.poison_exhausted, 1);
    assert_eq!(m.events_processed, 2, "the good events got through");
    let erin = EntityActivity::new()
        .get(
            &mut h.store.read().await.unwrap(),
            &tenant(),
            &entity("user", "erin"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        erin.event_count, 2,
        "the failing event never applied, the others did"
    );
    assert_eq!(
        h.consumer_stats().await.lag(),
        0,
        "poison terminated, nothing pending"
    );

    let dlq = h.dead_letters().await;
    assert_eq!(dlq.len(), 2);
    let undecodable = dlq
        .iter()
        .find(|m| m.headers.get(HEADER_DLQ_REASON) == Some("undecodable"))
        .expect("undecodable dead letter");
    assert_eq!(undecodable.payload.as_ref(), b"{not json");
    assert_eq!(
        undecodable.headers.get(HEADER_DLQ_ORIGINAL_SEQUENCE),
        Some("1")
    );
    assert_eq!(
        undecodable.headers.get(HEADER_DLQ_DELIVERY_COUNT),
        Some("2")
    );
    let exhausted = dlq
        .iter()
        .find(|m| m.headers.get(HEADER_DLQ_REASON) == Some("max_deliver_exhausted"))
        .expect("exhausted dead letter");
    assert_eq!(exhausted.message_id.as_str(), "dlq:detectors:3");
    assert_eq!(exhausted.headers.get(HEADER_DLQ_DELIVERY_COUNT), Some("4"));

    sink.accept(batch(
        "okta",
        vec![event("okta", 9, 9, 0, "auth.login", &[("user", "erin")])],
        None,
    ))
    .await
    .unwrap();
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 1);
}

#[tokio::test]
async fn shutdown_abandons_in_flight_batch_uncommitted_and_unacked() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    for b in by_source(&sample_events()) {
        sink.accept(b).await.unwrap();
    }
    let blocking = Arc::new(Blocking {
        entered: tokio::sync::Notify::new(),
    });
    let mut p = h.pipeline(vec![blocking.clone()]).await;
    let token = CancellationToken::new();
    let run = tokio::spawn({
        let token = token.clone();
        async move {
            let r = p.run(token).await;
            (p, r)
        }
    });
    blocking.entered.notified().await;
    token.cancel();
    let (p, r) = run.await.unwrap();
    r.unwrap();
    drop(p);

    assert_eq!(h.metrics.snapshot().batches_abandoned, 1);
    assert_eq!(h.kv_len(EntityActivity::NAMESPACE).await, 0, "uncommitted");
    assert_eq!(h.kv_len(MARKER_NAMESPACE).await, 0);
    assert_eq!(h.consumer_stats().await.ack_pending, 10, "unacked");
    assert_eq!(h.metrics.snapshot().acks, 0);

    h.expire_ack_wait();
    let mut config = h.config.clone();
    config.fetch_wait = Duration::from_millis(5);
    let mut p = sfd_core::EventPipeline::new(
        config,
        h.dyn_stream(),
        h.store.clone(),
        h.shared_clock.clone(),
        vec![Arc::new(EntityActivity::new())],
        Arc::clone(&h.metrics),
    )
    .await
    .unwrap();
    let token = CancellationToken::new();
    let cancel = token.clone();
    let handle = tokio::spawn(async move {
        let r = p.run(token).await;
        (p, r)
    });
    while h.metrics.snapshot().events_processed < 10 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    cancel.cancel();
    let (_p, r) = handle.await.unwrap();
    r.unwrap();
    assert_eq!(h.metrics.snapshot().events_processed, 10);
    assert_eq!(h.consumer_stats().await.lag(), 0);
}

#[tokio::test]
async fn expired_processed_ids_are_pruned() {
    let h = Harness::with_config(|c| {
        c.id_dedupe_default = Some(Duration::from_secs(3600));
        c.events_stream.limits.max_age = Some(Duration::from_secs(3600));
        c.dedupe_horizon = Duration::from_secs(3600);
        c.prune_every = 1;
        c.prune_limit = 1;
    })
    .await;
    let sink = h.sink().await;
    let old: Vec<_> = (0..3)
        .map(|n| event("okta", n, n as i64, 0, "auth.login", &[("user", "fay")]))
        .collect();
    sink.accept(batch("okta", old.clone(), None)).await.unwrap();
    let mut p = h.pipeline(vec![]).await;
    p.run_until_idle(10).await.unwrap();
    assert!(h.is_processed(&old[0].event_id).await);

    h.clock.advance_by(chrono::Duration::seconds(3601));
    let fresh = event("okta", 10, 3601, 3601, "auth.login", &[("user", "fay")]);
    sink.accept(batch("okta", vec![fresh.clone()], None))
        .await
        .unwrap();
    p.run_until_idle(10).await.unwrap();
    for e in &old {
        assert!(!h.is_processed(&e.event_id).await, "expired row pruned");
    }
    assert!(h.is_processed(&fresh.event_id).await, "live row kept");
}

#[tokio::test]
async fn stored_state_encoding_is_pinned() {
    let h = Harness::with_config(|c| {
        c.watermarks = WatermarkConfig {
            default: LatenessPolicy {
                allowed_lateness: Duration::from_secs(60),
                idle_timeout: Some(Duration::from_secs(300)),
            },
            ..WatermarkConfig::default()
        };
    })
    .await;
    let sink = h.sink().await;
    let mut p = h.pipeline(vec![]).await;
    let zeek: Vec<_> = [(0, 100), (1, 30), (2, 120)]
        .iter()
        .map(|(n, t)| event("zeek-office", *n, *t, 5, "network.flow", &[("host", "h1")]))
        .collect();
    sink.accept(batch("zeek-office", zeek, None)).await.unwrap();
    sink.accept(batch(
        "okta",
        vec![event(
            "okta",
            0,
            7,
            9,
            "auth.login",
            &[("user", "ida"), ("host", "h1")],
        )],
        None,
    ))
    .await
    .unwrap();
    p.run_until_idle(10).await.unwrap();
    h.clock.advance_to(at(400));
    p.run_until_idle(10).await.unwrap();

    let wm_ns = sfd_core::WatermarkTracker::namespace_for(CONSUMER);
    assert_eq!(
        raw_kv(&h, &wm_ns, "okta").await,
        r#"{"last_ingest_time":"2026-12-12T06:00:09.000000000Z","max_event_time":"2026-12-12T06:00:07.000000000Z","open_gap":{"idle_deadline":"2026-12-12T06:05:09.000000000Z","last_event_time":"2026-12-12T06:00:07.000000000Z","last_ingest_time":"2026-12-12T06:00:09.000000000Z","watermark_after":"2026-12-12T06:00:07.000000000Z","watermark_before":"2026-12-12T05:59:07.000000000Z"},"v":1,"watermark":"2026-12-12T06:08:31.000000000Z"}"#
    );
    assert_eq!(
        raw_kv(&h, &wm_ns, "zeek-office").await,
        r#"{"last_ingest_time":"2026-12-12T06:00:05.000000000Z","max_event_time":"2026-12-12T06:02:00.000000000Z","open_gap":{"idle_deadline":"2026-12-12T06:05:05.000000000Z","last_event_time":"2026-12-12T06:02:00.000000000Z","last_ingest_time":"2026-12-12T06:00:05.000000000Z","watermark_after":"2026-12-12T06:02:00.000000000Z","watermark_before":"2026-12-12T06:01:00.000000000Z"},"v":1,"watermark":"2026-12-12T06:08:31.000000000Z"}"#
    );
    assert_eq!(
        raw_kv(&h, EntityActivity::NAMESPACE, "host/h1").await,
        r#"{"corrections":0,"event_count":4,"first_seen":"2026-12-12T06:00:07.000000000Z","kinds":{"auth.login":1,"network.flow":3},"last_seen":"2026-12-12T06:02:00.000000000Z","other_kinds":0,"v":1}"#
    );
    assert_eq!(
        h.watermark_digest().await,
        "c13353bf853899c9f100f4524c9b4c33b30329c157cf9a2de920ea5545c46640"
    );
    assert_eq!(
        h.entity_digest().await,
        "24f343409bdca86ce2b2952f3273a6a8d7aaba924a11f8f40573e5b4fb92f89d"
    );
}

async fn raw_kv(h: &Harness, ns: &str, key: &str) -> String {
    let mut conn = h.store.read().await.unwrap();
    String::from_utf8(
        sfd_state::KvState::get(&mut conn, &tenant(), ns, key)
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap()
}

fn lateness_60s_idle_300s(c: &mut sfd_core::PipelineConfig) {
    c.watermarks = WatermarkConfig {
        default: LatenessPolicy {
            allowed_lateness: Duration::from_secs(60),
            idle_timeout: Some(Duration::from_secs(300)),
        },
        ..WatermarkConfig::default()
    };
}

async fn send(sink: &sfd_core::StreamEventSink, src: &str, n: u64, t: i64, ingest: i64) {
    sink.accept(batch(
        src,
        vec![event(src, n, t, ingest, "a.b", &[("host", "h")])],
        None,
    ))
    .await
    .unwrap();
}

#[tokio::test]
async fn low_watermark_across_sources_gaps_and_restart() {
    let h = Harness::with_config(lateness_60s_idle_300s).await;
    let sink = h.sink().await;
    let recorder = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![recorder.clone()]).await;
    let last = |r: &Recorder| r.contexts().last().unwrap().clone();

    send(&sink, "alpha", 0, 100, 0).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(last(&recorder).low_watermark, Some(at(40)));
    send(&sink, "alpha", 1, 200, 0).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(last(&recorder).low_watermark, Some(at(140)));

    send(&sink, "beta", 0, 1000, 200).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(
        last(&recorder).low_watermark,
        Some(at(140)),
        "min(alpha 140, beta 940)"
    );

    h.clock.advance_to(at(300));
    p.run_until_idle(10).await.unwrap();
    let ctx = last(&recorder);
    assert!(ctx.events.is_empty());
    assert_eq!(ctx.gaps.len(), 1);
    assert_eq!(ctx.gaps[0].source_id, source("alpha"));
    assert_eq!(ctx.idle_check_at, Some(at(300)));
    assert_eq!(ctx.low_watermark, Some(at(940)));
    send(&sink, "beta", 1, 1100, 250).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(
        last(&recorder).low_watermark,
        Some(at(1040)),
        "idle alpha does not hold it back"
    );
    let expected = std::collections::BTreeSet::new();
    let before = p.watermarks().low_watermark(&expected);
    assert_eq!(before, Some(at(1040)));
    drop(p);

    let recorder = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![recorder.clone()]).await;
    assert_eq!(p.watermarks().low_watermark(&expected), before);
    send(&sink, "beta", 2, 1200, 260).await;
    p.run_until_idle(10).await.unwrap();
    let ctx = last(&recorder);
    assert_eq!(ctx.events.len(), 1);
    assert_eq!(ctx.low_watermark, Some(at(1140)));
    assert_eq!(ctx.idle_check_at, None);
}

#[tokio::test]
async fn low_watermark_is_none_until_every_expected_source_was_seen() {
    let h = Harness::with_config(|c| {
        lateness_60s_idle_300s(c);
        c.expected_sources = ["alpha", "beta"].into_iter().map(source).collect();
    })
    .await;
    let sink = h.sink().await;
    let recorder = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![recorder.clone()]).await;
    send(&sink, "alpha", 0, 100, 0).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(recorder.contexts().last().unwrap().low_watermark, None);
    send(&sink, "beta", 0, 500, 0).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(
        recorder.contexts().last().unwrap().low_watermark,
        Some(at(40))
    );
}

#[tokio::test]
async fn idle_check_at_is_the_checks_clock_reading_and_only_on_clock_driven_checks() {
    let h = Harness::with_config(lateness_60s_idle_300s).await;
    let sink = h.sink().await;
    let recorder = Arc::new(Recorder::default());
    let mut p = h
        .pipeline(vec![Arc::new(Advancer(h.clock.clone())), recorder.clone()])
        .await;

    // Data-driven gap: the clock never reaches the deadline; the next event's ingest_time does.
    send(&sink, "alpha", 0, 0, 0).await;
    p.run_until_idle(10).await.unwrap();
    send(&sink, "alpha", 1, 400, 400).await;
    p.run_until_idle(10).await.unwrap();
    let ctx = recorder.contexts().last().unwrap().clone();
    assert_eq!(ctx.events.len(), 1);
    assert_eq!(ctx.gaps.len(), 2, "opened and closed from the data");
    assert_eq!(ctx.idle_check_at, None);
    assert!(
        recorder
            .contexts()
            .iter()
            .all(|c| c.idle_check_at.is_none())
    );

    h.clock.advance_to(at(699));
    p.run_until_idle(10).await.unwrap();
    assert!(
        recorder
            .contexts()
            .iter()
            .all(|c| c.idle_check_at.is_none())
    );
    h.clock.advance_to(at(750));
    p.run_until_idle(10).await.unwrap();
    let ctx = recorder.contexts().last().unwrap().clone();
    assert!(ctx.events.is_empty());
    assert_eq!(ctx.gaps.len(), 1);
    assert_eq!(ctx.gaps[0].idle_deadline, at(700));
    assert_eq!(ctx.idle_check_at, Some(at(750)));
    assert_eq!(ctx.clock_now, at(751));
    assert_eq!(
        recorder
            .contexts()
            .iter()
            .filter(|c| c.idle_check_at.is_some())
            .count(),
        1,
        "set exactly on the clock-driven check"
    );
}

fn many_events(n: u64) -> Vec<sfd_contracts::Event> {
    (0..n)
        .map(|i| {
            let host = format!("host_{}", i % 9);
            event(
                "okta",
                i,
                i as i64,
                0,
                "auth.login",
                &[("host", host.as_str())],
            )
        })
        .collect()
}

#[tokio::test]
async fn broker_restart_settlement_failures_do_not_stall_the_pipeline() {
    let h = Harness::with_config(|c| {
        c.settle_deadline = Duration::from_millis(200);
    })
    .await;
    let sink = h.sink().await;
    sink.accept(batch("okta", many_events(64), Some(64)))
        .await
        .unwrap();
    let mut p = h.pipeline(vec![]).await;
    let bound = Duration::from_secs(3);

    h.faults.set_settle_fault(Some(SettleFault::Stale));
    let r = tokio::time::timeout(bound, p.step())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((r.processed, r.commits, r.failures), (64, 1, 0));
    assert_eq!(r.unconfirmed_settlements, 64);
    let digest = h.entity_digest().await;
    let m = h.metrics.snapshot();
    assert_eq!((m.acks, m.settle_failures), (0, 64));
    assert_eq!(m.events_processed, 64);
    let r = tokio::time::timeout(bound, p.step())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((r.fetched, r.duplicates, r.processed), (64, 64, 0));
    assert!(h.metrics.snapshot().in_order_recoveries >= 1);

    // The broker never answers (no client-side timeout): the redelivered batch is skipped, and the
    // hanging acks are cut off once, by the settle deadline.
    h.faults.set_settle_fault(Some(SettleFault::Hang));
    h.expire_ack_wait();
    let r = tokio::time::timeout(bound, p.step())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((r.fetched, r.duplicates, r.processed), (64, 64, 0));
    assert_eq!(r.unconfirmed_settlements, 64);
    assert_eq!(h.entity_digest().await, digest);

    h.faults.set_settle_fault(Some(SettleFault::Timeout));
    h.expire_ack_wait();
    let r = tokio::time::timeout(bound, p.step())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (r.duplicates, r.processed, r.unconfirmed_settlements),
        (64, 0, 64)
    );

    h.faults.set_settle_fault(None);
    h.expire_ack_wait();
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!(
        (r.duplicates, r.processed, r.unconfirmed_settlements),
        (64, 0, 0)
    );
    assert_eq!((r.dead_lettered, r.dead_letter_failures), (0, 0));
    assert_eq!(h.metrics.snapshot().dead_lettered, 0);
    assert!(h.dead_letters().await.is_empty());
    assert_eq!(
        h.entity_digest().await,
        digest,
        "state unchanged throughout"
    );
    assert_eq!(events_in_stream(&h).await, 0);
    assert_eq!(h.consumer_stats().await.lag(), 0);
    let m = h.metrics.snapshot();
    assert_eq!(m.events_processed, 64);
    assert_eq!(m.acks, 64);
    assert_eq!(m.duplicates_skipped, 4 * 64);
    assert_eq!(m.settle_failures, 4 * 64);
    assert_eq!((m.processing_failures, m.commit_failures), (0, 0));
}

#[tokio::test]
async fn nak_and_term_settlement_failures_are_counted_and_retried() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    h.stream
        .publish(OutboundMessage::new(
            events_address(&tenant()),
            PartitionKey::new("okta").unwrap(),
            MessageId::new("garbage-1").unwrap(),
            &b"not json"[..],
        ))
        .await
        .unwrap();
    let evs = many_events(2);
    sink.accept(batch("okta", evs.clone(), None)).await.unwrap();
    let failing = Arc::new(Failing::new([evs[1].event_id.clone()], 1));
    let mut p = h.pipeline(vec![failing]).await;

    h.faults.set_settle_fault(Some(SettleFault::Stale));
    let r = p.step().await.unwrap();
    assert_eq!(r.failures, 1, "the group rolled back");
    assert_eq!(
        r.dead_letter_failures, 1,
        "published, but the term was not confirmed"
    );
    assert_eq!(r.unconfirmed_settlements, 3, "2 naks + 1 term");
    let m = h.metrics.snapshot();
    assert_eq!((m.naks, m.dead_lettered, m.settle_failures), (0, 0, 3));

    h.faults.set_settle_fault(None);
    h.expire_ack_wait();
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!(r.processed, 2);
    let m = h.metrics.snapshot();
    assert_eq!((m.dead_lettered, m.poison_undecodable), (1, 1));
    assert_eq!(
        h.dead_letters().await.len(),
        1,
        "the re-publish deduplicated"
    );
    assert_eq!(h.consumer_stats().await.lag(), 0);
}

#[tokio::test]
async fn fetch_failures_are_counted_and_visible() {
    let h = Harness::new().await;
    let mut p = h.pipeline(vec![]).await;
    h.faults.fail_fetches.store(3, Ordering::SeqCst);
    for _ in 0..3 {
        assert!(p.step().await.is_err());
    }
    let health = h.metrics.fetch_health();
    assert_eq!((health.consecutive_failures, health.failures), (3, 3));
    assert!(
        health
            .last_error
            .as_deref()
            .unwrap()
            .contains("injected fetch failure")
    );
    assert_eq!(health.failing_since, Some(t0()));
    let m = h.metrics.snapshot();
    assert_eq!((m.fetch_failures, m.consecutive_fetch_failures), (3, 3));

    p.step().await.unwrap();
    let health = h.metrics.fetch_health();
    assert_eq!((health.consecutive_failures, health.failures), (0, 3));
    assert_eq!(health.failing_since, None);
    assert!(health.last_error.is_some(), "kept for diagnosis");

    let sink = h.sink().await;
    sink.accept(batch("okta", many_events(5), None))
        .await
        .unwrap();
    h.faults.fail_fetches.store(4, Ordering::SeqCst);
    let token = CancellationToken::new();
    let handle = tokio::spawn({
        let token = token.clone();
        async move {
            let r = p.run(token).await;
            (p, r)
        }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.metrics.snapshot().events_processed < 5 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    token.cancel();
    let (_p, r) = handle.await.unwrap();
    r.unwrap();
    assert_eq!(h.metrics.fetch_health().failures, 7);

    let mut config = h.config.clone();
    config.max_consecutive_fetch_failures = Some(2);
    let mut p = sfd_core::EventPipeline::new(
        config,
        h.dyn_stream(),
        h.store.clone(),
        h.shared_clock.clone(),
        vec![],
        Arc::clone(&h.metrics),
    )
    .await
    .unwrap();
    h.faults.fail_fetches.store(10, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(10), p.run(CancellationToken::new()))
        .await
        .unwrap();
    assert!(
        matches!(r, Err(sfd_core::PipelineError::Stream(_))),
        "{r:?}"
    );
    assert_eq!(h.metrics.fetch_health().consecutive_failures, 2);
}

async fn mid_batch_failure_then_resend(fault: PublishFault) -> SinkError {
    let h = Harness::with_config(lateness_60s_idle_300s).await;
    let sink = h.sink().await;
    let evs = vec![
        event("okta", 0, 0, 0, "a.b", &[("user", "jo")]),
        event("okta", 1, 10, 0, "a.b", &[("user", "jo")]),
        event("okta", 2, 1000, 0, "a.b", &[("user", "jo")]),
    ];
    h.faults.fail_publish_of(&evs[1].event_id, fault);
    let err = sink
        .accept(batch("okta", evs.clone(), Some(3)))
        .await
        .unwrap_err();
    assert!(err.is_retryable());
    assert!(
        load_resume_positions(&h.store, &tenant(), &source("okta"))
            .await
            .unwrap()
            .is_empty(),
        "no checkpoint unless every event is stored"
    );
    assert_eq!(events_in_stream(&h).await, 2, "events 0 and 2 stored");
    let m = h.metrics.snapshot();
    assert_eq!((m.sink_accepted, m.sink_out_of_order), (2, 1));

    let r = sink
        .accept(batch("okta", evs.clone(), Some(3)))
        .await
        .unwrap();
    assert_eq!((r.accepted, r.duplicates), (1, 2));
    assert_eq!(
        load_resume_positions(&h.store, &tenant(), &source("okta"))
            .await
            .unwrap()[0]
            .value,
        3u64.to_be_bytes().to_vec()
    );

    let recorder = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![recorder.clone()]).await;
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 3);
    let seen: Vec<_> = recorder
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|c| (c.event.event_id.clone(), c.timeliness))
        .collect();
    assert_eq!(
        seen,
        vec![
            (evs[0].event_id.clone(), Timeliness::OnTime),
            (evs[2].event_id.clone(), Timeliness::OnTime),
            (evs[1].event_id.clone(), Timeliness::Late),
        ]
    );
    let jo = EntityActivity::new()
        .get(
            &mut h.store.read().await.unwrap(),
            &tenant(),
            &entity("user", "jo"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(jo.event_count, 3);
    err
}

#[tokio::test]
async fn sink_full_in_the_middle_of_a_batch() {
    let err = mid_batch_failure_then_resend(PublishFault::Full).await;
    assert!(matches!(err, SinkError::Overloaded(_)), "{err:?}");
}

#[tokio::test]
async fn sink_transport_failure_in_the_middle_of_a_batch() {
    let err = mid_batch_failure_then_resend(PublishFault::Transport).await;
    assert!(matches!(err, SinkError::Unavailable(_)), "{err:?}");
}

#[tokio::test]
async fn sink_error_precedence_and_duplicates_within_a_batch() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    let evs = many_events(4);
    h.faults
        .fail_publish_of(&evs[0].event_id, PublishFault::Transport);
    h.faults
        .fail_publish_of(&evs[2].event_id, PublishFault::Full);
    let err = sink
        .accept(batch("okta", evs.clone(), Some(4)))
        .await
        .unwrap_err();
    assert!(matches!(err, SinkError::Overloaded(_)), "{err:?}");

    let h = Harness::new().await;
    let sink = h.sink().await;
    let r = sink
        .accept(batch(
            "okta",
            vec![evs[0].clone(), evs[0].clone(), evs[1].clone()],
            Some(2),
        ))
        .await
        .unwrap();
    assert_eq!((r.accepted, r.duplicates), (2, 1));
    assert_eq!(events_in_stream(&h).await, 2);
    let mut p = h.pipeline(vec![]).await;
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!((r.processed, r.duplicates), (2, 0));
}

#[tokio::test]
async fn write_transactions_are_labelled_and_processor_time_recorded() {
    let h = Harness::with_config(|c| {
        lateness_60s_idle_300s(c);
        c.prune_every = 1;
    })
    .await;
    let sink = h.sink().await;
    sink.accept(batch("okta", many_events(5), Some(5)))
        .await
        .unwrap();
    let failing = Arc::new(Failing::new([many_events(5)[2].event_id.clone()], 1));
    let mut p = h.pipeline(vec![failing]).await;
    p.run_until_idle(10).await.unwrap();
    h.clock.advance_by(chrono::Duration::seconds(301));
    p.run_until_idle(10).await.unwrap();

    let owners: std::collections::BTreeSet<String> = h
        .store
        .telemetry()
        .writers
        .iter()
        .map(|w| w.owner.clone())
        .collect();
    assert!(!owners.contains("unlabelled"), "{owners:?}");
    for label in [
        sfd_core::sink::TX_SOURCE_CHECKPOINT,
        sfd_core::pipeline::TX_BATCH,
        sfd_core::pipeline::TX_IDLE_CHECK,
        sfd_core::pipeline::TX_PRUNE,
    ] {
        assert!(owners.contains(label), "{label} missing from {owners:?}");
    }

    let timings = h.metrics.processor_timings();
    let ea = timings["entity_activity"];
    let f = timings["failing"];
    assert!(ea.calls >= 2 && f.calls >= 2, "{timings:?}");
    assert_eq!(f.failed_calls, 1);
    assert_eq!(ea.failed_calls, 0);
    assert!(ea.total_micros >= ea.max_micros);
}
