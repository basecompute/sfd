//! Duplicate suppression by stream position (no per-event rows in the common case), its fallbacks,
//! migration from per-event processed ids, and a cost measurement.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use sfd_core::source::EventSink;
use sfd_core::{DuplicateSuppression, EntityActivity, EventPipeline, EventProcessor};
use sfd_state::ProcessedIds;
use sfd_stream::InProcessStream;

fn events(n: u64, src: &str) -> Vec<sfd_contracts::Event> {
    (0..n)
        .map(|i| {
            let host = format!("h{}", i % 17);
            event(
                src,
                i,
                i as i64,
                i as i64,
                "a.b",
                &[("host", host.as_str())],
            )
        })
        .collect()
}

async fn pipeline_on(h: &Harness, stream: Arc<FaultyStream>) -> EventPipeline {
    EventPipeline::new(
        h.config.clone(),
        stream,
        h.store.clone(),
        h.shared_clock.clone(),
        vec![Arc::new(EntityActivity::new()) as Arc<dyn EventProcessor>],
        Arc::clone(&h.metrics),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn the_default_writes_no_per_event_rows() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    let evs = events(200, "okta");
    sink.accept(batch("okta", evs.clone(), None)).await.unwrap();
    let mut p = h.pipeline(vec![]).await;
    p.run_until_idle(100).await.unwrap();
    let m = h.metrics.snapshot();
    assert_eq!((m.events_processed, m.id_dedupe_rows), (200, 0));
    let mut conn = h.store.read().await.unwrap();
    for e in evs.iter().step_by(37) {
        let row = ProcessedIds::get(&mut conn, &tenant(), CONSUMER, e.event_id.as_str())
            .await
            .unwrap();
        assert!(row.is_none(), "no processed-id row");
    }
    assert!(h.is_committed_seq(200).await && !h.is_committed_seq(201).await);
    assert_eq!(m.dedupe_position_ranges, 0);
}

#[tokio::test]
async fn a_late_resend_is_processed_again_by_default_and_caught_with_id_dedupe() {
    for id_dedupe in [None, Some(Duration::from_secs(600))] {
        let h = Harness::with_config(|c| c.id_dedupe_default = id_dedupe).await;
        let sink = h.sink().await;
        let e = event("okta", 1, 0, 0, "a.b", &[("user", "x")]);
        sink.accept(batch("okta", vec![e.clone()], None))
            .await
            .unwrap();
        let r = sink
            .accept(batch("okta", vec![e.clone()], None))
            .await
            .unwrap();
        assert_eq!(r.duplicates, 1);
        let mut p = h.pipeline(vec![]).await;
        p.run_until_idle(10).await.unwrap();
        h.clock.advance_by(chrono::Duration::seconds(300));
        sink.accept(batch("okta", vec![e.clone()], None))
            .await
            .unwrap();
        p.run_until_idle(10).await.unwrap();
        let m = h.metrics.snapshot();
        match id_dedupe {
            None => assert_eq!((m.events_processed, m.duplicates_skipped), (2, 0)),
            Some(_) => {
                assert_eq!((m.events_processed, m.duplicates_skipped), (1, 1));
                assert_eq!(m.id_dedupe_rows, 1, "one row, bounded by the horizon");
            }
        }
    }
}

#[tokio::test]
async fn upgrade_from_per_event_ids_reads_the_old_rows() {
    let h =
        Harness::with_config(|c| c.duplicate_suppression = DuplicateSuppression::PerEventIds).await;
    let sink = h.sink().await;
    sink.accept(batch("okta", events(10, "okta"), None))
        .await
        .unwrap();
    h.faults.drop_acks.store(true, Ordering::SeqCst);
    let mut old = h.pipeline(vec![]).await;
    assert_eq!(old.step().await.unwrap().processed, 10);
    let digest = h.entity_digest().await;
    drop(old);
    h.faults.drop_acks.store(false, Ordering::SeqCst);

    let mut config = h.config.clone();
    config.duplicate_suppression = DuplicateSuppression::StreamPosition;
    let mut new = EventPipeline::new(
        config,
        h.dyn_stream(),
        h.store.clone(),
        h.shared_clock.clone(),
        vec![Arc::new(EntityActivity::new()) as Arc<dyn EventProcessor>],
        Arc::clone(&h.metrics),
    )
    .await
    .unwrap();
    let r = new.run_until_idle(10).await.unwrap();
    assert_eq!((r.duplicates, r.processed), (10, 0));
    assert_eq!(h.entity_digest().await, digest);
    sink.accept(batch("okta", events(15, "okta")[10..].to_vec(), None))
        .await
        .unwrap();
    assert_eq!(new.run_until_idle(10).await.unwrap().processed, 5);
    assert_eq!(h.metrics.snapshot().id_dedupe_rows, 0);
}

#[tokio::test]
async fn a_recreated_stream_resets_positions_instead_of_skipping() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    sink.accept(batch("okta", events(5, "okta"), None))
        .await
        .unwrap();
    let mut p = h.pipeline(vec![]).await;
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 5);
    drop(p);

    let fresh = Arc::new(FaultyStream {
        inner: InProcessStream::new(h.shared_clock.clone()),
        faults: Arc::new(Faults::default()),
    });
    let sink2 = sfd_core::StreamEventSink::new(
        tenant(),
        fresh.clone(),
        h.store.clone(),
        Some(&h.config.events_stream),
        Arc::clone(&h.metrics),
    )
    .await
    .unwrap();
    sink2
        .accept(batch("beta", events(3, "beta"), None))
        .await
        .unwrap();
    let mut p = pipeline_on(&h, fresh).await;
    assert_eq!(h.metrics.snapshot().dedupe_position_resets, 1);
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!((r.processed, r.duplicates), (3, 0));
}

#[tokio::test]
async fn measure_dedupe_cost() {
    const N: u64 = 20_000;
    async fn run(mode: DuplicateSuppression) -> (f64, u64, u64, f64) {
        let h = Harness::with_config(|c| {
            c.duplicate_suppression = mode;
            c.max_batch = 256;
            c.max_ack_pending = 256;
            c.events_stream.limits.max_messages = Some(1_000_000);
            c.prune_every = 0;
        })
        .await;
        let sink = h.sink().await;
        for src in ["a", "b", "c", "d"] {
            let evs = events(N / 4, src);
            for chunk in evs.chunks(500) {
                sink.accept(batch(src, chunk.to_vec(), None)).await.unwrap();
            }
        }
        let mut p = h.pipeline(vec![]).await;
        let started = Instant::now();
        let r = p.run_until_idle(10_000).await.unwrap();
        let secs = started.elapsed().as_secs_f64();
        assert_eq!(r.processed as u64, N);
        let rows = match mode {
            DuplicateSuppression::PerEventIds => N,
            DuplicateSuppression::StreamPosition => h.metrics.snapshot().id_dedupe_rows,
        };
        let bytes: u64 = ["", "-wal"]
            .iter()
            .filter_map(|s| {
                std::fs::metadata(format!("{}{s}", h.store.path().display()))
                    .ok()
                    .map(|m| m.len())
            })
            .sum();
        (
            rows as f64 / N as f64,
            bytes,
            r.commits as u64,
            N as f64 / secs,
        )
    }
    let (old_rows, old_bytes, old_commits, old_rate) = run(DuplicateSuppression::PerEventIds).await;
    let (new_rows, new_bytes, new_commits, new_rate) =
        run(DuplicateSuppression::StreamPosition).await;
    println!(
        "dedupe cost over {N} events: per-event ids: {old_rows:.2} rows/event, {old_bytes} bytes, \
         {old_commits} commits, {old_rate:.0} events/s | stream position: {new_rows:.2} rows/event, \
         {new_bytes} bytes, {new_commits} commits, {new_rate:.0} events/s"
    );
    assert_eq!(new_rows, 0.0);
    assert!(new_bytes < old_bytes, "{new_bytes} vs {old_bytes}");
}

#[tokio::test]
async fn a_recreated_and_refilled_stream_is_processed_not_skipped() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    sink.accept(batch("okta", events(5, "okta"), None))
        .await
        .unwrap();
    let mut p = h.pipeline(vec![]).await;
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 5);
    drop(p);
    let mut p = h.pipeline(vec![]).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(h.metrics.snapshot().dedupe_position_resets, 0);
    drop(p);

    let fresh = Arc::new(FaultyStream {
        inner: InProcessStream::new(h.shared_clock.clone()),
        faults: Arc::new(Faults::default()),
    });
    let sink2 = sfd_core::StreamEventSink::new(
        tenant(),
        fresh.clone(),
        h.store.clone(),
        Some(&h.config.events_stream),
        Arc::clone(&h.metrics),
    )
    .await
    .unwrap();
    sink2
        .accept(batch("beta", events(8, "beta"), None))
        .await
        .unwrap();
    let mut p = pipeline_on(&h, fresh).await;
    assert_eq!(h.metrics.snapshot().dedupe_position_resets, 1);
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!(
        (r.processed, r.duplicates),
        (8, 0),
        "none mistaken for the old stream's"
    );
}
