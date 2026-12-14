mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use common::*;
use sfd_core::source::EventSink;
use sfd_core::{
    EventProcessor, LatenessPolicy, PipelineConfig, ProcessContext, ProcessorError, Timeliness,
    WatermarkConfig,
};
use sfd_state::WriteTx;

fn policy(c: &mut PipelineConfig) {
    c.watermarks = WatermarkConfig {
        default: LatenessPolicy {
            allowed_lateness: Duration::from_secs(60),
            idle_timeout: Some(Duration::from_secs(300)),
        },
        ..WatermarkConfig::default()
    };
    c.idle_flush_step = Duration::from_secs(60);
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

fn last(r: &Recorder) -> CtxRecord {
    r.contexts().last().unwrap().clone()
}

#[derive(Default)]
struct Holder {
    held: Mutex<Vec<DateTime<Utc>>>,
    released: Mutex<Vec<DateTime<Utc>>>,
}

#[async_trait]
impl EventProcessor for Holder {
    fn name(&self) -> &str {
        "holder"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        _tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let mut held = self.held.lock().unwrap();
        held.extend(
            ctx.events
                .iter()
                .map(|e| e.event.event_time + chrono::Duration::seconds(60)),
        );
        if let Some(low) = ctx.low_watermark {
            let (go, keep): (Vec<_>, Vec<_>) = held.iter().partition(|end| **end < low);
            self.released.lock().unwrap().extend(go);
            *held = keep;
        }
        Ok(())
    }
}

#[tokio::test]
async fn a_silent_source_does_not_hold_back_the_low_watermark() {
    let h = Harness::with_config(policy).await;
    let sink = h.sink().await;
    let rec = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![rec.clone()]).await;

    send(&sink, "alpha", 0, 100, 0).await;
    send(&sink, "beta", 0, 100, 0).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(last(&rec).low_watermark, Some(at(40)));

    h.clock.advance_to(at(200));
    send(&sink, "beta", 1, 1000, 200).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(last(&rec).low_watermark, Some(at(40)), "alpha still active");

    h.clock.advance_to(at(300));
    p.run_until_idle(10).await.unwrap();
    let ctx = last(&rec);
    assert_eq!(ctx.idle_check_at, Some(at(300)));
    assert_eq!(ctx.gaps.len(), 1, "gap recorded as before");
    assert_eq!(ctx.gaps[0].source_id, source("alpha"));
    assert_eq!(ctx.gaps[0].watermark_after, at(100));
    assert_eq!(
        ctx.low_watermark,
        Some(at(940)),
        "alpha excluded: beta alone"
    );
    let wh = h.metrics.watermark_health();
    assert_eq!(wh.low_watermark, Some(at(940)));
    assert_eq!((wh.idle_sources, wh.sources_total), (1, 2));
    let alpha_state = wh
        .sources
        .iter()
        .find(|s| s.source_id == source("alpha"))
        .unwrap();
    assert!(alpha_state.idle);
    assert_eq!(alpha_state.idle_deadline, Some(at(300)));
    let snap = h.metrics.snapshot();
    assert_eq!(snap.idle_sources, 1);
    assert_eq!(
        snap.low_watermark_unix_ms,
        u64::try_from(at(940).timestamp_millis()).unwrap()
    );

    send(&sink, "beta", 2, 2000, 350).await;
    p.run_until_idle(10).await.unwrap();
    assert_eq!(last(&rec).low_watermark, Some(at(1940)), "keeps advancing");
    assert_eq!(h.metrics.snapshot().idle_flushes, 0, "not all idle");

    let late_before = h.metrics.snapshot().late_events;
    send(&sink, "alpha", 1, 500, 400).await;
    send(&sink, "alpha", 2, 3000, 410).await;
    p.run_until_idle(10).await.unwrap();
    let events = rec.events.lock().unwrap().clone();
    let old = events
        .iter()
        .find(|e| e.event.event_time == at(500))
        .unwrap();
    assert_eq!(old.timeliness, Timeliness::Late);
    assert_eq!(old.watermark, Some(at(1940)));
    let fresh = events
        .iter()
        .find(|e| e.event.event_time == at(3000))
        .unwrap();
    assert_eq!(fresh.timeliness, Timeliness::OnTime);
    assert_eq!(h.metrics.snapshot().late_events, late_before + 1, "counted");
    assert_eq!(h.metrics.snapshot().data_gaps_closed, 1);
    assert_eq!(
        last(&rec).low_watermark,
        Some(at(1940)),
        "never moves backwards"
    );
}

#[tokio::test]
async fn all_sources_silent_releases_the_final_inputs_through_the_idle_check() {
    let h = Harness::with_config(policy).await;
    let sink = h.sink().await;
    let holder = Arc::new(Holder::default());
    let rec = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![holder.clone(), rec.clone()]).await;

    send(&sink, "alpha", 0, 100, 0).await;
    send(&sink, "alpha", 1, 160, 10).await;
    send(&sink, "beta", 0, 150, 20).await;
    p.run_until_idle(10).await.unwrap();
    assert!(holder.released.lock().unwrap().is_empty());

    h.clock.advance_to(at(310));
    p.run_until_idle(10).await.unwrap();
    assert_eq!(h.metrics.snapshot().idle_flushes, 0);
    assert_eq!(
        holder.held.lock().unwrap().len(),
        3,
        "windows end at 160, 210, 220"
    );

    h.clock.advance_to(at(320));
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!((r.gaps, r.idle_flushes), (1, 1));
    let ctx = last(&rec);
    assert_eq!(ctx.idle_check_at, Some(at(320)));
    assert_eq!(ctx.low_watermark, Some(at(460)));
    assert!(
        holder.held.lock().unwrap().is_empty(),
        "final inputs released"
    );
    assert_eq!(holder.released.lock().unwrap().len(), 3);

    h.clock.advance_to(at(350));
    assert_eq!(
        p.run_until_idle(10).await.unwrap().idle_flushes,
        0,
        "< 60 s"
    );
    h.clock.advance_to(at(380));
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!(r.idle_flushes, 1);
    assert_eq!(last(&rec).low_watermark, Some(at(520)));
    assert_eq!(last(&rec).gaps.len(), 0, "a flush without a new gap");
    assert_eq!(h.metrics.snapshot().idle_flushes, 2);

    send(&sink, "beta", 1, 500, 400).await;
    send(&sink, "beta", 2, 600, 400).await;
    p.run_until_idle(10).await.unwrap();
    let ev = rec.events.lock().unwrap().clone();
    let n = ev.len();
    assert_eq!(
        (ev[n - 2].timeliness, ev[n - 1].timeliness),
        (Timeliness::Late, Timeliness::OnTime)
    );
    assert_eq!(ev[n - 2].watermark, Some(at(520)));

    let digest = h.watermark_digest().await;
    let low = p.low_watermark();
    drop(p);
    let p = h.pipeline(vec![]).await;
    assert_eq!(p.low_watermark(), low);
    assert_eq!(h.watermark_digest().await, digest);
}

fn scenario() -> Vec<sfd_contracts::Event> {
    let mut evs = Vec::new();
    for i in 0..30u64 {
        let ingest = i as i64 * 20;
        evs.push(event(
            "alpha",
            i,
            ingest + 50 - (i as i64 % 4) * 40,
            ingest,
            "a.b",
            &[("host", "a")],
        ));
        if !(5..25).contains(&i) {
            let t = if i == 25 { 90 } else { ingest + 30 };
            evs.push(event("beta", i, t, ingest, "c.d", &[("host", "b")]));
        }
    }
    evs
}

struct Outcome {
    entity: String,
    watermark: String,
    classified: Vec<(sfd_contracts::EventId, Timeliness, Option<DateTime<Utc>>)>,
    lows: Vec<Option<DateTime<Utc>>>,
}

async fn run_scenario(max_batch: usize, faults: Option<Arc<dyn EventProcessor>>) -> Outcome {
    let h = Harness::with_config(|c| {
        policy(c);
        c.max_batch = max_batch;
        c.max_ack_pending = max_batch;
    })
    .await;
    let sink = h.sink().await;
    for e in scenario() {
        let src = e.source_id.as_str().to_owned();
        sink.accept(batch(&src, vec![e], None)).await.unwrap();
    }
    let rec = Arc::new(Recorder::default());
    let mut procs: Vec<Arc<dyn EventProcessor>> = vec![rec.clone()];
    procs.extend(faults);
    let mut p = h.pipeline(procs).await;
    p.run_until_idle(1000).await.unwrap();
    h.clock.advance_to(at(2000));
    p.run_until_idle(1000).await.unwrap();
    p.run_until_idle(1000).await.unwrap();
    h.expire_ack_wait();
    p.run_until_idle(1000).await.unwrap();
    let mut seen = std::collections::BTreeMap::new();
    for c in rec.events.lock().unwrap().iter() {
        seen.insert(
            c.event.event_id.clone(),
            (c.event.event_id.clone(), c.timeliness, c.watermark),
        );
    }
    let mut lows: Vec<_> = rec.contexts().iter().map(|c| c.low_watermark).collect();
    lows.dedup();
    Outcome {
        entity: h.entity_digest().await,
        watermark: h.watermark_digest().await,
        classified: seen.into_values().collect(),
        lows,
    }
}

#[tokio::test]
async fn batch_split_invariant_at_1_7_and_all() {
    let one = run_scenario(1, None).await;
    assert!(
        one.classified.iter().any(|c| c.1 == Timeliness::Late),
        "the scenario exercises late events"
    );
    for size in [7, 256] {
        let other = run_scenario(size, None).await;
        assert_eq!(other.entity, one.entity, "max_batch {size}");
        assert_eq!(other.watermark, one.watermark, "max_batch {size}");
        assert_eq!(other.classified, one.classified, "max_batch {size}");
        assert_eq!(
            other.lows.last(),
            one.lows.last(),
            "same final low watermark at {size}"
        );
    }
}

struct CrashAround {
    idle_failures: AtomicU32,
    resume_failures: AtomicU32,
}

#[async_trait]
impl EventProcessor for CrashAround {
    fn name(&self) -> &str {
        "crash_around"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        _tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let dec = |a: &AtomicU32| {
            a.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        };
        if ctx.idle_check_at.is_some() && dec(&self.idle_failures) {
            return Err(ProcessorError::Failed("crash at idle check".into()));
        }
        let resuming = ctx.gaps.iter().any(|g| g.resumed_at.is_some());
        if resuming && dec(&self.resume_failures) {
            return Err(ProcessorError::Failed("crash at resume".into()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn rollback_and_redelivery_around_idle_transitions() {
    let reference = run_scenario(7, None).await;
    let crashing: Arc<dyn EventProcessor> = Arc::new(CrashAround {
        idle_failures: AtomicU32::new(1),
        resume_failures: AtomicU32::new(1),
    });
    let crashed = run_scenario(7, Some(crashing)).await;
    assert_eq!(crashed.entity, reference.entity);
    assert_eq!(crashed.watermark, reference.watermark);
    assert_eq!(crashed.classified, reference.classified);
    assert_eq!(crashed.lows.last(), reference.lows.last());

    let h = Harness::with_config(policy).await;
    let sink = h.sink().await;
    send(&sink, "alpha", 0, 100, 0).await;
    let mut p = h.pipeline(vec![]).await;
    p.run_until_idle(10).await.unwrap();
    h.clock.advance_to(at(300));
    p.run_until_idle(10).await.unwrap();
    let flushed = p.low_watermark();
    assert_eq!(flushed, Some(at(400)), "F = 100 + (300 - 0)");
    h.faults.drop_acks.store(true, Ordering::SeqCst);
    send(&sink, "alpha", 1, 350, 320).await;
    p.run_until_idle(10).await.unwrap();
    let digest = h.watermark_digest().await;
    drop(p);
    h.faults.drop_acks.store(false, Ordering::SeqCst);
    h.expire_ack_wait();
    let mut p = h.pipeline(vec![]).await;
    let r = p.run_until_idle(10).await.unwrap();
    assert_eq!((r.duplicates, r.processed), (1, 0));
    assert_eq!(h.watermark_digest().await, digest);
    assert_eq!(
        h.metrics.snapshot().late_events,
        1,
        "350 < F = 400: late, once"
    );
}

#[tokio::test]
async fn a_failure_holds_later_messages_of_its_source_only() {
    let h = Harness::with_config(policy).await;
    let sink = h.sink().await;
    let a: Vec<_> = (0..3)
        .map(|n| event("alpha", n, 100 + n as i64 * 100, 0, "a.b", &[("host", "a")]))
        .collect();
    let b: Vec<_> = (0..2)
        .map(|n| event("beta", n, 100 + n as i64 * 100, 0, "c.d", &[("host", "b")]))
        .collect();
    sink.accept(batch("alpha", a.clone(), None)).await.unwrap();
    sink.accept(batch("beta", b.clone(), None)).await.unwrap();
    let failing = Arc::new(Failing::new([a[1].event_id.clone()], 2));
    let rec = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![failing, rec.clone()]).await;

    let r = p.step().await.unwrap();
    assert_eq!(r.failures, 1, "the whole batch rolled back");
    let r = p.step().await.unwrap();
    assert_eq!(r.held, 1, "alpha's third event waits for its second");
    let committed: Vec<_> = rec
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|c| c.event.event_id.clone())
        .collect();
    assert!(
        committed.contains(&b[0].event_id) && committed.contains(&b[1].event_id),
        "beta proceeds"
    );
    let oh = h.metrics.order_health();
    assert_eq!((oh.held, oh.outstanding), (1, 1));
    assert!(oh.oldest_held_ms.is_some());
    assert_eq!(oh.held_by_source.len(), 1);
    let hs = &oh.held_by_source[0];
    assert_eq!((hs.source_id.clone(), hs.held), (source("alpha"), 1));
    match &hs.waiting_on {
        Some(sfd_core::WaitingOn::Outstanding {
            event_id,
            delivery_count,
            max_deliver,
            ..
        }) => {
            assert_eq!(event_id, &a[1].event_id);
            assert_eq!((*delivery_count, *max_deliver), (2, 3));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(h.metrics.snapshot().held, 1);
    assert!(oh.recovering.is_none());
    p.run_until_idle(10).await.unwrap();
    let oh = h.metrics.order_health();
    assert_eq!((oh.held, oh.outstanding, oh.oldest_held_ms), (0, 0, None));
    assert_eq!(h.metrics.snapshot().held, 0);

    let mut last_seen = std::collections::BTreeMap::new();
    for (i, c) in rec.events.lock().unwrap().iter().enumerate() {
        last_seen.insert(c.event.event_id.clone(), (i, c.timeliness));
    }
    let pos = |id: &sfd_contracts::EventId| last_seen[id].0;
    assert!(pos(&a[0].event_id) < pos(&a[1].event_id));
    assert!(
        pos(&a[1].event_id) < pos(&a[2].event_id),
        "alpha in stream order"
    );
    assert!(last_seen.values().all(|(_, t)| *t == Timeliness::OnTime));
    assert_eq!(h.metrics.snapshot().events_processed, 5);
    assert_eq!(h.consumer_stats().await.lag(), 0);
}
