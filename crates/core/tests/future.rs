//! H2: a far-future event time must not blind windowed consumers, for its own source or (through
//! the low watermark) for any other source.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use common::*;
use sfd_contracts::{Event, EventId};
use sfd_core::source::EventSink;
use sfd_core::{
    EventProcessor, LatenessPolicy, PipelineConfig, ProcessContext, ProcessorError, Timeliness,
    WatermarkConfig,
};
use sfd_state::WriteTx;

fn far_future() -> DateTime<Utc> {
    at(74 * 365 * 24 * 3600)
}

fn policy(c: &mut PipelineConfig) {
    c.watermarks = WatermarkConfig {
        default: LatenessPolicy {
            allowed_lateness: Duration::from_secs(60),
            idle_timeout: Some(Duration::from_secs(300)),
        },
        ..WatermarkConfig::default()
    };
    c.idle_flush_step = Duration::ZERO;
    c.max_future_skew = sfd_core::watermark::DEFAULT_MAX_FUTURE_SKEW;
}

#[derive(Default)]
struct Windows {
    seen: Mutex<std::collections::BTreeSet<EventId>>,
    open: Mutex<std::collections::BTreeMap<(String, i64), u64>>,
    emitted: Mutex<Vec<(String, i64, u64)>>,
}

#[async_trait]
impl EventProcessor for Windows {
    fn name(&self) -> &str {
        "windows"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        _tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let mut open = self.open.lock().unwrap();
        let mut seen = self.seen.lock().unwrap();
        for ce in ctx
            .events
            .iter()
            .filter(|c| c.is_on_time() && seen.insert(c.event.event_id.clone()))
        {
            let start = ce.event.event_time.timestamp().div_euclid(60) * 60;
            *open
                .entry((ce.event.source_id.as_str().to_owned(), start))
                .or_default() += 1;
        }
        if let Some(low) = ctx.low_watermark {
            let low = low.timestamp();
            let done: Vec<_> = open
                .keys()
                .filter(|(_, start)| start + 60 < low)
                .cloned()
                .collect();
            let mut emitted = self.emitted.lock().unwrap();
            for k in done {
                let n = open.remove(&k).unwrap();
                emitted.push((k.0, k.1, n));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Attack {
    None,
    SameSource,
    CrossSource,
}

fn events(attack: Attack) -> (Vec<Event>, Vec<EventId>) {
    let mut evs = Vec::new();
    let mut forged = Vec::new();
    let mut forge = |src: &str, n: u64, ingest: i64, evs: &mut Vec<Event>| {
        let mut e = event(src, 10_000 + n, 0, ingest, "a.b", &[("host", "x")]);
        e.event_time = far_future();
        forged.push(e.event_id.clone());
        evs.push(e);
    };
    match attack {
        Attack::None => {}
        Attack::SameSource => forge("alpha", 0, 0, &mut evs),
        Attack::CrossSource => {
            forge("evil", 0, 0, &mut evs);
            forge("evil", 1, 0, &mut evs);
        }
    }
    for i in 0..30u64 {
        let t = i as i64 * 10;
        evs.push(event("alpha", i, t, t, "a.b", &[("host", "a")]));
        evs.push(event("beta", i, t, t, "a.b", &[("host", "b")]));
    }
    (evs, forged)
}

struct Outcome {
    honest: Vec<(EventId, Timeliness, Option<DateTime<Utc>>)>,
    emitted: Vec<(String, i64, u64)>,
    lows: Vec<Option<DateTime<Utc>>>,
    forged_late: bool,
    future_events: u64,
}

async fn run(attack: Attack, max_batch: usize, crash: bool) -> Outcome {
    let h = Harness::with_config(|c| {
        policy(c);
        c.max_batch = max_batch;
        c.max_ack_pending = max_batch;
    })
    .await;
    let sink = h.sink().await;
    let (evs, forged) = events(attack);
    for e in evs {
        let src = e.source_id.as_str().to_owned();
        sink.accept(batch(&src, vec![e], None)).await.unwrap();
    }
    let rec = Arc::new(Recorder::default());
    let windows = Arc::new(Windows::default());
    let mut procs: Vec<Arc<dyn EventProcessor>> = vec![rec.clone(), windows.clone()];
    if crash {
        // Roll back the transaction holding the first forged record once.
        procs.push(Arc::new(Failing::new(forged.iter().cloned(), 1)));
    }
    let mut p = h.pipeline(procs).await;
    p.run_until_idle(1000).await.unwrap();
    h.clock.advance_to(at(2000));
    p.run_until_idle(1000).await.unwrap();
    p.run_until_idle(1000).await.unwrap();

    let mut last = std::collections::BTreeMap::new();
    for c in rec.events.lock().unwrap().iter() {
        last.insert(
            c.event.event_id.clone(),
            (c.event.event_id.clone(), c.timeliness, c.watermark),
        );
    }
    let forged_late = forged
        .iter()
        .all(|id| last.get(id).is_some_and(|(_, t, _)| *t == Timeliness::Late));
    let honest = last
        .into_iter()
        .filter(|(id, _)| !forged.contains(id))
        .map(|(_, v)| v)
        .collect();
    // `None` only means "no source known yet": a forged record processed on its own (batch size 1)
    // creates no watermark state, so its transaction reports `None`.
    let mut lows: Vec<_> = rec
        .contexts()
        .iter()
        .filter_map(|c| c.low_watermark)
        .map(Some)
        .collect();
    lows.dedup();
    let emitted = windows.emitted.lock().unwrap().clone();
    Outcome {
        honest,
        emitted,
        lows,
        forged_late,
        future_events: h.metrics.snapshot().future_events,
    }
}

async fn assert_same_as_control(attack: Attack) {
    for (size, crash) in [(1, false), (7, false), (256, false), (7, true)] {
        // The control runs at the same batch size: per-transaction low watermarks depend on batch
        // boundaries; classification and windowed output do not.
        let control = run(Attack::None, size, false).await;
        assert!(!control.emitted.is_empty());
        let attacked = run(attack, size, crash).await;
        let what = format!("{attack:?} max_batch {size} crash {crash}");
        assert_eq!(attacked.honest, control.honest, "{what}: classification");
        assert_eq!(attacked.emitted, control.emitted, "{what}: windowed output");
        assert_eq!(
            attacked.lows.last(),
            control.lows.last(),
            "{what}: final low watermark"
        );
        assert!(
            attacked.lows.iter().max() <= control.lows.last(),
            "{what}: the low watermark never ran ahead"
        );
        assert!(attacked.forged_late, "{what}: forged records are late");
        let forged = if attack == Attack::SameSource { 1 } else { 2 };
        assert_eq!(attacked.future_events, forged, "{what}: counted");
    }
}

#[tokio::test]
async fn a_far_future_record_does_not_blind_its_own_source() {
    assert_same_as_control(Attack::SameSource).await;
}

#[tokio::test]
async fn a_far_future_source_does_not_blind_other_sources() {
    assert_same_as_control(Attack::CrossSource).await;
}
