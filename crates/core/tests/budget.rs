//! Time budgets: a slow processor must not hold the state store's single writer indefinitely, and
//! its overrun must cost only itself.

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use sfd_contracts::EventId;
use sfd_core::source::EventSink;
use sfd_core::{EntityActivity, EventProcessor, ProcessContext, ProcessorError};
use sfd_state::{KvExpect, KvState, WriteTx};

const SLOW_NS: &str = "test.slow";

/// Slow on one event: async sleep (cancellable) or a blocking sleep (cannot be preempted).
struct Slow {
    on: EventId,
    blocking: bool,
    delay: Duration,
}

#[async_trait]
impl EventProcessor for Slow {
    fn name(&self) -> &str {
        "slow"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        slow_on(ctx, tx, &self.on, self.blocking, self.delay).await
    }
}

struct Named(&'static str, Slow);

#[async_trait]
impl EventProcessor for Named {
    fn name(&self) -> &str {
        self.0
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        slow_on(ctx, tx, &self.1.on, self.1.blocking, self.1.delay).await
    }
}

async fn slow_on(
    ctx: &ProcessContext<'_>,
    tx: &mut WriteTx,
    on: &EventId,
    blocking: bool,
    delay: Duration,
) -> Result<(), ProcessorError> {
    if ctx.events.iter().any(|e| &e.event.event_id == on) {
        KvState::put(tx, ctx.tenant, SLOW_NS, on.as_str(), b"x", KvExpect::Any).await?;
        if blocking {
            std::thread::sleep(delay);
        } else {
            tokio::time::sleep(delay).await;
        }
    }
    Ok(())
}

async fn slow_event_is_skipped_for_that_processor_only(blocking: bool) {
    let h = Harness::with_config(|c| {
        c.processor_time_budget = Some(Duration::from_millis(50));
        c.batch_time_budget = Some(Duration::from_millis(500));
    })
    .await;
    let sink = h.sink().await;
    let evs: Vec<_> = (0..4)
        .map(|n| {
            event(
                "okta",
                n,
                n as i64,
                0,
                "a.b",
                &[("user", &*format!("u{n}"))],
            )
        })
        .collect();
    sink.accept(batch("okta", evs.clone(), None)).await.unwrap();
    let slow = Arc::new(Slow {
        on: evs[3].event_id.clone(),
        blocking,
        delay: Duration::from_millis(200),
    });
    let mut p = h.pipeline(vec![slow]).await;
    for _ in 0..10 {
        p.run_until_idle(20).await.unwrap();
    }

    let m = h.metrics.snapshot();
    assert!(m.processor_budget_exceeded >= 1, "{m:?}");
    assert_eq!(m.events_processed, 4, "every event committed");
    assert_eq!(m.dead_lettered, 0);
    assert!(h.dead_letters().await.is_empty());
    let u3 = EntityActivity::new()
        .get(
            &mut h.store.read().await.unwrap(),
            &tenant(),
            &entity("user", "u3"),
        )
        .await
        .unwrap();
    assert!(u3.is_some());
    assert_eq!(h.kv_len(SLOW_NS).await, 0);
    let gaps =
        sfd_core::CoverageGaps::list(&mut h.store.read().await.unwrap(), &tenant(), CONSUMER)
            .await
            .unwrap();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!((gaps[0].processor.as_str(), gaps[0].events), ("slow", 1));
    assert!(gaps[0].reason.contains("time budget"), "{}", gaps[0].reason);
    assert_eq!(m.coverage_gap_events, 1);
    assert_eq!(h.metrics.coverage_health().gaps["slow/*"].events, 1);
    assert_eq!(h.consumer_stats().await.lag(), 0);
}

#[tokio::test]
async fn an_async_slow_processor_is_cut_off_by_its_budget() {
    slow_event_is_skipped_for_that_processor_only(false).await;
}

#[tokio::test]
async fn a_blocking_processor_is_caught_after_it_returns() {
    slow_event_is_skipped_for_that_processor_only(true).await;
}

#[tokio::test]
async fn the_batch_budget_bounds_the_sum_of_processors() {
    let h = Harness::with_config(|c| {
        c.processor_time_budget = Some(Duration::from_millis(500));
        c.batch_time_budget = Some(Duration::from_millis(100));
    })
    .await;
    let sink = h.sink().await;
    let e = event("okta", 0, 0, 0, "a.b", &[]);
    sink.accept(batch("okta", vec![e.clone()], None))
        .await
        .unwrap();
    let slow = |name| -> Arc<dyn EventProcessor> {
        Arc::new(Named(
            name,
            Slow {
                on: e.event_id.clone(),
                blocking: false,
                delay: Duration::from_millis(70),
            },
        ))
    };
    let mut p = h.pipeline(vec![slow("a"), slow("b")]).await;
    let r = p.step().await.unwrap();
    assert_eq!((r.failures, r.processed, r.coverage_gap_events), (0, 1, 1));
    assert_eq!(h.metrics.snapshot().processor_budget_exceeded, 1);
    let gaps =
        sfd_core::CoverageGaps::list(&mut h.store.read().await.unwrap(), &tenant(), CONSUMER)
            .await
            .unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].processor, "b");
    assert!(gaps[0].reason.contains("time budget"), "{}", gaps[0].reason);
    assert_eq!(h.kv_len(SLOW_NS).await, 1);
}

#[tokio::test]
async fn no_budget_no_change() {
    let h = Harness::with_config(|c| {
        c.processor_time_budget = None;
        c.batch_time_budget = None;
    })
    .await;
    let sink = h.sink().await;
    let e = event("okta", 0, 0, 0, "a.b", &[]);
    sink.accept(batch("okta", vec![e.clone()], None))
        .await
        .unwrap();
    let slow: Arc<dyn EventProcessor> = Arc::new(Slow {
        on: e.event_id.clone(),
        blocking: false,
        delay: Duration::from_millis(100),
    });
    let mut p = h.pipeline(vec![slow]).await;
    assert_eq!(p.step().await.unwrap().processed, 1);
}

#[tokio::test]
async fn an_overrun_skips_only_that_processor_with_a_recorded_gap() {
    for max_batch in [1usize, 64] {
        let h = Harness::with_config(|c| {
            c.processor_time_budget = Some(Duration::from_millis(50));
            c.batch_time_budget = Some(Duration::from_millis(500));
            c.max_batch = max_batch;
            c.max_ack_pending = max_batch;
        })
        .await;
        let sink = h.sink().await;
        let evs: Vec<_> = (0..4)
            .map(|n| {
                event(
                    "okta",
                    n,
                    n as i64,
                    0,
                    "a.b",
                    &[("user", &*format!("u{n}"))],
                )
            })
            .collect();
        sink.accept(batch("okta", evs.clone(), None)).await.unwrap();
        let slow = Arc::new(Slow {
            on: evs[3].event_id.clone(),
            blocking: true,
            delay: Duration::from_millis(200),
        });
        let rec = Arc::new(Recorder::default());
        let mut p = h.pipeline(vec![slow, rec.clone()]).await;
        for _ in 0..5 {
            p.run_until_idle(20).await.unwrap();
        }
        let m = h.metrics.snapshot();
        assert_eq!(
            m.dead_lettered, 0,
            "batch {max_batch}: nothing dead-lettered: {m:?}"
        );
        assert_eq!(m.events_processed, 4);
        let u3 = EntityActivity::new()
            .get(
                &mut h.store.read().await.unwrap(),
                &tenant(),
                &entity("user", "u3"),
            )
            .await
            .unwrap();
        assert!(u3.is_some(), "batch {max_batch}");
        let gaps =
            sfd_core::CoverageGaps::list(&mut h.store.read().await.unwrap(), &tenant(), CONSUMER)
                .await
                .unwrap();
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!(
            (gaps[0].processor.as_str(), gaps[0].unit.as_str()),
            ("slow", "*")
        );
        assert_eq!(gaps[0].events, 1);
        assert!(gaps[0].reason.contains("time budget"), "{}", gaps[0].reason);
        assert_eq!(m.coverage_gap_events, 1);
        assert_eq!(h.consumer_stats().await.lag(), 0);
    }
}

struct Units {
    units: Vec<&'static str>,
    ran: std::sync::Mutex<Vec<String>>,
}

#[async_trait]
impl EventProcessor for Units {
    fn name(&self) -> &str {
        "stage"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        _tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        for u in &self.units {
            if ctx.past_deadline() {
                ctx.report_skipped_unit(u, "stage deadline reached");
                continue;
            }
            if *u == "slow" {
                std::thread::sleep(Duration::from_millis(80));
            }
            self.ran.lock().unwrap().push((*u).to_owned());
        }
        Ok(())
    }
}

#[tokio::test]
async fn a_stage_that_returns_late_is_skipped_whole() {
    let h = Harness::with_config(|c| {
        c.processor_time_budget = Some(Duration::from_millis(50));
        c.batch_time_budget = Some(Duration::from_millis(500));
    })
    .await;
    let sink = h.sink().await;
    let e = event("okta", 0, 0, 0, "a.b", &[("user", "u0")]);
    sink.accept(batch("okta", vec![e], None)).await.unwrap();
    let stage = Arc::new(Units {
        units: vec!["fast", "slow", "pack-a", "pack-b"],
        ran: Default::default(),
    });
    let rec = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![stage.clone(), rec.clone()]).await;
    let r = p.step().await.unwrap();
    assert_eq!((r.failures, r.processed), (0, 1), "{r:?}");
    let gaps =
        sfd_core::CoverageGaps::list(&mut h.store.read().await.unwrap(), &tenant(), CONSUMER)
            .await
            .unwrap();
    let keys: Vec<_> = gaps
        .iter()
        .map(|g| (g.processor.as_str(), g.unit.as_str()))
        .collect();
    assert_eq!(keys, vec![("stage", "*")], "{gaps:?}");
    assert_eq!(h.metrics.snapshot().dead_lettered, 0);
}

#[tokio::test]
async fn units_reported_skipped_are_recorded_per_unit() {
    let h = Harness::with_config(|c| {
        c.processor_time_budget = Some(Duration::from_millis(60));
        c.batch_time_budget = Some(Duration::from_millis(500));
    })
    .await;
    let sink = h.sink().await;
    let e = event("okta", 0, 0, 0, "a.b", &[("user", "u0")]);
    sink.accept(batch("okta", vec![e], None)).await.unwrap();
    struct Polite;
    #[async_trait]
    impl EventProcessor for Polite {
        fn name(&self) -> &str {
            "rules"
        }
        async fn process(
            &self,
            ctx: &ProcessContext<'_>,
            _tx: &mut WriteTx,
        ) -> Result<(), ProcessorError> {
            assert!(
                ctx.deadline.is_some(),
                "the budget is visible to the processor"
            );
            ctx.report_skipped_unit("pack-expensive", "per-pack cost total exceeded");
            ctx.report_skipped_unit("pack-other", "breaker open");
            Ok(())
        }
    }
    let rec = Arc::new(Recorder::default());
    let mut p = h.pipeline(vec![Arc::new(Polite), rec.clone()]).await;
    let r = p.step().await.unwrap();
    assert_eq!((r.failures, r.processed, r.coverage_gap_events), (0, 1, 2));
    let gaps =
        sfd_core::CoverageGaps::list(&mut h.store.read().await.unwrap(), &tenant(), CONSUMER)
            .await
            .unwrap();
    let got: Vec<_> = gaps
        .iter()
        .map(|g| (g.unit.as_str(), g.events, g.skips, g.reason.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("pack-expensive", 1, 1, "per-pack cost total exceeded"),
            ("pack-other", 1, 1, "breaker open"),
        ]
    );
    let health = h.metrics.coverage_health();
    assert_eq!(health.gaps.len(), 2);
    assert_eq!(health.gaps["rules/pack-other"].events, 1);
    let m = h.metrics.snapshot();
    assert_eq!((m.coverage_gap_events, m.coverage_gap_skips), (2, 2));
    assert_eq!(rec.events.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn errors_are_not_turned_into_skips() {
    let h = Harness::with_config(|_| {}).await;
    let sink = h.sink().await;
    let e = event("okta", 0, 0, 0, "a.b", &[]);
    sink.accept(batch("okta", vec![e.clone()], None))
        .await
        .unwrap();
    let mut p = h
        .pipeline(vec![Arc::new(Failing::new([e.event_id.clone()], u32::MAX))])
        .await;
    let r = p.step().await.unwrap();
    assert_eq!((r.failures, r.processed, r.coverage_gap_events), (1, 0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_processor_is_reported_at_the_hard_ceiling() {
    let h = Harness::with_config(|c| {
        c.processor_time_budget = Some(Duration::from_millis(50));
        c.batch_time_budget = Some(Duration::from_millis(60));
        c.processor_hard_ceiling = Some(Duration::from_millis(150));
        c.hard_ceiling_action = sfd_core::HardCeilingAction::Report;
    })
    .await;
    let sink = h.sink().await;
    let e = event("okta", 0, 0, 0, "a.b", &[]);
    sink.accept(batch("okta", vec![e.clone()], None))
        .await
        .unwrap();
    let slow = Arc::new(Slow {
        on: e.event_id.clone(),
        blocking: true,
        delay: Duration::from_millis(600),
    });
    let mut p = h.pipeline(vec![slow]).await;
    let metrics = h.metrics.clone();
    let seen = tokio::spawn(async move {
        for _ in 0..100 {
            if let Some(s) = metrics.coverage_health().stuck {
                return Some((s.processor, metrics.snapshot().processors_stuck));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    });
    let _ = p.step().await.unwrap();
    assert_eq!(seen.await.unwrap(), Some(("slow".to_owned(), 1)));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(h.metrics.coverage_health().stuck, None);
    assert_eq!(h.metrics.snapshot().processors_stuck, 0);
}

#[tokio::test]
async fn the_hard_ceiling_must_exceed_the_budgets() {
    let mut c = Harness::new().await.config;
    c.processor_hard_ceiling = Some(Duration::from_secs(10));
    assert!(c.validate().is_err());
    c.processor_hard_ceiling = Some(Duration::from_secs(31));
    assert!(c.validate().is_ok(), "{:?}", c.validate());
}
