mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use sfd_contracts::{Clock, FindingId, SharedClock};
use sfd_findings::{
    BackoffPolicy, BreakerConfig, BreakerState, DeliveryAdmin, DeliveryOutcome, DeliveryWorker,
    FindingEngine, RetryOutcome, TestDeliveryOutcome, WorkerConfig, send_test_delivery,
};
use sfd_plugins::{FindingEventType, ObservationConsumer, ObservationContext, Sink};
use sfd_state::{Findings, Outbox, OutboxState, Store};
use tokio_util::sync::CancellationToken;

fn cfg(id: &str) -> WorkerConfig {
    let mut c = WorkerConfig::new(id, "deploy-1");
    c.idle_poll = Duration::from_millis(1);
    c.shutdown_grace = Duration::from_millis(1);
    c
}

fn worker(store: &Store, sinks: &[Arc<FakeSink>], cfg: WorkerConfig) -> DeliveryWorker {
    DeliveryWorker::new(
        store.clone(),
        tenant(),
        sinks.iter().map(|s| s.clone() as Arc<dyn Sink>).collect(),
        cfg,
        TestTimer::new(),
    )
    .unwrap()
}

async fn delivery(store: &Store, event_id: &str) -> sfd_state::Delivery {
    let mut conn = store.read().await.unwrap();
    Outbox::get(&mut conn, &tenant(), event_id)
        .await
        .unwrap()
        .unwrap()
}

fn only(
    report: &std::collections::BTreeMap<sfd_contracts::SinkId, sfd_findings::RoundReport>,
    s: &str,
) -> Vec<(String, DeliveryOutcome)> {
    report[&sink(s)].outcomes.clone()
}

async fn findings(
    store: &Store,
    clock: &sfd_contracts::ManualClock,
    e: &FindingEngine,
    keys: &[&str],
) -> Vec<FindingId> {
    let mut ids = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        match &run(e, store, clock, &[obs(i as u64 + 1, k, 0)]).await[0] {
            sfd_findings::Outcome::Created(id) => ids.push(id.clone()),
            other => panic!("{other:?}"),
        }
    }
    ids
}

#[tokio::test]
async fn success_records_receipt_and_the_next_revision_reuses_the_external_id() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let id = findings(&store, &clock, &e, &["k1"]).await.remove(0);
    let s = FakeSink::new("webhook");
    let w = worker(&store, std::slice::from_ref(&s), cfg("w1"));

    let r = w.run_once().await.unwrap();
    let (event_id, outcome) = only(&r, "webhook").remove(0);
    assert_eq!(outcome, DeliveryOutcome::Delivered);
    let d = delivery(&store, &event_id).await;
    assert_eq!(d.state, OutboxState::Delivered);
    let ext = format!("ext-{}", id.body());
    assert_eq!(d.external_id.as_deref(), Some(ext.as_str()));
    assert_eq!(d.receipt_detail.as_deref(), Some("202 accepted"));
    let mut conn = store.read().await.unwrap();
    let refs = Findings::external_refs(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(
        (refs[0].external_id.as_str(), refs[0].delivered_revision),
        (ext.as_str(), 1)
    );
    drop(conn);

    let first = &s.calls()[0];
    assert_eq!(first.event_type, FindingEventType::Created);
    assert_eq!(first.attempt, 1);
    assert_eq!(first.external_id, None);
    assert_eq!(first.origin.deployment_id, "deploy-1");
    assert_eq!(first.origin.revision, 1);
    assert!(!first.synthetic_test);

    run(&e, &store, &clock, &[obs(9, "k1", 10)]).await;
    flush_all(&e, &store, &clock).await;
    w.run_once().await.unwrap();
    let second = &s.calls()[1];
    assert_eq!(second.event_type, FindingEventType::Updated);
    assert_eq!(second.origin.revision, 2);
    assert_eq!(second.external_id.as_deref(), Some(ext.as_str()));
    assert_ne!(second.idempotency_key, first.idempotency_key);
}

#[tokio::test]
async fn retryable_failures_back_off_on_the_clock_and_honour_a_capped_retry_after() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    findings(&store, &clock, &e, &["k1"]).await;
    let s = FakeSink::scripted(
        "webhook",
        vec![
            Step::Retry(None),
            Step::Retry(Some(Duration::from_secs(120))),
            Step::Retry(Some(Duration::from_secs(86_400))),
        ],
        Step::Ok,
    );
    let c = cfg("w1");
    let backoff: BackoffPolicy = c.backoff.clone();
    let w = worker(&store, std::slice::from_ref(&s), c);

    let now = clock.now();
    let (event_id, outcome) = only(&w.run_once().await.unwrap(), "webhook").remove(0);
    let expected = now + chrono::Duration::from_std(backoff.delay(&event_id, 1, None)).unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::WillRetry {
            next_attempt_at: expected
        }
    );
    let d = delivery(&store, &event_id).await;
    assert_eq!(
        (d.state, d.attempts, d.next_attempt_at),
        (OutboxState::Pending, 1, expected)
    );
    clock.advance_to(expected - chrono::Duration::milliseconds(1));
    assert_eq!(w.run_once().await.unwrap()[&sink("webhook")].claimed, 0);

    clock.advance_to(expected);
    let now = clock.now();
    let (_, outcome) = only(&w.run_once().await.unwrap(), "webhook").remove(0);
    assert_eq!(
        outcome,
        DeliveryOutcome::WillRetry {
            next_attempt_at: now + chrono::Duration::seconds(120)
        }
    );

    clock.advance_by(chrono::Duration::seconds(120));
    let now = clock.now();
    let (_, outcome) = only(&w.run_once().await.unwrap(), "webhook").remove(0);
    assert_eq!(
        outcome,
        DeliveryOutcome::WillRetry {
            next_attempt_at: now + chrono::Duration::hours(1)
        }
    );

    clock.advance_by(chrono::Duration::hours(1));
    let (_, outcome) = only(&w.run_once().await.unwrap(), "webhook").remove(0);
    assert_eq!(outcome, DeliveryOutcome::Delivered);
    assert_eq!(s.calls().last().unwrap().attempt, 4);

    let h = w.health().await.unwrap();
    let sh = &h.sinks[0];
    assert_eq!((sh.counters.retries, sh.counters.delivered), (3, 1));
    let err = sh.last_error.as_ref().unwrap();
    assert!(!err.message.chars().any(char::is_control));
    assert!(err.message.len() <= 256);
}

#[tokio::test]
async fn permanent_failures_and_exhausted_attempts_dead_letter() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    findings(&store, &clock, &e, &["k1"]).await;
    let s = FakeSink::scripted("webhook", vec![Step::Permanent], Step::Ok);
    let w = worker(&store, &[s], cfg("w1"));
    let (event_id, outcome) = only(&w.run_once().await.unwrap(), "webhook").remove(0);
    assert_eq!(outcome, DeliveryOutcome::DeadLettered);
    let d = delivery(&store, &event_id).await;
    assert_eq!(d.state, OutboxState::Dead);
    assert!(d.dead_reason.unwrap().contains("400 rejected"));

    let (store, clock) = store_at(clock_start()).await;
    findings(&store, &clock, &e, &["k1"]).await;
    let s = FakeSink::scripted("webhook", vec![], Step::Retry(None));
    let mut c = cfg("w1");
    c.backoff.max_attempts = 3;
    let w = worker(&store, std::slice::from_ref(&s), c);
    let mut last = None;
    for _ in 0..3 {
        last = Some(only(&w.run_once().await.unwrap(), "webhook").remove(0));
        clock.advance_by(chrono::Duration::hours(1));
    }
    let (event_id, outcome) = last.unwrap();
    assert_eq!(outcome, DeliveryOutcome::DeadLettered);
    let d = delivery(&store, &event_id).await;
    assert_eq!((d.state, d.attempts), (OutboxState::Dead, 3));
    assert!(d.dead_reason.unwrap().contains("attempts exhausted"));
    assert_eq!(s.calls().len(), 3);
    assert_eq!(w.run_once().await.unwrap()[&sink("webhook")].claimed, 0);
}

#[tokio::test]
async fn two_workers_never_deliver_the_same_attempt_concurrently() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let keys: Vec<String> = (0..12).map(|i| format!("k{i}")).collect();
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    findings(&store, &clock, &e, &keys).await;
    let s = FakeSink::new("webhook");
    let w1 = worker(&store, std::slice::from_ref(&s), cfg("w1"));
    let w2 = worker(&store, std::slice::from_ref(&s), cfg("w2"));
    for _ in 0..10 {
        let (a, b) = tokio::join!(w1.run_once(), w2.run_once());
        a.unwrap();
        b.unwrap();
    }
    let calls = s.calls();
    assert_eq!(calls.len(), 12);
    let mut ids: Vec<_> = calls.iter().map(|c| c.event_id.clone()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 12, "an event was delivered twice");
    assert!(calls.iter().all(|c| c.attempt == 1));
}

#[tokio::test]
async fn revision_n_plus_one_is_not_delivered_before_n() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    findings(&store, &clock, &e, &["k1"]).await;
    run(&e, &store, &clock, &[obs(5, "k1", 10)]).await;
    flush_all(&e, &store, &clock).await;
    let s = FakeSink::scripted("webhook", vec![Step::Retry(None)], Step::Ok);
    let w = worker(&store, std::slice::from_ref(&s), cfg("w1"));

    let r = w.run_once().await.unwrap();
    assert_eq!(
        r[&sink("webhook")].claimed,
        1,
        "revision 2 is held behind revision 1"
    );
    assert_eq!(w.run_once().await.unwrap()[&sink("webhook")].claimed, 0);
    clock.advance_by(chrono::Duration::minutes(5));
    w.run_once().await.unwrap();
    w.run_once().await.unwrap();
    let revs: Vec<u32> = s.calls().iter().map(|c| c.origin.revision).collect();
    assert_eq!(revs, [1, 1, 2]);
}

#[tokio::test]
async fn a_stuck_sink_does_not_delay_another_and_shutdown_leaves_a_consistent_outbox() {
    let (store, clock) = store().await;
    let e = engine(&["slow", "fast"]);
    findings(&store, &clock, &e, &["k1"]).await;
    let slow = FakeSink::scripted("slow", vec![Step::Block], Step::Ok);
    let fast = FakeSink::new("fast");
    let w = Arc::new(worker(&store, &[slow.clone(), fast.clone()], cfg("w1")));
    let cancel = CancellationToken::new();
    let task = tokio::spawn(w.clone().run(cancel.clone()));

    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let h = w.health().await.unwrap();
            let f = h.sinks.iter().find(|s| s.sink_id == sink("fast")).unwrap();
            if f.delivered == 1 && slow.calls().len() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("fast sink was held up by the slow one");
    assert_eq!(slow.calls().len(), 1);
    let slow_event = slow.calls()[0].event_id.clone();
    assert_eq!(
        delivery(&store, &slow_event).await.state,
        OutboxState::Leased
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .unwrap()
        .unwrap();
    let d = delivery(&store, &slow_event).await;
    assert_eq!((d.state, d.attempts), (OutboxState::Leased, 1));

    clock.advance_by(chrono::Duration::minutes(3));
    let slow2 = FakeSink::new("slow");
    let w2 = worker(&store, std::slice::from_ref(&slow2), cfg("w2"));
    w2.run_once().await.unwrap();
    let again = &slow2.calls()[0];
    assert_eq!(again.event_id, slow_event);
    assert_eq!(again.idempotency_key, slow.calls()[0].idempotency_key);
    assert_eq!(again.attempt, 2);
    assert_eq!(
        delivery(&store, &slow_event).await.state,
        OutboxState::Delivered
    );

    // The abandoned worker's late outcome would be rejected (lease lost), never recorded.
    slow.gate.notify_one();
}

#[tokio::test]
async fn the_breaker_opens_blocks_and_half_opens_with_a_probe() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    findings(&store, &clock, &e, &["k1", "k2", "k3", "k4"]).await;
    let s = FakeSink::scripted(
        "webhook",
        vec![Step::Retry(None), Step::Retry(None), Step::Retry(None)],
        Step::Ok,
    );
    let mut c = cfg("w1");
    c.max_in_flight_per_sink = 1;
    c.breaker = BreakerConfig {
        failure_threshold: 2,
        cooldown: chrono::Duration::seconds(60),
        max_cooldown: chrono::Duration::seconds(600),
    };
    let w = worker(&store, std::slice::from_ref(&s), c);
    let wh = sink("webhook");

    w.run_once().await.unwrap();
    w.run_once().await.unwrap();
    let r = w.run_once().await.unwrap();
    assert!(r[&wh].breaker_blocked);
    assert_eq!(r[&wh].claimed, 0);
    let h = w.health().await.unwrap();
    assert!(matches!(h.sinks[0].breaker, BreakerState::Open { .. }));
    assert_eq!(h.sinks[0].pending, 4, "deliveries stay queued while open");

    clock.advance_by(chrono::Duration::seconds(61));
    let r = w.run_once().await.unwrap();
    assert_eq!(r[&wh].claimed, 1);
    let until = match w.health().await.unwrap().sinks[0].breaker {
        BreakerState::Open { until } => until,
        other => panic!("{other:?}"),
    };
    assert_eq!(until, clock.now() + chrono::Duration::seconds(120));
    clock.advance_by(chrono::Duration::seconds(119));
    assert!(w.run_once().await.unwrap()[&wh].breaker_blocked);

    clock.advance_by(chrono::Duration::seconds(2));
    assert_eq!(w.run_once().await.unwrap()[&wh].claimed, 1);
    let h = w.health().await.unwrap();
    assert_eq!(h.sinks[0].breaker, BreakerState::Closed);
    assert_eq!(h.sinks[0].breaker_opened, 2);
    clock.advance_by(chrono::Duration::minutes(30));
    for _ in 0..4 {
        w.run_once().await.unwrap();
    }
    assert_eq!(w.health().await.unwrap().sinks[0].delivered, 4);
}

#[tokio::test]
async fn deliveries_for_an_unregistered_sink_stay_queued_and_can_be_discarded() {
    let (store, clock) = store().await;
    let e = engine(&["gone", "webhook"]);
    findings(&store, &clock, &e, &["k1"]).await;
    let s = FakeSink::new("webhook");
    let w = worker(&store, &[s], cfg("w1"));
    for _ in 0..3 {
        w.run_once().await.unwrap();
    }
    let h = w.health().await.unwrap();
    let gone = h.sinks.iter().find(|x| x.sink_id == sink("gone")).unwrap();
    assert!(!gone.registered);
    assert_eq!((gone.pending, gone.counters.attempts), (1, 0));
    let mut conn = store.read().await.unwrap();
    let pending = Outbox::list(
        &mut conn,
        &tenant(),
        &sfd_state::OutboxFilter {
            sink_id: Some(sink("gone")),
            ..Default::default()
        },
        None,
        10,
    )
    .await
    .unwrap()
    .items;
    assert_eq!(
        (pending[0].state, pending[0].attempts),
        (OutboxState::Pending, 0)
    );
    drop(conn);

    let admin = DeliveryAdmin::new(store.clone());
    let n = admin
        .dead_letter_sink(&tenant(), &sink("gone"), "output removed", "alice")
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        delivery(&store, &pending[0].event_id).await.state,
        OutboxState::Dead
    );
}

#[tokio::test]
async fn manual_retry_requeues_but_refuses_a_superseded_revision() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    findings(&store, &clock, &e, &["k1"]).await;
    let s = FakeSink::scripted("webhook", vec![Step::Permanent], Step::Ok);
    let w = worker(&store, std::slice::from_ref(&s), cfg("w1"));
    let admin = DeliveryAdmin::new(store.clone());

    let (rev1, _) = only(&w.run_once().await.unwrap(), "webhook").remove(0);
    assert_eq!(delivery(&store, &rev1).await.state, OutboxState::Dead);
    assert_eq!(
        admin
            .retry_dead(&tenant(), "fev_missing", "alice")
            .await
            .unwrap(),
        RetryOutcome::NotFound
    );
    run(&e, &store, &clock, &[obs(7, "k1", 10)]).await;
    flush_all(&e, &store, &clock).await;
    w.run_once().await.unwrap();
    assert_eq!(
        admin.retry_dead(&tenant(), &rev1, "alice").await.unwrap(),
        RetryOutcome::Superseded {
            delivered_revision: 2
        }
    );
    assert_eq!(delivery(&store, &rev1).await.state, OutboxState::Dead);

    let (store, clock) = store_at(clock_start()).await;
    findings(&store, &clock, &e, &["k1"]).await;
    let s = FakeSink::scripted("webhook", vec![Step::Permanent], Step::Ok);
    let w = worker(&store, std::slice::from_ref(&s), cfg("w1"));
    let admin = DeliveryAdmin::new(store.clone());
    let (ev, _) = only(&w.run_once().await.unwrap(), "webhook").remove(0);
    assert_eq!(
        admin.retry_dead(&tenant(), &ev, "alice").await.unwrap(),
        RetryOutcome::Requeued
    );
    assert_eq!(
        admin.retry_dead(&tenant(), &ev, "alice").await.unwrap(),
        RetryOutcome::NotDead {
            state: OutboxState::Pending
        }
    );
    w.run_once().await.unwrap();
    let d = delivery(&store, &ev).await;
    assert_eq!(d.state, OutboxState::Delivered);
    assert_eq!(s.calls().last().unwrap().attempt, 1);
}

#[tokio::test]
async fn the_synthetic_test_delivery_leaves_no_finding_behind() {
    let (store, _clock) = store().await;
    let s = FakeSink::new("webhook");
    let out = send_test_delivery(
        &store,
        &tenant(),
        s.as_ref(),
        "deploy-1",
        &InstantTimer,
        Duration::from_secs(5),
        "alice",
    )
    .await
    .unwrap();
    assert!(matches!(out, TestDeliveryOutcome::Delivered { .. }));
    let call = &s.calls()[0];
    assert!(call.synthetic_test);
    assert!(call.finding.title.contains("synthetic test"));
    let mut conn = store.read().await.unwrap();
    let page = Findings::list(
        &mut conn,
        &tenant(),
        &Default::default(),
        Default::default(),
        None,
        10,
    )
    .await
    .unwrap();
    assert!(page.items.is_empty());
    drop(conn);
    assert!(outbox_all(&store).await.is_empty());
}

#[tokio::test]
async fn committed_updates_are_delivered_at_least_once_across_a_crash_after_acceptance() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let ctx_clock: SharedClock = Arc::new(clock.clone());
    let consume = |observations: Vec<sfd_contracts::Observation>| {
        let store = store.clone();
        let e = &e;
        let ctx_clock = ctx_clock.clone();
        async move {
            let mut tx = store.begin_write().await.unwrap();
            let t = tenant();
            let ctx = ObservationContext::new(&t, ctx_clock.as_ref())
                .with_low_watermark(Some(t0() + chrono::Duration::days(1)));
            e.consume(&ctx, &observations, &mut tx).await.unwrap();
            tx.commit().await.unwrap();
        }
    };
    consume(vec![obs(1, "k1", 0)]).await;
    let s = FakeSink::new("webhook");
    let w = worker(&store, std::slice::from_ref(&s), cfg("w1"));
    w.run_once().await.unwrap();
    consume(vec![obs(2, "k1", 10)]).await;

    let claimed = {
        let mut tx = store.begin_write().await.unwrap();
        let c = Outbox::claim(
            &mut tx,
            &tenant(),
            "crashing",
            Some(&sink("webhook")),
            chrono::Duration::minutes(2),
            10,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        c
    };
    assert_eq!(claimed.len(), 1);
    let crashed = DeliveryWorker::new(
        store.clone(),
        tenant(),
        vec![s.clone() as Arc<dyn Sink>],
        cfg("crashing"),
        TestTimer::new(),
    )
    .unwrap();
    let req = sfd_plugins::DeliveryRequest {
        incident_id: None,
        tenant: tenant(),
        sink_id: sink("webhook"),
        event_id: claimed[0].event_id.clone(),
        event_type: FindingEventType::Updated,
        finding: serde_json::from_value::<sfd_findings::OutboxPayload>(claimed[0].payload.clone())
            .unwrap()
            .finding,
        origin: sfd_plugins::OriginMarker {
            deployment_id: "deploy-1".into(),
            finding_id: claimed[0].finding_id.clone(),
            revision: 2,
        },
        idempotency_key: claimed[0].idempotency_key.clone(),
        external_id: None,
        attempt: 1,
        now: clock.now(),
        synthetic_test: false,
    };
    s.deliver(&req).await.unwrap();
    drop(crashed);

    assert_eq!(w.run_once().await.unwrap()[&sink("webhook")].claimed, 0);
    clock.advance_by(chrono::Duration::minutes(3));
    let r = w.run_once().await.unwrap();
    assert_eq!(only(&r, "webhook")[0].1, DeliveryOutcome::Delivered);

    let calls = s.calls();
    let rev2: Vec<_> = calls.iter().filter(|c| c.origin.revision == 2).collect();
    assert_eq!(rev2.len(), 2, "delivered at least once: here twice");
    assert_eq!(rev2[0].idempotency_key, rev2[1].idempotency_key);
    assert_eq!(rev2[0].event_id, rev2[1].event_id);
    assert_eq!(rev2[1].attempt, 2);
    let d = delivery(&store, &claimed[0].event_id).await;
    assert_eq!(d.state, OutboxState::Delivered);
    assert!(d.external_id.is_some());
    let mut conn = store.read().await.unwrap();
    let refs = Findings::external_refs(&mut conn, &tenant(), &claimed[0].finding_id)
        .await
        .unwrap();
    assert_eq!(refs[0].delivered_revision, 2);
}

#[tokio::test]
async fn a_late_outcome_after_the_lease_was_taken_over_is_not_recorded() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    findings(&store, &clock, &e, &["k1"]).await;
    let slow = FakeSink::scripted("webhook", vec![Step::Block], Step::Ok);
    let w1 = Arc::new(worker(&store, std::slice::from_ref(&slow), cfg("w1")));
    let never = CancellationToken::new();
    let w1c = w1.clone();
    let never2 = never.clone();
    let round = tokio::spawn(async move { w1c.run_sink_once(&sink("webhook"), &never2).await });
    while slow.calls().is_empty() {
        tokio::task::yield_now().await;
    }
    clock.advance_by(chrono::Duration::minutes(3));
    let fast = FakeSink::new("webhook");
    let w2 = worker(&store, std::slice::from_ref(&fast), cfg("w2"));
    let (event_id, outcome) = only(&w2.run_once().await.unwrap(), "webhook").remove(0);
    assert_eq!(outcome, DeliveryOutcome::Delivered);
    let before = delivery(&store, &event_id).await;

    slow.gate.notify_one();
    let report = round.await.unwrap().unwrap();
    assert_eq!(
        report.outcomes,
        vec![(event_id.clone(), DeliveryOutcome::LeaseLost)]
    );
    assert_eq!(delivery(&store, &event_id).await, before);
    assert_eq!(w1.health().await.unwrap().sinks[0].counters.lease_lost, 1);
}

#[tokio::test]
async fn a_panicking_sink_is_retried_counted_and_opens_its_breaker_without_hurting_others() {
    let (store, clock) = store().await;
    let e = engine(&["bad", "good"]);
    findings(&store, &clock, &e, &["k1", "k2", "k3"]).await;
    let bad = FakeSink::scripted("bad", vec![], Step::Panic);
    let good = FakeSink::new("good");
    let mut c = cfg("w1");
    c.max_in_flight_per_sink = 1;
    c.breaker = BreakerConfig {
        failure_threshold: 2,
        cooldown: chrono::Duration::seconds(60),
        max_cooldown: chrono::Duration::seconds(600),
    };
    let w = worker(&store, &[bad.clone(), good.clone()], c);
    let r = w.run_once().await.unwrap();
    let (event_id, outcome) = only(&r, "bad").remove(0);
    assert!(matches!(outcome, DeliveryOutcome::WillRetry { .. }));
    let d = delivery(&store, &event_id).await;
    assert_eq!((d.state, d.attempts), (OutboxState::Pending, 1));
    assert!(
        d.last_error
            .unwrap()
            .contains("sink panicked: fake sink exploded")
    );
    w.run_once().await.unwrap();
    let r = w.run_once().await.unwrap();
    assert!(
        r[&sink("bad")].breaker_blocked,
        "repeated panics open the breaker"
    );
    let h = w.health().await.unwrap();
    let b = h.sinks.iter().find(|s| s.sink_id == sink("bad")).unwrap();
    assert_eq!(b.counters.panics, 2);
    assert!(matches!(b.breaker, BreakerState::Open { .. }));
    let g = h.sinks.iter().find(|s| s.sink_id == sink("good")).unwrap();
    assert_eq!(g.delivered, 3);
}

struct PanicOnceTimer(std::sync::atomic::AtomicBool);

#[async_trait::async_trait]
impl sfd_findings::Timer for PanicOnceTimer {
    async fn sleep(&self, d: Duration) {
        if d == Duration::from_millis(1) && !self.0.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            panic!("timer exploded");
        }
        if d >= Duration::from_secs(10) {
            std::future::pending::<()>().await;
        }
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_sink_task_that_panics_is_restarted_and_reported() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let s = FakeSink::new("webhook");
    let w = Arc::new(
        DeliveryWorker::new(
            store.clone(),
            tenant(),
            vec![s.clone() as Arc<dyn Sink>],
            cfg("w1"),
            Arc::new(PanicOnceTimer(Default::default())),
        )
        .unwrap(),
    );
    let cancel = CancellationToken::new();
    let task = tokio::spawn(w.clone().run(cancel.clone()));
    tokio::time::timeout(Duration::from_secs(20), async {
        while w.health().await.unwrap().sinks[0].counters.task_restarts == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the panic is reported");
    findings(&store, &clock, &e, &["k1"]).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        while w.health().await.unwrap().sinks[0].delivered == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the restarted task delivers");
    let h = w.health().await.unwrap();
    assert!(
        h.sinks[0]
            .last_error
            .as_ref()
            .unwrap()
            .message
            .contains("timer exploded")
    );
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .unwrap()
        .unwrap();
}

/// Renewal sleeps wait for `tick`; the call timeout never fires; anything else yields.
struct RenewTimer {
    renew: Duration,
    tick: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl sfd_findings::Timer for RenewTimer {
    async fn sleep(&self, d: Duration) {
        if d == self.renew {
            self.tick.notified().await;
        } else if d >= Duration::from_secs(25) {
            std::future::pending::<()>().await;
        } else {
            tokio::task::yield_now().await;
        }
    }
}

#[tokio::test]
async fn leases_are_renewed_during_a_long_call_so_no_one_else_takes_over() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    findings(&store, &clock, &e, &["k1"]).await;
    let slow = FakeSink::scripted("webhook", vec![Step::Block], Step::Ok);
    let timer = Arc::new(RenewTimer {
        renew: Duration::from_secs(20),
        tick: tokio::sync::Notify::new(),
    });
    let w1 = Arc::new(
        DeliveryWorker::new(
            store.clone(),
            tenant(),
            vec![slow.clone() as Arc<dyn Sink>],
            cfg("w1"),
            timer.clone(),
        )
        .unwrap(),
    );
    let w1c = w1.clone();
    let round = tokio::spawn(async move {
        w1c.run_sink_once(&sink("webhook"), &CancellationToken::new())
            .await
    });
    while slow.calls().is_empty() {
        tokio::task::yield_now().await;
    }
    let event_id = slow.calls()[0].event_id.clone();
    clock.advance_by(chrono::Duration::minutes(3));
    timer.tick.notify_one();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let d = delivery(&store, &event_id).await;
            if d.lease.as_ref().unwrap().leased_until > clock.now() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("lease renewed");
    let w2 = worker(&store, &[FakeSink::new("webhook")], cfg("w2"));
    assert_eq!(w2.run_once().await.unwrap()[&sink("webhook")].claimed, 0);
    slow.gate.notify_one();
    let report = round.await.unwrap().unwrap();
    assert_eq!(
        report.outcomes,
        vec![(event_id.clone(), DeliveryOutcome::Delivered)]
    );
    assert_eq!(slow.calls().len(), 1);
    assert_eq!(
        w1.health().await.unwrap().sinks[0].counters.lease_renewals,
        1
    );
}
