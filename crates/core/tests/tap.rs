//! The live event tap: it must never change processing, must stay bounded, and must count every
//! event it does not show.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use serde_json::json;
use sfd_contracts::{Classification, EffectiveClassification, Event};
use sfd_core::source::EventSink;
use sfd_core::{
    ClassifiedEvent, CommittedBatch, EventProcessor, EventTap, SubscribeRequest, TapClass,
    TapConfig, TapError, TapFilter, Timeliness, WithheldReason,
};

fn ce(e: Event, timeliness: Timeliness) -> ClassifiedEvent {
    ClassifiedEvent {
        event: e,
        timeliness,
        watermark: None,
        stream_sequence: 0,
    }
}

fn simple(src: &str, n: u64, kind: &str) -> ClassifiedEvent {
    let mut e = event(src, n, n as i64, n as i64, kind, &[("host", "h1")]);
    e.classification = Classification::Internal;
    ce(e, Timeliness::OnTime)
}

fn commit(tap: &EventTap, events: &[ClassifiedEvent], at: chrono::DateTime<chrono::Utc>) {
    let sizes: Vec<usize> = events.iter().map(|_| 100).collect();
    let tenant = tenant();
    let batch = CommittedBatch::new(&tenant, events, &sizes, &[], at);
    sfd_core::CommitObserver::committed(tap, &batch);
}

fn sub(tap: &EventTap, filter: TapFilter, rate: u32) -> sfd_core::TapSubscription {
    tap.subscribe(SubscribeRequest {
        filter,
        max_rate_per_second: rate,
    })
    .unwrap()
}

fn drain(s: &mut sfd_core::TapSubscription) -> Vec<sfd_core::TapDelivery> {
    let mut out = Vec::new();
    while let Some(d) = s.try_recv() {
        out.push(d);
    }
    out
}

fn workload() -> Vec<sfd_core::source::EventBatch> {
    let mut batches = Vec::new();
    for (s, src) in ["zeek-office", "okta", "cloudtrail"].iter().enumerate() {
        let evs: Vec<_> = (0..40u64)
            .map(|n| {
                let jitter = [0i64, -400, 20][(n % 3) as usize];
                let host = format!("host_{}", n % 5);
                let mut e = event(
                    src,
                    n,
                    n as i64 * 10 + jitter,
                    n as i64,
                    ["a.b", "a.c", "x.y"][(n % 3) as usize],
                    &[("host", host.as_str())],
                );
                if n == 7 && s == 0 {
                    e.corrects = Some(event(src, 1, 0, 0, "a.b", &[("host", "host_1")]).event_id);
                }
                e
            })
            .collect();
        for chunk in evs.chunks(9) {
            batches.push(batch(src, chunk.to_vec(), None));
        }
    }
    batches
}

struct RunResult {
    entity: String,
    watermark: String,
    processed: u64,
    late: u64,
    recorded: Vec<(
        sfd_contracts::EventId,
        Timeliness,
        Option<chrono::DateTime<chrono::Utc>>,
    )>,
}

async fn run_with_tap(
    tap: Option<(Arc<EventTap>, usize)>,
) -> (RunResult, Vec<sfd_core::TapSubscription>) {
    let h = Harness::with_config(|c| c.max_batch = 16).await;
    let sink = h.sink().await;
    for b in workload() {
        sink.accept(b).await.unwrap();
    }
    let recorder = Arc::new(Recorder::default());
    let mut p = h
        .pipeline(vec![recorder.clone() as Arc<dyn EventProcessor>])
        .await;
    let mut subs = Vec::new();
    if let Some((tap, n)) = tap {
        for _ in 0..n {
            subs.push(sub(&tap, TapFilter::default(), 0));
        }
        p.add_commit_observer(tap);
    }
    p.run_until_idle(100).await.unwrap();
    let m = h.metrics.snapshot();
    let recorded = recorder
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|c| (c.event.event_id.clone(), c.timeliness, c.watermark))
        .collect();
    (
        RunResult {
            entity: h.entity_digest().await,
            watermark: h.watermark_digest().await,
            processed: m.events_processed,
            late: m.late_events,
            recorded,
        },
        subs,
    )
}

#[tokio::test]
async fn the_tap_never_changes_processing_or_state() {
    let (baseline, _) = run_with_tap(None).await;
    assert_eq!(baseline.processed, 120);
    assert!(baseline.late > 0, "workload exercises late events");
    for subscribers in [0, 1, 16] {
        let tap = EventTap::new(TapConfig {
            subscriber_buffer: 8, // most subscribers never read: their buffers fill
            ..TapConfig::default()
        });
        let (run, mut subs) = run_with_tap(Some((Arc::clone(&tap), subscribers))).await;
        assert_eq!(run.entity, baseline.entity, "{subscribers} subscribers");
        assert_eq!(run.watermark, baseline.watermark);
        assert_eq!(
            (run.processed, run.late),
            (baseline.processed, baseline.late)
        );
        assert_eq!(run.recorded, baseline.recorded, "identical processing");
        let status = tap.status();
        assert_eq!(status.events_seen, 120);
        assert_eq!(status.ring_items, 120);
        if let Some(first) = subs.first_mut() {
            let got = drain(first);
            assert_eq!(got.len(), 8);
            let st = first.stats();
            assert_eq!((st.delivered, st.dropped), (8, 112));
        }
    }
}

#[tokio::test]
async fn a_rolled_back_batch_is_never_shown_and_its_retry_once() {
    let h = Harness::new().await;
    let sink = h.sink().await;
    let evs: Vec<_> = (0..6)
        .map(|n| event("okta", n, n as i64, 0, "a.b", &[("user", "u")]))
        .collect();
    sink.accept(batch("okta", evs.clone(), None)).await.unwrap();
    let failing = Arc::new(Failing::new([evs[3].event_id.clone()], 1));
    let mut p = h.pipeline(vec![failing]).await;
    let tap = EventTap::new(TapConfig::default());
    let mut s = sub(&tap, TapFilter::default(), 0);
    p.add_commit_observer(tap.clone());

    let r = p.step().await.unwrap();
    assert_eq!(r.failures, 1);
    assert!(
        drain(&mut s).is_empty(),
        "nothing from the rolled-back transaction"
    );
    assert_eq!(tap.status().events_seen, 0);

    p.run_until_idle(10).await.unwrap();
    let ids: Vec<_> = drain(&mut s)
        .into_iter()
        .map(|d| d.event.event_id.clone())
        .collect();
    assert_eq!(
        ids,
        evs.iter().map(|e| e.event_id.clone()).collect::<Vec<_>>()
    );
    assert_eq!(tap.recent(&TapFilter::default(), 100).unwrap().len(), 6);
}

#[tokio::test]
async fn a_panicking_observer_cannot_stop_the_pipeline() {
    struct Panics;
    impl sfd_core::CommitObserver for Panics {
        fn committed(&self, _: &CommittedBatch<'_>) {
            panic!("observer bug");
        }
    }
    let h = Harness::new().await;
    let sink = h.sink().await;
    sink.accept(batch(
        "okta",
        vec![event("okta", 0, 0, 0, "a.b", &[])],
        None,
    ))
    .await
    .unwrap();
    let mut p = h.pipeline(vec![]).await;
    p.add_commit_observer(Arc::new(Panics));
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 1);
    assert_eq!(h.metrics.snapshot().observer_failures, 1);
    assert_eq!(h.consumer_stats().await.lag(), 0);
}

#[test]
fn filters() {
    let tap = EventTap::new(TapConfig::default());
    let mut by_source = sub(
        &tap,
        TapFilter {
            sources: vec![source("okta")],
            ..TapFilter::default()
        },
        0,
    );
    let mut by_kind = sub(
        &tap,
        TapFilter {
            kinds: vec!["auth.login".into(), "net.*".into()],
            ..TapFilter::default()
        },
        0,
    );
    let mut by_entity = sub(
        &tap,
        TapFilter {
            entity_type: Some("user".into()),
            entity_id: Some("alice".into()),
            ..TapFilter::default()
        },
        0,
    );
    let mut by_class = sub(
        &tap,
        TapFilter {
            classes: vec![TapClass::Late, TapClass::Correction],
            ..TapFilter::default()
        },
        0,
    );
    let mut by_text = sub(
        &tap,
        TapFilter {
            text: Some("NeEdLe".into()),
            ..TapFilter::default()
        },
        0,
    );

    let mut e0 = event("okta", 0, 0, 0, "auth.login", &[("user", "alice")]);
    e0.attributes.insert("msg".into(), json!("a needle here"));
    let mut e1 = event("zeek", 1, 0, 0, "net.flow", &[("user", "bob")]);
    e1.attributes.insert("msg".into(), json!("haystack"));
    let mut e2 = event("zeek", 2, 0, 0, "dns.query", &[("host", "alice")]);
    e2.corrects = Some(e1.event_id.clone());
    let mut e3 = event("zeek", 3, 0, 0, "dns.query", &[]);
    e3.attributes
        .insert("msg".into(), json!("NEEDLE but restricted"));
    e3.classification = Classification::Restricted;
    let mut events = vec![
        ce(e0, Timeliness::OnTime),
        ce(e1, Timeliness::Late),
        ce(e2, Timeliness::OnTime),
        ce(e3, Timeliness::OnTime),
    ];
    for e in &mut events[..3] {
        e.event.classification = Classification::Internal;
    }
    commit(&tap, &events, at(0));

    let ns = |s: &mut sfd_core::TapSubscription| -> Vec<u64> {
        drain(s).iter().map(|d| d.event.seq).collect()
    };
    assert_eq!(ns(&mut by_source), vec![1]);
    assert_eq!(ns(&mut by_kind), vec![1, 2]);
    assert_eq!(ns(&mut by_entity), vec![1], "type and id must both match");
    assert_eq!(ns(&mut by_class), vec![2, 3]);
    assert_eq!(
        ns(&mut by_text),
        vec![1],
        "case-insensitive; withheld content never matches text"
    );
    let recent = tap
        .recent(
            &TapFilter {
                kinds: vec!["dns.*".into()],
                ..TapFilter::default()
            },
            10,
        )
        .unwrap();
    assert_eq!(recent.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3, 4]);
    assert!(matches!(
        tap.subscribe(SubscribeRequest {
            filter: TapFilter {
                entity_id: Some("x".into()),
                ..TapFilter::default()
            },
            max_rate_per_second: 0
        }),
        Err(TapError::InvalidFilter(_))
    ));
}

#[test]
fn drop_counters_are_exact() {
    let tap = EventTap::new(TapConfig {
        subscriber_buffer: 4,
        ..TapConfig::default()
    });
    let mut s = sub(&tap, TapFilter::default(), 200);
    let events: Vec<_> = (0..10).map(|n| simple("okta", n, "a.b")).collect();
    commit(&tap, &events, at(0));
    let st = s.stats();
    assert_eq!(
        (st.delivered, st.dropped, st.dropped_since_last_delivery),
        (4, 6, 6)
    );
    let got = drain(&mut s);
    assert_eq!(got.len(), 4);
    assert!(got.iter().all(|d| d.dropped_before == 0));
    commit(&tap, &[simple("okta", 10, "a.b")], at(0));
    let got = drain(&mut s);
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0].dropped_before, 6,
        "\"6 events not shown\" before this one"
    );
    let st = s.stats();
    assert_eq!(
        (st.delivered, st.dropped, st.dropped_since_last_delivery),
        (5, 6, 0)
    );
}

#[test]
fn rate_limit_is_a_token_bucket_on_the_injected_clock() {
    let tap = EventTap::new(TapConfig::default());
    let mut s = sub(&tap, TapFilter::default(), 10);
    let batch =
        |base: u64| -> Vec<_> { (base..base + 5).map(|n| simple("okta", n, "a.b")).collect() };
    commit(&tap, &batch(0), at(0));
    assert_eq!(drain(&mut s).len(), 1);
    assert_eq!(s.stats().dropped, 4);
    commit(&tap, &batch(5), at(0) + chrono::Duration::milliseconds(50));
    assert!(drain(&mut s).is_empty());
    commit(
        &tap,
        &batch(10),
        at(0) + chrono::Duration::milliseconds(100),
    );
    let got = drain(&mut s);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].dropped_before, 9);
    // Sustained: 10 s at 1000 events/s gives 10/s, never a burst.
    let mut delivered = 0;
    for ms in (200..10_200).step_by(100) {
        let evs: Vec<_> = (0..100).map(|n| simple("okta", 1000 + n, "a.b")).collect();
        commit(&tap, &evs, at(0) + chrono::Duration::milliseconds(ms));
        let got = drain(&mut s);
        assert!(got.len() <= 1, "no bursts");
        delivered += got.len();
    }
    assert!((99..=101).contains(&delivered), "{delivered}");
    let mut fast = sub(&tap, TapFilter::default(), 1_000_000);
    let evs: Vec<_> = (0..100).map(|n| simple("okta", 5000 + n, "a.b")).collect();
    commit(&tap, &evs, at(20));
    assert_eq!(drain(&mut fast).len(), 20, "burst = 200/10");
}

#[test]
fn subscriber_cap_and_release() {
    let tap = EventTap::new(TapConfig {
        max_subscribers: 2,
        ..TapConfig::default()
    });
    let a = sub(&tap, TapFilter::default(), 0);
    let _b = sub(&tap, TapFilter::default(), 0);
    assert_eq!(
        tap.subscribe(SubscribeRequest::default()).unwrap_err(),
        TapError::TooManySubscribers { max: 2 }
    );
    drop(a);
    assert_eq!(tap.status().subscribers, 1);
    let _c = sub(&tap, TapFilter::default(), 0);
    commit(&tap, &[simple("okta", 0, "a.b")], at(0));
    assert_eq!(tap.status().subscribers, 2);
}

fn nested(depth: usize) -> serde_json::Value {
    (0..depth).fold(json!("bottom"), |v, _| json!([v]))
}

#[test]
fn huge_events_are_bounded_with_markers() {
    let config = TapConfig::default();
    let tap = EventTap::new(config.clone());
    let mut s = sub(&tap, TapFilter::default(), 0);
    let mut e = event("okta", 0, 0, 0, "a.b", &[]);
    e.classification = Classification::Internal;
    e.attributes
        .insert("blob".into(), json!("x".repeat(1_000_000)));
    for i in 0..10_000 {
        e.attributes.insert(format!("k{i:05}"), json!(i));
    }
    e.payload = Some(json!({"deep": nested(20)}));
    e.entities = (0..100).map(|i| entity("host", &format!("h{i}"))).collect();
    commit(&tap, &[ce(e, Timeliness::OnTime)], at(0));
    let d = drain(&mut s).remove(0);
    let item = &d.event;
    let r = item.rendering.as_deref().unwrap();
    assert!(item.rendering_truncated);
    assert!(r.ends_with(sfd_core::tap::TRUNCATION_MARKER));
    assert!(r.len() <= config.render_max_bytes + sfd_core::tap::TRUNCATION_MARKER.len());
    assert!(
        r.contains("…(+999744 bytes)"),
        "long string cut with its remaining size"
    );
    assert_eq!((item.entities.len(), item.entities_total), (16, 100));
    assert_eq!(item.encoded_size, 100);
    assert!(item.approx_bytes() <= config.max_item_bytes());

    let mut e = event("okta", 1, 0, 0, "a.b", &[]);
    e.classification = Classification::Internal;
    e.payload = Some(nested(20));
    commit(&tap, &[ce(e, Timeliness::OnTime)], at(0));
    let d = drain(&mut s).remove(0);
    assert!(d.event.rendering.as_deref().unwrap().contains("…(nested)"));
}

#[test]
fn classification_is_carried_and_content_capped() {
    let tap = EventTap::new(TapConfig {
        max_content_classification: EffectiveClassification::Internal,
        excluded_sources: [source("secret-src")].into(),
        ..TapConfig::default()
    });
    let mut s = sub(&tap, TapFilter::default(), 0);
    let mk = |n: u64, c: Classification, src: &str| {
        let mut e = event(src, n, 0, 0, "a.b", &[("user", "alice")]);
        e.classification = c;
        e.attributes.insert("pw".into(), json!("hunter2"));
        e.attributes
            .insert("sfd.origin".into(), json!({"status": "loop_protected"}));
        ce(e, Timeliness::OnTime)
    };
    commit(
        &tap,
        &[
            mk(0, Classification::Internal, "okta"),
            mk(1, Classification::Confidential, "okta"),
            mk(2, Classification::Unknown, "okta"),
            mk(3, Classification::Public, "secret-src"),
        ],
        at(0),
    );
    let got = drain(&mut s);
    assert_eq!(got.len(), 3, "excluded source never tapped");
    let shown = &got[0].event;
    assert_eq!(shown.classification, Classification::Internal);
    assert!(shown.rendering.as_deref().unwrap().contains("hunter2"));
    assert_eq!(shown.entities.len(), 1);
    assert_eq!(shown.origin.as_deref(), Some("loop_protected"));
    for d in &got[1..] {
        let e = &d.event;
        assert_eq!(e.content_withheld, Some(WithheldReason::Classification));
        assert!(e.rendering.is_none() && e.entities.is_empty());
        assert_eq!(e.entities_total, 1);
        assert_eq!(e.origin.as_deref(), Some("loop_protected"), "metadata kept");
    }
    assert_eq!(got[1].event.classification, Classification::Confidential);
    assert_eq!(got[2].event.classification, Classification::Unknown);
    let stats = tap.source_stats(at(0));
    let secret = stats
        .iter()
        .find(|s| s.source_id.as_ref() == Some(&source("secret-src")))
        .unwrap();
    assert_eq!(secret.events_total, 1);
    assert!(tap.recent(&TapFilter::default(), 100).unwrap().len() == 3);
}

#[test]
fn nothing_is_published_without_subscribers_when_rings_are_disabled() {
    let tap = EventTap::new(TapConfig {
        ring_per_source: 0,
        ..TapConfig::default()
    });
    let events: Vec<_> = (0..100).map(|n| simple("okta", n, "a.b")).collect();
    commit(&tap, &events, at(0));
    let st = tap.status();
    assert_eq!((st.events_seen, st.events_picked, st.ring_items), (0, 0, 0));
    assert_eq!(
        tap.source_stats(at(0))[0].events_total,
        100,
        "statistics still count"
    );

    let off = EventTap::new(TapConfig {
        enabled: false,
        ..TapConfig::default()
    });
    assert_eq!(
        off.subscribe(SubscribeRequest::default()).unwrap_err(),
        TapError::Disabled
    );
    commit(&off, &events, at(0));
    assert!(off.source_stats(at(0)).is_empty());
    assert_eq!(off.status().events_seen, 0);
}

#[test]
fn live_statistics() {
    let tap = EventTap::new(TapConfig::default());
    for sec in 0..60i64 {
        let mut evs: Vec<_> = (0..100u64)
            .map(|n| {
                simple(
                    "okta",
                    sec as u64 * 1000 + n,
                    if n % 4 == 0 { "x.y" } else { "a.b" },
                )
            })
            .collect();
        for e in evs.iter_mut().take(10) {
            e.timeliness = Timeliness::Late;
        }
        commit(&tap, &evs, at(sec));
    }
    let s = &tap.source_stats(at(59))[0];
    assert_eq!(s.events_total, 6000);
    assert_eq!(s.events_per_second_10s, 100.0);
    assert_eq!(s.events_per_second_60s, 100.0);
    assert_eq!(s.late_per_second_60s, 10.0);
    assert_eq!(s.late_total, 600);
    assert_eq!(s.by_kind.get("x.y"), Some(&1500));
    assert_eq!(s.by_kind.get("a.b"), Some(&4500));
    let s = &tap.source_stats(at(89))[0];
    assert_eq!(s.events_per_second_10s, 0.0);
    assert_eq!(s.events_per_second_60s, 50.0);
}

#[test]
fn sustained_load_with_a_stalled_subscriber_stays_bounded() {
    let config = TapConfig::default();
    let tap = EventTap::new(config.clone());
    let stalled = sub(&tap, TapFilter::default(), 0);
    let mut reader = sub(&tap, TapFilter::default(), 100);
    let template: Vec<_> = (0..250u64)
        .map(|n| {
            let mut e = simple(["okta", "zeek", "aws"][(n % 3) as usize], n, "a.b");
            e.event
                .attributes
                .insert("msg".into(), json!("y".repeat(4096)));
            e
        })
        .collect();
    let per_second = 50_000u64;
    let batches_per_second = per_second / 250;
    let started = Instant::now();
    let mut read = 0usize;
    let mut max_ring_bytes = 0;
    for sec in 0..10i64 {
        for b in 0..batches_per_second {
            let t = at(sec) + chrono::Duration::microseconds((b * 5000) as i64);
            commit(&tap, &template, t);
            read += drain(&mut reader).len();
        }
        let st = tap.status();
        max_ring_bytes = max_ring_bytes.max(st.ring_bytes);
        assert!(st.ring_items <= config.ring_total);
        assert!(st.queued_items <= 2 * config.subscriber_buffer);
        assert!(
            st.ring_bytes + st.queued_items * config.max_item_bytes()
                <= config.memory_bound_bytes()
        );
    }
    let elapsed = started.elapsed();
    let st = tap.status();
    let total = per_second * 10;
    assert_eq!(st.events_seen, total);
    assert!(st.events_picked <= 1000 * 10, "{st:?}");
    assert_eq!(st.sample_one_in, 50);
    assert_eq!(st.events_picked + st.sampled_out + st.over_budget, total);
    let s = stalled.stats();
    assert_eq!(s.delivered, config.subscriber_buffer as u64);
    assert_eq!(
        s.delivered + s.dropped,
        st.events_picked,
        "every miss counted"
    );
    assert!(
        read <= 100 * 10 + 10 + 20,
        "reader got its rate, not bursts: {read}"
    );
    let stats = tap.source_stats(at(9));
    let rate: f64 = stats.iter().map(|s| s.events_per_second_10s).sum();
    assert_eq!(rate, 50_000.0, "true rate shown while sampling");
    let per_event = elapsed.as_nanos() as f64 / total as f64;
    println!(
        "tap load: {total} events in {elapsed:?} = {per_event:.0} ns/event; picked {}, ring {} items / {} bytes (bound {} bytes)",
        st.events_picked,
        st.ring_items,
        max_ring_bytes,
        config.memory_bound_bytes()
    );
}

#[tokio::test]
async fn pipeline_throughput_with_the_tap() {
    async fn run(tap: Option<Arc<EventTap>>) -> Duration {
        let h = Harness::with_config(|c| {
            c.max_batch = 256;
            c.max_ack_pending = 256;
            c.events_stream.limits.max_messages = Some(100_000);
        })
        .await;
        let sink = h.sink().await;
        for chunk in 0..20u64 {
            let evs: Vec<_> = (0..250u64)
                .map(|n| {
                    let i = chunk * 250 + n;
                    let host = format!("h{}", i % 50);
                    let mut e = event("okta", i, i as i64, 0, "a.b", &[("host", host.as_str())]);
                    e.classification = Classification::Internal;
                    e.attributes.insert("msg".into(), json!("z".repeat(1024)));
                    e
                })
                .collect();
            sink.accept(batch("okta", evs, None)).await.unwrap();
        }
        let mut p = h.pipeline(vec![]).await;
        let _stalled = tap.as_ref().map(|t| sub(t, TapFilter::default(), 0));
        if let Some(t) = &tap {
            p.add_commit_observer(t.clone());
        }
        let started = Instant::now();
        assert_eq!(p.run_until_idle(1000).await.unwrap().processed, 5000);
        started.elapsed()
    }
    let tap_config = TapConfig {
        sample_above_per_second: 1_000_000,
        ..TapConfig::default()
    };
    let mut without = Duration::MAX;
    let mut with = Duration::MAX;
    for _ in 0..3 {
        without = without.min(run(None).await);
        with = with.min(run(Some(EventTap::new(tap_config.clone()))).await);
    }
    let overhead = with.as_secs_f64() / without.as_secs_f64() - 1.0;
    println!(
        "pipeline 5000 events: without tap {without:?}, with tap (every event rendered) {with:?}, overhead {:.1}%",
        overhead * 100.0
    );
    assert!(overhead < 0.5, "tap overhead {:.1}%", overhead * 100.0);
}

#[test]
fn worst_case_cost_per_event() {
    let config = TapConfig {
        sample_above_per_second: u32::MAX,
        ..TapConfig::default()
    };
    let tap = EventTap::new(config);
    let mut subs: Vec<_> = (0..15)
        .map(|_| sub(&tap, TapFilter::default(), 0))
        .collect();
    subs.push(sub(
        &tap,
        TapFilter {
            text: Some("needle".into()),
            ..TapFilter::default()
        },
        0,
    ));
    let template: Vec<_> = (0..250u64)
        .map(|n| {
            let mut e = simple("okta", n, "a.b");
            e.event
                .attributes
                .insert("msg".into(), json!("y".repeat(4096)));
            e
        })
        .collect();
    let n = 200usize;
    let started = Instant::now();
    for i in 0..n {
        commit(&tap, &template, at(i as i64));
    }
    let per_event = started.elapsed().as_nanos() as f64 / (n * template.len()) as f64;
    println!("tap worst case: {per_event:.0} ns/event (every event rendered, 16 subscribers)");
    let st = tap.status();
    assert_eq!(st.events_picked, (n * template.len()) as u64);
    assert!(st.ring_items <= 2000);
}

#[test]
fn clearance_is_applied_before_text_and_entity_filters() {
    let tap = EventTap::new(TapConfig {
        subscriber_buffer: 4,
        ..TapConfig::default()
    });
    let internal = Some(EffectiveClassification::Internal);
    let filter = |text: Option<&str>, entity: Option<(&str, &str)>, max| TapFilter {
        text: text.map(str::to_owned),
        entity_type: entity.map(|e| e.0.to_owned()),
        entity_id: entity.map(|e| e.1.to_owned()),
        max_classification: max,
        ..TapFilter::default()
    };
    let mut probe_text = sub(&tap, filter(Some("s3cr3t-t0ken"), None, internal), 200);
    let mut probe_entity = sub(
        &tap,
        filter(None, Some(("host", "db-prod-7")), internal),
        200,
    );
    let mut nothing = sub(&tap, filter(Some("zzzz-no-match"), None, internal), 200);
    let mut everything_cleared = sub(&tap, filter(None, None, internal), 200);
    let mut uncleared = sub(&tap, filter(Some("s3cr3t-t0ken"), None, None), 200);

    let mut events: Vec<_> = (0..10u64)
        .map(|n| {
            let mut e = event("okta", n, 0, 0, "auth.login", &[("host", "db-prod-7")]);
            e.attributes
                .insert("msg".into(), json!(format!("password=s3cr3t-t0ken-{n}")));
            e.classification = Classification::Confidential;
            ce(e, Timeliness::OnTime)
        })
        .collect();
    let mut unknown = event("okta", 10, 0, 0, "auth.login", &[("host", "db-prod-7")]);
    unknown
        .attributes
        .insert("msg".into(), json!("s3cr3t-t0ken unknown label"));
    unknown.classification = Classification::Unknown;
    events.push(ce(unknown, Timeliness::OnTime));
    events.push(simple("okta", 11, "auth.login"));
    commit(&tap, &events, at(0));

    let none = nothing.stats();
    assert_eq!((none.delivered, none.dropped), (0, 0));
    for s in [&mut probe_text, &mut probe_entity] {
        assert!(drain(s).is_empty(), "nothing above clearance is delivered");
        assert_eq!(s.stats(), none, "counters reveal nothing either");
    }
    assert!(drain(&mut nothing).is_empty());
    let got = drain(&mut everything_cleared);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].event.classification, Classification::Internal);
    assert_eq!(got[0].dropped_before, 0);
    let st = uncleared.stats();
    assert_eq!((st.delivered, st.dropped), (4, 6));
    assert_eq!(drain(&mut uncleared).len(), 4);

    let recent = |f: TapFilter| tap.recent(&f, 100).unwrap();
    assert!(recent(filter(Some("s3cr3t-t0ken"), None, internal)).is_empty());
    assert!(recent(filter(None, Some(("host", "db-prod-7")), internal)).is_empty());
    assert_eq!(recent(filter(None, None, internal)).len(), 1);
    assert_eq!(recent(filter(Some("s3cr3t-t0ken"), None, None)).len(), 10);
    assert_eq!(
        recent(filter(
            Some("s3cr3t-t0ken"),
            None,
            Some(EffectiveClassification::Restricted)
        ))
        .len(),
        10,
        "the unknown-labelled event's content is not kept (above max_content_classification)"
    );
}
