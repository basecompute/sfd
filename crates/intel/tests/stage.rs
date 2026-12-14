//! Behaviour of the intelligence stage against a real store.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration as StdDuration;

use chrono::Duration;
use common::*;
use sfd_contracts::{
    Classification, ContentHash, EvidenceAvailability, EvidenceId, ObservationId, SourceId,
};
use sfd_core::source::{EventBatch, EventSink};
use sfd_core::{
    DataGap, EventPipeline, EventProcessor, PipelineConfig, PipelineMetrics, StreamEventSink,
};
use sfd_intel::{
    BreakerConfig, BreakerState, COVERAGE_NAMESPACE, CoverageStatus, EvidencePolicy, IntelConfig,
    IntelStage, KindState, PluginLimits, RegistrationError,
};
use sfd_state::{Entities, EvidenceStore};
use sfd_stream::{ConsumerName, EventStream, InProcessStream};

fn login_burst(threshold: u64) -> Arc<Counting> {
    arc(Counting::new(
        "logins",
        &["auth.login"],
        "auth.burst",
        threshold,
    ))
}

fn flow_burst(threshold: u64) -> Arc<Counting> {
    arc(Counting::new(
        "flows",
        &["network.flow"],
        "net.burst",
        threshold,
    ))
}

fn pair() -> Arc<PairJoin> {
    arc(PairJoin::new(
        "pair",
        "auth.burst",
        "net.burst",
        "combo.compromise",
        600,
    ))
}

fn mixed_events() -> Vec<sfd_core::ClassifiedEvent> {
    let t = tenant();
    let spec: [(i64, &str, &str, Classification); 9] = [
        (0, "auth.login", "h1", Classification::Internal),
        (5, "network.flow", "h1", Classification::Confidential),
        (10, "auth.login", "h1", Classification::Internal),
        (12, "auth.login", "h2", Classification::Internal),
        (15, "network.flow", "h1", Classification::Confidential),
        (20, "auth.login", "h1", Classification::Internal),
        (30, "auth.login", "h2", Classification::Public),
        (40, "network.flow", "h2", Classification::Internal),
        (70, "auth.login", "h2", Classification::Internal),
    ];
    spec.iter()
        .enumerate()
        .map(|(n, (secs, k, h, c))| classified(event_for(&t, n as u64, *secs, k, h, *c), n as u64))
        .collect()
}

fn full_stage(consumer: Arc<Recording>) -> IntelStage {
    IntelStage::builder(IntelConfig::default())
        .detector(login_burst(3))
        .detector(flow_burst(2))
        .correlator(pair())
        .consumer(consumer)
        .build()
        .unwrap()
}

#[tokio::test]
async fn end_to_end_through_the_event_pipeline() {
    let (_clock, shared) = clock();
    let store = store(&shared).await;
    let stream: Arc<dyn EventStream> = Arc::new(InProcessStream::new(shared.clone()));
    let mut config = PipelineConfig::new(tenant(), ConsumerName::new("intel").unwrap());
    config.fetch_wait = StdDuration::ZERO;
    config.backoff = sfd_core::Backoff::NONE;
    config.health_check_interval = StdDuration::ZERO;
    let metrics = Arc::new(PipelineMetrics::new());
    let sink = StreamEventSink::new(
        tenant(),
        stream.clone(),
        store.clone(),
        Some(&config.events_stream),
        metrics.clone(),
    )
    .await
    .unwrap();

    let consumer = arc(Recording::named("findings"));
    let logins = login_burst(3);
    let flows = flow_burst(2);
    let correlator = pair();
    let stage = Arc::new(
        IntelStage::builder(IntelConfig::default())
            .detector(logins.clone())
            .detector(flows.clone())
            .correlator(correlator.clone())
            .consumer(consumer.clone())
            .build()
            .unwrap(),
    );
    let processors: Vec<Arc<dyn EventProcessor>> = vec![stage.clone()];
    let mut pipeline = EventPipeline::new(
        config,
        stream.clone(),
        store.clone(),
        shared.clone(),
        processors,
        metrics,
    )
    .await
    .unwrap();

    let batch = || EventBatch {
        source_id: SourceId::new("zeek-office").unwrap(),
        events: mixed_events().into_iter().map(|c| c.event).collect(),
        position: None,
    };
    sink.accept(batch()).await.unwrap();
    let report = pipeline.run_until_idle(10).await.unwrap();
    assert_eq!(report.processed, 9);
    assert_eq!(report.failures, 0);

    let obs = all_observations(&store, &tenant()).await;
    assert_eq!(obs.len(), 4, "{obs:#?}");
    let by_signal = |s: &str| -> Vec<_> {
        obs.iter()
            .filter(|o| o.signal_type.as_str() == s)
            .cloned()
            .collect()
    };
    let logins_h1 = by_signal("auth.burst")
        .into_iter()
        .find(|o| o.entities[0] == host("h1"))
        .unwrap();
    let flows_h1 = by_signal("net.burst").pop().unwrap();
    let composite = by_signal("combo.compromise").pop().unwrap();

    assert_eq!(logins_h1.detector_id.as_str(), "logins");
    assert_eq!(logins_h1.detector_version, "1.0");
    assert_eq!(logins_h1.window.start, at(0));
    assert_eq!(logins_h1.window.end, at(20));
    assert_eq!(
        logins_h1.observation_id,
        ObservationId::derive(
            &tenant(),
            &logins_h1.detector_id,
            "1.0",
            &logins_h1.dedupe_key,
            &logins_h1.window
        )
        .unwrap()
    );
    assert_eq!(logins_h1.created_at, at(10_000));
    assert_eq!(logins_h1.classification, Classification::Internal);
    assert_eq!(flows_h1.classification, Classification::Confidential);

    let evidence = all_evidence(&store, &tenant()).await;
    assert_eq!(evidence.len(), 3);
    for e in &evidence {
        assert!(e.excerpt.is_some());
        assert_eq!(e.evidence_id, e.derived_id());
        assert_eq!(e.availability, EvidenceAvailability::Available);
        assert_eq!(e.retrieved_at, at(10_000));
        assert_eq!(
            e.content_hash,
            Some(ContentHash::of_json(&e.excerpt.as_ref().unwrap().content))
        );
    }

    let mut refs = vec![
        logins_h1.observation_id.clone(),
        flows_h1.observation_id.clone(),
    ];
    refs.sort();
    assert_eq!(composite.observation_refs, refs);
    let mut ev: Vec<EvidenceId> = logins_h1
        .evidence_refs
        .iter()
        .chain(&flows_h1.evidence_refs)
        .cloned()
        .collect();
    ev.sort();
    assert_eq!(composite.evidence_refs, ev);
    assert_eq!(composite.classification, Classification::Confidential);
    assert_eq!(composite.join_confidence, Some(0.9));
    assert_eq!(composite.detector_id.as_str(), "pair");
    assert_eq!(
        composite.observation_id,
        composite.derived_id().unwrap(),
        "composite ids include the joined observations"
    );

    let mut conn = store.read().await.unwrap();
    let h1 = Entities::get(&mut conn, &tenant(), &host("h1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(h1.first_seen, at(0));
    assert_eq!(h1.last_seen, at(20));
    assert_eq!(h1.observation_refs.len(), 3);
    assert!(h1.observation_refs.contains(&composite.observation_id));
    assert_eq!(h1.provenance.len(), 1);
    assert_eq!(h1.provenance[0].source_id.as_str(), "zeek-office");
    assert_eq!(h1.classification, Classification::Confidential);
    let h2 = Entities::get(&mut conn, &tenant(), &host("h2"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(h2.first_seen, at(12));
    drop(conn);

    let calls: Vec<_> = consumer
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| !c.is_empty())
        .cloned()
        .collect();
    assert_eq!(calls.len(), 1);
    let mut expected: Vec<_> = obs.clone();
    expected.sort_by(sfd_intel::observation_order);
    assert_eq!(
        calls[0],
        expected
            .iter()
            .map(|o| o.observation_id.clone())
            .collect::<Vec<_>>()
    );

    let d1 = digest(&store, &tenant(), &dns("logins")).await;
    let delivered = consumer.all();
    sink.accept(batch()).await.unwrap();
    pipeline.run_until_idle(10).await.unwrap();
    assert_eq!(all_observations(&store, &tenant()).await, obs);
    assert_eq!(consumer.all(), delivered);
    assert_eq!(digest(&store, &tenant(), &dns("logins")).await, d1);

    let m = stage.metrics().snapshot();
    assert_eq!(m.detectors[&did("logins")].observations_new, 2);
    assert_eq!(m.detectors[&did("logins")].inputs_seen, 6);
    assert_eq!(m.detectors[&did("flows")].inputs_seen, 3);
    assert_eq!(m.correlators[&did("pair")].observations_new, 1);
    assert_eq!(m.entities_created, 2);
    assert_eq!(
        m.evidence[&sfd_contracts::EffectiveClassification::Confidential].snapshotted,
        1
    );
    assert!(m.lookup_calls > 0);
    serde_json::to_string(&m).unwrap();
}

async fn snapshot_rows(store: &sfd_state::Store) -> (Vec<String>, Vec<String>, Vec<String>) {
    let obs = all_observations(store, &tenant()).await;
    let ev = all_evidence(store, &tenant()).await;
    let digests = vec![
        digest(store, &tenant(), &dns("logins")).await,
        digest(store, &tenant(), &dns("flows")).await,
        digest(store, &tenant(), &cns("pair")).await,
        digest(store, &tenant(), COVERAGE_NAMESPACE).await,
    ];
    (
        obs.iter().map(canonical).collect(),
        ev.iter().map(canonical).collect(),
        digests,
    )
}

#[tokio::test]
async fn consumer_failure_rolls_back_everything_and_the_retry_converges() {
    let (_c, shared) = clock();

    let reference = store(&shared).await;
    let stage = full_stage(arc(Recording::named("findings")));
    run_batch(&stage, &reference, &tenant(), &mixed_events(), &shared)
        .await
        .unwrap();
    let expected = snapshot_rows(&reference).await;
    assert_eq!(expected.0.len(), 4);

    let s = store(&shared).await;
    let consumer = arc(Recording::named("findings"));
    consumer.fail.store(true, Ordering::SeqCst);
    let stage = full_stage(consumer.clone());
    let err = run_batch(&stage, &s, &tenant(), &mixed_events(), &shared)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("observation consumer findings"),
        "{err}"
    );
    assert_eq!(consumer.calls.lock().unwrap().len(), 1, "it was called");

    assert!(all_observations(&s, &tenant()).await.is_empty());
    let ref_obs = all_observations(&reference, &tenant()).await;
    let ev_ids: Vec<EvidenceId> = ref_obs
        .iter()
        .flat_map(|o| o.evidence_refs.clone())
        .collect();
    let mut conn = s.read().await.unwrap();
    let set = EvidenceStore::get_many(&mut conn, &tenant(), &ev_ids)
        .await
        .unwrap();
    assert!(set.records.is_empty());
    assert!(
        Entities::get(&mut conn, &tenant(), &host("h1"))
            .await
            .unwrap()
            .is_none()
    );
    drop(conn);
    for ns in [
        dns("logins"),
        dns("flows"),
        cns("pair"),
        COVERAGE_NAMESPACE.to_owned(),
        CONSUMER_NS.to_owned(),
    ] {
        assert!(kv_keys(&s, &tenant(), &ns).await.is_empty(), "{ns}");
    }

    consumer.fail.store(false, Ordering::SeqCst);
    run_batch(&stage, &s, &tenant(), &mixed_events(), &shared)
        .await
        .unwrap();
    assert_eq!(snapshot_rows(&s).await, expected);
    assert_eq!(kv_keys(&s, &tenant(), CONSUMER_NS).await.len(), 4);
}

#[tokio::test]
async fn stored_rows_do_not_depend_on_batch_boundaries() {
    let (_c, shared) = clock();
    let events = mixed_events();
    let mut results = Vec::new();
    for chunk in [events.len(), 1, 2, 4] {
        let s = store(&shared).await;
        let stage = full_stage(arc(Recording::named("findings")));
        for part in events.chunks(chunk) {
            run_batch(&stage, &s, &tenant(), part, &shared)
                .await
                .unwrap();
        }
        results.push((chunk, snapshot_rows(&s).await));
    }
    let (_, first) = &results[0];
    assert_eq!(first.0.len(), 4);
    assert_eq!(first.1.len(), 3);
    for (chunk, r) in &results[1..] {
        assert_eq!(r, first, "batches of {chunk} differ from one batch");
    }
}

#[tokio::test]
async fn consumers_receive_new_observations_in_observation_order() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let c1 = arc(Recording::named("first"));
    let c2 = arc(Recording::named("second"));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(flow_burst(1))
        .detector(login_burst(1))
        .correlator(pair())
        .consumer(c1.clone())
        .consumer(c2.clone())
        .build()
        .unwrap();
    let t = tenant();
    let events: Vec<_> = [
        (50, "network.flow", "h1"),
        (10, "auth.login", "h1"),
        (30, "auth.login", "h2"),
        (20, "network.flow", "h3"),
    ]
    .iter()
    .enumerate()
    .map(|(n, (s, k, h))| {
        classified(
            event_for(&t, n as u64, *s, k, h, Classification::Internal),
            n as u64,
        )
    })
    .collect();
    run_batch(&stage, &s, &t, &events, &shared).await.unwrap();
    let got = c1.calls.lock().unwrap()[0].clone();
    assert_eq!(got, c2.calls.lock().unwrap()[0]);
    let obs = all_observations(&s, &t).await;
    assert_eq!(obs.len(), 5, "four detector observations and one composite");
    let mut sorted = obs.clone();
    sorted.sort_by(sfd_intel::observation_order);
    let want: Vec<_> = sorted.iter().map(|o| o.observation_id.clone()).collect();
    assert_eq!(got, want);
    let composite = obs.iter().find(|o| o.is_composite()).unwrap();
    assert_eq!(composite.window.start, at(10));
}

#[tokio::test]
async fn state_is_private_per_detector_and_per_tenant() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let a = arc(Misbehave::new("iso-a", Mode::Isolation("a")));
    let b = arc(Misbehave::new("iso-b", Mode::Isolation("b")));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(a.clone())
        .detector(b.clone())
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(a.observed.lock().unwrap()[0], "a:None");
    assert_eq!(b.observed.lock().unwrap()[0], "b:None");
    assert_eq!(a.observed.lock().unwrap()[1], "mine,touched");
    assert_eq!(
        kv_get(&s, &tenant(), &dns("iso-a"), "mine").await.unwrap(),
        b"a"
    );
    assert_eq!(
        kv_get(&s, &tenant(), &dns("iso-b"), "mine").await.unwrap(),
        b"b"
    );

    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(1, 1, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(a.observed.lock().unwrap()[2], "a:Some(\"a\")");
    assert_eq!(b.observed.lock().unwrap()[2], "b:Some(\"b\")");
    assert_eq!(a.observed.lock().unwrap()[3], "mine,touched");

    let tb = tenant_b();
    let eb = classified(
        event_for(&tb, 0, 0, "auth.login", "h1", Classification::Internal),
        0,
    );
    run_batch(&stage, &s, &tb, &[eb], &shared).await.unwrap();
    assert_eq!(a.observed.lock().unwrap()[4], "a:None");
    assert!(
        all_observations(&s, &tb)
            .await
            .iter()
            .all(|o| o.tenant_id == tb)
    );
    assert!(
        all_observations(&s, &tenant())
            .await
            .iter()
            .all(|o| o.tenant_id == tenant())
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Expect {
    BatchFails,
    DraftRefused,
    DraftsDropped { kept: u64, dropped: u64 },
}

struct BoundCase {
    name: &'static str,
    mode: Mode,
    limits: PluginLimits,
    expect: Expect,
}

#[tokio::test]
async fn every_bound_is_enforced_on_the_offending_detector_only() {
    let small = PluginLimits {
        max_value_bytes: 100,
        max_writes_per_batch: 5,
        max_drafts_per_batch: 3,
        max_entities_per_observation: 2,
        max_evidence_per_observation: 2,
        max_observation_bytes: 1_000,
        ..PluginLimits::default()
    };
    use Expect::*;
    let case = |name, mode, expect| BoundCase {
        name,
        mode,
        limits: small.clone(),
        expect,
    };
    let cases = vec![
        case("value size", Mode::BigValue(101), BatchFails),
        case("writes", Mode::ManyWrites(10), BatchFails),
        case("swallowed writes", Mode::SwallowWrites(10), BatchFails),
        case(
            "drafts",
            Mode::ManyDrafts(4),
            DraftsDropped {
                kept: 3,
                dropped: 1,
            },
        ),
        case("nan score", Mode::NanScore, DraftRefused),
        case("entities", Mode::Entities(3), DraftRefused),
        case("evidence", Mode::Evidence(3), DraftRefused),
        case("observation size", Mode::BigAttributes(2_000), DraftRefused),
        case("inverted window", Mode::InvertedWindow, DraftRefused),
        case(
            "inverted evidence range",
            Mode::InvertedEvidenceRange,
            DraftRefused,
        ),
        BoundCase {
            name: "buffered state bytes",
            mode: Mode::BigValue(60),
            limits: PluginLimits {
                max_state_bytes_per_batch: 50,
                ..small.clone()
            },
            expect: BatchFails,
        },
        case("undeclared signal", Mode::UndeclaredSignal, DraftRefused),
    ];
    for case in cases {
        let (_c, shared) = clock();
        let s = store(&shared).await;
        let good = login_burst(1);
        let stage = IntelStage::builder(IntelConfig {
            limits: case.limits.clone(),
            ..IntelConfig::default()
        })
        .detector(arc(Misbehave::new("bad", case.mode.clone())))
        .detector(good)
        .build()
        .unwrap();
        run_batch(
            &stage,
            &s,
            &tenant(),
            &[ev(0, 0, "auth.login", "h1")],
            &shared,
        )
        .await
        .unwrap_or_else(|e| panic!("{}: transaction failed: {e}", case.name));
        let m = stage.metrics().snapshot();
        let bad = &m.detectors[&did("bad")];
        let name = case.name;
        let state = kv_keys(&s, &tenant(), &dns("bad")).await;
        match case.expect {
            BatchFails => {
                assert_eq!(bad.failures, 1, "{name}");
                assert_eq!(bad.observations_new, 0, "{name}");
                assert_eq!(bad.missed_inputs, 1, "{name}");
                assert!(state.is_empty(), "{name}: state writes rolled back");
                assert!(
                    kv_get(&s, &tenant(), COVERAGE_NAMESPACE, "missed/detector/bad")
                        .await
                        .is_some(),
                    "{name}"
                );
                let h = stage.health(at(10_000));
                let b = h.plugins.iter().find(|p| p.id == did("bad")).unwrap();
                assert!(b.breakers.is_empty(), "{name}: {b:?}");
            }
            DraftRefused => {
                assert_eq!(bad.failures, 0, "{name}");
                assert_eq!(bad.invalid_drafts, 1, "{name}");
                assert_eq!(bad.observations_new, 0, "{name}");
                assert_eq!(bad.missed_inputs, 1, "{name}");
                assert_eq!(bad.state_discarded, 1, "{name}");
                assert!(state.is_empty(), "{name}: state discarded");
                let h = stage.health(at(10_000));
                let b = h.plugins.iter().find(|p| p.id == did("bad")).unwrap();
                assert!(b.last_rejected_draft.is_some(), "{name}");
            }
            DraftsDropped { kept, dropped } => {
                assert_eq!(bad.failures, 0, "{name}");
                assert_eq!(bad.observations_new, kept, "{name}");
                assert_eq!(bad.drafts_dropped, dropped, "{name}");
                assert_eq!(bad.state_discarded, 1, "{name}");
                assert!(state.is_empty(), "{name}: state discarded (C1)");
            }
        }
        let obs = all_observations(&s, &tenant()).await;
        assert!(
            obs.iter().any(|o| o.detector_id == did("logins")),
            "{name}: the good detector still ran"
        );
    }
}

#[tokio::test]
async fn draft_budget_allows_exactly_the_maximum() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig {
        limits: PluginLimits {
            max_drafts_per_batch: 3,
            ..PluginLimits::default()
        },
        ..IntelConfig::default()
    })
    .detector(arc(Misbehave::new("bad", Mode::ManyDrafts(3))))
    .build()
    .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(all_observations(&s, &tenant()).await.len(), 3);
    assert_eq!(
        stage.metrics().snapshot().detectors[&did("bad")].failures,
        0
    );
}

#[tokio::test]
async fn scans_are_capped_not_failed() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let d = arc(Misbehave::new(
        "scanner",
        Mode::Scan {
            puts: 10,
            limit: 100,
        },
    ));
    let stage = IntelStage::builder(IntelConfig {
        limits: PluginLimits {
            max_scan_results: 4,
            ..PluginLimits::default()
        },
        ..IntelConfig::default()
    })
    .detector(d.clone())
    .build()
    .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(d.observed.lock().unwrap()[0], "4");
    let m = stage.metrics().snapshot();
    assert_eq!(m.detectors[&did("scanner")].scans_truncated, 1);
    assert_eq!(m.detectors[&did("scanner")].failures, 0);
    assert_eq!(m.detectors[&did("scanner")].state_writes, 11);
    assert_eq!(kv_keys(&s, &tenant(), &dns("scanner")).await.len(), 11);
}

#[tokio::test]
async fn lookup_budget_fails_the_correlator() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut g = Greedy::new("greedy", "auth.burst", 60);
    g.lookups = 5;
    let consumer = arc(Recording::named("findings"));
    let stage = IntelStage::builder(IntelConfig {
        limits: PluginLimits {
            max_lookup_calls_per_batch: 3,
            ..PluginLimits::default()
        },
        ..IntelConfig::default()
    })
    .detector(login_burst(1))
    .correlator(arc(g))
    .consumer(consumer.clone())
    .build()
    .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    let m = stage.metrics().snapshot();
    assert_eq!(m.correlators[&did("greedy")].failures, 1);
    assert_eq!(m.correlators[&did("greedy")].missed_inputs, 1);
    assert_eq!(consumer.all().len(), 1);
}

#[tokio::test]
async fn snapshot_policy_at_and_above_the_ceiling() {
    let policy = EvidencePolicy {
        snapshot_ceiling: sfd_contracts::EffectiveClassification::Internal,
        max_excerpt_bytes: 200,
        source_retention: Duration::days(7),
    };
    let cases = [
        ("at-ceiling", Classification::Internal, 10, true, None),
        ("below", Classification::Public, 10, true, None),
        (
            "above",
            Classification::Confidential,
            10,
            false,
            Some("above the snapshot ceiling"),
        ),
        (
            "unknown",
            Classification::Unknown,
            10,
            false,
            Some("above the snapshot ceiling"),
        ),
        (
            "too-big",
            Classification::Internal,
            500,
            false,
            Some("exceeds the maximum"),
        ),
    ];
    for (name, class, bytes, snap, note) in cases {
        let (clock, shared) = clock();
        let s = store(&shared).await;
        let stage = IntelStage::builder(IntelConfig {
            evidence: policy.clone(),
            ..IntelConfig::default()
        })
        .detector(arc(Misbehave::new(
            "ev",
            Mode::Evidence1 {
                class,
                excerpt_bytes: bytes,
            },
        )))
        .build()
        .unwrap();
        run_batch(
            &stage,
            &s,
            &tenant(),
            &[classified(
                event_for(&tenant(), 0, 0, "auth.login", "h1", class),
                0,
            )],
            &shared,
        )
        .await
        .unwrap();
        let obs = all_observations(&s, &tenant()).await;
        assert_eq!(obs.len(), 1, "{name}");
        assert_eq!(
            obs[0].classification,
            Classification::Public.join(class),
            "{name}"
        );
        let evs = all_evidence(&s, &tenant()).await;
        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        let excerpt = serde_json::json!({"blob": "y".repeat(bytes)});
        assert_eq!(
            e.content_hash,
            Some(ContentHash::of_json(&excerpt)),
            "{name}"
        );
        assert_eq!(e.excerpt.is_some(), snap, "{name}");
        assert_eq!(e.classification, class, "{name}");
        assert_eq!(e.availability, EvidenceAvailability::Available, "{name}");
        assert_eq!(
            e.source_expires_at,
            Some(at(10_000) + Duration::days(7)),
            "{name}"
        );
        match note {
            Some(n) => assert!(
                e.availability_note.as_deref().unwrap().contains(n),
                "{name}: {:?}",
                e.availability_note
            ),
            None => assert!(e.availability_note.is_none(), "{name}"),
        }
        let level = class.effective();
        let m = stage.metrics().snapshot();
        assert_eq!(m.evidence[&level].snapshotted, u64::from(snap), "{name}");
        assert_eq!(
            m.evidence[&level].reference_only,
            u64::from(!snap),
            "{name}"
        );

        clock.advance_by(Duration::days(8));
        let mut conn = s.read().await.unwrap();
        let later = EvidenceStore::get(&mut conn, &tenant(), &e.evidence_id)
            .await
            .unwrap()
            .unwrap();
        let want = if snap {
            EvidenceAvailability::Available
        } else {
            EvidenceAvailability::Expired
        };
        assert_eq!(later.availability, want, "{name}");
    }
}

#[tokio::test]
async fn failing_detector_is_isolated_and_tripped_and_counted_as_missed() {
    let (clock, shared) = clock();
    let s = store(&shared).await;
    let good = arc(Counting::new("good", &["auth.login"], "auth.burst", 1));
    let mut bad = Counting::new("bad", &["auth.login"], "bad.signal", 1);
    bad.fail_on_host = Some("poison".into());
    let bad = arc(bad);
    let consumer = arc(Recording::named("findings"));
    let stage = IntelStage::builder(IntelConfig {
        breaker: BreakerConfig {
            failure_threshold: 2,
            cooldown: Duration::seconds(60),
            max_cooldown: Duration::minutes(5),
        },
        ..IntelConfig::default()
    })
    .detector(bad.clone())
    .detector(good.clone())
    .consumer(consumer.clone())
    .build()
    .unwrap();
    let t = tenant();

    run_batch(&stage, &s, &t, &[ev(0, 0, "auth.login", "poison")], &shared)
        .await
        .unwrap();
    assert_eq!(all_observations(&s, &t).await.len(), 1);
    assert_eq!(consumer.all().len(), 1);
    assert!(kv_keys(&s, &t, &dns("bad")).await.is_empty());
    assert_eq!(kv_keys(&s, &t, &dns("good")).await, ["count/poison"]);
    let h = stage.health(clock.now_for_test());
    assert!(h.degraded);
    let bad_health = h.plugins.iter().find(|p| p.id == did("bad")).unwrap();
    assert_eq!(bad_health.breakers[0].state, BreakerState::Closed);
    assert_eq!(bad_health.breakers[0].consecutive_failures, 1);

    run_batch(&stage, &s, &t, &[ev(1, 1, "auth.login", "poison")], &shared)
        .await
        .unwrap();
    let h = stage.health(clock.now_for_test());
    let bad_health = h.plugins.iter().find(|p| p.id == did("bad")).unwrap();
    assert_eq!(bad_health.breakers[0].state, BreakerState::Open);
    assert_eq!(bad_health.breakers[0].trips, 1);
    let calls_before = bad.calls.load(Ordering::SeqCst);

    run_batch(
        &stage,
        &s,
        &t,
        &[ev(2, 2, "auth.login", "h2"), ev(3, 3, "auth.login", "h3")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(bad.calls.load(Ordering::SeqCst), calls_before, "not called");
    let m = stage.metrics().snapshot();
    let bm = &m.detectors[&did("bad")];
    assert_eq!(bm.failures, 2);
    assert_eq!(bm.skipped_batches, 1);
    assert_eq!(bm.missed_inputs, 4);
    assert_eq!(
        m.detectors[&did("good")].observations_new,
        4 - 1,
        "h2, h3, poison"
    );

    let mut conn = s.read().await.unwrap();
    let report = stage
        .coverage_report(&mut conn, &t, clock.now_for_test())
        .await
        .unwrap();
    drop(conn);
    let bad_cov = report
        .detectors
        .iter()
        .find(|d| d.id == did("bad"))
        .unwrap();
    assert_eq!(bad_cov.status, CoverageStatus::Disabled);
    let missed = bad_cov.missed.unwrap();
    assert_eq!(missed.inputs, 4);
    assert_eq!(missed.first_time, at(0));
    assert_eq!(missed.last_time, at(3));
    let good_cov = report
        .detectors
        .iter()
        .find(|d| d.id == did("good"))
        .unwrap();
    assert!(good_cov.missed.is_none());

    clock.advance_by(Duration::seconds(61));
    run_batch(&stage, &s, &t, &[ev(4, 4, "auth.login", "h4")], &shared)
        .await
        .unwrap();
    let h = stage.health(clock.now_for_test());
    let bad_health = h.plugins.iter().find(|p| p.id == did("bad")).unwrap();
    assert_eq!(bad_health.breakers[0].state, BreakerState::Closed);
    assert!(!h.degraded);
    assert!(
        all_observations(&s, &t)
            .await
            .iter()
            .any(|o| o.detector_id == did("bad")),
        "bad detector observed h4"
    );
    let mut conn = s.read().await.unwrap();
    let report = stage
        .coverage_report(&mut conn, &t, clock.now_for_test())
        .await
        .unwrap();
    let bad_cov = report
        .detectors
        .iter()
        .find(|d| d.id == did("bad"))
        .unwrap();
    assert_eq!(bad_cov.missed.unwrap().inputs, 4);
}

#[tokio::test]
async fn failed_trial_reopens_the_breaker() {
    let (clock, shared) = clock();
    let s = store(&shared).await;
    let mut bad = Counting::new("bad", &["auth.login"], "bad.signal", 1);
    bad.fail_on_host = Some("poison".into());
    let stage = IntelStage::builder(IntelConfig {
        breaker: BreakerConfig {
            failure_threshold: 1,
            cooldown: Duration::seconds(60),
            max_cooldown: Duration::minutes(5),
        },
        ..IntelConfig::default()
    })
    .detector(arc(bad))
    .build()
    .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "poison")],
        &shared,
    )
    .await
    .unwrap();
    clock.advance_by(Duration::seconds(61));
    let h = stage.health(clock.now_for_test());
    assert_eq!(h.plugins[0].breakers[0].state, BreakerState::HalfOpen);
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(1, 1, "auth.login", "poison")],
        &shared,
    )
    .await
    .unwrap();
    let h = stage.health(clock.now_for_test());
    assert_eq!(h.plugins[0].breakers[0].state, BreakerState::Open);
    assert_eq!(h.plugins[0].breakers[0].trips, 2);
}

#[tokio::test]
async fn panicking_detector_is_isolated() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut bad = Counting::new("bad", &["auth.login"], "bad.signal", 1);
    bad.panic_on_host = Some("boom".into());
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(bad))
        .detector(login_burst(1))
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "boom")],
        &shared,
    )
    .await
    .unwrap();
    let m = stage.metrics().snapshot();
    assert_eq!(m.detectors[&did("bad")].failures, 1);
    assert_eq!(all_observations(&s, &tenant()).await.len(), 1);
    let h = stage.health(at(10_000));
    let last = h.plugins[0].breakers[0].last_error.clone().unwrap();
    assert!(last.contains("toy detector panic"), "{last}");
}

#[tokio::test]
async fn a_composite_with_an_unknown_reference_is_dropped() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut g = Greedy::new("greedy", "auth.burst", 60);
    g.bogus_ref = Some(ObservationId::new("obs_doesnotexist").unwrap());
    let consumer = arc(Recording::named("findings"));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(login_burst(1))
        .correlator(arc(g))
        .consumer(consumer.clone())
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    let m = stage.metrics().snapshot();
    assert_eq!(m.correlators[&did("greedy")].invalid_drafts, 1);
    assert_eq!(m.correlators[&did("greedy")].failures, 0);
    assert_eq!(consumer.all().len(), 1);
    let h = stage.health(at(10_000));
    let g = h.plugins.iter().find(|p| p.id == did("greedy")).unwrap();
    assert!(
        g.last_rejected_draft
            .as_deref()
            .unwrap()
            .contains("does not exist in this tenant")
    );
}

#[test]
fn registration_rejects_cycles_duplicates_and_empty_versions() {
    let err = IntelStage::builder(IntelConfig::default())
        .correlator(arc(Wrap::new("x", "s1", "s2")))
        .correlator(arc(Wrap::new("y", "s2", "s3")))
        .correlator(arc(Wrap::new("z", "s3", "s1")))
        .build()
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "correlator graph has a cycle: x -> y -> z -> x"
    );

    let err = IntelStage::builder(IntelConfig::default())
        .correlator(arc(Wrap::new("x", "s1", "s1")))
        .build()
        .unwrap_err();
    assert!(matches!(err, RegistrationError::SelfLoop { .. }), "{err}");

    let err = IntelStage::builder(IntelConfig::default())
        .detector(login_burst(1))
        .correlator(arc(Wrap::new("logins", "s1", "s2")))
        .build()
        .unwrap_err();
    assert_eq!(err, RegistrationError::DuplicateId(did("logins")));

    let mut d = Counting::new("v", &["auth.login"], "x.y", 1);
    d.desc.version = " ".into();
    let err = IntelStage::builder(IntelConfig::default())
        .detector(arc(d))
        .build()
        .unwrap_err();
    assert_eq!(err, RegistrationError::EmptyVersion(did("v")));

    let err = IntelStage::builder(IntelConfig::default())
        .consumer(arc(Recording::named("f")))
        .consumer(arc(Recording::named("f")))
        .build()
        .unwrap_err();
    assert_eq!(err, RegistrationError::DuplicateConsumer("f".into()));
}

#[tokio::test]
async fn correlators_run_in_dependency_order_within_one_batch() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let top = arc(Wrap::new("aaa", "mid.signal", "top.signal"));
    let mid = arc(Wrap::new("zzz", "auth.burst", "mid.signal"));
    let consumer = arc(Recording::named("findings"));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(login_burst(1))
        .correlator(top.clone())
        .correlator(mid.clone())
        .correlator(arc(Wrap::new("bbb", "other.signal", "x.signal")))
        .consumer(consumer.clone())
        .build()
        .unwrap();
    assert_eq!(
        stage.correlator_order(),
        [did("bbb"), did("zzz"), did("aaa")]
    );
    assert_eq!(stage.max_correlator_lookback(), Some(Duration::seconds(60)));
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    let obs = all_observations(&s, &tenant()).await;
    assert_eq!(obs.len(), 3);
    let m = obs
        .iter()
        .find(|o| o.signal_type == sig("mid.signal"))
        .unwrap();
    let t = obs
        .iter()
        .find(|o| o.signal_type == sig("top.signal"))
        .unwrap();
    let d = obs
        .iter()
        .find(|o| o.signal_type == sig("auth.burst"))
        .unwrap();
    assert_eq!(m.observation_refs, std::slice::from_ref(&d.observation_id));
    assert_eq!(t.observation_refs, std::slice::from_ref(&m.observation_id));
    assert_eq!(t.evidence_refs, d.evidence_refs);
    assert_eq!(t.classification, d.classification);
    assert_eq!(consumer.all().len(), 3);
}

#[tokio::test]
async fn lookup_is_bounded_by_max_lookback_and_tenant() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let g = arc(Greedy::new("greedy", "auth.burst", 60));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(login_burst(1))
        .correlator(g.clone())
        .build()
        .unwrap();
    let t = tenant();
    run_batch_wm(
        &stage,
        &s,
        &t,
        &[ev(0, 0, "auth.login", "h0")],
        Some(at(0)),
        &shared,
    )
    .await
    .unwrap();
    let tb = tenant_b();
    run_batch_wm(
        &stage,
        &s,
        &tb,
        &[classified(
            event_for(&tb, 0, 1_000, "auth.login", "hb", Classification::Internal),
            0,
        )],
        Some(at(1_000)),
        &shared,
    )
    .await
    .unwrap();
    run_batch_wm(
        &stage,
        &s,
        &t,
        &[ev(1, 950, "auth.login", "h1")],
        Some(at(950)),
        &shared,
    )
    .await
    .unwrap();
    run_batch_wm(
        &stage,
        &s,
        &t,
        &[ev(2, 1_000, "auth.login", "h2")],
        Some(at(1_000)),
        &shared,
    )
    .await
    .unwrap();
    let seen = g.seen.lock().unwrap().clone();
    let obs = all_observations(&s, &t).await;
    let at_time = |secs: i64| {
        obs.iter()
            .find(|o| o.window.start == at(secs))
            .unwrap()
            .observation_id
            .clone()
    };
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.contains(&at_time(950)));
    assert!(seen.contains(&at_time(1_000)));
    assert!(!seen.contains(&at_time(0)));
    let m = stage.metrics().snapshot();
    assert_eq!(m.lookup_calls, 4);
    assert_eq!(m.lookup_window_clamped, 4);
    assert_eq!(m.lookup_limit_clamped, 4);
}

#[tokio::test]
async fn coverage_report_shows_missing_and_stale_kinds() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(
            Counting::new("cov", &["auth.login"], "a.b", 5).with_optional(&["vpn.session"])
        ))
        .detector(arc(Counting::new("blind", &["edr.process"], "c.d", 5)))
        .build()
        .unwrap();
    let t = tenant();
    run_batch(
        &stage,
        &s,
        &t,
        &[ev(0, 0, "auth.login", "h1"), ev(1, 30, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    let report = |as_of| {
        let s = s.clone();
        let stage = &stage;
        let t = t.clone();
        async move {
            let mut conn = s.read().await.unwrap();
            stage.coverage_report(&mut conn, &t, as_of).await.unwrap()
        }
    };
    let r = report(at(100)).await;
    let cov = &r.detectors[0];
    assert_eq!(cov.status, CoverageStatus::Degraded);
    assert_eq!(cov.required[0].state, KindState::Receiving);
    assert_eq!(cov.required[0].last_event_time, Some(at(30)));
    assert_eq!(cov.required[0].events, 2);
    assert_eq!(cov.missing_optional, [kind("vpn.session")]);
    assert_eq!(r.detectors[1].status, CoverageStatus::Blind);
    assert_eq!(r.detectors[1].missing_required, [kind("edr.process")]);
    assert_eq!(r.kinds.len(), 3);

    let r = report(at(30) + Duration::hours(2)).await;
    assert_eq!(r.detectors[0].required[0].state, KindState::Stale);
    assert_eq!(r.detectors[0].status, CoverageStatus::Blind);

    run_batch(&stage, &s, &t, &[ev(2, 40, "vpn.session", "h1")], &shared)
        .await
        .unwrap();
    assert_eq!(
        report(at(100)).await.detectors[0].status,
        CoverageStatus::Full
    );
    serde_json::to_string(&report(at(100)).await).unwrap();
}

#[tokio::test]
async fn gaps_reach_detectors_even_without_events() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let d = login_burst(3);
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(d.clone())
        .build()
        .unwrap();
    let gap = DataGap {
        source_id: SourceId::new("zeek-office").unwrap(),
        last_ingest_time: at(0),
        last_event_time: at(0),
        idle_deadline: at(60),
        watermark_before: at(0),
        watermark_after: at(60),
        resumed_at: None,
    };
    run_batch_with_gaps(
        &stage,
        &s,
        &tenant(),
        &[],
        std::slice::from_ref(&gap),
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(*d.seen_gaps.lock().unwrap(), 1);
    run_batch(&stage, &s, &tenant(), &[], &shared)
        .await
        .unwrap();
    assert_eq!(d.calls.load(Ordering::SeqCst), 1);
    run_batch_with_gaps(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "network.flow", "h1")],
        std::slice::from_ref(&gap),
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(d.calls.load(Ordering::SeqCst), 2);
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(1, 1, "network.flow", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(d.calls.load(Ordering::SeqCst), 2);

    let mut tx = s.begin_write_as("intel-test").await.unwrap();
    let t = tenant();
    let gaps = [gap];
    let ctx = sfd_core::ProcessContext::new(&t, "intel-test", &[], &gaps, shared.as_ref())
        .with_idle_check_at(Some(at(100)));
    stage.process(&ctx, &mut tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(d.calls.load(Ordering::SeqCst), 3);
    assert_eq!(*d.seen_gaps.lock().unwrap(), 3);
}

#[tokio::test]
async fn a_new_version_starts_from_empty_state_and_the_old_one_is_an_orphan() {
    let (clock, shared) = clock();
    let s = store(&shared).await;
    let t = tenant();
    let v1 = "1.2.0+cfg.3fa9c1d2e4b7";
    let v2 = "1.2.0+cfg.0000000000aa";
    let old = IntelStage::builder(IntelConfig::default())
        .detector(arc(Counting::new(
            "logins",
            &["auth.login"],
            "auth.burst",
            3,
        )
        .with_version(v1)))
        .build()
        .unwrap();
    run_batch(
        &old,
        &s,
        &t,
        &[
            ev(0, 0, "auth.login", "h1"),
            ev(1, 1, "auth.login", "h1"),
            ev(2, 2, "auth.login", "h2"),
        ],
        &shared,
    )
    .await
    .unwrap();
    let old_ns = sfd_intel::detector_namespace(&did("logins"), v1);
    assert_eq!(old_ns, "sfd.intel.detector/logins/1.2.0_2bcfg.3fa9c1d2e4b7");
    assert_eq!(kv_keys(&s, &t, &old_ns).await, ["count/h1", "count/h2"]);
    let mut conn = s.read().await.unwrap();
    assert!(
        old.orphaned_namespaces(&mut conn, &t)
            .await
            .unwrap()
            .is_empty()
    );
    drop(conn);
    let first_write = at(10_000);

    clock.advance_by(Duration::seconds(30));
    let new = IntelStage::builder(IntelConfig::default())
        .detector(arc(Counting::new(
            "logins",
            &["auth.login"],
            "auth.burst",
            3,
        )
        .with_version(v2)))
        .build()
        .unwrap();
    run_batch(&new, &s, &t, &[ev(3, 3, "auth.login", "h1")], &shared)
        .await
        .unwrap();
    assert!(all_observations(&s, &t).await.is_empty());
    let new_ns = sfd_intel::detector_namespace(&did("logins"), v2);
    assert_eq!(
        kv_get(&s, &t, &new_ns, "count/h1").await.unwrap(),
        format!("1|{}", at(3).timestamp_nanos_opt().unwrap()).into_bytes()
    );

    let mut conn = s.read().await.unwrap();
    let orphans = new.orphaned_namespaces(&mut conn, &t).await.unwrap();
    drop(conn);
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].namespace, old_ns);
    assert_eq!(orphans[0].version, v1);
    assert_eq!(orphans[0].id, did("logins"));
    assert!(orphans[0].id_registered);
    assert_eq!(orphans[0].last_write, first_write);

    let mut tx = s.begin_write_as("intel-test").await.unwrap();
    assert!(matches!(
        new.delete_orphan_namespace(&mut tx, &t, &new_ns, 10).await,
        Err(sfd_intel::OrphanError::InUse(_))
    ));
    assert!(matches!(
        new.delete_orphan_namespace(&mut tx, &t, "sfd.watermarks/x", 10)
            .await,
        Err(sfd_intel::OrphanError::Unknown(_))
    ));
    let r = new
        .delete_orphan_namespace(&mut tx, &t, &old_ns, 1)
        .await
        .unwrap();
    assert_eq!((r.deleted, r.done), (1, false));
    let r = new
        .delete_orphan_namespace(&mut tx, &t, &old_ns, 1)
        .await
        .unwrap();
    assert_eq!((r.deleted, r.done), (1, true));
    tx.commit().await.unwrap();
    assert!(kv_keys(&s, &t, &old_ns).await.is_empty());
    let mut conn = s.read().await.unwrap();
    assert!(
        new.orphaned_namespaces(&mut conn, &t)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(kv_keys(&s, &t, &new_ns).await, ["count/h1"]);
}

#[tokio::test]
async fn pack_attribution_reaches_observations_metrics_health_and_coverage() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let net = sfd_contracts::PackId::new("network-security").unwrap();
    let corr = sfd_contracts::PackId::new("compromise").unwrap();
    let logins = login_burst(1);
    *logins.diagnostics.lock().unwrap() = Some(serde_json::json!({"rule_errors": {"r1": 2}}));
    let big = arc(Counting::new("big", &["x.y"], "big.signal", 1));
    *big.diagnostics.lock().unwrap() = Some(serde_json::json!({"blob": "z".repeat(20_000)}));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector_for_pack(net.clone(), logins)
        .detector_for_pack(corr.clone(), flow_burst(1))
        .detector(big)
        // Reads its own pack's flows and, by grant, network-security's login bursts.
        .correlator_for_pack_with_grants(corr.clone(), pair(), [(sig("auth.burst"), net.clone())])
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1"), ev(1, 5, "network.flow", "h1")],
        &shared,
    )
    .await
    .unwrap();
    let obs = all_observations(&s, &tenant()).await;
    let pack_of = |sig_name: &str| {
        obs.iter()
            .find(|o| o.signal_type == sig(sig_name))
            .unwrap()
            .pack_id
            .clone()
    };
    assert_eq!(pack_of("auth.burst"), Some(net.clone()));
    assert_eq!(pack_of("net.burst"), Some(corr.clone()));
    assert_eq!(pack_of("combo.compromise"), Some(corr.clone()));

    let m = stage.metrics().snapshot();
    assert_eq!(m.detectors[&did("logins")].pack_id, Some(net.clone()));
    assert_eq!(m.correlators[&did("pair")].pack_id, Some(corr.clone()));

    let h = stage.health(at(10_000));
    let logins_h = h.plugins.iter().find(|p| p.id == did("logins")).unwrap();
    assert_eq!(logins_h.pack_id, Some(net.clone()));
    assert_eq!(logins_h.namespace, dns("logins"));
    assert_eq!(
        logins_h.diagnostics,
        Some(serde_json::json!({"rule_errors": {"r1": 2}}))
    );
    let big_h = h.plugins.iter().find(|p| p.id == did("big")).unwrap();
    assert_eq!(big_h.diagnostics.as_ref().unwrap()["truncated"], true);
    serde_json::to_string(&h).unwrap();

    let mut conn = s.read().await.unwrap();
    let r = stage
        .coverage_report(&mut conn, &tenant(), at(10))
        .await
        .unwrap();
    assert_eq!(r.detectors[0].pack_id, Some(net));
    assert_eq!(r.correlators[0].pack_id, Some(corr));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_threaded_runtime_offloads_the_stage() {
    let (_c, shared) = clock();
    let reference = store(&shared).await;
    let stage = full_stage(arc(Recording::named("findings")));
    run_batch(&stage, &reference, &tenant(), &mixed_events(), &shared)
        .await
        .unwrap();
    assert_eq!(stage.metrics().snapshot().offloaded_batches, 1);
    assert_eq!(all_observations(&reference, &tenant()).await.len(), 4);

    let inline = IntelStage::builder(IntelConfig {
        execution: sfd_intel::PluginExecution::Inline,
        ..IntelConfig::default()
    })
    .detector(login_burst(3))
    .build()
    .unwrap();
    let s = store(&shared).await;
    run_batch(&inline, &s, &tenant(), &mixed_events(), &shared)
        .await
        .unwrap();
    assert_eq!(inline.metrics().snapshot().offloaded_batches, 0);
}

#[tokio::test]
async fn current_thread_runtime_runs_inline() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = full_stage(arc(Recording::named("findings")));
    run_batch(&stage, &s, &tenant(), &mixed_events(), &shared)
        .await
        .unwrap();
    assert_eq!(stage.metrics().snapshot().offloaded_batches, 0);
    assert_eq!(all_observations(&s, &tenant()).await.len(), 4);
}

trait NowForTest {
    fn now_for_test(&self) -> chrono::DateTime<chrono::Utc>;
}

impl NowForTest for sfd_contracts::ManualClock {
    fn now_for_test(&self) -> chrono::DateTime<chrono::Utc> {
        sfd_contracts::Clock::now(self)
    }
}

fn episode_events() -> Vec<sfd_core::ClassifiedEvent> {
    (0..8)
        .map(|n| ev(n, 10 * n as i64, "metric.high", "h1"))
        .collect()
}

struct OrderRun {
    stored: Vec<String>,
    correlator_inputs: Vec<ObservationId>,
    consumer_sequence: Vec<ObservationId>,
    composites: Vec<String>,
    tracker_digest: String,
}

async fn run_episode(chunk: usize) -> OrderRun {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let tracker = arc(Tracker::new());
    let consumer = arc(Recording::named("findings"));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Episode::new()))
        .correlator(tracker.clone())
        .consumer(consumer.clone())
        .build()
        .unwrap();
    for part in episode_events().chunks(chunk) {
        run_batch(&stage, &s, &tenant(), part, &shared)
            .await
            .unwrap();
    }
    let all = all_observations(&s, &tenant()).await;
    let composites = all
        .iter()
        .filter(|o| o.is_composite())
        .map(canonical)
        .collect();
    let inputs = tracker.inputs_seen.lock().unwrap().clone();
    OrderRun {
        stored: all.iter().map(canonical).collect(),
        correlator_inputs: inputs,
        consumer_sequence: consumer.all(),
        composites,
        tracker_digest: digest(&s, &tenant(), &cns("tracker")).await,
    }
}

#[tokio::test]
async fn sustained_episodes_are_delivered_in_time_order_for_any_batch_size() {
    let whole = run_episode(8).await;

    // The fixture is meaningful only if id order disagrees with time order.
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Episode::new()))
        .build()
        .unwrap();
    run_batch(&stage, &s, &tenant(), &episode_events(), &shared)
        .await
        .unwrap();
    let mut by_id = all_observations(&s, &tenant()).await;
    by_id.sort_by(|a, b| a.observation_id.cmp(&b.observation_id));
    let mut by_time = by_id.clone();
    by_time.sort_by(sfd_intel::observation_order);
    assert_ne!(by_id, by_time, "fixture: ids happen to be in time order");
    assert!(by_time.iter().all(|o| o.window.start == at(0)));
    let time_ids: Vec<_> = by_time.iter().map(|o| o.observation_id.clone()).collect();

    assert_eq!(whole.correlator_inputs, time_ids);
    assert_eq!(whole.composites.len(), 8);

    for chunk in [1, 3] {
        let r = run_episode(chunk).await;
        assert_eq!(
            r.correlator_inputs, whole.correlator_inputs,
            "chunk {chunk}"
        );
        assert_eq!(
            r.consumer_sequence, whole.consumer_sequence,
            "chunk {chunk}"
        );
        assert_eq!(r.composites, whole.composites, "chunk {chunk}");
        assert_eq!(r.stored, whole.stored, "chunk {chunk}");
        assert_eq!(r.tracker_digest, whole.tracker_digest, "chunk {chunk}");
    }
    assert_eq!(whole.consumer_sequence.len(), 16);
    let detector_seq: Vec<_> = whole
        .consumer_sequence
        .iter()
        .filter(|id| time_ids.contains(id))
        .cloned()
        .collect();
    assert_eq!(detector_seq, time_ids);
}

#[tokio::test]
async fn lookup_pages_follow_observation_order_across_equal_starts() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let pager = arc(Pager::new(3));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Episode::new()))
        .detector(arc(Counting::new(
            "probe",
            &["probe.event"],
            "probe.sig",
            1,
        )))
        .correlator(pager.clone())
        .build()
        .unwrap();
    run_batch(&stage, &s, &tenant(), &episode_events(), &shared)
        .await
        .unwrap();
    let mut episode = all_observations(&s, &tenant()).await;
    let mut by_id = episode.clone();
    by_id.sort_by(|a, b| a.observation_id.cmp(&b.observation_id));
    episode.sort_by(sfd_intel::observation_order);
    let first3: Vec<_> = episode[..3]
        .iter()
        .map(|o| o.observation_id.clone())
        .collect();
    let by_id3: Vec<_> = by_id[..3]
        .iter()
        .map(|o| o.observation_id.clone())
        .collect();
    assert_ne!(
        by_id3.iter().collect::<BTreeSet<_>>(),
        first3.iter().collect::<BTreeSet<_>>(),
        "fixture: the id page happens to equal the time page"
    );

    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(100, 75, "probe.event", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(
        pager.pages.lock().unwrap().clone(),
        std::slice::from_ref(&first3)
    );
    let m = stage.metrics().snapshot();
    assert_eq!(m.lookup_rows_capped, 1);

    let (_c, shared) = clock();
    let s2 = store(&shared).await;
    let pager2 = arc(Pager::new(3));
    let stage2 = IntelStage::builder(IntelConfig::default())
        .detector(arc(Episode::new()))
        .detector(arc(Counting::new(
            "probe",
            &["probe.event"],
            "probe.sig",
            1,
        )))
        .correlator(pager2.clone())
        .build()
        .unwrap();
    let mut events = episode_events();
    events.push(ev(100, 75, "probe.event", "h1"));
    run_batch(&stage2, &s2, &tenant(), &events, &shared)
        .await
        .unwrap();
    assert_eq!(pager2.pages.lock().unwrap().clone(), [first3]);
}

#[tokio::test]
async fn consumers_are_ticked_on_every_transaction() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let consumer = arc(Recording::named("findings"));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(login_burst(3))
        .consumer(consumer.clone())
        .build()
        .unwrap();
    let t = tenant();
    let run = |events: Vec<sfd_core::ClassifiedEvent>,
               gaps: Vec<DataGap>,
               low: Option<chrono::DateTime<chrono::Utc>>,
               idle: Option<chrono::DateTime<chrono::Utc>>| {
        let (s, stage, t, shared) = (s.clone(), &stage, t.clone(), shared.clone());
        async move {
            let mut tx = s.begin_write_as("intel-test").await.unwrap();
            let ctx =
                sfd_core::ProcessContext::new(&t, "intel-test", &events, &gaps, shared.as_ref())
                    .with_low_watermark(low)
                    .with_idle_check_at(idle);
            let r = stage.process(&ctx, &mut tx).await;
            if r.is_ok() {
                tx.commit().await.unwrap();
            }
            r
        }
    };
    let gap = DataGap {
        source_id: SourceId::new("zeek-office").unwrap(),
        last_ingest_time: at(0),
        last_event_time: at(0),
        idle_deadline: at(60),
        watermark_before: at(0),
        watermark_after: at(60),
        resumed_at: None,
    };
    run(
        vec![ev(0, 0, "auth.login", "h1")],
        vec![],
        Some(at(0)),
        None,
    )
    .await
    .unwrap();
    run(vec![], vec![], Some(at(5)), None).await.unwrap();
    run(vec![], vec![gap], Some(at(60)), Some(at(100)))
        .await
        .unwrap();
    run(
        vec![ev(1, 70, "network.flow", "h9")],
        vec![],
        Some(at(70)),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        *consumer.calls.lock().unwrap(),
        vec![Vec::<ObservationId>::new(); 4]
    );
    assert_eq!(
        *consumer.lows.lock().unwrap(),
        [Some(at(0)), Some(at(5)), Some(at(60)), Some(at(70))]
    );
    assert_eq!(stage.metrics().snapshot().consumer_ticks, 4);
    assert!(all_observations(&s, &t).await.is_empty());

    consumer.fail.store(true, Ordering::SeqCst);
    let err = run(vec![ev(2, 80, "auth.login", "h1")], vec![], None, None)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("observation consumer findings"),
        "{err}"
    );
    assert_eq!(
        kv_get(&s, &t, &dns("logins"), "count/h1").await.unwrap(),
        format!("1|{}", at(0).timestamp_nanos_opt().unwrap()).into_bytes(),
        "the detector's write of the failed transaction was rolled back"
    );
    assert_eq!(stage.metrics().snapshot().consumer_failures, 1);
}

#[tokio::test]
async fn orphan_report_includes_namespaces_written_before_the_registry() {
    let (clock, shared) = clock();
    let s = store(&shared).await;
    let t = tenant();
    let mut tx = s.begin_write_as("intel-test").await.unwrap();
    for (ns, key) in [
        ("sfd.intel.detector/logins", "a"),
        ("sfd.intel.detector/logins", "b"),
        ("sfd.intel.correlator/gone/0.9_2bcfg.1", "x"),
        ("sfd.intel.coverage", "kind/x"), // not plugin state: never an orphan
    ] {
        sfd_state::KvState::put(&mut tx, &t, ns, key, b"v", sfd_state::KvExpect::Any)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    clock.advance_by(Duration::seconds(5));

    let stage = IntelStage::builder(IntelConfig::default())
        .detector(login_burst(3))
        .build()
        .unwrap();
    run_batch(&stage, &s, &t, &[ev(0, 0, "auth.login", "h1")], &shared)
        .await
        .unwrap();

    let mut conn = s.read().await.unwrap();
    let orphans = stage.orphaned_namespaces(&mut conn, &t).await.unwrap();
    drop(conn);
    let names: Vec<_> = orphans.iter().map(|o| o.namespace.as_str()).collect();
    assert_eq!(
        names,
        [
            "sfd.intel.correlator/gone/0.9_2bcfg.1",
            "sfd.intel.detector/logins"
        ]
    );
    let gone = &orphans[0];
    assert!(!gone.recorded);
    assert_eq!(gone.kind, sfd_intel::PluginKind::Correlator);
    assert_eq!(gone.id, did("gone"));
    assert_eq!(gone.version, "0.9+cfg.1");
    assert!(!gone.id_registered);
    assert_eq!(gone.last_write, at(10_000));
    let legacy = &orphans[1];
    assert!(!legacy.recorded);
    assert_eq!(legacy.version, "");
    assert!(
        legacy.id_registered,
        "logins is registered under version 1.0"
    );

    // Unrecorded plugin namespaces can be deleted too; non-plugin ones cannot.
    let mut tx = s.begin_write_as("intel-test").await.unwrap();
    let r = stage
        .delete_orphan_namespace(&mut tx, &t, "sfd.intel.detector/logins", 10)
        .await
        .unwrap();
    assert_eq!((r.deleted, r.done), (2, true));
    assert!(matches!(
        stage
            .delete_orphan_namespace(&mut tx, &t, "sfd.intel.coverage", 10)
            .await,
        Err(sfd_intel::OrphanError::Unknown(_))
    ));
    tx.commit().await.unwrap();
    let mut conn = s.read().await.unwrap();
    let orphans = stage.orphaned_namespaces(&mut conn, &t).await.unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(
        orphans[0].namespace,
        "sfd.intel.correlator/gone/0.9_2bcfg.1"
    );
}

fn held_stage(held: Arc<Held>) -> IntelStage {
    IntelStage::builder(IntelConfig::default())
        .detector(arc(PerEvent::new("auth", "auth.login", "auth.event")))
        .detector(arc(PerEvent::new("net", "network.flow", "net.event")))
        .correlator(held)
        .build()
        .unwrap()
}

async fn cursor_of(s: &sfd_state::Store, id: &str) -> sfd_intel::cursor::CorrelatorCursor {
    serde_json::from_slice(
        &kv_get(s, &tenant(), sfd_intel::cursor::CURSOR_NAMESPACE, &cns(id))
            .await
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn correlators_are_called_when_the_low_watermark_advances() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let held = arc(Held::new(
        "held",
        "auth.event",
        "net.event",
        "pair.held",
        30,
    ));
    let stage = held_stage(held.clone());
    let t = tenant();
    let calls = || held.calls.load(Ordering::SeqCst);

    run_batch_wm(
        &stage,
        &s,
        &t,
        &[ev(0, 0, "auth.login", "h1")],
        None,
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(calls(), 1);
    run_batch_wm(&stage, &s, &t, &[], Some(at(0)), &shared)
        .await
        .unwrap();
    assert_eq!(calls(), 2);
    assert_eq!(cursor_of(&s, "held").await.last_low_watermark, Some(at(0)));
    run_batch_wm(&stage, &s, &t, &[], Some(at(0)), &shared)
        .await
        .unwrap();
    assert_eq!(calls(), 2);
    run_batch_wm(
        &stage,
        &s,
        &t,
        &[ev(1, 5, "network.flow", "h1")],
        Some(at(3)),
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(calls(), 3);
    let composites: Vec<_> = all_observations(&s, &t)
        .await
        .into_iter()
        .filter(|o| o.is_composite())
        .collect();
    assert_eq!(composites.len(), 1);

    // The clock-driven idle check calls it even though nothing advanced.
    let gap = DataGap {
        source_id: SourceId::new("zeek-office").unwrap(),
        last_ingest_time: at(5),
        last_event_time: at(5),
        idle_deadline: at(65),
        watermark_before: at(3),
        watermark_after: at(5),
        resumed_at: None,
    };
    let mut tx = s.begin_write_as("intel-test").await.unwrap();
    let gaps = [gap];
    let ctx = sfd_core::ProcessContext::new(&t, "intel-test", &[], &gaps, shared.as_ref())
        .with_low_watermark(Some(at(3)))
        .with_idle_check_at(Some(at(100)));
    stage.process(&ctx, &mut tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(calls(), 4);

    held.fail.store(true, Ordering::SeqCst);
    run_batch_wm(&stage, &s, &t, &[], Some(at(10)), &shared)
        .await
        .unwrap();
    assert_eq!(calls(), 5);
    assert_eq!(cursor_of(&s, "held").await.last_low_watermark, Some(at(3)));
    held.fail.store(false, Ordering::SeqCst);
    run_batch_wm(&stage, &s, &t, &[], Some(at(10)), &shared)
        .await
        .unwrap();
    assert_eq!(calls(), 6);
    assert_eq!(cursor_of(&s, "held").await.last_low_watermark, Some(at(10)));
    assert!(
        kv_keys(&s, &t, &cns("held"))
            .await
            .iter()
            .all(|k| !k.starts_with("pending/"))
    );
    assert_eq!(
        all_observations(&s, &t)
            .await
            .iter()
            .filter(|o| o.is_composite())
            .count(),
        1
    );
    let m = stage.metrics().snapshot();
    assert_eq!(m.correlators[&did("held")].empty_calls, 4);
    assert_eq!(m.correlators[&did("held")].failures, 1);
}

fn split_events() -> Vec<sfd_core::ClassifiedEvent> {
    let spec: [(i64, &str, &str); 21] = [
        (0, "auth.login", "h1"),
        (2, "network.flow", "h2"),
        (4, "network.flow", "h1"),
        (4, "auth.login", "h2"),
        (9, "auth.login", "h3"),
        (15, "network.flow", "h3"),
        (20, "auth.login", "h1"),
        (21, "network.flow", "h1"),
        (40, "auth.login", "h2"),
        (55, "network.flow", "h2"),
        (60, "network.flow", "h3"),
        (61, "auth.login", "h3"),
        (61, "network.flow", "h1"),
        (90, "auth.login", "h1"),
        (95, "auth.login", "h2"),
        (100, "network.flow", "h2"),
        (130, "auth.login", "h3"),
        (131, "network.flow", "h3"),
        (160, "network.flow", "h1"),
        (175, "auth.login", "h1"),
        (180, "network.flow", "h2"),
    ];
    spec.iter()
        .enumerate()
        .map(|(n, (secs, k, h))| ev(n as u64, *secs, k, h))
        .collect()
}

fn low_watermark_after(
    events: &[sfd_core::ClassifiedEvent],
    n: usize,
) -> Option<chrono::DateTime<chrono::Utc>> {
    events[..n]
        .iter()
        .map(|e| e.event.event_time)
        .max()
        .map(|t| t - Duration::seconds(5))
}

fn split_stage() -> IntelStage {
    IntelStage::builder(IntelConfig::default())
        .detector(arc(PerEvent::new("auth", "auth.login", "auth.event")))
        .detector(arc(PerEvent::new("net", "network.flow", "net.event")))
        .correlator(arc(Held::new(
            "held",
            "auth.event",
            "net.event",
            "pair.held",
            30,
        )))
        .correlator(arc(PairJoin::new(
            "pair",
            "auth.event",
            "net.event",
            "combo.compromise",
            30,
        )))
        .correlator(arc(Wrap::new("chain", "pair.held", "chain.out")))
        .build()
        .unwrap()
}

#[derive(Debug, PartialEq)]
struct SplitResult {
    observations: Vec<String>,
    evidence_ids: Vec<Vec<EvidenceId>>,
    evidence: Vec<String>,
    digests: Vec<String>,
    pending: Vec<String>,
}

async fn run_split(chunk: usize, restart: bool) -> SplitResult {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let events = split_events();
    let mut stage = split_stage();
    let mut done = 0;
    for part in events.chunks(chunk) {
        if restart {
            stage = split_stage();
        }
        done += part.len();
        run_batch_wm(
            &stage,
            &s,
            &tenant(),
            part,
            low_watermark_after(&events, done),
            &shared,
        )
        .await
        .unwrap();
    }
    let obs = all_observations(&s, &tenant()).await;
    SplitResult {
        observations: obs.iter().map(canonical).collect(),
        evidence_ids: obs.iter().map(|o| o.evidence_refs.clone()).collect(),
        evidence: all_evidence(&s, &tenant())
            .await
            .iter()
            .map(canonical)
            .collect(),
        digests: vec![
            digest(&s, &tenant(), &cns("held")).await,
            digest(&s, &tenant(), &cns("pair")).await,
            digest(&s, &tenant(), COVERAGE_NAMESPACE).await,
            digest(&s, &tenant(), sfd_intel::cursor::CURSOR_NAMESPACE).await,
        ],
        pending: kv_keys(&s, &tenant(), &cns("held"))
            .await
            .into_iter()
            .filter(|k| k.starts_with("pending/"))
            .collect(),
    }
}

#[tokio::test]
async fn whole_stage_is_batch_split_invariant_with_watermark_gated_correlators() {
    let whole = run_split(usize::MAX, false).await;
    let composites = whole
        .observations
        .iter()
        .filter(|o| o.contains("\"observation_refs\""))
        .count();
    assert!(composites >= 6, "fixture produces composites: {composites}");
    assert!(
        whole.observations.iter().any(|o| o.contains("pair.held")),
        "held correlator emitted"
    );
    assert!(
        whole.observations.iter().any(|o| o.contains("chain.out")),
        "composites of a held correlator feed later correlators"
    );
    // Input whose window ends at or after the final low watermark (175 s) stays held: the low
    // watermark never passes the last events while the source is silent.
    assert_eq!(whole.pending.len(), 2, "{:?}", whole.pending);

    for (chunk, restart) in [(1, false), (7, false), (7, true), (3, true)] {
        let r = run_split(chunk, restart).await;
        assert_eq!(r, whole, "chunk {chunk}, restart {restart}");
    }
}
