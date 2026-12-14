mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::Duration;
use common::*;
use sfd_contracts::{Classification, DedupeKey, EventId, PackId, SourceId, TimeRange};
use sfd_intel::{
    BreakerState, DeadlineReserve, IntelConfig, IntelStage, PluginTiming, TimedStageBudget,
};
use sfd_plugins::{
    Detector, DetectorDescriptor, DetectorInput, EvidenceDraft, ObservationDraft, PluginError,
    ScopedState,
};

struct Toy {
    desc: DetectorDescriptor,
    end_offset: Duration,
    delays: Vec<StdDuration>,
    calls: AtomicUsize,
    evidence: Option<Option<&'static str>>,
}

impl Toy {
    fn new(id: &str, kinds: &[&str]) -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did(id),
                version: "1".into(),
                required_kinds: kinds.iter().map(|k| kind(k)).collect(),
                optional_kinds: vec![],
                signals: vec![sig("toy.signal")],
            },
            end_offset: Duration::zero(),
            delays: vec![],
            calls: AtomicUsize::new(0),
            evidence: None,
        }
    }
}

#[async_trait]
impl Detector for Toy {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.desc
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.delays.is_empty() {
            tokio::time::sleep(self.delays[n % self.delays.len()]).await;
        }
        let mut out = Vec::new();
        for ce in input.events {
            let e = &ce.event;
            state.put(&format!("fired/{}", e.event_id), b"1").await?;
            out.push(ObservationDraft {
                window: TimeRange {
                    start: e.event_time,
                    end: e.event_time + self.end_offset,
                },
                entities: e.entities.clone(),
                signal_type: sig("toy.signal"),
                score: 1.0,
                score_calibrated: false,
                dedupe_key: DedupeKey::new(format!("{}:{}", self.desc.id, e.event_id)).unwrap(),
                expected_value: None,
                observed_value: None,
                threshold: None,
                severity: None,
                classification: Classification::Public,
                evidence: match self.evidence {
                    Some(source) => vec![EvidenceDraft {
                        source_id: match source {
                            Some(s) => SourceId::new(s).unwrap(),
                            None => e.source_id.clone(),
                        },
                        event_id: Some(e.event_id.clone()),
                        time_range: None,
                        excerpt: Some(serde_json::json!({"copied": "restricted content"})),
                        classification: Classification::Public,
                    }],
                    None => vec![],
                },
                attributes: Default::default(),
            });
        }
        Ok(out)
    }
}

fn event_from(source: &str, n: u64, secs: i64, class: Classification) -> sfd_core::ClassifiedEvent {
    let mut e = event_for(&tenant(), n, secs, "auth.login", "h1", class);
    e.source_id = SourceId::new(source).unwrap();
    e.event_id = EventId::new(format!("evt_{source}{n}")).unwrap();
    classified(e, n)
}

#[tokio::test]
async fn a_source_override_lets_a_detection_ahead_of_the_pipeline_bound_through() {
    let ahead = 10_000 + 30 * 60;
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut toy = Toy::new("toy", &["auth.login"]);
    toy.evidence = Some(None);
    let stage = IntelStage::builder(IntelConfig::default())
        .source_future_skew(SourceId::new("lenient").unwrap(), Duration::hours(1))
        .detector(arc(toy))
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[event_from("lenient", 0, ahead, Classification::Internal)],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(all_observations(&s, &tenant()).await.len(), 1);

    let (_c, shared) = clock();
    let s = store(&shared).await;
    let toy = arc(Toy::new("toy", &["auth.login"]));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(toy.clone())
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[event_from("strict", 0, ahead, Classification::Internal)],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(toy.calls.load(Ordering::SeqCst), 0, "never consumed");
    assert!(all_observations(&s, &tenant()).await.is_empty());
    assert!(kv_keys(&s, &tenant(), &dns_v("toy")).await.is_empty());
    let m = stage.metrics().snapshot().detectors[&did("toy")].clone();
    assert_eq!(m.future_events_withheld, 1);
    let mut conn = s.read().await.unwrap();
    let report = stage
        .coverage_report(&mut conn, &tenant(), at(10))
        .await
        .unwrap();
    assert!(
        report.detectors[0].gaps[0]
            .reason
            .contains("future events withheld")
    );
}

#[tokio::test]
async fn the_bound_is_the_smallest_among_the_cited_sources() {
    // "lenient" (1 h) allows it; "strict" (the pipeline's 5 min) does not, even though the same
    // plugin was routed "lenient" in the same batch.
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut toy = Toy::new("toy", &["auth.login"]);
    toy.evidence = Some(None);
    toy.end_offset = Duration::minutes(30);
    let stage = IntelStage::builder(IntelConfig::default())
        .source_future_skew(SourceId::new("lenient").unwrap(), Duration::hours(1))
        .detector(arc(toy))
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[
            event_from("lenient", 0, 10_000, Classification::Internal),
            event_from("strict", 1, 10_000, Classification::Internal),
        ],
        &shared,
    )
    .await
    .unwrap();
    let obs = all_observations(&s, &tenant()).await;
    assert_eq!(obs.len(), 1);
    let m = stage.metrics().snapshot().detectors[&did("toy")].clone();
    assert_eq!(m.future_drafts_rejected, 1);
    assert!(kv_keys(&s, &tenant(), &dns_v("toy")).await.is_empty());
    assert_eq!(m.state_discarded, 1);
}

#[tokio::test]
async fn state_never_says_fired_when_the_draft_was_refused() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut toy = Toy::new("toy", &["auth.login"]);
    toy.end_offset = Duration::hours(2) + Duration::seconds(10_000);
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(toy))
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[event_from("src", 0, 0, Classification::Internal)],
        &shared,
    )
    .await
    .unwrap();
    assert!(all_observations(&s, &tenant()).await.is_empty());
    assert!(
        kv_keys(&s, &tenant(), &dns_v("toy")).await.is_empty(),
        "no fired mark without a stored observation"
    );
    let m = stage.metrics().snapshot().detectors[&did("toy")].clone();
    assert_eq!(m.future_drafts_rejected, 1);
    assert_eq!(m.state_discarded, 1);
    assert_eq!(m.failures, 0, "data-dependent: not a breaker failure");
    let mut conn = s.read().await.unwrap();
    let report = stage
        .coverage_report(&mut conn, &tenant(), at(10))
        .await
        .unwrap();
    assert!(
        report.detectors[0].gaps[0]
            .reason
            .contains("state discarded")
    );
}

fn dns_v(id: &str) -> String {
    sfd_intel::detector_namespace(&did(id), "1")
}

fn timed(ceiling_ms: u64, slow_ms: u64, busy_ms: Option<u64>) -> IntelConfig {
    IntelConfig {
        out_of_process_timing: PluginTiming {
            call_ceiling: Some(StdDuration::from_millis(ceiling_ms)),
            slow_call: Some(StdDuration::from_millis(slow_ms)),
            slow_calls_to_trip: 3,
            busy_per_minute: busy_ms.map(StdDuration::from_millis),
        },
        timed_stage_budget: TimedStageBudget(None),
        ..IntelConfig::default()
    }
}

async fn run_cycle(stage: &IntelStage, batches: u64) -> sfd_intel::PluginCountersSnapshot {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    for n in 0..batches {
        run_batch(
            stage,
            &s,
            &tenant(),
            &[event_from("src", n, n as i64, Classification::Internal)],
            &shared,
        )
        .await
        .unwrap();
    }
    stage.metrics().snapshot().detectors[&did("w")].clone()
}

#[tokio::test]
async fn slow_slow_fast_repeated_trips_the_breaker() {
    let mut w = Toy::new("w", &["auth.login"]);
    w.delays = vec![
        StdDuration::from_millis(120),
        StdDuration::from_millis(120),
        StdDuration::ZERO,
    ];
    let stage = IntelStage::builder(timed(1_000, 100, None))
        .detector_out_of_process(arc(w))
        .build()
        .unwrap();
    let m = run_cycle(&stage, 9).await;
    assert!(m.skipped_batches >= 1, "{m:?}");
    let h = stage.health(at(10_000));
    assert_eq!(h.plugins[0].breakers[0].trips, 1);
}

#[tokio::test]
async fn timeout_timeout_fast_repeated_trips_the_breaker() {
    let mut w = Toy::new("w", &["auth.login"]);
    w.delays = vec![
        StdDuration::from_millis(300),
        StdDuration::from_millis(300),
        StdDuration::ZERO,
    ];
    let stage = IntelStage::builder(timed(150, 2_000, None))
        .detector_out_of_process(arc(w))
        .build()
        .unwrap();
    let m = run_cycle(&stage, 9).await;
    assert!(m.timeouts >= 3, "{m:?}");
    assert!(m.skipped_batches >= 1, "{m:?}");
}

#[tokio::test]
async fn a_constant_just_under_the_slow_mark_is_bounded_by_the_busy_budget() {
    let mut w = Toy::new("w", &["auth.login"]);
    w.delays = vec![StdDuration::from_millis(90)];
    let stage = IntelStage::builder(timed(1_000, 100, Some(300)))
        .detector_out_of_process(arc(w))
        .build()
        .unwrap();
    let m = run_cycle(&stage, 8).await;
    assert_eq!(m.slow_calls, 0, "never slow");
    assert!(m.skipped_batches >= 1, "{m:?}");
    let h = stage.health(at(10_000));
    let b = &h.plugins[0].breakers[0];
    assert!(b.last_error.as_deref().unwrap().contains("busy"), "{b:?}");
    assert_eq!(b.state, BreakerState::Open);
}

#[tokio::test]
async fn isolated_failures_among_successes_decay() {
    let mut w = Toy::new("w", &["auth.login"]);
    // One timeout, then three fast calls, repeated: the score never reaches 3.
    w.delays = vec![
        StdDuration::from_millis(300),
        StdDuration::ZERO,
        StdDuration::ZERO,
        StdDuration::ZERO,
    ];
    let stage = IntelStage::builder(timed(150, 2_000, None))
        .detector_out_of_process(arc(w))
        .build()
        .unwrap();
    let m = run_cycle(&stage, 12).await;
    assert_eq!(m.timeouts, 3);
    assert_eq!(m.skipped_batches, 0);
}

#[tokio::test]
async fn an_untrusted_plugin_cannot_choose_a_window_that_excludes_restricted_data() {
    use Classification::*;
    let events = [
        event_from("src", 0, 0, Internal),
        event_from("src", 1, 100, Restricted),
        event_from("src", 2, 200, Internal),
    ];
    let mut labels = Vec::new();
    for untrusted in [false, true] {
        let (_c, shared) = clock();
        let s = store(&shared).await;
        let mut b = IntelStage::builder(IntelConfig::default())
            .detector(arc(Toy::new("w", &["auth.login"])));
        if untrusted {
            b = b.plugin_untrusted(did("w"));
        }
        let stage = b.build().unwrap();
        run_batch(&stage, &s, &tenant(), &events, &shared)
            .await
            .unwrap();
        let obs = all_observations(&s, &tenant()).await;
        let at200 = obs.iter().find(|o| o.window.start == at(200)).unwrap();
        labels.push(at200.classification);
    }
    // Untrusted: the plugin's high-water (restricted).
    assert_eq!(labels, [Internal, Restricted]);
}

#[tokio::test]
async fn untrusted_evidence_is_floored_at_the_observation_floor() {
    use Classification::*;
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut w = Toy::new("w", &["auth.login"]);
    w.evidence = Some(Some("open"));
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(w))
        .plugin_untrusted(did("w"))
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[
            event_from("secret", 0, 0, Restricted),
            event_from("open", 1, 1, Public),
        ],
        &shared,
    )
    .await
    .unwrap();
    let ev = all_evidence(&s, &tenant()).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].classification, Restricted);
    assert!(
        ev[0].excerpt.is_none(),
        "restricted excerpts are not snapshotted"
    );
}

#[tokio::test]
async fn near_the_deadline_the_stage_stops_starting_plugins_and_reports_them() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut heavy = Toy::new("a-heavy", &["auth.login"]);
    heavy.delays = vec![StdDuration::from_millis(300)];
    let consumer = arc(Recording::named("findings"));
    let stage = IntelStage::builder(IntelConfig {
        deadline_reserve: DeadlineReserve(StdDuration::ZERO),
        ..IntelConfig::default()
    })
    .detector_for_pack(
        PackId::new("b").unwrap(),
        arc(Toy::new("b-one", &["auth.login"])),
    )
    .detector_for_pack(PackId::new("a").unwrap(), arc(heavy))
    .detector_for_pack(
        PackId::new("a").unwrap(),
        arc(Toy::new("a-two", &["auth.login"])),
    )
    .consumer(consumer.clone())
    .build()
    .unwrap();
    let t = tenant();
    let events = [event_from("src", 0, 0, Classification::Internal)];
    let mut tx = s.begin_write_as("intel-test").await.unwrap();
    let ctx = sfd_core::ProcessContext::new(&t, "intel-test", &events, &[], shared.as_ref())
        .with_deadline(Some(
            std::time::Instant::now() + StdDuration::from_millis(150),
        ));
    sfd_core::EventProcessor::process(&stage, &ctx, &mut tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let ids: Vec<String> = all_observations(&s, &t)
        .await
        .iter()
        .map(|o| o.detector_id.to_string())
        .collect();
    assert!(
        ids.contains(&"b-one".to_owned()),
        "pack b ran first (round-robin)"
    );
    assert!(ids.contains(&"a-heavy".to_owned()));
    assert!(
        !ids.contains(&"a-two".to_owned()),
        "started after the deadline"
    );
    let m = stage.metrics().snapshot();
    assert_eq!(m.detectors[&did("a-two")].deadline_skips, 1);
    assert_eq!(consumer.all().len(), 2, "the finding engine still ran");
    let mut conn = s.read().await.unwrap();
    let report = stage.coverage_report(&mut conn, &t, at(10)).await.unwrap();
    let two = report
        .detectors
        .iter()
        .find(|d| d.id == did("a-two"))
        .unwrap();
    assert!(two.gaps[0].reason.contains("processor deadline"));
}

#[tokio::test]
async fn without_a_deadline_nothing_is_skipped() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let mut heavy = Toy::new("a-heavy", &["auth.login"]);
    heavy.delays = vec![StdDuration::from_millis(200)];
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(heavy))
        .detector(arc(Toy::new("a-two", &["auth.login"])))
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[event_from("src", 0, 0, Classification::Internal)],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(all_observations(&s, &tenant()).await.len(), 2);
}

#[tokio::test]
async fn under_the_pipeline_the_skipped_plugin_is_reported_as_a_unit() {
    use sfd_core::source::{EventBatch, EventSink};
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stream: Arc<dyn sfd_stream::EventStream> =
        Arc::new(sfd_stream::InProcessStream::new(shared.clone()));
    let mut config =
        sfd_core::PipelineConfig::new(tenant(), sfd_stream::ConsumerName::new("intel").unwrap());
    config.fetch_wait = StdDuration::ZERO;
    config.backoff = sfd_core::Backoff::NONE;
    config.health_check_interval = StdDuration::ZERO;
    config.processor_time_budget = Some(StdDuration::from_millis(1_500));
    let metrics = Arc::new(sfd_core::PipelineMetrics::new());
    let sink = sfd_core::StreamEventSink::new(
        tenant(),
        stream.clone(),
        s.clone(),
        Some(&config.events_stream),
        metrics.clone(),
    )
    .await
    .unwrap();
    let mut heavy = Toy::new("a-heavy", &["auth.login"]);
    heavy.delays = vec![StdDuration::from_millis(800)];
    let stage = Arc::new(
        IntelStage::builder(IntelConfig {
            deadline_reserve: DeadlineReserve(StdDuration::from_millis(1_000)),
            ..IntelConfig::default()
        })
        .detector_for_pack(
            PackId::new("b").unwrap(),
            arc(Toy::new("b-one", &["auth.login"])),
        )
        .detector_for_pack(PackId::new("a").unwrap(), arc(heavy))
        .detector_for_pack(
            PackId::new("a").unwrap(),
            arc(Toy::new("a-two", &["auth.login"])),
        )
        .build()
        .unwrap(),
    );
    let processors: Vec<Arc<dyn sfd_core::EventProcessor>> = vec![stage.clone()];
    let mut pipeline = sfd_core::EventPipeline::new(
        config,
        stream,
        s.clone(),
        shared.clone(),
        processors,
        metrics.clone(),
    )
    .await
    .unwrap();
    let e = event_from("src", 0, 0, Classification::Internal).event;
    sink.accept(EventBatch {
        source_id: e.source_id.clone(),
        events: vec![e],
        position: None,
    })
    .await
    .unwrap();
    pipeline.run_until_idle(10).await.unwrap();
    let gaps = metrics.coverage_health().gaps;
    assert!(
        gaps.keys().any(|k| k.contains("plugin/a-two")),
        "core recorded the skipped unit: {gaps:?}"
    );
    assert!(
        !gaps.keys().any(|k| k.ends_with("/*")),
        "the whole stage was not skipped: {gaps:?}"
    );
    let ids: Vec<String> = all_observations(&s, &tenant())
        .await
        .iter()
        .map(|o| o.detector_id.to_string())
        .collect();
    assert!(ids.contains(&"b-one".to_owned()));
}
