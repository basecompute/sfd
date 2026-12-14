mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration as StdDuration, Instant};

use async_trait::async_trait;
use chrono::{Duration, TimeZone, Utc};
use common::*;
use sfd_contracts::{Classification, DedupeKey, EventId, SourceId, TimeRange};
use sfd_intel::{BreakerConfig, BreakerState, IntelConfig, IntelStage, PluginLimits, PluginTiming};
use sfd_plugins::{
    CompositeDraft, Correlator, CorrelatorDescriptor, CorrelatorInput, Detector,
    DetectorDescriptor, DetectorInput, EvidenceDraft, ObservationDraft, ObservationLookup,
    PluginError, ScopedState,
};

#[derive(Clone)]
enum Emit {
    Valid,
    EndingAt(chrono::DateTime<Utc>),
    NanScore,
    PublicNoEvidence,
    PublicCiting {
        source: &'static str,
        event: Option<&'static str>,
    },
    EvidenceEndingAt(chrono::DateTime<Utc>),
    Key(&'static str),
}

struct Scripted {
    desc: DetectorDescriptor,
    emits: Vec<Emit>,
    delay: Option<StdDuration>,
    fail: bool,
    calls: AtomicU32,
}

impl Scripted {
    fn new(id: &str, kinds: &[&str], emits: Vec<Emit>) -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did(id),
                version: "1".into(),
                required_kinds: kinds.iter().map(|k| kind(k)).collect(),
                optional_kinds: vec![],
                signals: vec![sig("scripted.signal")],
            },
            emits,
            delay: None,
            fail: false,
            calls: AtomicU32::new(0),
        }
    }

    fn slow(mut self, d: StdDuration) -> Self {
        self.delay = Some(d);
        self
    }
}

#[async_trait]
impl Detector for Scripted {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.desc
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(d) = self.delay {
            tokio::time::sleep(d).await;
        }
        if self.fail {
            return Err(PluginError::Failed("scripted failure".into()));
        }
        state.put("seen", b"1").await?;
        let mut out = Vec::new();
        for ce in input.events {
            let e = &ce.event;
            for (i, emit) in self.emits.iter().enumerate() {
                let mut d = ObservationDraft {
                    window: TimeRange {
                        start: e.event_time,
                        end: e.event_time,
                    },
                    entities: e.entities.clone(),
                    signal_type: sig("scripted.signal"),
                    score: 1.0,
                    score_calibrated: false,
                    dedupe_key: DedupeKey::new(format!("{}:{}:{i}", self.desc.id, e.event_id))
                        .unwrap(),
                    expected_value: None,
                    observed_value: None,
                    threshold: None,
                    severity: None,
                    classification: e.classification,
                    evidence: vec![],
                    attributes: Default::default(),
                };
                match emit {
                    Emit::Valid => {}
                    Emit::Key(k) => d.dedupe_key = DedupeKey::new(*k).unwrap(),
                    Emit::EndingAt(end) => d.window.end = *end,
                    Emit::NanScore => d.score = f64::NAN,
                    Emit::PublicNoEvidence => {
                        d.classification = Classification::Public;
                        d.observed_value = Some(serde_json::json!("restricted content"));
                    }
                    Emit::PublicCiting { source, event } => {
                        d.classification = Classification::Public;
                        d.evidence = vec![EvidenceDraft {
                            source_id: SourceId::new(*source).unwrap(),
                            event_id: Some(match event {
                                Some(id) => EventId::new(*id).unwrap(),
                                None => e.event_id.clone(),
                            }),
                            time_range: None,
                            excerpt: Some(serde_json::json!({"x": "restricted content"})),
                            classification: Classification::Public,
                        }];
                    }
                    Emit::EvidenceEndingAt(end) => {
                        d.evidence = vec![EvidenceDraft {
                            source_id: e.source_id.clone(),
                            event_id: None,
                            time_range: Some(TimeRange {
                                start: e.event_time,
                                end: *end,
                            }),
                            excerpt: None,
                            classification: e.classification,
                        }];
                    }
                }
                out.push(d);
            }
        }
        Ok(out)
    }
}

fn far_future() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2100, 1, 1, 0, 0, 0).unwrap()
}

fn obs_count(stage: &IntelStage, id: &str) -> sfd_intel::PluginCountersSnapshot {
    stage.metrics().snapshot().detectors[&did(id)].clone()
}

#[tokio::test]
async fn a_draft_window_ending_beyond_the_clock_is_refused_and_counted() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Scripted::new(
            "d",
            &["auth.login"],
            vec![
                Emit::Valid,
                Emit::EndingAt(far_future()),
                Emit::EndingAt(at(10_000) + Duration::minutes(10)),
                Emit::EndingAt(at(10_000) + Duration::minutes(4)),
                Emit::EvidenceEndingAt(far_future()),
            ],
        )))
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
    let obs = all_observations(&s, &tenant()).await;
    assert_eq!(obs.len(), 2, "the valid draft and the one within the skew");
    assert!(
        obs.iter()
            .all(|o| o.window.end <= at(10_000) + Duration::minutes(5))
    );
    let m = obs_count(&stage, "d");
    assert_eq!(m.future_drafts_rejected, 3);
    assert_eq!(m.invalid_drafts, 3);
    assert_eq!(m.failures, 0, "dropping drafts does not fail the batch");
    let h = stage.health(at(10_000));
    let last = h.plugins[0].last_rejected_draft.clone().unwrap();
    assert!(last.contains("beyond"), "{last}");

    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .max_future_skew(Duration::hours(1))
        .detector(arc(Scripted::new(
            "d",
            &["auth.login"],
            vec![Emit::EndingAt(at(10_000) + Duration::minutes(10))],
        )))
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
    assert_eq!(all_observations(&s, &tenant()).await.len(), 1);
}

struct FutureComposite(CorrelatorDescriptor, chrono::DateTime<Utc>);

#[async_trait]
impl Correlator for FutureComposite {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.0
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        _lookup: &mut dyn ObservationLookup,
        _state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        Ok(input
            .observations
            .iter()
            .map(|o| CompositeDraft {
                observation_refs: vec![o.observation_id.clone()],
                join_confidence: 1.0,
                window: TimeRange {
                    start: o.window.start,
                    end: self.1,
                },
                entities: o.entities.clone(),
                signal_type: sig("future.out"),
                score: 1.0,
                dedupe_key: DedupeKey::new("future").unwrap(),
                severity: None,
                attributes: Default::default(),
            })
            .collect())
    }
}

#[tokio::test]
async fn a_composite_window_ending_beyond_the_clock_is_refused() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Scripted::new("d", &["auth.login"], vec![Emit::Valid])))
        .correlator(arc(FutureComposite(
            CorrelatorDescriptor {
                id: did("fc"),
                version: "1".into(),
                input_signals: vec![sig("scripted.signal")],
                output_signals: vec![sig("future.out")],
                max_lookback: Duration::minutes(5),
            },
            far_future(),
        )))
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
    assert!(
        all_observations(&s, &tenant())
            .await
            .iter()
            .all(|o| !o.is_composite())
    );
    let m = stage.metrics().snapshot().correlators[&did("fc")].clone();
    assert_eq!(m.future_drafts_rejected, 1);
    assert_eq!(m.failures, 0);
}

#[tokio::test]
async fn one_invalid_draft_is_dropped_and_the_rest_kept_and_the_breaker_stays_closed() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Scripted::new(
            "d",
            &["auth.login"],
            vec![Emit::Valid, Emit::NanScore],
        )))
        .build()
        .unwrap();
    for n in 0..5 {
        run_batch(
            &stage,
            &s,
            &tenant(),
            &[ev(n, n as i64, "auth.login", "h1")],
            &shared,
        )
        .await
        .unwrap();
    }
    assert_eq!(all_observations(&s, &tenant()).await.len(), 5);
    let m = obs_count(&stage, "d");
    assert_eq!(m.invalid_drafts, 5);
    assert_eq!(m.failures, 0);
    assert_eq!(m.skipped_batches, 0);
    assert!(
        kv_get(&s, &tenant(), &dns_v("d", "1"), "seen")
            .await
            .is_none()
    );
    assert_eq!(m.state_discarded, 5);
    let h = stage.health(at(10_000));
    assert!(
        h.plugins[0]
            .breakers
            .iter()
            .all(|b| b.state == BreakerState::Closed)
    );
    assert!(
        h.plugins[0]
            .last_rejected_draft
            .as_deref()
            .unwrap()
            .contains("not finite")
    );
}

#[tokio::test]
async fn drafts_beyond_the_budget_are_dropped_not_the_batch() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig {
        limits: PluginLimits {
            max_drafts_per_batch: 3,
            ..PluginLimits::default()
        },
        ..IntelConfig::default()
    })
    .detector(arc(Scripted::new(
        "d",
        &["auth.login"],
        vec![Emit::Valid; 5],
    )))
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
    let m = obs_count(&stage, "d");
    assert_eq!(m.drafts_dropped, 2);
    assert_eq!(m.failures, 0);
}

#[tokio::test]
async fn the_breaker_cool_off_grows_with_repeated_trips() {
    let (clock, shared) = clock();
    let s = store(&shared).await;
    let mut d = Scripted::new("d", &["auth.login"], vec![Emit::Valid]);
    d.fail = true;
    let stage = IntelStage::builder(IntelConfig {
        breaker: BreakerConfig {
            failure_threshold: 2,
            cooldown: Duration::seconds(30),
            max_cooldown: Duration::seconds(100),
        },
        ..IntelConfig::default()
    })
    .detector(arc(d))
    .build()
    .unwrap();
    for _ in 0..2 {
        run_batch(
            &stage,
            &s,
            &tenant(),
            &[ev(0, 0, "auth.login", "h1")],
            &shared,
        )
        .await
        .unwrap();
    }
    let open_until =
        |stage: &IntelStage| stage.health(clock_now(&clock)).plugins[0].breakers[0].open_until;
    let first = open_until(&stage).unwrap();
    assert_eq!(first, clock_now(&clock) + Duration::seconds(30));
    clock.advance_by(Duration::seconds(31));
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(1, 1, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(
        open_until(&stage).unwrap(),
        clock_now(&clock) + Duration::seconds(60)
    );
    clock.advance_by(Duration::seconds(61));
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(2, 2, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(
        open_until(&stage).unwrap(),
        clock_now(&clock) + Duration::seconds(100)
    );
}

fn clock_now(c: &sfd_contracts::ManualClock) -> chrono::DateTime<Utc> {
    sfd_contracts::Clock::now(c)
}

fn dns_v(id: &str, version: &str) -> String {
    sfd_intel::detector_namespace(&did(id), version)
}

fn restricted_event(n: u64) -> sfd_core::ClassifiedEvent {
    classified(
        event_for(
            &tenant(),
            n,
            n as i64,
            "auth.login",
            "h1",
            Classification::Restricted,
        ),
        n,
    )
}

fn open_event(n: u64) -> sfd_core::ClassifiedEvent {
    let mut e = event_for(
        &tenant(),
        n,
        n as i64,
        "dns.query",
        "h1",
        Classification::Public,
    );
    e.source_id = SourceId::new("open-src").unwrap();
    e.event_id = EventId::new(format!("evt_open{n}")).unwrap();
    classified(e, n)
}

fn w2_stage(emit: Emit) -> IntelStage {
    IntelStage::builder(IntelConfig::default())
        .detector(arc(Scripted::new("w", &["auth.login"], vec![emit])))
        .detector(arc(Scripted::new("dns", &["dns.query"], vec![])))
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_public_draft_without_evidence_from_restricted_input_is_restricted() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = w2_stage(Emit::PublicNoEvidence);
    run_batch(&stage, &s, &tenant(), &[restricted_event(0)], &shared)
        .await
        .unwrap();
    let obs = all_observations(&s, &tenant()).await;
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].classification, Classification::Restricted);
    run_batch(&stage, &s, &tenant(), &[restricted_event(1)], &shared)
        .await
        .unwrap();
    assert!(
        all_observations(&s, &tenant())
            .await
            .iter()
            .all(|o| o.classification == Classification::Restricted)
    );
}

#[tokio::test]
async fn evidence_citing_a_source_the_plugin_was_never_routed_is_refused() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = w2_stage(Emit::PublicCiting {
        source: "open-src",
        event: None,
    });
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[open_event(100), restricted_event(0)],
        &shared,
    )
    .await
    .unwrap();
    assert!(all_observations(&s, &tenant()).await.is_empty());
    let m = obs_count(&stage, "w");
    assert_eq!(m.invalid_drafts, 1);
    assert!(
        stage.health(at(10_000)).plugins[0]
            .last_rejected_draft
            .as_deref()
            .unwrap()
            .contains("was not routed")
    );
}

#[tokio::test]
async fn evidence_naming_the_wrong_source_for_its_event_is_refused() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Scripted::new(
            "w",
            &["auth.login"],
            vec![Emit::PublicCiting {
                source: "open-src",
                event: None,
            }],
        )))
        .build()
        .unwrap();
    let mut open = open_event(100);
    open.event.kind = kind("auth.login");
    open.event.classification = Classification::Public;
    run_batch(&stage, &s, &tenant(), &[restricted_event(0)], &shared)
        .await
        .unwrap();
    let m = obs_count(&stage, "w");
    assert_eq!(m.invalid_drafts, 1, "open-src was never routed yet");
    run_batch(&stage, &s, &tenant(), &[open, restricted_event(1)], &shared)
        .await
        .unwrap();
    let obs = all_observations(&s, &tenant()).await;
    assert_eq!(obs.len(), 1);
    assert_eq!(obs_count(&stage, "w").invalid_drafts, 2);
    assert_eq!(obs[0].classification, Classification::Restricted);
}

fn timing(ceiling_ms: u64, slow_ms: u64, trip: u32) -> PluginTiming {
    PluginTiming {
        call_ceiling: Some(StdDuration::from_millis(ceiling_ms)),
        slow_call: Some(StdDuration::from_millis(slow_ms)),
        slow_calls_to_trip: trip,
        busy_per_minute: None,
    }
}

/// A configuration whose out-of-process plugins get `timing` and a timed stage budget.
fn timed(timing: PluginTiming, stage_ms: Option<u64>) -> IntelConfig {
    IntelConfig {
        out_of_process_timing: timing,
        timed_stage_budget: sfd_intel::TimedStageBudget(stage_ms.map(StdDuration::from_millis)),
        ..IntelConfig::default()
    }
}

#[tokio::test]
async fn a_hung_plugin_is_cut_at_the_ceiling_and_its_batch_recorded_as_a_gap() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(timed(timing(200, 100, 3), None))
        .detector_out_of_process(arc(Scripted::new(
            "hung",
            &["auth.login"],
            vec![Emit::Valid],
        )
        .slow(StdDuration::from_secs(5))))
        .detector(arc(Scripted::new("ok", &["auth.login"], vec![Emit::Valid])))
        .build()
        .unwrap();
    let started = Instant::now();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert!(
        started.elapsed() < StdDuration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    let obs = all_observations(&s, &tenant()).await;
    assert_eq!(obs.len(), 1, "the other detector's observation is stored");
    let m = obs_count(&stage, "hung");
    assert_eq!(m.timeouts, 1);
    assert_eq!(m.failures, 1);
    assert!(kv_keys(&s, &tenant(), &dns_v("hung", "1")).await.is_empty());
    let mut conn = s.read().await.unwrap();
    let report = stage
        .coverage_report(&mut conn, &tenant(), at(10))
        .await
        .unwrap();
    let hung = report
        .detectors
        .iter()
        .find(|d| d.id == did("hung"))
        .unwrap();
    assert_eq!(hung.gaps.len(), 1);
    assert!(
        hung.gaps[0].reason.contains("timed out"),
        "{}",
        hung.gaps[0].reason
    );
    assert_eq!(hung.gaps[0].inputs, 1);
    assert_eq!(hung.gaps[0].first_time, at(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_plugin_cannot_hold_the_writer_past_the_ceiling() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = Arc::new(
        IntelStage::builder(timed(timing(200, 100, 3), None))
            .detector_out_of_process(arc(
                Scripted::new("hung", &["auth.login"], vec![]).slow(StdDuration::from_secs(9))
            ))
            .build()
            .unwrap(),
    );
    let (st, s2, sh) = (stage.clone(), s.clone(), shared.clone());
    let batch = tokio::spawn(async move {
        run_batch(&st, &s2, &tenant(), &[ev(0, 0, "auth.login", "h1")], &sh)
            .await
            .unwrap();
    });
    tokio::time::sleep(StdDuration::from_millis(50)).await;
    let started = Instant::now();
    let tx = s.begin_write_as("intel-test").await.unwrap();
    let waited = started.elapsed();
    drop(tx);
    batch.await.unwrap();
    assert!(waited < StdDuration::from_millis(500), "waited {waited:?}");
}

#[tokio::test]
async fn slow_successful_calls_trip_the_breaker_and_skips_are_gaps() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(timed(timing(2_000, 50, 3), None))
        .detector_out_of_process(arc(Scripted::new(
            "slow",
            &["auth.login"],
            vec![Emit::Valid],
        )
        .slow(StdDuration::from_millis(100))))
        .build()
        .unwrap();
    for n in 0..4 {
        run_batch(
            &stage,
            &s,
            &tenant(),
            &[ev(n, n as i64, "auth.login", "h1")],
            &shared,
        )
        .await
        .unwrap();
    }
    let m = obs_count(&stage, "slow");
    assert_eq!(m.slow_calls, 3);
    assert_eq!(m.skipped_batches, 1, "the fourth batch is skipped");
    assert_eq!(
        all_observations(&s, &tenant()).await.len(),
        3,
        "slow results are kept"
    );
    let h = stage.health(at(10_000));
    let b = &h.plugins[0].breakers[0];
    assert_eq!(b.state, BreakerState::Open);
    assert!(b.last_error.as_deref().unwrap().contains("slow"), "{b:?}");
    assert!(h.degraded);
    let mut conn = s.read().await.unwrap();
    let report = stage
        .coverage_report(&mut conn, &tenant(), at(10))
        .await
        .unwrap();
    let gaps = &report.detectors[0].gaps;
    assert_eq!(gaps.len(), 1);
    assert!(gaps[0].reason.contains("breaker"), "{}", gaps[0].reason);
}

#[tokio::test]
async fn the_stage_time_budget_bounds_the_whole_stage() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(timed(timing(1_000, 900, 3), Some(250)))
        .detector_out_of_process(arc(Scripted::new("a", &["auth.login"], vec![Emit::Valid])
            .slow(StdDuration::from_millis(200))))
        .detector_out_of_process(arc(Scripted::new("b", &["auth.login"], vec![Emit::Valid])
            .slow(StdDuration::from_millis(200))))
        .detector_out_of_process(arc(Scripted::new("c", &["auth.login"], vec![Emit::Valid])))
        .detector(arc(Scripted::new(
            "inproc",
            &["auth.login"],
            vec![Emit::Valid],
        )
        .slow(StdDuration::from_millis(100))))
        .build()
        .unwrap();
    let started = Instant::now();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    assert!(
        started.elapsed() < StdDuration::from_millis(700),
        "{:?}",
        started.elapsed()
    );
    let b = obs_count(&stage, "b");
    assert_eq!(
        b.failures + b.skipped_batches,
        1,
        "b ran out of stage budget"
    );
    let c = obs_count(&stage, "c");
    assert_eq!(c.failures + c.skipped_batches, 1, "so did c");
    let mut conn = s.read().await.unwrap();
    let report = stage
        .coverage_report(&mut conn, &tenant(), at(10))
        .await
        .unwrap();
    let c_gaps = &report
        .detectors
        .iter()
        .find(|d| d.id == did("c"))
        .unwrap()
        .gaps;
    assert!(
        c_gaps[0].reason.contains("stage time budget"),
        "{}",
        c_gaps[0].reason
    );
    let inproc = obs_count(&stage, "inproc");
    assert_eq!(inproc.failures + inproc.skipped_batches, 0);
    assert_eq!(inproc.observations_new, 1);
}

#[tokio::test]
async fn a_plugin_cannot_choose_a_dedupe_key_in_another_plugins_space() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Scripted::new(
            "d",
            &["auth.login"],
            vec![
                Emit::Key("victim:host:h1"),
                Emit::Key("d:own:h1"),
                Emit::Key("d"),
                Emit::Key("dx:not-mine"),
            ],
        )))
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
    let mut keys: Vec<String> = all_observations(&s, &tenant())
        .await
        .iter()
        .map(|o| o.dedupe_key.to_string())
        .collect();
    keys.sort();
    assert_eq!(keys, ["d", "d:dx:not-mine", "d:own:h1", "d:victim:host:h1"]);
    assert_eq!(obs_count(&stage, "d").dedupe_keys_scoped, 2);
}

#[tokio::test]
async fn in_process_plugins_are_untimed_by_default_and_can_opt_in() {
    // With defaults, a slow in-process plugin is never cut, never counted slow and never skipped:
    // results do not depend on machine load.
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let slow = || {
        arc(Scripted::new("slow", &["auth.login"], vec![Emit::Valid])
            .slow(StdDuration::from_millis(600)))
    };
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(slow())
        .build()
        .unwrap();
    for n in 0..4 {
        run_batch(
            &stage,
            &s,
            &tenant(),
            &[ev(n, n as i64, "auth.login", "h1")],
            &shared,
        )
        .await
        .unwrap();
    }
    let m = obs_count(&stage, "slow");
    assert_eq!(
        (m.timeouts, m.slow_calls, m.skipped_batches, m.failures),
        (0, 0, 0, 0)
    );
    assert_eq!(all_observations(&s, &tenant()).await.len(), 4);
    let h = stage.health(at(10_000));
    assert!(!h.plugins[0].timed);
    assert!(!h.degraded);

    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(slow())
        .plugin_timing(did("slow"), timing(200, 100, 3))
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
    assert_eq!(obs_count(&stage, "slow").timeouts, 1);
    assert!(stage.health(at(10_000)).plugins[0].timed);

    let err = IntelStage::builder(IntelConfig::default())
        .detector(slow())
        .plugin_timing(did("nope"), timing(200, 100, 3))
        .build()
        .unwrap_err();
    assert!(
        matches!(err, sfd_intel::RegistrationError::Config(_)),
        "{err}"
    );
}
