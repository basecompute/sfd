//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::time::Duration;

use chrono::{DateTime, Utc};
use sfd_contracts::{Classification, DetectorId, Event, Observation, ObservationId, SchemaVersion};
use sfd_detection::Registry;
use sfd_detection::testing::{Feed, MemoryState, RunOutput, Split, event, run, t_ms, tenant};
use sfd_plugins::{Detector, ObservationDraft};

pub const MIN: i64 = 60_000;

pub fn det(cfg: serde_json::Value) -> Box<dyn Detector> {
    Registry::builtin()
        .create_inline(DetectorId::new("test-detector").unwrap(), &cfg)
        .unwrap_or_else(|e| panic!("config rejected: {e}"))
}

pub fn lateness() -> Duration {
    Duration::from_secs(300)
}

pub fn feed(events: Vec<Event>) -> Feed {
    Feed::from_events(events, lateness())
}

pub fn sample(kind: &str, host: &str, ms: i64, value: f64, seq: usize) -> Event {
    event(format!("{host}-{ms}-{seq}"), "src-a", kind, t_ms(ms))
        .entity("host", host)
        .attr("value", value)
        .build()
}

pub fn series(
    kind: &str,
    host: &str,
    from: i64,
    to: i64,
    per_window: usize,
    mut f: impl FnMut(i64, usize) -> f64,
) -> Vec<Event> {
    let mut out = Vec::new();
    for m in from..to {
        for i in 0..per_window {
            let ms = m * MIN + (i as i64 * MIN) / per_window as i64 + 7;
            out.push(sample(kind, host, ms, f(m, i), i));
        }
    }
    out
}

pub fn flush(kind: &str, minute: i64) -> Event {
    sample(kind, "flush-host", minute * MIN, 0.0, 0)
}

pub async fn whole(d: &dyn Detector, f: &Feed) -> RunOutput {
    run(d, f, &Split::Whole).await.expect("run")
}

pub fn ms_of(t: DateTime<Utc>) -> i64 {
    (t - sfd_detection::testing::origin()).num_milliseconds()
}

pub fn for_host<'a>(drafts: &'a [ObservationDraft], host: &str) -> Vec<&'a ObservationDraft> {
    drafts
        .iter()
        .filter(|d| d.entities.iter().any(|e| e.id.as_str() == host))
        .collect()
}

pub fn with_signal<'a>(drafts: &'a [ObservationDraft], signal: &str) -> Vec<&'a ObservationDraft> {
    drafts
        .iter()
        .filter(|d| d.signal_type.as_str() == signal)
        .collect()
}

pub fn shuffle_locally(events: &[Event], span_ms: i64, seed: u64) -> Vec<Event> {
    let mut rng = sfd_detection::testing::Rng::new(seed);
    let mut out = Vec::new();
    let mut block: Vec<Event> = Vec::new();
    let mut block_start = None;
    for e in events {
        let t = ms_of(e.event_time);
        if block_start.is_some_and(|s| t - s >= span_ms) {
            shuffle(&mut block, &mut rng);
            out.append(&mut block);
            block_start = None;
        }
        if block_start.is_none() {
            block_start = Some(t);
        }
        block.push(e.clone());
    }
    shuffle(&mut block, &mut rng);
    out.append(&mut block);
    out
}

fn shuffle(v: &mut [Event], rng: &mut sfd_detection::testing::Rng) {
    for i in (1..v.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        v.swap(i, j);
    }
}

pub fn to_observation(d: &ObservationDraft, n: usize) -> Observation {
    Observation {
        schema_version: SchemaVersion::CURRENT,
        observation_id: ObservationId::new(format!("obs_{n:04}")).unwrap(),
        tenant_id: tenant(),
        detector_id: DetectorId::new("test-detector").unwrap(),
        detector_version: "1".into(),
        window: d.window,
        entities: d.entities.clone(),
        signal_type: d.signal_type.clone(),
        score: d.score,
        score_calibrated: d.score_calibrated,
        evidence_refs: vec![],
        dedupe_key: d.dedupe_key.clone(),
        created_at: sfd_detection::testing::origin(),
        observation_refs: vec![],
        join_confidence: None,
        expected_value: d.expected_value.clone(),
        observed_value: d.observed_value.clone(),
        threshold: d.threshold.clone(),
        severity: d.severity,
        pack_id: None,
        classification: d.classification,
        attributes: d.attributes.clone(),
    }
}

pub fn class_of(e: Event, c: Classification) -> Event {
    let mut e = e;
    e.classification = c;
    e
}

pub fn state_keys(s: &MemoryState, prefix: &str) -> usize {
    s.count_prefix(prefix)
}

pub fn check_drafts(drafts: &[ObservationDraft]) {
    for d in drafts {
        assert!(d.window.start <= d.window.end, "window ordered");
        assert!(d.score.is_finite(), "finite score");
        assert!(!d.evidence.is_empty(), "evidence attached: {d:?}");
        assert!(!d.entities.is_empty(), "entities attached");
        for e in &d.evidence {
            if let Some(r) = e.time_range {
                assert!(r.start <= r.end);
            }
        }
    }
}
