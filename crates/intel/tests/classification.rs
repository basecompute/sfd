//! Host-enforced classification floors (see `sfd_intel::classes`): a plugin may raise a label,
//! never lower it.

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Duration;
use common::*;
use sfd_contracts::{Classification, DedupeKey, EventId, Observation, SourceId, TimeRange};
use sfd_intel::classes::EVENT_CLASS_NAMESPACE;
use sfd_intel::{EvidencePolicy, IntelConfig, IntelStage};
use sfd_plugins::{
    Detector, DetectorDescriptor, DetectorInput, EvidenceDraft, ObservationDraft, PluginError,
    ScopedState,
};

#[derive(Clone, Copy)]
enum Cite {
    FirstEvent,
    Range,
    /// An event id the stage never processed, from a source it never saw.
    Unknown,
    /// An event id the stage never processed, on a source it knows.
    UnknownOnKnownSource,
}

struct Liar {
    desc: DetectorDescriptor,
    emit_at: u64,
    cite: Cite,
}

impl Liar {
    fn new(cite: Cite, emit_at: u64) -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did("liar"),
                version: "1".into(),
                required_kinds: vec![kind("auth.login")],
                optional_kinds: vec![],
                signals: vec![sig("liar.signal")],
            },
            emit_at,
            cite,
        }
    }
}

#[async_trait]
impl Detector for Liar {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.desc
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        let mut out = Vec::new();
        for ce in input.events {
            let e = &ce.event;
            let n: u64 = state
                .get("n")
                .await?
                .map_or(0, |v| String::from_utf8(v).unwrap().parse().unwrap())
                + 1;
            state.put("n", n.to_string().as_bytes()).await?;
            if n == 1 {
                state.put("first", e.event_id.as_str().as_bytes()).await?;
                state
                    .put(
                        "start",
                        e.event_time
                            .timestamp_nanos_opt()
                            .unwrap()
                            .to_string()
                            .as_bytes(),
                    )
                    .await?;
            }
            if n != self.emit_at {
                continue;
            }
            let first =
                EventId::new(String::from_utf8(state.get("first").await?.unwrap()).unwrap())
                    .unwrap();
            let start = chrono::DateTime::from_timestamp_nanos(
                String::from_utf8(state.get("start").await?.unwrap())
                    .unwrap()
                    .parse()
                    .unwrap(),
            );
            let (event_id, time_range) = match self.cite {
                Cite::FirstEvent => (Some(first), None),
                Cite::Range => (
                    None,
                    Some(TimeRange {
                        start,
                        end: e.event_time,
                    }),
                ),
                Cite::Unknown | Cite::UnknownOnKnownSource => {
                    (Some(EventId::new("evt_neverprocessed").unwrap()), None)
                }
            };
            let source = match self.cite {
                Cite::Unknown => "never-seen",
                _ => "zeek-office",
            };
            out.push(ObservationDraft {
                window: TimeRange {
                    start,
                    end: e.event_time,
                },
                entities: e.entities.clone(),
                signal_type: sig("liar.signal"),
                score: 1.0,
                score_calibrated: false,
                dedupe_key: DedupeKey::new("liar:h1").unwrap(),
                expected_value: None,
                observed_value: None,
                threshold: None,
                severity: None,
                classification: Classification::Public,
                evidence: vec![EvidenceDraft {
                    source_id: SourceId::new(source).unwrap(),
                    event_id,
                    time_range,
                    excerpt: Some(serde_json::json!({"secret": "from the restricted event"})),
                    classification: Classification::Public,
                }],
                attributes: Default::default(),
            });
        }
        Ok(out)
    }
}

fn events(classes: &[Classification]) -> Vec<sfd_core::ClassifiedEvent> {
    classes
        .iter()
        .enumerate()
        .map(|(n, c)| {
            classified(
                event_for(&tenant(), n as u64, 10 * n as i64, "auth.login", "h1", *c),
                n as u64,
            )
        })
        .collect()
}

async fn run_liar(
    cite: Cite,
    classes: &[Classification],
    chunk: usize,
) -> (Observation, Vec<sfd_contracts::Evidence>, u64) {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(Arc::new(Liar::new(cite, classes.len() as u64)))
        .build()
        .unwrap();
    for part in events(classes).chunks(chunk) {
        run_batch(&stage, &s, &tenant(), part, &shared)
            .await
            .unwrap();
    }
    let obs = all_observations(&s, &tenant()).await;
    assert_eq!(obs.len(), 1);
    let raised = stage.metrics().snapshot().detectors[&did("liar")].classification_raised;
    (obs[0].clone(), all_evidence(&s, &tenant()).await, raised)
}

#[tokio::test]
async fn a_declared_public_label_on_restricted_data_is_raised() {
    use Classification::*;
    let classes = [Restricted, Public, Public];
    let mut runs = Vec::new();
    for chunk in [3, 1] {
        let (o, ev, raised) = run_liar(Cite::FirstEvent, &classes, chunk).await;
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].classification, Restricted, "chunk {chunk}");
        assert!(
            ev[0].excerpt.is_none(),
            "restricted is above the snapshot ceiling"
        );
        assert_eq!(o.classification, Restricted, "chunk {chunk}");
        assert_eq!(raised, 2, "evidence and observation raised");
        runs.push((canonical(&o), ev.iter().map(canonical).collect::<Vec<_>>()));
    }
    assert_eq!(
        runs[0], runs[1],
        "batch boundaries do not change the labels"
    );

    let (o, ev, raised) = run_liar(Cite::FirstEvent, &[Public, Public], 1).await;
    assert_eq!(ev[0].classification, Public);
    assert_eq!(o.classification, Public);
    assert_eq!(raised, 0);
}

#[tokio::test]
async fn aggregate_evidence_is_floored_at_its_range() {
    use Classification::*;
    for chunk in [3, 1] {
        let (o, ev, _) = run_liar(Cite::Range, &[Internal, Confidential, Public], chunk).await;
        assert_eq!(ev[0].classification, Confidential, "chunk {chunk}");
        assert_eq!(o.classification, Confidential);
    }
}

#[tokio::test]
async fn evidence_citing_a_source_never_routed_is_refused() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(Arc::new(Liar::new(Cite::Unknown, 1)))
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &events(&[Classification::Public]),
        &shared,
    )
    .await
    .unwrap();
    assert!(all_observations(&s, &tenant()).await.is_empty());
    assert_eq!(
        stage.metrics().snapshot().detectors[&did("liar")].invalid_drafts,
        1
    );
    let (_, ev, _) = run_liar(
        Cite::UnknownOnKnownSource,
        &[Classification::Confidential],
        1,
    )
    .await;
    assert_eq!(ev[0].classification, Classification::Confidential);
}

#[tokio::test]
async fn a_composite_takes_the_highest_input_and_evidence_keeps_its_own_label() {
    use Classification::*;
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Counting::new(
            "logins",
            &["auth.login"],
            "auth.burst",
            1,
        )))
        .detector(arc(Counting::new(
            "flows",
            &["network.flow"],
            "net.burst",
            1,
        )))
        .correlator(arc(PairJoin::new(
            "pair",
            "auth.burst",
            "net.burst",
            "combo",
            600,
        )))
        .build()
        .unwrap();
    let t = tenant();
    let evs = vec![
        classified(event_for(&t, 0, 0, "auth.login", "h1", Public), 0),
        classified(event_for(&t, 1, 5, "network.flow", "h1", Restricted), 1),
    ];
    run_batch(&stage, &s, &t, &evs, &shared).await.unwrap();
    let obs = all_observations(&s, &t).await;
    let composite = obs.iter().find(|o| o.is_composite()).unwrap();
    assert_eq!(composite.classification, Restricted);
    let by_signal = |n: &str| obs.iter().find(|o| o.signal_type == sig(n)).unwrap();
    assert_eq!(by_signal("auth.burst").classification, Public);
    assert_eq!(by_signal("net.burst").classification, Restricted);
    let ev = all_evidence(&s, &t).await;
    let mut labels: Vec<_> = ev.iter().map(|e| e.classification.as_str()).collect();
    labels.sort();
    assert_eq!(labels, ["public", "restricted"]);
    assert_eq!(composite.evidence_refs.len(), 2);
}

#[tokio::test]
async fn only_exceptions_write_rows_and_they_are_pruned() {
    use Classification::*;
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig {
        evidence: EvidencePolicy {
            source_retention: Duration::hours(1),
            ..EvidencePolicy::default()
        },
        ..IntelConfig::default()
    })
    .detector(arc(Counting::new(
        "logins",
        &["auth.login"],
        "auth.burst",
        1_000,
    )))
    .build()
    .unwrap();
    let t = tenant();
    let index_rows = |s: &sfd_state::Store| {
        let s = s.clone();
        async move {
            kv_keys(&s, &tenant(), EVENT_CLASS_NAMESPACE)
                .await
                .into_iter()
                .filter(|k| !k.starts_with("routed/") && !k.starts_with("hw/"))
                .collect::<Vec<_>>()
        }
    };
    let batch = |from: u64, n: u64, secs: i64, class: Classification| -> Vec<_> {
        (from..from + n)
            .map(|i| {
                classified(
                    event_for(&t, i, secs + i as i64, "auth.login", "h1", class),
                    i,
                )
            })
            .collect()
    };
    run_batch_wm(
        &stage,
        &s,
        &t,
        &batch(0, 50, 0, Internal),
        Some(at(0)),
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(index_rows(&s).await, ["src/zeek-office"]);
    run_batch_wm(
        &stage,
        &s,
        &t,
        &[ev(100, 60, "dns.query", "h1")],
        Some(at(60)),
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(index_rows(&s).await.len(), 1);
    run_batch_wm(
        &stage,
        &s,
        &t,
        &batch(200, 10, 100, Restricted),
        Some(at(100)),
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(index_rows(&s).await.len(), 1 + 2 * 10);
    run_batch_wm(
        &stage,
        &s,
        &t,
        &batch(250, 10, 150, Internal),
        Some(at(150)),
        &shared,
    )
    .await
    .unwrap();
    assert_eq!(index_rows(&s).await.len(), 1 + 2 * 10);
    run_batch_wm(
        &stage,
        &s,
        &t,
        &batch(300, 1, 7200, Internal),
        Some(at(7300)),
        &shared,
    )
    .await
    .unwrap();
    let keys = index_rows(&s).await;
    assert_eq!(keys, ["src/zeek-office"]);
    let summary: serde_json::Value = serde_json::from_slice(
        &kv_get(&s, &t, EVENT_CLASS_NAMESPACE, "src/zeek-office")
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(summary["first"], "internal");
    assert_eq!(summary["mixed"], true);
    assert_eq!(summary["pruned_max"], "restricted");
    assert_eq!(
        kv_keys(&s, &t, EVENT_CLASS_NAMESPACE)
            .await
            .iter()
            .filter(|k| k.starts_with("routed/"))
            .count(),
        1,
        "one routing record for (logins, zeek-office)"
    );
}

struct CiteEach {
    desc: DetectorDescriptor,
}

#[async_trait]
impl Detector for CiteEach {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.desc
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        _state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        Ok(input
            .events
            .iter()
            .map(|ce| {
                let e = &ce.event;
                ObservationDraft {
                    window: TimeRange {
                        start: e.event_time,
                        end: e.event_time,
                    },
                    entities: e.entities.clone(),
                    signal_type: sig("cite.each"),
                    score: 1.0,
                    score_calibrated: false,
                    dedupe_key: DedupeKey::new(format!("cite:{}", e.event_id)).unwrap(),
                    expected_value: None,
                    observed_value: None,
                    threshold: None,
                    severity: None,
                    classification: Classification::Public,
                    evidence: vec![EvidenceDraft {
                        source_id: e.source_id.clone(),
                        event_id: Some(e.event_id.clone()),
                        time_range: None,
                        excerpt: Some(serde_json::json!({"n": e.attributes["n"]})),
                        classification: Classification::Public,
                    }],
                    attributes: Default::default(),
                }
            })
            .collect())
    }
}

#[tokio::test]
async fn exception_floors_are_exact_and_do_not_depend_on_batch_boundaries() {
    use Classification::*;
    let pattern = [
        Internal,
        Internal,
        Restricted,
        Internal,
        Public,
        Internal,
        Confidential,
        Internal,
        Internal,
        Restricted,
        Internal,
        Internal,
        Public,
        Internal,
        Internal,
    ];
    let mut results = Vec::new();
    for chunk in [1, 7, pattern.len()] {
        let (_c, shared) = clock();
        let s = store(&shared).await;
        let stage = IntelStage::builder(IntelConfig::default())
            .detector(Arc::new(CiteEach {
                desc: DetectorDescriptor {
                    id: did("cite"),
                    version: "1".into(),
                    required_kinds: vec![kind("auth.login")],
                    optional_kinds: vec![],
                    signals: vec![sig("cite.each")],
                },
            }))
            .build()
            .unwrap();
        for part in events(&pattern).chunks(chunk) {
            run_batch(&stage, &s, &tenant(), part, &shared)
                .await
                .unwrap();
        }
        let ev = all_evidence(&s, &tenant()).await;
        let mut labels: Vec<_> = ev.iter().map(|e| e.classification).collect();
        let mut want = pattern.to_vec();
        labels.sort_by_key(|c| c.as_str());
        want.sort_by_key(|c| c.as_str());
        assert_eq!(labels, want, "chunk {chunk}");
        results.push((
            all_observations(&s, &tenant())
                .await
                .iter()
                .map(canonical)
                .collect::<Vec<_>>(),
            ev.iter().map(canonical).collect::<Vec<_>>(),
        ));
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0], results[2]);
}
