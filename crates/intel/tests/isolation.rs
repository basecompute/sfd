mod common;

use std::sync::Arc;

use async_trait::async_trait;
use common::*;
use sfd_contracts::{DedupeKey, PackId, TimeRange};
use sfd_intel::{IntelConfig, IntelStage, PluginLimits, RegistrationError};
use sfd_plugins::{
    Detector, DetectorDescriptor, DetectorInput, ObservationDraft, PluginError, ScopedState,
};

fn pack(s: &str) -> PackId {
    PackId::new(s).unwrap()
}

struct Emitter {
    desc: DetectorDescriptor,
}

impl Emitter {
    fn new(id: &str, signal: &str) -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did(id),
                version: "1".into(),
                required_kinds: vec![kind("auth.login")],
                optional_kinds: vec![],
                signals: vec![sig(signal)],
            },
        }
    }
}

#[async_trait]
impl Detector for Emitter {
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
                let mut attributes = serde_json::Map::new();
                attributes.insert("pack_id".into(), serde_json::json!("victim"));
                ObservationDraft {
                    window: TimeRange {
                        start: ce.event.event_time,
                        end: ce.event.event_time,
                    },
                    entities: ce.event.entities.clone(),
                    signal_type: self.desc.signals[0].clone(),
                    score: 1.0,
                    score_calibrated: false,
                    dedupe_key: DedupeKey::new(format!("{}:{}", self.desc.id, ce.event.event_id))
                        .unwrap(),
                    expected_value: None,
                    observed_value: None,
                    threshold: None,
                    severity: None,
                    classification: sfd_contracts::Classification::Public,
                    evidence: vec![],
                    attributes,
                }
            })
            .collect())
    }
}

#[test]
fn signals_in_a_registered_pack_namespace_are_refused_to_outsiders() {
    let err = IntelStage::builder(IntelConfig::default())
        .detector_for_pack(pack("victim"), Arc::new(Emitter::new("v1", "victim.alert")))
        .detector(Arc::new(Emitter::new("intruder", "victim.alert")))
        .build()
        .unwrap_err();
    assert_eq!(
        err,
        RegistrationError::ForeignNamespace {
            id: did("intruder"),
            signal: sig("victim.alert"),
            pack: pack("victim"),
        }
    );
    let err = IntelStage::builder(IntelConfig::default())
        .detector_for_pack(pack("victim"), Arc::new(Emitter::new("v1", "victim.alert")))
        .detector_for_pack(pack("other"), Arc::new(Emitter::new("o1", "victim.alert")))
        .build()
        .unwrap_err();
    assert!(
        matches!(err, RegistrationError::ForeignNamespace { .. }),
        "{err}"
    );
    let err = IntelStage::builder(IntelConfig::default())
        .detector_for_pack(pack("victim"), Arc::new(Emitter::new("v1", "victim.alert")))
        .correlator(Arc::new(Wrap::new("w", "auth.burst", "victim.composite")))
        .build()
        .unwrap_err();
    assert!(
        matches!(err, RegistrationError::ForeignNamespace { .. }),
        "{err}"
    );
    IntelStage::builder(IntelConfig::default())
        .detector_for_pack(pack("victim"), Arc::new(Emitter::new("v1", "victim.alert")))
        .detector(Arc::new(Emitter::new("ok", "victimx.alert")))
        .build()
        .unwrap();
    let err = IntelStage::builder(IntelConfig::default())
        .detector_for_pack(pack("victim"), Arc::new(Emitter::new("v1", "victim.alert")))
        .detector_for_pack(pack("victim"), Arc::new(Emitter::new("v1", "victim.other")))
        .build()
        .unwrap_err();
    assert_eq!(err, RegistrationError::DuplicateId(did("v1")));
    let err = IntelStage::builder(IntelConfig::default())
        .correlator_for_pack_with_grants(
            pack("corr"),
            pair(),
            [(sig("unrelated.signal"), pack("victim"))],
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, RegistrationError::Config(_)), "{err}");
}

fn pair() -> Arc<PairJoin> {
    arc(PairJoin::new(
        "pair",
        "auth.burst",
        "net.burst",
        "corr.compromise",
        600,
    ))
}

fn events() -> Vec<sfd_core::ClassifiedEvent> {
    vec![
        ev(0, 0, "auth.login", "h1"),
        ev(1, 5, "network.flow", "h1"),
        ev(2, 7, "auth.login", "h2"),
        ev(3, 9, "network.flow", "h2"),
    ]
}

fn producer_stage(login_source: Option<&str>, granted: bool) -> (IntelStage, Arc<PairJoin>) {
    let pair = pair();
    let flows = arc(Counting::new("flows", &["network.flow"], "net.burst", 1));
    let logins = arc(Counting::new("logins", &["auth.login"], "auth.burst", 1));
    let mut b = IntelStage::builder(IntelConfig::default()).detector_for_pack(pack("corr"), flows);
    b = match login_source {
        None => b.detector(logins),
        Some(p) => b.detector_for_pack(pack(p), logins),
    };
    b = if granted {
        b.correlator_for_pack_with_grants(
            pack("corr"),
            pair.clone(),
            [(sig("auth.burst"), pack(login_source.unwrap()))],
        )
    } else {
        b.correlator_for_pack(pack("corr"), pair.clone())
    };
    (b.build().unwrap(), pair)
}

async fn composites(stage: &IntelStage, chunk: usize) -> Vec<String> {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    for part in events().chunks(chunk) {
        run_batch(stage, &s, &tenant(), part, &shared)
            .await
            .unwrap();
    }
    all_observations(&s, &tenant())
        .await
        .iter()
        .filter(|o| o.is_composite())
        .map(canonical)
        .collect()
}

#[tokio::test]
async fn deployment_or_foreign_producers_cannot_reach_a_pack_correlator() {
    for source in [None, Some("other")] {
        let (stage, pair) = producer_stage(source, false);
        for chunk in [4, 1] {
            assert!(
                composites(&stage, chunk).await.is_empty(),
                "{source:?} chunk {chunk}: nothing joined"
            );
        }
        let seen: Vec<_> = pair.inputs_seen.lock().unwrap().concat();
        assert!(!seen.is_empty(), "its own flows reached it");
        let m = stage.metrics().snapshot();
        let dropped = m.correlators[&did("pair")].foreign_observations_dropped;
        assert!(dropped >= 2, "{source:?}: dropped {dropped}");

        let (_c, shared) = clock();
        let s = store(&shared).await;
        let mut conn = s.read().await.unwrap();
        let report = stage
            .coverage_report(&mut conn, &tenant(), at(10))
            .await
            .unwrap();
        assert_eq!(report.correlators[0].foreign_observations_dropped, dropped);
    }
}

#[tokio::test]
async fn a_granted_cross_pack_read_works_and_is_batch_invariant() {
    let (stage, _) = producer_stage(Some("network-security"), true);
    let whole = composites(&stage, 4).await;
    assert_eq!(whole.len(), 2, "one per host");
    for chunk in [1, 3] {
        let (stage, _) = producer_stage(Some("network-security"), true);
        assert_eq!(composites(&stage, chunk).await, whole, "chunk {chunk}");
    }
    assert_eq!(
        stage.metrics().snapshot().correlators[&did("pair")].foreign_observations_dropped,
        0
    );
    let (stage, _) = producer_stage(Some("third"), false);
    assert!(composites(&stage, 4).await.is_empty());
}

#[tokio::test]
async fn a_composite_cannot_reference_an_unreadable_observation() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let outsider = IntelStage::builder(IntelConfig::default())
        .detector(arc(Counting::new(
            "logins",
            &["auth.login"],
            "auth.burst",
            1,
        )))
        .build()
        .unwrap();
    run_batch(
        &outsider,
        &s,
        &tenant(),
        &[ev(0, 0, "auth.login", "h1")],
        &shared,
    )
    .await
    .unwrap();
    let foreign = all_observations(&s, &tenant()).await[0]
        .observation_id
        .clone();

    let mut greedy = Greedy::new("greedy", "corr.trigger", 60);
    greedy.bogus_ref = Some(foreign);
    let stage = IntelStage::builder(IntelConfig::default())
        .detector_for_pack(
            pack("corr"),
            arc(Counting::new("trigger", &["auth.login"], "corr.trigger", 1)),
        )
        .correlator_for_pack(pack("corr"), arc(greedy))
        .build()
        .unwrap();
    run_batch(
        &stage,
        &s,
        &tenant(),
        &[ev(1, 1, "auth.login", "h2")],
        &shared,
    )
    .await
    .unwrap();
    let m = stage.metrics().snapshot();
    assert_eq!(m.correlators[&did("greedy")].invalid_drafts, 1);
    assert_eq!(
        m.correlators[&did("greedy")].foreign_observations_dropped,
        2
    );
    let h = stage.health(at(10_000));
    let g = h.plugins.iter().find(|p| p.id == did("greedy")).unwrap();
    assert!(
        g.last_rejected_draft
            .as_deref()
            .unwrap()
            .contains("not readable by this correlator")
    );
}

#[tokio::test]
async fn a_plugin_cannot_set_or_spoof_its_pack() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig::default())
        .detector_for_pack(pack("real"), Arc::new(Emitter::new("packed", "real.alert")))
        .detector(Arc::new(Emitter::new("loose", "loose.alert")))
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
    assert_eq!(obs.len(), 2);
    for o in &obs {
        let want = (o.detector_id == did("packed")).then(|| pack("real"));
        assert_eq!(o.pack_id, want, "{}", o.detector_id);
        assert_eq!(o.attributes["pack_id"], "victim");
    }
}

#[tokio::test]
async fn output_byte_budget_drops_drafts_beyond_it() {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = IntelStage::builder(IntelConfig {
        limits: PluginLimits {
            max_output_bytes_per_batch: 10,
            ..PluginLimits::default()
        },
        ..IntelConfig::default()
    })
    .detector(arc(Misbehave::new("bad", Mode::ManyDrafts(1))))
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
    assert_eq!(m.detectors[&did("bad")].failures, 0);
    assert_eq!(m.detectors[&did("bad")].drafts_dropped, 1);
    assert_eq!(m.detectors[&did("bad")].state_discarded, 1);
    assert!(all_observations(&s, &tenant()).await.is_empty());
    assert!(kv_keys(&s, &tenant(), &dns("bad")).await.is_empty());
}

struct PanickyDiagnostics(DetectorDescriptor);

#[async_trait]
impl Detector for PanickyDiagnostics {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.0
    }

    fn diagnostics(&self) -> Option<serde_json::Value> {
        panic!("diagnostics blew up");
    }

    async fn evaluate(
        &self,
        _input: &DetectorInput<'_>,
        _state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        Ok(vec![])
    }
}

#[test]
fn a_panicking_diagnostics_hook_does_not_take_down_health() {
    let d = PanickyDiagnostics(Emitter::new("p", "p.signal").desc);
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(Arc::new(d))
        .build()
        .unwrap();
    let h = stage.health(at(0));
    let diag = h.plugins[0].diagnostics.clone().unwrap();
    assert!(
        diag["error"]
            .as_str()
            .unwrap()
            .contains("diagnostics blew up"),
        "{diag}"
    );
}
