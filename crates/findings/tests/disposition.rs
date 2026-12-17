mod common;

use common::*;
use serde_json::json;
use sfd_contracts::finding::{
    Disposition, DispositionBasis, DispositionClearReason, DispositionKind, DispositionSource,
    DispositionState, FindingPriority, FindingUpdate, RevisionActor,
};
use sfd_contracts::{
    AnalysisState, Finding, FindingId, FindingStatus, ManualClock, Observation, Severity,
    SignalType, SourceId, StageId,
};
use sfd_findings::disposition::{minute_of_day, to_milli};
use sfd_findings::{
    DISPOSITION_REFUSED_ERROR, DispositionAction, FindingEngine, FindingOps, LifecycleError,
    Outcome, RoutingPolicy, SinkRoute, UpdateOptions, apply_update_in_with, read_ledger,
};
use sfd_plugins::FindingEventType;
use sfd_state::{AuditFilter, AuditLog, Findings, Store};

const KEY: &str = "ns:vol:host_042";

fn model() -> RevisionActor {
    RevisionActor::ModelStage {
        stage: StageId::new("triage").unwrap(),
        model: Some("local/small".into()),
    }
}

fn source() -> DispositionSource {
    DispositionSource {
        stage: StageId::new("triage").unwrap(),
        model: Some("local/small".into()),
        investigation_id: None,
    }
}

fn recurrence(o: &Observation, peer: Option<&str>) -> Disposition {
    Disposition {
        kind: DispositionKind::LikelyBenign,
        state: DispositionState::Active,
        basis: DispositionBasis::Recurrence {
            signal_type: o.signal_type.clone(),
            prior_occurrences: 14,
            distinct_days: 14,
            days_at_same_time_of_day: 14,
            minute_of_day: minute_of_day(o.window.start),
            time_of_day_tolerance_minutes: 60,
            peer: peer.map(str::to_owned),
            magnitude_median_milli: Some(to_milli(10_485_760.0)),
            magnitude_factor_milli: 2000,
            first_prior_at: None,
            last_prior_at: None,
        },
        recommended_by: source(),
        fact_ref: "k1".into(),
        set_at: t0(),
        confirmed: None,
        cleared: None,
    }
}

fn change(start_min: i64, end_min: i64) -> Disposition {
    Disposition {
        basis: DispositionBasis::ChangeRecord {
            change_id: "CHG-1".into(),
            change_kind: "deployment".into(),
            starts_at: t0() + mins(start_min),
            ends_at: t0() + mins(end_min),
            source_id: SourceId::new("ci").unwrap(),
        },
        fact_ref: "g1".into(),
        ..recurrence(&obs(1, KEY, 0), None)
    }
}

async fn created(
    store: &Store,
    clock: &ManualClock,
    e: &FindingEngine,
    o: Observation,
) -> FindingId {
    match &run(e, store, clock, &[o]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    }
}

async fn finding(store: &Store, id: &FindingId) -> Finding {
    let mut c = store.read().await.unwrap();
    Findings::get(&mut c, &tenant(), id).await.unwrap().unwrap()
}

async fn set(
    store: &Store,
    routing: &RoutingPolicy,
    id: &FindingId,
    d: Disposition,
) -> Result<Finding, LifecycleError> {
    let mut tx = store.begin_write().await.unwrap();
    let r = apply_update_in_with(
        &mut tx,
        &tenant(),
        routing,
        id,
        None,
        FindingUpdate {
            summary: Some("The same transfer ran on each of the last 14 nights.".into()),
            ..FindingUpdate::default()
        },
        Some(AnalysisState::Complete),
        model(),
        UpdateOptions {
            set_disposition: Some(d),
            ..UpdateOptions::default()
        },
    )
    .await;
    if r.is_ok() {
        tx.commit().await.unwrap();
    }
    r
}

async fn deliveries(store: &Store) -> Vec<(String, u32, String)> {
    outbox_all(store)
        .await
        .iter()
        .map(|d| (d.sink_id.to_string(), d.revision, d.event_type.clone()))
        .collect()
}

fn routes() -> RoutingPolicy {
    let strict = |id: &str, opt_in: bool| SinkRoute {
        min_severity: Severity::High,
        deliver_likely_benign: opt_in,
        ..SinkRoute::all(sink(id))
    };
    RoutingPolicy::new(vec![
        SinkRoute::all(sink("tracking")),
        strict("strict", false),
        strict("strict-opt-in", true),
    ])
    .unwrap()
}

#[tokio::test]
async fn one_write_sets_it_and_outputs_are_spared_until_it_is_cleared() {
    let (store, clock) = store().await;
    let r = routes();
    let e = FindingEngine::new(policies(POLICY), r.clone());
    let first = obs(1, KEY, 0);
    let id = created(&store, &clock, &e, first.clone()).await;
    assert_eq!(
        deliveries(&store).await,
        [("tracking".to_owned(), 1, "finding.created".to_owned())]
    );

    let f = set(&store, &r, &id, recurrence(&first, None))
        .await
        .unwrap();
    assert_eq!(f.status, FindingStatus::Open, "a disposition never closes");
    assert_eq!(f.severity, Severity::Medium, "nor lowers severity");
    assert_eq!(f.priority, FindingPriority::Low);
    assert_eq!(f.analysis_state, AnalysisState::Complete);
    let d = f.disposition.as_ref().unwrap();
    assert_eq!(d.state, DispositionState::Active);
    assert_eq!(d.recommended_by.model.as_deref(), Some("local/small"));
    let all = deliveries(&store).await;
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(
        all[1],
        (
            "tracking".to_owned(),
            f.revision,
            "finding.updated".to_owned()
        )
    );
    let again = set(&store, &r, &id, recurrence(&first, None))
        .await
        .unwrap();
    assert_eq!(again.revision, f.revision);

    // Outputs are spared only once an operator confirms: a model's recommendation alone never
    // silences one.
    FindingOps::new(store.clone(), r.clone())
        .disposition(
            &tenant(),
            &id,
            f.revision,
            DispositionAction::Confirm,
            "user:u1",
        )
        .await
        .unwrap();
    assert_eq!(deliveries(&store).await.len(), 3);

    clock.advance_by(mins(10));
    run(&e, &store, &clock, &[obs(2, KEY, 6)]).await;
    flush_all(&e, &store, &clock).await;
    assert!(finding(&store, &id).await.disposition_in_force());
    assert_eq!(deliveries(&store).await.len(), 3, "updates are withheld");

    clock.advance_by(mins(10));
    run(
        &e,
        &store,
        &clock,
        &[with_severity(obs(3, KEY, 12), Severity::High)],
    )
    .await;
    let f = finding(&store, &id).await;
    assert_eq!(f.severity, Severity::High);
    assert!(f.disposition_in_force());
    let all = deliveries(&store).await;
    assert_eq!(
        all[3..],
        [(
            "strict-opt-in".to_owned(),
            f.revision,
            "finding.created".to_owned()
        )],
        "{all:?}"
    );

    clock.advance_by(mins(600));
    let out = run(&e, &store, &clock, &[obs(4, KEY, 400)]).await;
    let f = finding(&store, &id).await;
    assert!(matches!(out[0], Outcome::Updated(..)), "{out:?}");
    assert!(!f.disposition_in_force());
    assert_eq!(f.priority, FindingPriority::Normal);
    assert_eq!(f.status, FindingStatus::Open);
    let d = f.disposition.as_ref().unwrap();
    assert_eq!(d.state, DispositionState::Cleared);
    let c = d.cleared.as_ref().unwrap();
    assert_eq!(c.reason, DispositionClearReason::TimeOfDayOutOfRange);
    assert!(c.detail.as_deref().unwrap().contains("obs_00000004"));
    let all = deliveries(&store).await;
    let cleared: Vec<_> = all.iter().filter(|d| d.1 == f.revision).collect();
    assert_eq!(cleared.len(), 3, "{all:?}");
    assert!(cleared.contains(&&(
        "tracking".to_owned(),
        f.revision,
        "finding.updated".to_owned()
    )));
    assert!(cleared.contains(&&(
        "strict".to_owned(),
        f.revision,
        "finding.created".to_owned()
    )));
    let row = outbox_all(&store)
        .await
        .into_iter()
        .find(|d| d.revision == f.revision)
        .unwrap();
    assert_eq!(
        row.payload["finding"]["disposition"]["cleared"]["reason"],
        "time_of_day_out_of_range"
    );
    assert_eq!(e.metrics().dispositions_cleared, 1);

    let mut conn = store.read().await.unwrap();
    let audit = AuditLog::list_desc(
        &mut conn,
        &tenant(),
        &AuditFilter {
            action_prefix: Some("finding.disposition".into()),
            ..AuditFilter::default()
        },
        None,
        10,
    )
    .await
    .unwrap();
    let what: Vec<String> = audit
        .items
        .iter()
        .map(|a| a.detail["what"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        what.contains(&"set".to_owned()) && what.contains(&"cleared".to_owned()),
        "{what:?}"
    );
}

#[tokio::test]
async fn resolution_still_reaches_the_output_that_tracks_a_marked_finding() {
    let (store, clock) = store().await;
    let r = routing(&["tracking"]);
    let e = FindingEngine::new(policies(POLICY), r.clone());
    let first = obs(1, KEY, 0);
    let id = created(&store, &clock, &e, first.clone()).await;
    let f = set(&store, &r, &id, recurrence(&first, None))
        .await
        .unwrap();
    let ops = FindingOps::new(store.clone(), r);
    let closed = ops
        .resolve(
            &tenant(),
            &id,
            f.revision,
            RevisionActor::Operator {
                id: "user:u1".into(),
            },
        )
        .await
        .unwrap();
    let all = deliveries(&store).await;
    assert_eq!(
        all.last().unwrap(),
        &(
            "tracking".to_owned(),
            closed.revision,
            "finding.resolved".to_owned()
        )
    );
}

const POLICIES: &str = r#"
pack_id: network-security
rules:
  - id: ids
    match: {signal_types: [network.ids]}
    finding:
      type: security.ids_alert
      title: "IDS alert on {entity}"
      summary: "Signature matched."
      known_condition: true
  - id: never
    match: {signal_types: [network.never]}
    finding:
      type: security.opted_out
      title: "Opted out on {entity}"
      summary: "A rule that is never benign."
      benign_disposition: never
  - id: composite
    match: {composite: true, signal_types: [network.composite]}
    finding:
      type: security.correlated
      title: "Correlated on {entity}"
      summary: "Two signals."
  - id: monitor
    match: {composite: true, signal_types: [network.monitor]}
    finding:
      type: ops.monitor
      title: "Monitor fired on {entity}"
      summary: "A threshold with conditions."
      benign_disposition: eligible
  - id: outbound-volume
    match: {signal_types: [network.outbound.volume]}
    finding:
      type: security.suspected_data_exfiltration
      title: "Unusual outbound data transfer from {entity}"
      summary: "Outbound volume {observed} exceeds the expected {expected}."
      severity: {from_observation: {default: medium}}
"#;

fn signal(mut o: Observation, s: &str, composite: bool) -> Observation {
    o.signal_type = SignalType::new(s).unwrap();
    if composite {
        o.observation_refs = vec![sfd_contracts::ObservationId::new("obs_input1").unwrap()];
        o.join_confidence = Some(0.9);
    }
    o
}

fn mandatory(mut o: Observation) -> Observation {
    o.attributes.insert("mandatory".into(), json!(true));
    o
}

#[tokio::test]
async fn the_guard_refuses_whatever_the_caller() {
    let cases: Vec<(&str, Observation, Option<&str>)> = vec![
        ("eligible baseline detection", obs(1, "k1", 0), None),
        (
            "critical",
            with_severity(obs(1, "k2", 0), Severity::Critical),
            Some("critical_severity"),
        ),
        (
            "mandatory rule",
            mandatory(obs(1, "k3", 0)),
            Some("mandatory_rule"),
        ),
        (
            "signature / intel match",
            signal(obs(1, "k4", 0), "network.ids", false),
            Some("signature_or_intel_match"),
        ),
        (
            "rule opt-out",
            signal(obs(1, "k5", 0), "network.never", false),
            Some("never_benign_rule"),
        ),
        (
            "correlated composite",
            signal(obs(1, "k6", 0), "network.composite", true),
            Some("correlated_composite"),
        ),
        (
            "composite opted in by its rule",
            signal(obs(1, "k7", 0), "network.monitor", true),
            None,
        ),
    ];
    for (name, o, want) in cases {
        let (store, clock) = store().await;
        let r = routing(&["tracking"]);
        let e = FindingEngine::new(policies(POLICIES), r.clone());
        let id = created(&store, &clock, &e, o.clone()).await;
        let before = finding(&store, &id).await;
        let got = set(&store, &r, &id, recurrence(&o, None)).await;
        match (want, got) {
            (None, Ok(f)) => assert!(f.disposition_in_force(), "{name}"),
            (Some(code), Err(LifecycleError::Invalid(m))) => {
                assert!(
                    m.starts_with(DISPOSITION_REFUSED_ERROR) && m.ends_with(code),
                    "{name}: {m}"
                );
                assert_eq!(
                    finding(&store, &id).await,
                    before,
                    "{name}: nothing written"
                );
            }
            (w, g) => panic!("{name}: wanted {w:?}, got {g:?}"),
        }
    }

    let (store, clock) = store().await;
    let r = routing(&["tracking"]);
    let e = FindingEngine::new(policies(POLICIES), r.clone());
    let o = obs(1, "k8", 0);
    let id = created(&store, &clock, &e, o.clone()).await;
    let mut tx = store.begin_write().await.unwrap();
    let err = apply_update_in_with(
        &mut tx,
        &tenant(),
        &r,
        &id,
        None,
        FindingUpdate {
            severity: Some(sfd_contracts::finding::SeverityUpdate {
                to: Severity::Critical,
                reason: "model estimate".into(),
                evidence_refs: vec![],
            }),
            ..FindingUpdate::default()
        },
        None,
        model(),
        UpdateOptions {
            set_disposition: Some(recurrence(&o, None)),
            ..UpdateOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().ends_with("critical_severity"), "{err}");
    drop(tx);
    let ops = FindingOps::new(store.clone(), r.clone());
    ops.resolve(
        &tenant(),
        &id,
        1,
        RevisionActor::Operator {
            id: "user:u1".into(),
        },
    )
    .await
    .unwrap();
    let err = set(&store, &r, &id, recurrence(&o, None))
        .await
        .unwrap_err();
    assert!(err.to_string().ends_with("finding_closed"), "{err}");
}

fn peer(mut o: Observation, id: &str) -> Observation {
    o.entities.push(sfd_contracts::EntityRef::new(
        sfd_contracts::EntityType::new("destination").unwrap(),
        sfd_contracts::EntityId::new(id).unwrap(),
    ));
    o
}

fn magnitude(mut o: Observation, v: f64) -> Observation {
    o.observed_value = Some(json!(v));
    o
}

#[tokio::test]
async fn each_broken_rule_clears_and_a_fitting_observation_does_not() {
    use DispositionClearReason::*;
    let p = "destination:203.0.113.200";
    let day = 24 * 60;
    let cases: Vec<(&str, bool, Observation, Option<DispositionClearReason>)> = vec![
        (
            "the same again next day",
            true,
            peer(obs(2, KEY, day), "203.0.113.200"),
            None,
        ),
        (
            "within a factor of two",
            true,
            magnitude(peer(obs(2, KEY, day), "203.0.113.200"), 19_000_000.0),
            None,
        ),
        (
            "an hour off is still the same time of day",
            false,
            obs(2, KEY, day + 60),
            None,
        ),
        (
            "another destination",
            true,
            peer(obs(2, KEY, day), "198.51.100.77"),
            Some(DifferentPeer),
        ),
        (
            "no destination where one recurs",
            true,
            obs(2, KEY, day),
            Some(DifferentPeer),
        ),
        (
            "a destination where none recurred",
            false,
            peer(obs(2, KEY, day), "198.51.100.77"),
            Some(DifferentPeer),
        ),
        (
            "ten times the volume",
            false,
            magnitude(obs(2, KEY, day), 104_857_600.0),
            Some(MagnitudeOutOfRange),
        ),
        (
            "another time of day",
            false,
            obs(2, KEY, day + 300),
            Some(TimeOfDayOutOfRange),
        ),
        (
            "a mandatory rule",
            false,
            mandatory(obs(2, KEY, day)),
            Some(MandatoryObservation),
        ),
        (
            "raised to critical",
            false,
            with_severity(obs(2, KEY, day), Severity::Critical),
            Some(SeverityCritical),
        ),
    ];
    for (name, with_peer, later, want) in cases {
        let (store, clock) = store_at(t0() + mins(2 * day)).await;
        let r = routing(&["tracking"]);
        let e = FindingEngine::new(policies(POLICIES), r.clone());
        let first = if with_peer {
            peer(obs(1, KEY, 0), "203.0.113.200")
        } else {
            obs(1, KEY, 0)
        };
        let id = created(&store, &clock, &e, first.clone()).await;
        set(&store, &r, &id, recurrence(&first, with_peer.then_some(p)))
            .await
            .unwrap();
        run(&e, &store, &clock, &[later]).await;
        let f = finding(&store, &id).await;
        let got = f
            .disposition
            .as_ref()
            .and_then(|d| d.cleared.as_ref())
            .map(|c| c.reason);
        assert_eq!(got, want, "{name}");
        assert_eq!(f.disposition_in_force(), want.is_none(), "{name}");
        assert_eq!(f.status, FindingStatus::Open, "{name}");
    }

    for (start, want) in [(10, None), (45, Some(OutsideChangeWindow))] {
        let (store, clock) = store_at(t0() + mins(120)).await;
        let r = routing(&["tracking"]);
        let e = FindingEngine::new(policies(POLICIES), r.clone());
        let id = created(&store, &clock, &e, obs(1, KEY, 0)).await;
        set(&store, &r, &id, change(-5, 30)).await.unwrap();
        run(&e, &store, &clock, &[obs(2, KEY, start)]).await;
        let f = finding(&store, &id).await;
        let got = f.disposition.unwrap().cleared.map(|c| c.reason);
        assert_eq!(got, want, "start {start}");
    }

    // An observation of a never-eligible rule on the same finding (same dedupe key).
    let (store, clock) = store_at(t0() + mins(120)).await;
    let r = routing(&["tracking"]);
    let e = FindingEngine::new(policies(POLICIES), r.clone());
    let first = obs(1, KEY, 0);
    let id = created(&store, &clock, &e, first.clone()).await;
    set(&store, &r, &id, recurrence(&first, None))
        .await
        .unwrap();
    run(
        &e,
        &store,
        &clock,
        &[signal(obs(2, KEY, 1), "network.ids", false)],
    )
    .await;
    let f = finding(&store, &id).await;
    assert_eq!(
        f.disposition
            .as_ref()
            .unwrap()
            .cleared
            .as_ref()
            .unwrap()
            .reason,
        IneligibleObservation
    );
    let err = set(&store, &r, &id, recurrence(&first, None))
        .await
        .unwrap_err();
    assert!(
        err.to_string().ends_with("signature_or_intel_match"),
        "{err}"
    );
}

#[tokio::test]
async fn an_operator_confirms_or_clears_and_a_reopened_finding_starts_without_one() {
    let (store, clock) = store_at(t0() + mins(3 * 24 * 60)).await;
    let r = routing(&["tracking"]);
    let e = FindingEngine::new(policies(POLICY), r.clone());
    let ops = FindingOps::new(store.clone(), r.clone());
    let first = obs(1, KEY, 0);
    let id = created(&store, &clock, &e, first.clone()).await;
    let err = ops
        .disposition(&tenant(), &id, 1, DispositionAction::Confirm, "user:u1")
        .await
        .unwrap_err();
    assert!(matches!(err, LifecycleError::Conflict(_)), "{err}");
    let f = set(&store, &r, &id, recurrence(&first, None))
        .await
        .unwrap();
    let err = ops
        .disposition(
            &tenant(),
            &id,
            f.revision - 1,
            DispositionAction::Confirm,
            "user:u1",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, LifecycleError::RevisionConflict { .. }),
        "{err}"
    );
    let confirmed = ops
        .disposition(
            &tenant(),
            &id,
            f.revision,
            DispositionAction::Confirm,
            "user:u1",
        )
        .await
        .unwrap();
    let d = confirmed.disposition.as_ref().unwrap();
    assert_eq!(d.state, DispositionState::Confirmed);
    assert_eq!(d.confirmed.as_ref().unwrap().by, "user:u1");
    assert_eq!(confirmed.priority, FindingPriority::Low);
    assert_eq!(
        deliveries(&store).await.last().unwrap(),
        &(
            "tracking".to_owned(),
            confirmed.revision,
            "finding.updated".to_owned()
        )
    );
    run(&e, &store, &clock, &[obs(2, KEY, 24 * 60 + 300)]).await;
    let f = finding(&store, &id).await;
    assert_eq!(
        f.disposition
            .as_ref()
            .unwrap()
            .cleared
            .as_ref()
            .unwrap()
            .reason,
        DispositionClearReason::TimeOfDayOutOfRange
    );

    let f = set(&store, &r, &id, recurrence(&first, None))
        .await
        .unwrap();
    assert!(f.disposition_in_force());
    let cleared = ops
        .disposition(
            &tenant(),
            &id,
            f.revision,
            DispositionAction::Clear,
            "user:u2",
        )
        .await
        .unwrap();
    let c = cleared
        .disposition
        .as_ref()
        .unwrap()
        .cleared
        .as_ref()
        .unwrap();
    assert_eq!(c.reason, DispositionClearReason::Operator);
    assert_eq!(
        c.by,
        RevisionActor::Operator {
            id: "user:u2".into()
        }
    );
    assert_eq!(cleared.priority, FindingPriority::Normal);
    assert_eq!(
        deliveries(&store).await.last().unwrap(),
        &(
            "tracking".to_owned(),
            cleared.revision,
            "finding.updated".to_owned()
        )
    );

    let f = set(&store, &r, &id, recurrence(&first, None))
        .await
        .unwrap();
    let closed = ops
        .resolve(
            &tenant(),
            &id,
            f.revision,
            RevisionActor::Operator {
                id: "user:u1".into(),
            },
        )
        .await
        .unwrap();
    assert!(
        closed.disposition_in_force(),
        "kept for the record while closed"
    );
    let out = run(&e, &store, &clock, &[obs(3, KEY, 2 * 24 * 60)]).await;
    assert!(matches!(out[0], Outcome::Reopened(..)), "{out:?}");
    let f = finding(&store, &id).await;
    assert_eq!(f.status, FindingStatus::Open);
    assert_eq!(
        f.disposition
            .as_ref()
            .unwrap()
            .cleared
            .as_ref()
            .unwrap()
            .reason,
        DispositionClearReason::Reopened
    );
    assert_eq!(f.priority, FindingPriority::Normal);
}

#[tokio::test]
async fn the_ledger_aggregates_do_not_depend_on_arrival_order_or_batching() {
    let mut ledgers = Vec::new();
    let all: Vec<Observation> = (0..12)
        .map(|i| {
            peer(
                obs(i + 1, KEY, i as i64),
                &format!("10.9.0.{}", (i * 7) % 12),
            )
        })
        .collect();
    for batches in [vec![12], vec![1, 5, 6], vec![4, 4, 4]] {
        let (store, clock) = store().await;
        let e = engine(&["tracking"]);
        let mut rest = all.as_slice();
        let mut id = None;
        for n in batches {
            let (now, later) = rest.split_at(n);
            rest = later;
            for o in run(&e, &store, &clock, now).await {
                if let Outcome::Created(f) = o {
                    id = Some(f);
                }
            }
        }
        let mut c = store.read().await.unwrap();
        let l = read_ledger(&mut c, &tenant(), &id.unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(l.peers.len(), 8);
        assert!(l.peers_overflow);
        ledgers.push((l.peers, l.benign_ineligible));
    }
    assert_eq!(ledgers[0], ledgers[1]);
    assert_eq!(ledgers[0], ledgers[2]);
    let _ = FindingEventType::Updated;
}

fn lowered(severity: Severity) -> Disposition {
    Disposition {
        kind: DispositionKind::LowPriority,
        basis: DispositionBasis::ModelAssessment {
            activity_class: sfd_contracts::finding::ActivityClass::PeerToPeer,
            evidence_refs: Vec::new(),
            severity,
        },
        fact_ref: "e1".into(),
        ..recurrence(&obs(1, KEY, 0), None)
    }
}

#[tokio::test]
async fn a_lowered_priority_keeps_delivery_and_its_own_bounds() {
    // A rule that can never be marked likely benign can still be lowered in priority; the
    // bounds on mandatory and critical findings stay.
    for (name, o, want) in [
        (
            "rule opt-out",
            signal(obs(1, "k1", 0), "network.never", false),
            None,
        ),
        (
            "critical",
            with_severity(obs(1, "k2", 0), Severity::Critical),
            Some("critical_severity"),
        ),
        (
            "mandatory rule",
            mandatory(obs(1, "k3", 0)),
            Some("mandatory_rule"),
        ),
    ] {
        let (store, clock) = store().await;
        let r = routes();
        let e = FindingEngine::new(policies(POLICIES), r.clone());
        let id = created(&store, &clock, &e, o.clone()).await;
        let before = finding(&store, &id).await;
        match (want, set(&store, &r, &id, lowered(before.severity)).await) {
            (None, Ok(f)) => {
                assert_eq!(f.priority, FindingPriority::Low, "{name}");
                assert_eq!((f.severity, f.status), (before.severity, before.status));
                assert!(!f.likely_benign_in_force(), "{name}");
                let sent = deliveries(&store).await;
                assert!(
                    sent.contains(&("tracking".into(), f.revision, "finding.updated".into())),
                    "{name}: still delivered: {sent:?}"
                );
                let ops = FindingOps::new(store.clone(), r.clone());
                let confirm = ops
                    .disposition(
                        &tenant(),
                        &id,
                        f.revision,
                        DispositionAction::Confirm,
                        "ana",
                    )
                    .await;
                assert!(
                    matches!(confirm, Err(LifecycleError::Conflict(_))),
                    "{name}"
                );
                assert!(f.clone().validate().is_ok());
                let mut forged = f.clone();
                forged.disposition.as_mut().unwrap().state = DispositionState::Confirmed;
                assert!(forged.validate().is_err(), "never confirmed");
            }
            (Some(code), Err(LifecycleError::Invalid(m))) => {
                assert!(m.ends_with(code), "{name}: {m}");
                assert_eq!(finding(&store, &id).await, before, "{name}");
            }
            (w, g) => panic!("{name}: wanted {w:?}, got {g:?}"),
        }
    }

    // A raise in the same write refuses it.
    let (store, clock) = store().await;
    let r = routes();
    let e = FindingEngine::new(policies(POLICIES), r.clone());
    let id = created(&store, &clock, &e, obs(1, "k4", 0)).await;
    let before = finding(&store, &id).await;
    let mut tx = store.begin_write().await.unwrap();
    let err = apply_update_in_with(
        &mut tx,
        &tenant(),
        &r,
        &id,
        None,
        FindingUpdate {
            severity: Some(sfd_contracts::finding::SeverityUpdate {
                to: Severity::High,
                reason: "model estimate".into(),
                evidence_refs: vec![],
            }),
            ..FindingUpdate::default()
        },
        None,
        model(),
        UpdateOptions {
            set_disposition: Some(lowered(before.severity)),
            ..UpdateOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().ends_with("severity_raised"), "{err}");
}
