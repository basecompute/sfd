mod common;

use common::*;
use sfd_contracts::finding::{FindingField, HypothesisStatus, RevisionActor, RevisionChange};
use sfd_contracts::{
    AnalysisState, Clock, ConfidenceLevel, Finding, FindingId, FindingStatus, ObservationId,
    Severity,
};
use sfd_findings::{
    AnalysisPlanner, ExternalAction, ExternalReport, ExternalSubject, FindingEngine, FindingOps,
    LifecycleError, Outcome, ReconcileOutcome, RoutingPolicy, read_ledger,
};
use sfd_plugins::FindingEventType;
use sfd_state::{Findings, Observations, Outbox, OutboxFilter, Store};

async fn get(store: &Store, id: &FindingId) -> Finding {
    let mut conn = store.read().await.unwrap();
    Findings::get(&mut conn, &tenant(), id)
        .await
        .unwrap()
        .unwrap()
}

async fn history_len(store: &Store, id: &FindingId) -> usize {
    let mut conn = store.read().await.unwrap();
    Findings::history(&mut conn, &tenant(), id)
        .await
        .unwrap()
        .len()
}

fn created_id(o: &Outcome) -> FindingId {
    match o {
        Outcome::Created(id) => id.clone(),
        other => panic!("expected Created, got {other:?}"),
    }
}

fn op() -> RevisionActor {
    RevisionActor::Operator { id: "alice".into() }
}

fn normalised(mut f: Finding) -> Finding {
    f.created_at = t0();
    f.updated_at = None;
    f.closed_at = None;
    f.external_refs.clear();
    f
}

#[tokio::test]
async fn creates_a_finding_with_bounded_conservative_content() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let out = run(&e, &store, &clock, &[obs(1, "k1", 0)]).await;
    let id = created_id(&out[0]);
    let o = obs(1, "k1", 0);
    assert_eq!(
        id,
        FindingId::derive(
            &tenant(),
            &ns("network-security", o.dedupe_key.as_str()),
            o.observation_id.as_str()
        )
        .unwrap()
    );
    let f = get(&store, &id).await;
    assert_eq!(f.revision, 1);
    assert_eq!(f.status, FindingStatus::Open);
    assert_eq!(f.title, "Unusual outbound data transfer from host:host_042");
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.confidence.level, ConfidenceLevel::Low);
    assert!(!f.confidence.calibrated);
    assert_eq!(f.hypotheses[0].status, HypothesisStatus::Unconfirmed);
    assert_eq!(f.facts.len(), 1);
    assert_eq!(f.facts[0].evidence_refs, o.evidence_refs);
    assert!(f.facts[0].claim.contains("observed 10485760"));
    assert_eq!(f.analysis_state, AnalysisState::NotRequested);
    assert_eq!(f.first_observed_at, o.window.start);
    assert_eq!(f.last_observed_at, o.window.end);

    let ob = outbox_all(&store).await;
    assert_eq!(ob.len(), 1);
    assert_eq!(ob[0].event_type, "finding.created");
    assert_eq!(ob[0].revision, 1);

    let mut conn = store.read().await.unwrap();
    let hist = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    assert!(matches!(hist[0].actor, Some(RevisionActor::Engine { .. })));
    let ledger = read_ledger(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ledger.rule, "network-security/outbound-volume");
    assert_eq!(ledger.observations, 1);
}

#[tokio::test]
async fn record_only_rules_and_unmatched_observations_make_no_finding() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let mut noise = obs(1, "k1", 0);
    noise.signal_type = sfd_contracts::SignalType::new("network.noise").unwrap();
    let mut other = obs(2, "k2", 0);
    other.signal_type = sfd_contracts::SignalType::new("something.else").unwrap();
    let mut weak = obs(3, "k3", 0);
    weak.score = 0.1;
    let out = run(&e, &store, &clock, &[noise, other, weak]).await;
    assert!(out.iter().all(|o| *o == Outcome::RecordOnly));
    assert!(outbox_all(&store).await.is_empty());
}

#[tokio::test]
async fn updates_in_place_coalesce_per_bucket_and_ignore_no_op_repeats() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let id = created_id(&run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0]);

    let out = run(&e, &store, &clock, &[obs(2, "k1", 2)]).await;
    assert_eq!(out[0], Outcome::Coalesced(id.clone()));
    assert_eq!(get(&store, &id).await.revision, 1);

    let out = run(&e, &store, &clock, &[obs(3, "k1", 10)]).await;
    assert_eq!(out[0], Outcome::Updated(id.clone(), 2));
    let f = get(&store, &id).await;
    assert_eq!(f.evidence_refs.len(), 2);
    assert_eq!(f.last_observed_at, t0() + mins(3));
    let ob = outbox_all(&store).await;
    assert_eq!(ob.len(), 2);
    assert_eq!(
        (ob[1].event_type.as_str(), ob[1].revision),
        ("finding.updated", 2)
    );

    let mut same = obs(3, "k1", 10);
    same.observation_id = ObservationId::new("obs_repeat").unwrap();
    assert_eq!(
        run(&e, &store, &clock, &[same]).await[0],
        Outcome::Unchanged(id.clone())
    );
    assert_eq!(history_len(&store, &id).await, 2);
    assert_eq!(outbox_all(&store).await.len(), 2);

    // An unknown watermark never flushes; one short of the bucket end neither.
    let mut tx = store.begin_write().await.unwrap();
    e.process_with_watermark(&mut tx, &tenant(), &clock, &[], None)
        .await
        .unwrap();
    e.process_with_watermark(
        &mut tx,
        &tenant(),
        &clock,
        &[],
        Some(t0() + mins(15) - chrono::Duration::seconds(1)),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(get(&store, &id).await.revision, 2);
    let mut tx = store.begin_write().await.unwrap();
    e.process_with_watermark(&mut tx, &tenant(), &clock, &[], Some(t0() + mins(15)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let f = get(&store, &id).await;
    assert_eq!(
        (f.revision, f.last_observed_at, f.evidence_refs.len()),
        (3, t0() + mins(11), 3)
    );
    assert_eq!(outbox_all(&store).await.len(), 3);

    let mut conn = store.read().await.unwrap();
    let ledger = read_ledger(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (ledger.coalesced, ledger.unchanged, ledger.observations),
        (2, 1, 4)
    );
    assert!(ledger.pending.is_none());
}

#[tokio::test]
async fn new_entity_and_severity_raise_escalate_immediately_and_severity_is_never_lowered() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let id = created_id(&run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0]);

    let mut o = obs(2, "k1", 1);
    o.entities.push(host("host_043"));
    assert_eq!(
        run(&e, &store, &clock, &[o]).await[0],
        Outcome::Updated(id.clone(), 2)
    );

    let o = with_severity(obs(3, "k1", 2), Severity::High);
    assert_eq!(
        run(&e, &store, &clock, &[o]).await[0],
        Outcome::Updated(id.clone(), 3)
    );
    let f = get(&store, &id).await;
    assert_eq!(f.severity, Severity::High);
    let mut conn = store.read().await.unwrap();
    let hist = Findings::history(&mut conn, &tenant(), &id).await.unwrap();
    match &hist[2].change {
        RevisionChange::Updated {
            fields, severity, ..
        } => {
            assert!(fields.contains(&FindingField::Severity));
            let s = severity.as_ref().unwrap();
            assert_eq!((s.from, s.to), (Severity::Medium, Severity::High));
            assert!(!s.evidence_refs.is_empty());
        }
        other => panic!("{other:?}"),
    }
    drop(conn);

    let o = with_severity(obs(4, "k1", 30), Severity::Low);
    assert_eq!(
        run(&e, &store, &clock, &[o]).await[0],
        Outcome::Coalesced(id.clone())
    );
    let mut tx = store.begin_write().await.unwrap();
    e.process_with_watermark(&mut tx, &tenant(), &clock, &[], Some(t0() + mins(60)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let f = get(&store, &id).await;
    assert_eq!((f.revision, f.severity), (4, Severity::High));
}

#[tokio::test]
async fn recurrence_after_resolve_suppress_and_false_positive_follows_policy() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let ops = FindingOps::new(store.clone(), e.routing().clone());

    let id = created_id(&run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0]);
    ops.resolve(&tenant(), &id, 1, op()).await.unwrap();
    clock.advance_by(chrono::Duration::days(2));
    let out = run(&e, &store, &clock, &[obs(2, "k1", 60)]).await;
    assert_eq!(out[0], Outcome::Reopened(id.clone(), 4));
    let f = get(&store, &id).await;
    assert_eq!(f.status, FindingStatus::Open);
    assert!(f.closed_at.is_none());
    assert_eq!(f.updated_at, Some(clock.now()));
    assert_eq!(f.last_observed_at, t0() + mins(61));
    {
        let mut conn = store.read().await.unwrap();
        let hist = Findings::history(&mut conn, &tenant(), &id).await.unwrap();
        assert!(matches!(hist[2].change, RevisionChange::Recurrence { .. }));
        assert_eq!(hist[2].revised_at, clock.now());
    }
    let ob = outbox_all(&store).await;
    assert_eq!(
        ob.iter().map(|d| d.event_type.as_str()).collect::<Vec<_>>(),
        ["finding.created", "finding.resolved", "finding.updated"]
    );

    ops.resolve(&tenant(), &id, 4, op()).await.unwrap();
    assert_eq!(
        run(&e, &store, &clock, &[obs(3, "k1", 30)]).await[0],
        Outcome::StaleIgnored(id.clone())
    );

    // Suppressed -> recorded only, never delivered, at most one revision per interval.
    let id2 = created_id(&run(&e, &store, &clock, &[obs(10, "k2", 0)]).await[0]);
    ops.suppress(&tenant(), &id2, 1, op()).await.unwrap();
    let before = outbox_all(&store).await.len();
    let out = run(
        &e,
        &store,
        &clock,
        &[obs(11, "k2", 10), obs(12, "k2", 11), obs(13, "k2", 12)],
    )
    .await;
    assert!(
        out.iter()
            .all(|o| *o == Outcome::RecurrenceRecorded(id2.clone()))
    );
    let f2 = get(&store, &id2).await;
    assert_eq!(f2.status, FindingStatus::Suppressed);
    assert_eq!(
        f2.updated_at,
        Some(clock.now()),
        "record-only revision at clock time"
    );
    assert_eq!(
        f2.last_observed_at,
        t0() + mins(11),
        "recurrence at event time"
    );
    assert_eq!(
        f2.revision, 3,
        "one record-only revision for three recurrences"
    );
    assert_eq!(outbox_all(&store).await.len(), before);

    let id3 = created_id(&run(&e, &store, &clock, &[obs(20, "k3", 0)]).await[0]);
    ops.mark_false_positive(&tenant(), &id3, 1, op())
        .await
        .unwrap();
    assert_eq!(
        run(&e, &store, &clock, &[obs(21, "k3", 10)]).await[0],
        Outcome::RecurrenceRecorded(id3.clone())
    );
    assert_eq!(get(&store, &id3).await.status, FindingStatus::FalsePositive);
}

#[tokio::test]
async fn resolved_without_reopen_starts_a_new_incarnation() {
    let yaml = POLICY.replace(
        "pack_id: network-security\n",
        "pack_id: network-security\nrecurrence: {reopen_resolved: false, reopen_false_positive: true}\n",
    );
    let (store, clock) = store().await;
    let e = FindingEngine::new(policies(&yaml), routing(&["webhook"]));
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let id = created_id(&run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0]);
    ops.resolve(&tenant(), &id, 1, op()).await.unwrap();
    let id_new = created_id(&run(&e, &store, &clock, &[obs(2, "k1", 60)]).await[0]);
    assert_ne!(id, id_new);
    assert_eq!(get(&store, &id).await.status, FindingStatus::Resolved);

    clock.advance_by(mins(1));
    ops.mark_false_positive(&tenant(), &id_new, 1, op())
        .await
        .unwrap();
    assert!(matches!(
        run(&e, &store, &clock, &[obs(3, "k1", 120)]).await[0],
        Outcome::Reopened(..)
    ));
}

fn scenario() -> Vec<sfd_contracts::Observation> {
    let mut v = vec![obs(1, "k1", 0), obs(2, "k1", 2), obs(3, "k1", 10)];
    let mut e = obs(4, "k1", 11);
    e.entities.push(host("host_099"));
    v.push(e);
    v.push(with_severity(obs(5, "k1", 12), Severity::Critical));
    v.push(obs(6, "k2", 0));
    v.push(obs(7, "k2", 30));
    v
}

async fn snapshot(store: &Store) -> (Vec<Finding>, Vec<(String, String)>) {
    let mut conn = store.read().await.unwrap();
    let page = Findings::list(
        &mut conn,
        &tenant(),
        &Default::default(),
        sfd_state::FindingSort::CreatedDesc,
        None,
        100,
    )
    .await
    .unwrap();
    let mut fs: Vec<Finding> = page.items.into_iter().map(normalised).collect();
    fs.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
    let mut ob: Vec<(String, String)> = outbox_all(store)
        .await
        .into_iter()
        .map(|d| (d.event_id, d.idempotency_key.to_string()))
        .collect();
    ob.sort();
    (fs, ob)
}

#[tokio::test]
async fn ids_and_documents_are_deterministic_across_stores_and_batch_splits() {
    let (a, ca) = store().await;
    run(&engine(&["webhook"]), &a, &ca, &scenario()).await;
    let (b, cb) = store_at(t0() + chrono::Duration::days(3)).await;
    let e = engine(&["webhook"]);
    for o in scenario() {
        cb.advance_by(chrono::Duration::seconds(7));
        run(&e, &b, &cb, &[o]).await;
    }
    let sa = snapshot(&a).await;
    let sb = snapshot(&b).await;
    assert_eq!(sa.0.len(), 2);
    assert_eq!(sa, sb);
}

#[tokio::test]
async fn rollback_leaves_nothing_and_a_rerun_converges() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    {
        let mut tx = store.begin_write().await.unwrap();
        let out = e
            .process(&mut tx, &tenant(), &clock, &scenario())
            .await
            .unwrap();
        assert!(matches!(out[0], Outcome::Created(_)));
        tx.rollback().await.unwrap();
    }
    let (fs, ob) = snapshot(&store).await;
    assert!(fs.is_empty() && ob.is_empty());
    let id = FindingId::derive(
        &tenant(),
        &ns("network-security", "k1"),
        obs(1, "k1", 0).observation_id.as_str(),
    )
    .unwrap();
    assert_eq!(history_len(&store, &id).await, 0);
    let mut conn = store.read().await.unwrap();
    assert!(
        read_ledger(&mut conn, &tenant(), &id)
            .await
            .unwrap()
            .is_none()
    );
    drop(conn);

    run(&e, &store, &clock, &scenario()).await;
    let (clean, cclock) = store_at(clock_start()).await;
    run(&e, &clean, &cclock, &scenario()).await;
    assert_eq!(snapshot(&store).await, snapshot(&clean).await);
}

#[tokio::test]
async fn a_storm_of_ten_thousand_repeats_is_bounded() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let total = 10_000u64;
    let mut batch = Vec::new();
    for i in 0..total {
        let mut o = obs(i, "storm", 0);
        let start = t0() + chrono::Duration::seconds(i as i64);
        o.window =
            sfd_contracts::common::TimeRange::new(start, start + chrono::Duration::seconds(1))
                .unwrap();
        batch.push(o);
        if batch.len() == 1000 {
            run(&e, &store, &clock, &batch).await;
            batch.clear();
        }
    }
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
    assert_eq!(page.items.len(), 1);
    let f = &page.items[0];
    let span = 10_000 / 300 + 1;
    assert!(f.revision as i64 <= span + 1, "revision {}", f.revision);
    assert!(f.evidence_refs.len() <= 100);
    assert!(f.facts.len() <= 25);
    let deliveries = outbox_all(&store).await.len() as i64;
    assert!(deliveries <= span + 1, "deliveries {deliveries}");
    let ledger = read_ledger(&mut conn, &tenant(), &f.finding_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ledger.observations, total);
    assert_eq!(ledger.coalesced, total - 1);
    let pending = ledger.pending.as_ref().map_or(0, |p| p.evidence_refs.len());
    assert_eq!(
        (f.evidence_refs.len() + pending) as u64 + ledger.evidence_omitted,
        total
    );
}

#[tokio::test]
async fn routing_filters_by_severity_pack_type_events_and_preliminary_state() {
    let routes = r#"
- id: pager
  type: webhook
  endpoint: http://example.invalid
  min_severity: high
- sink: by-pack
  packs: [network-security]
- sink: other-pack
  packs: [ai-operations]
- sink: resolved-only
  events: [finding.resolved]
- sink: by-type
  types: [security.something_else]
- sink: no-preliminary
  deliver_preliminary: false
"#;
    struct Pending;
    impl AnalysisPlanner for Pending {
        fn initial_state(&self, _: &Finding, _: &sfd_contracts::Observation) -> AnalysisState {
            AnalysisState::Pending
        }
    }
    let routing = RoutingPolicy::from_yaml(routes).unwrap();
    let (store, clock) = store().await;
    let e = FindingEngine::new(policies(POLICY), routing.clone())
        .with_planner(std::sync::Arc::new(Pending));
    let ops = FindingOps::new(store.clone(), routing);
    let id = created_id(&run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0]);
    let sinks = |v: &[sfd_state::Delivery]| {
        v.iter()
            .map(|d| format!("{}:{}", d.sink_id, d.event_type))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        sinks(&outbox_all(&store).await),
        ["by-pack:finding.created"]
    );

    run(
        &e,
        &store,
        &clock,
        &[with_severity(obs(2, "k1", 1), Severity::High)],
    )
    .await;
    let ob = outbox_all(&store).await;
    assert_eq!(
        sinks(&ob[1..]),
        ["pager:finding.created", "by-pack:finding.updated"]
    );
    assert_eq!(ob[1].revision, 2);

    let f = ops
        .set_analysis_state(&tenant(), &id, Some(2), AnalysisState::Complete, op())
        .await
        .unwrap();
    assert_eq!(f.revision, 3);
    let ob = outbox_all(&store).await;
    assert!(sinks(&ob[3..]).contains(&"no-preliminary:finding.created".to_string()));

    // Resolution goes only to sinks that saw the finding, never as a first contact.
    ops.resolve(&tenant(), &id, 3, op()).await.unwrap();
    let ob = outbox_all(&store).await;
    let last: Vec<_> = ob.iter().filter(|d| d.revision == 4).collect();
    let mut names: Vec<_> = last.iter().map(|d| d.sink_id.to_string()).collect();
    names.sort();
    assert_eq!(names, ["by-pack", "no-preliminary", "pager"]);
    assert!(last.iter().all(|d| d.event_type == "finding.resolved"));
}

#[tokio::test]
async fn hostile_observation_text_cannot_break_templates_or_bounds() {
    let (store, clock) = store().await;
    let yaml = POLICY.replace(
        "title: \"Unusual outbound data transfer from {entity}\"",
        "title: \"{attr.note} on {entity}\"",
    );
    let e = FindingEngine::new(policies(&yaml), routing(&["webhook"]));
    let mut o = obs(1, "k1", 0);
    o.attributes.insert(
        "note".into(),
        serde_json::json!(format!(
            "{{signal_type}}\n\u{202E}evil\u{0000}\u{1b}[2J {}",
            "A".repeat(100_000)
        )),
    );
    o.observed_value = Some(serde_json::json!({"x": "y".repeat(1_000_000), "ctl": "\r\n\t"}));
    let id = created_id(&run(&e, &store, &clock, &[o]).await[0]);
    let f = get(&store, &id).await;
    for text in [&f.title, &f.summary, &f.facts[0].claim] {
        assert!(!text.chars().any(|c| c.is_control()), "{text:?}");
        assert!(!text.contains('\u{202E}'));
    }
    assert!(
        f.title.starts_with("{signal_type}\u{FFFD}\u{FFFD}evil"),
        "{:?}",
        f.title
    );
    assert!(f.title.chars().count() <= 200 + 30);
    assert!(f.summary.chars().count() <= 2000 + 30);
    assert!(f.facts[0].claim.chars().count() <= 500 + 30);
}

#[tokio::test]
async fn operator_transitions_check_revisions_and_the_lifecycle() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let id = created_id(&run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0]);

    let err = ops.acknowledge(&tenant(), &id, 7, op()).await.unwrap_err();
    assert!(matches!(
        err,
        LifecycleError::RevisionConflict {
            expected: 7,
            actual: 1,
            ..
        }
    ));
    let f = ops.acknowledge(&tenant(), &id, 1, op()).await.unwrap();
    assert_eq!((f.status, f.revision), (FindingStatus::Acknowledged, 2));
    assert!(matches!(
        ops.mark_investigating(&tenant(), &id, 1, op()).await,
        Err(LifecycleError::RevisionConflict { .. })
    ));
    assert!(matches!(
        ops.reopen(&tenant(), &id, 2, op()).await,
        Err(LifecycleError::Transition(_))
    ));
    let f = ops
        .mark_investigating(&tenant(), &id, 2, op())
        .await
        .unwrap();
    let f = ops.resolve(&tenant(), &id, f.revision, op()).await.unwrap();
    assert!(f.closed_at.is_some());
    let f = ops.reopen(&tenant(), &id, f.revision, op()).await.unwrap();
    assert_eq!(f.status, FindingStatus::Open);
    assert!(matches!(
        ops.acknowledge(&tenant(), &FindingId::new("fnd_nope").unwrap(), 1, op())
            .await,
        Err(LifecycleError::NotFound(_))
    ));

    let mut conn = store.read().await.unwrap();
    let hist = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    assert_eq!(hist[1].actor, Some(op()));
    let ob = outbox_all(&store).await;
    assert_eq!(
        ob.iter().map(|d| d.event_type.as_str()).collect::<Vec<_>>(),
        [
            "finding.created",
            "finding.updated",
            "finding.updated",
            "finding.resolved",
            "finding.updated"
        ]
    );
}

#[tokio::test]
async fn external_reconciliation_is_attributed_and_not_echoed() {
    let (store, clock) = store().await;
    let e = engine(&["pagerduty", "webhook"]);
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let id = created_id(&run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0]);

    let report = ExternalReport {
        sink_id: sink("pagerduty"),
        subject: ExternalSubject::Finding(id.clone()),
        action: ExternalAction::Resolved,
        observed_revision: Some(1),
        channel: "returned-finding".into(),
        origin: Some(sfd_findings::VerifiedOrigin::authenticated_for(
            sink("pagerduty"),
            "hmac-sha256+nonce",
        )),
    };
    let out = ops.reconcile_external(&tenant(), &report).await.unwrap();
    assert!(matches!(out, ReconcileOutcome::Applied(_)));
    let mut conn = store.read().await.unwrap();
    let rev2 = Outbox::list(
        &mut conn,
        &tenant(),
        &OutboxFilter {
            finding_id: Some(id.clone()),
            ..Default::default()
        },
        None,
        100,
    )
    .await
    .unwrap()
    .items
    .into_iter()
    .filter(|d| d.revision == 2)
    .collect::<Vec<_>>();
    assert_eq!(rev2.len(), 1);
    assert_eq!(rev2[0].sink_id.as_str(), "webhook");
    assert_eq!(rev2[0].event_type, "finding.resolved");
    let hist = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    assert_eq!(
        hist[1].actor,
        Some(RevisionActor::SinkReconciliation {
            sink_id: sink("pagerduty")
        })
    );
    drop(conn);

    assert!(matches!(
        ops.reconcile_external(&tenant(), &report).await.unwrap(),
        ReconcileOutcome::AlreadyInState(_)
    ));
    ops.reopen(&tenant(), &id, 2, op()).await.unwrap();
    let late_ack = ExternalReport {
        action: ExternalAction::Acknowledged,
        ..report.clone()
    };
    assert!(matches!(
        ops.reconcile_external(&tenant(), &late_ack).await.unwrap(),
        ReconcileOutcome::Stale {
            current_revision: 3
        }
    ));
}

#[tokio::test]
async fn composites_update_their_own_finding_and_link_to_input_findings() {
    let yaml = r#"
pack_id: network-security
rules:
  - id: explained
    match:
      composite: true
      attributes: [{path: correlation.context.explained, equals: true}]
    finding:
      type: security.suspected_account_compromise
      title: "Explained activity for {entity}"
      summary: "Covered by a maintenance window."
      severity: {from_observation: {default: info}}
      follow_observation_severity: true
  - id: sequence
    match: {composite: true}
    finding:
      type: security.suspected_account_compromise
      title: "Suspected account compromise of {entity}"
      summary: "{inputs} correlated observations."
      severity: {from_observation: {default: medium}}
      confidence: high
  - id: single
    match: {composite: false}
    finding:
      type: security.anomaly
      title: "Anomaly on {entity}"
      summary: "x"
"#;
    let (store, clock) = store().await;
    let e = FindingEngine::new(policies(yaml), routing(&["webhook"]));
    let input = obs(1, "input-key", 0);
    let input2 = obs(2, "other-input", 1);
    {
        let mut tx = store.begin_write().await.unwrap();
        Observations::insert(&mut tx, &tenant(), &input)
            .await
            .unwrap();
        Observations::insert(&mut tx, &tenant(), &input2)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let input_id = created_id(&run(&e, &store, &clock, std::slice::from_ref(&input)).await[0]);

    let composite =
        |n: u64, refs: Vec<ObservationId>, start: i64, sev: Severity, explained: bool| {
            let mut c = obs(n, "corr:account:alice:2026-12-12T06:00:00Z", start);
            c.observation_refs = refs;
            c.join_confidence = Some(0.9);
            c.severity = Some(sev);
            c.attributes.insert(
                "correlation".into(),
                serde_json::json!({"complete": true, "context": {"explained": explained}}),
            );
            c
        };
    let c1 = composite(
        10,
        vec![input.observation_id.clone()],
        1,
        Severity::High,
        false,
    );
    let cid = created_id(&run(&e, &store, &clock, &[c1]).await[0]);
    let f = get(&store, &cid).await;
    assert_eq!(f.confidence.level, ConfidenceLevel::High);
    assert!(f.facts.iter().any(|x| x.claim.contains(input_id.as_str())));
    assert_eq!(get(&store, &input_id).await.revision, 1);

    let c2 = composite(
        11,
        vec![input.observation_id.clone(), input2.observation_id.clone()],
        -5,
        Severity::High,
        false,
    );
    let out = run(&e, &store, &clock, &[c2]).await;
    assert!(matches!(out[0], Outcome::Coalesced(_)));
    let c3 = composite(
        12,
        vec![input.observation_id.clone()],
        -5,
        Severity::Info,
        true,
    );
    let out = run(&e, &store, &clock, &[c3]).await;
    assert!(matches!(out[0], Outcome::Updated(..)));
    let f = get(&store, &cid).await;
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.title, "Explained activity for host:host_042");
    assert_eq!(f.first_observed_at, t0() - mins(5));
    let ob = outbox_all(&store).await;
    assert_eq!(ob.last().unwrap().event_type, "finding.updated");
}

#[tokio::test]
async fn policy_validation_rejects_bad_rules() {
    use sfd_findings::FindingPolicy;
    let bad = [
        "pack_id: p\nrules: [{id: a, match: {}}]",
        "pack_id: p\nrules: [{id: a, record_only: true}, {id: a, record_only: true}]",
        "pack_id: p\nrules: [{id: a, record_only: true, typo: 1}]",
        "pack_id: p\nrules: [{id: a, record_only: true, match: {attributes: [{path: x}]}}]",
        "pack_id: p\nrules: [{id: a, finding: {type: t, title: \"{nope}\", summary: s}}]",
    ];
    for b in bad {
        assert!(FindingPolicy::from_yaml(b).is_err(), "{b}");
    }
    let _ = FindingEventType::Created;
}

#[tokio::test]
async fn several_routes_for_one_sink_are_alternatives() {
    let routes = r#"
- sink: shared
  min_severity: high
- sink: shared
  types: [security.suspected_data_exfiltration]
  events: [finding.created]
- sink: never
  min_severity: critical
"#;
    let (store, clock) = store().await;
    let e = FindingEngine::new(policies(POLICY), RoutingPolicy::from_yaml(routes).unwrap());
    run(&e, &store, &clock, &[obs(1, "k1", 0)]).await;
    run(
        &e,
        &store,
        &clock,
        &[with_severity(obs(2, "k1", 1), Severity::High)],
    )
    .await;
    let ob = outbox_all(&store).await;
    let got: Vec<_> = ob
        .iter()
        .map(|d| (d.sink_id.to_string(), d.event_type.clone(), d.revision))
        .collect();
    assert_eq!(
        got,
        [
            ("shared".to_string(), "finding.created".to_string(), 1),
            ("shared".to_string(), "finding.updated".to_string(), 2)
        ]
    );
    assert!(RoutingPolicy::from_yaml_strict("- {sink: a, endpoint: x}").is_err());
    assert!(RoutingPolicy::from_yaml_strict("- {id: a}").is_err());
    assert!(RoutingPolicy::from_yaml_strict("- {sink: a, min_severity: high}").is_ok());
    assert!(RoutingPolicy::from_yaml("- {id: a, endpoint: x}").is_ok());
    assert!(RoutingPolicy::from_yaml("- {sink: a, events: []}").is_err());
}

fn mandatory(mut o: sfd_contracts::Observation) -> sfd_contracts::Observation {
    o.attributes
        .insert(sfd_plugins::ATTR_MANDATORY.into(), serde_json::json!(true));
    o
}

#[tokio::test]
async fn mandatory_observations_alert_at_once_and_are_never_dropped_uncounted() {
    let (store, clock) = store().await;
    let e = FindingEngine::new(policies(POLICY), routing(&["webhook"])).with_config(
        sfd_findings::EngineConfig {
            max_evidence_refs: 3,
            ..Default::default()
        },
    );
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let id = created_id(&run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0]);
    assert_eq!(
        run(&e, &store, &clock, &[mandatory(obs(2, "k1", 1))]).await[0],
        Outcome::Updated(id.clone(), 2)
    );
    assert_eq!(
        run(&e, &store, &clock, &[mandatory(obs(3, "k1", 2))]).await[0],
        Outcome::Coalesced(id.clone())
    );
    let mut big = mandatory(obs(4, "k1", 20));
    big.evidence_refs = (10..15)
        .map(|n| sfd_contracts::EvidenceId::new(format!("ev_big_{n}")).unwrap())
        .collect();
    run(&e, &store, &clock, &[big]).await;
    let f = get(&store, &id).await;
    assert_eq!(f.evidence_refs.len(), 3);
    ops.suppress(&tenant(), &id, f.revision, op())
        .await
        .unwrap();
    run(&e, &store, &clock, &[mandatory(obs(5, "k1", 60))]).await;
    let mut conn = store.read().await.unwrap();
    let l = read_ledger(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(l.mandatory_observations, 4);
    assert_eq!(l.mandatory_capped, 1);
    assert_eq!(l.mandatory_not_attached, 1);
    assert_eq!(l.mandatory_while_suppressed, 1);
    assert!(l.evidence_omitted >= 5);
    assert_eq!(get(&store, &id).await.status, FindingStatus::Suppressed);
    let notes = sfd_findings::finding_notes(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    assert_eq!(notes.mandatory_while_suppressed, 1);
    assert!(
        notes
            .messages
            .iter()
            .any(|m| m.starts_with("1 mandatory-rule observation arrived while suppressed")),
        "{:?}",
        notes.messages
    );
}

#[tokio::test]
async fn a_corroborated_recurrence_raises_confidence_on_reopen() {
    let yaml = r#"
pack_id: network-security
rules:
  - id: composite
    match: {composite: true}
    finding:
      type: security.suspected_data_exfiltration
      title: "x {entity}"
      summary: "y"
      confidence: high
  - id: single
    match: {composite: false}
    finding:
      type: security.suspected_data_exfiltration
      title: "x {entity}"
      summary: "y"
      confidence: high
"#;
    let (store, clock) = store().await;
    let e = FindingEngine::new(policies(yaml), routing(&["webhook"]));
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let input = obs(1, "k1", 0);
    let id = created_id(&run(&e, &store, &clock, std::slice::from_ref(&input)).await[0]);
    assert_eq!(
        get(&store, &id).await.confidence.level,
        ConfidenceLevel::Low
    );
    ops.resolve(&tenant(), &id, 1, op()).await.unwrap();
    let mut c = obs(2, "k1", 30);
    c.observation_refs = vec![input.observation_id.clone()];
    c.join_confidence = Some(0.9);
    assert!(matches!(
        run(&e, &store, &clock, &[c]).await[0],
        Outcome::Reopened(..)
    ));
    let f = get(&store, &id).await;
    assert_eq!(f.confidence.level, ConfidenceLevel::High);
    assert_eq!(
        (f.first_observed_at, f.last_observed_at),
        (t0(), t0() + mins(31))
    );
}
