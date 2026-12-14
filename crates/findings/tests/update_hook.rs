//! `apply_update_in` (model-stage refinements in the caller's transaction) and the transactional
//! `FindingHook`.

mod common;

use std::sync::Arc;

use common::*;
use sfd_contracts::finding::{
    ConfidenceUpdate, FindingUpdate, Hypothesis, HypothesisStatus, RevisionActor, SeverityUpdate,
};
use sfd_contracts::{
    AnalysisState, Confidence, ConfidenceLevel, EvidenceId, FindingId, Severity, StageId,
};
use sfd_findings::{
    FindingEngine, LifecycleError, Outcome, SEVERITY_FLOOR_ERROR, SeverityFloorOverride,
    UpdateOptions, apply_update_in, apply_update_in_with, read_ledger, rule_severity,
};
use sfd_state::{ChangeFeed, Findings, KvExpect, KvState, Store};

fn model() -> RevisionActor {
    RevisionActor::ModelStage {
        stage: StageId::new("deep-local").unwrap(),
        model: Some("reasoning-model".into()),
    }
}

fn refinement() -> FindingUpdate {
    FindingUpdate {
        summary: Some("The transfer matches an unapproved destination.".into()),
        confidence: Some(ConfidenceUpdate {
            to: Confidence::uncalibrated(ConfidenceLevel::Medium),
            reason: "corroborated by the destination's history".into(),
            evidence_refs: vec![EvidenceId::new("ev_00000001").unwrap()],
        }),
        add_hypotheses: vec![Hypothesis {
            claim: "Exfiltration via an unapproved destination".into(),
            status: HypothesisStatus::Supported,
            evidence_refs: vec![EvidenceId::new("ev_00000001").unwrap()],
        }],
        ..FindingUpdate::default()
    }
}

async fn created(
    store: &Store,
    clock: &sfd_contracts::ManualClock,
    e: &FindingEngine,
    key: &str,
) -> FindingId {
    match &run(e, store, clock, &[obs(1, key, 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    }
}

#[derive(Debug, PartialEq)]
struct State {
    finding: sfd_contracts::Finding,
    history: usize,
    outbox: usize,
    feed: u64,
    ledger: Option<sfd_findings::FindingLedger>,
}

async fn state(store: &Store, id: &FindingId) -> State {
    let mut conn = store.read().await.unwrap();
    State {
        finding: Findings::get(&mut conn, &tenant(), id)
            .await
            .unwrap()
            .unwrap(),
        history: Findings::history(&mut conn, &tenant(), id)
            .await
            .unwrap()
            .len(),
        outbox: outbox_all(store).await.len(),
        feed: ChangeFeed::head(&mut conn, &tenant()).await.unwrap(),
        ledger: read_ledger(&mut conn, &tenant(), id).await.unwrap(),
    }
}

#[tokio::test]
async fn apply_update_in_follows_the_callers_transaction_and_delivers_model_refinements() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let id = created(&store, &clock, &e, "k1").await;
    run(&e, &store, &clock, &[obs(2, "k1", 1)]).await;
    let before = state(&store, &id).await;

    let mut tx = store.begin_write().await.unwrap();
    let f = apply_update_in(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        None,
        refinement(),
        Some(AnalysisState::Complete),
        model(),
    )
    .await
    .unwrap();
    assert_eq!(f.revision, 4, "flush, update, analysis state");
    tx.rollback().await.unwrap();
    assert_eq!(state(&store, &id).await, before);

    let mut tx = store.begin_write().await.unwrap();
    apply_update_in(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        Some(1),
        refinement(),
        Some(AnalysisState::Complete),
        model(),
    )
    .await
    .unwrap();
    KvState::put(
        &mut tx,
        &tenant(),
        "investigation.checkpoint",
        "inv-1",
        b"stage-2",
        KvExpect::Absent,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let after = state(&store, &id).await;
    assert_eq!(after.finding.revision, 4);
    assert_eq!(after.finding.analysis_state, AnalysisState::Complete);
    assert_eq!(after.finding.confidence.level, ConfidenceLevel::Medium);
    assert!(after.ledger.unwrap().pending.is_none());
    assert!(after.feed > before.feed);
    let mut conn = store.read().await.unwrap();
    assert!(
        KvState::get(&mut conn, &tenant(), "investigation.checkpoint", "inv-1")
            .await
            .unwrap()
            .is_some()
    );
    let hist = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    assert!(
        matches!(hist[1].actor, Some(RevisionActor::Engine { .. })),
        "the flush is the engine's"
    );
    assert_eq!(hist[2].actor, Some(model()));
    assert_eq!(hist[3].actor, Some(model()));
    drop(conn);
    let ob = outbox_all(&store).await;
    let last = ob.last().unwrap();
    assert_eq!(
        (last.event_type.as_str(), last.revision, &last.finding_id),
        ("finding.updated", 4, &id)
    );
    let payload: sfd_findings::OutboxPayload =
        serde_json::from_value(last.payload.clone()).unwrap();
    assert_eq!(payload.actor, Some(model()));

    let mut tx = store.begin_write().await.unwrap();
    assert!(matches!(
        apply_update_in(
            &mut tx,
            &tenant(),
            e.routing(),
            &id,
            Some(1),
            refinement(),
            None,
            model()
        )
        .await,
        Err(LifecycleError::RevisionConflict { actual: 4, .. })
    ));
}

#[tokio::test]
async fn no_op_and_non_material_updates() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let id = created(&store, &clock, &e, "k1").await;
    let before = state(&store, &id).await;
    let mut tx = store.begin_write().await.unwrap();
    let same = FindingUpdate {
        summary: Some(before.finding.summary.clone()),
        ..FindingUpdate::default()
    };
    apply_update_in(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        None,
        same,
        Some(AnalysisState::NotRequested),
        model(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(state(&store, &id).await, before);
    let mut tx = store.begin_write().await.unwrap();
    let evidence = FindingUpdate {
        add_evidence_refs: vec![EvidenceId::new("ev_extra").unwrap()],
        ..FindingUpdate::default()
    };
    let f = apply_update_in(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        None,
        evidence,
        None,
        model(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(f.revision, 2);
    assert_eq!(outbox_all(&store).await.len(), before.outbox);
}

#[tokio::test]
async fn a_model_stage_cannot_lower_severity_below_the_rule_without_an_override() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let id = created(&store, &clock, &e, "k1").await;
    let lower = |to: Severity| FindingUpdate {
        severity: Some(SeverityUpdate {
            to,
            reason: "benign after review".into(),
            evidence_refs: vec![],
        }),
        ..FindingUpdate::default()
    };
    let mut conn = store.read().await.unwrap();
    assert_eq!(
        rule_severity(&mut conn, &tenant(), &id).await.unwrap(),
        Some(Severity::Medium)
    );
    drop(conn);
    let mut tx = store.begin_write().await.unwrap();
    match apply_update_in(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        None,
        lower(Severity::Low),
        None,
        model(),
    )
    .await
    {
        Err(LifecycleError::Invalid(m)) => assert!(m.starts_with(SEVERITY_FLOOR_ERROR), "{m}"),
        other => panic!("{other:?}"),
    }
    drop(tx);
    let mut tx = store.begin_write().await.unwrap();
    apply_update_in(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        None,
        lower(Severity::High),
        None,
        model(),
    )
    .await
    .unwrap();
    let f = apply_update_in(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        None,
        lower(Severity::Medium),
        None,
        model(),
    )
    .await
    .unwrap();
    assert_eq!(f.severity, Severity::Medium);
    let empty = UpdateOptions {
        severity_floor_override: Some(SeverityFloorOverride { reason: " ".into() }),
        ..UpdateOptions::default()
    };
    assert!(
        apply_update_in_with(
            &mut tx,
            &tenant(),
            e.routing(),
            &id,
            None,
            lower(Severity::Low),
            None,
            model(),
            empty
        )
        .await
        .is_err()
    );
    let ok = UpdateOptions {
        severity_floor_override: Some(SeverityFloorOverride {
            reason: "operator-approved downgrade".into(),
        }),
        ..UpdateOptions::default()
    };
    let f = apply_update_in_with(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        None,
        lower(Severity::Low),
        None,
        model(),
        ok,
    )
    .await
    .unwrap();
    assert_eq!(f.severity, Severity::Low);
    tx.commit().await.unwrap();

    let yaml = POLICY.replace(
        "severity: {from_observation: {default: medium}}",
        "severity: {fixed: critical}",
    );
    let e2 = FindingEngine::new(policies(&yaml), routing(&["webhook"]));
    let mut m = obs(9, "k2", 0);
    m.attributes
        .insert(sfd_plugins::ATTR_MANDATORY.into(), serde_json::json!(true));
    let id2 = match &run(&e2, &store, &clock, &[m]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let mut tx = store.begin_write().await.unwrap();
    assert!(matches!(
        apply_update_in(
            &mut tx,
            &tenant(),
            e2.routing(),
            &id2,
            None,
            lower(Severity::High),
            None,
            model()
        )
        .await,
        Err(LifecycleError::Invalid(_))
    ));
}

#[tokio::test]
async fn the_hook_runs_once_per_event_in_the_engines_transaction() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]).with_hook(Arc::new(RecordingHook { fail: false }));
    let batch = [obs(1, "k1", 0), obs(2, "k2", 0)];
    let mut tx = store.begin_write().await.unwrap();
    e.process(&mut tx, &tenant(), &clock, &batch).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(hook_rows(&store).await.is_empty());
    run(&e, &store, &clock, &batch).await;
    let rows = hook_rows(&store).await;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|(k, v)| k.starts_with("created/") && v == b"1")
    );
    let mut conn = store.read().await.unwrap();
    let id = FindingId::new(rows[0].0.trim_start_matches("created/")).unwrap();
    let f = Findings::get(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((f.revision, f.analysis_state), (1, AnalysisState::Pending));
    drop(conn);
    // Routine repeats do not call it; a mandatory observation on an active finding does.
    run(&e, &store, &clock, &[obs(3, "k1", 1)]).await;
    assert_eq!(hook_rows(&store).await.len(), 2);
    let mut m = obs(4, "k1", 2);
    m.attributes
        .insert(sfd_plugins::ATTR_MANDATORY.into(), serde_json::json!(true));
    run(&e, &store, &clock, &[m]).await;
    assert_eq!(hook_rows(&store).await.len(), 3);

    let failing = engine(&["webhook"]).with_hook(Arc::new(RecordingHook { fail: true }));
    let mut tx = store.begin_write().await.unwrap();
    let err = failing
        .process(&mut tx, &tenant(), &clock, &[obs(5, "k9", 0)])
        .await
        .unwrap_err();
    assert!(err.to_string().contains(sfd_findings::HOOK_ERROR), "{err}");
}
