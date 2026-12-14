//! Investigations, their work queue, and escalations.

mod common;

use chrono::Duration;
use common::*;
use sfd_contracts::canonical::canonical_eq_as_json;
use sfd_contracts::common::{EntityRef, ModelRef, TimeRange, TokenUsage, TrustZone, UsdMicros};
use sfd_contracts::escalation::{
    AttemptOutcome, DataPolicyOutcome, DataPolicyResult, EscalationAttempt, EscalationDecisionKind,
    EscalationOrigin, EscalationOriginKind, EscalationStatus, SelectedRoute,
};
use sfd_contracts::investigation::{
    BudgetLimits, IncompleteReason, InvestigationScope, NewInvestigation, StepKind, StepOutcome,
    StepRecord, Trigger, WaitingReason,
};
use sfd_contracts::{
    AttemptId, CapabilityName, Classification, ConfigRevision, EscalationDecision, EscalationId,
    EscalationRequest, FindingId, IdempotencyKey, Investigation, InvestigationId,
    InvestigationStatus, ObservationId, PackId, PolicyId, ProviderId, ReasonCode, SchemaVersion,
    Severity, StageId, TenantId, Uncertainty,
};
use sfd_state::*;

fn inv(
    t: &TenantId,
    id: &str,
    created_min: i64,
    entities: Vec<EntityRef>,
    pack: Option<&str>,
) -> Investigation {
    Investigation::new(NewInvestigation {
        investigation_id: InvestigationId::new(format!("inv_{id}")).unwrap(),
        tenant_id: t.clone(),
        trigger: Trigger::Observation {
            observation_id: ObservationId::new(format!("obs_{id}")).unwrap(),
        },
        observation_refs: vec![ObservationId::new(format!("obs_{id}")).unwrap()],
        scope: InvestigationScope {
            entities,
            time_range: None,
            pack_id: pack.map(|p| PackId::new(p).unwrap()),
        },
        policy_id: PolicyId::new("default").unwrap(),
        config_revision: ConfigRevision::new("rev-1").unwrap(),
        budget: BudgetLimits {
            max_wall_clock_seconds: 600,
            max_model_tokens: 100_000,
            max_tool_calls: 20,
            max_query_lookback_seconds: 86_400,
            max_result_bytes: 1 << 20,
            max_concurrency: 2,
            max_hosted_cost: UsdMicros(0),
        },
        classification: Classification::Internal,
        created_at: at(created_min),
    })
}

fn step(seq: u32, outcome: StepOutcome, minute: i64) -> StepRecord {
    StepRecord {
        seq,
        kind: StepKind::Triage,
        started_at: at(minute),
        finished_at: (outcome != StepOutcome::InProgress).then(|| at(minute + 1)),
        outcome,
        model: Some(ModelRef {
            provider_id: ProviderId::new("local").unwrap(),
            model: "small".into(),
            revision: None,
        }),
        tool: None,
        input_refs: vec!["ev_1".into()],
        output_refs: vec![],
        usage: Some(TokenUsage {
            input_tokens: 1000,
            output_tokens: 200,
            estimated_cost: None,
        }),
        escalation_id: None,
        attempt_id: None,
        detail: None,
    }
}

async fn create(store: &Store, i: &Investigation, p: InvestigationPriority) -> StoredInvestigation {
    let mut tx = store.begin_write().await.unwrap();
    let out = Investigations::create(&mut tx, &i.tenant_id, i, p, "orchestrator")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    out.stored().clone()
}

async fn checkpoint(store: &Store, version: u64, i: &Investigation) -> Result<StoredInvestigation> {
    let mut tx = store.begin_write().await?;
    let s = Investigations::update(&mut tx, &i.tenant_id, version, i).await?;
    tx.commit().await?;
    Ok(s)
}

fn opts(worker: &str, limit: u32, cap: u32) -> ClaimOptions {
    ClaimOptions {
        worker: worker.into(),
        lease_for: Duration::minutes(5),
        limit,
        max_concurrent: cap,
        starvation_bound: Duration::minutes(30),
    }
}

async fn claim(store: &Store, t: &TenantId, o: &ClaimOptions) -> Vec<ClaimedInvestigation> {
    let mut tx = store.begin_write().await.unwrap();
    let got = Investigations::claim(&mut tx, t, o).await.unwrap();
    tx.commit().await.unwrap();
    got
}

fn ids(c: &[ClaimedInvestigation]) -> Vec<String> {
    c.iter()
        .map(|c| c.stored.investigation.investigation_id.to_string())
        .collect()
}

async fn feed(store: &Store, t: &TenantId) -> Vec<ChangeEntry> {
    match ChangeFeed::read_after(&mut store.read().await.unwrap(), t, 0, 1000)
        .await
        .unwrap()
    {
        FeedRead::Entries { entries, .. } => entries,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn investigation_round_trip_checkpoints_and_steps() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut i = inv(&t, "a", 0, vec![entity("host", "h1")], Some("net"));
    let mut s0 = step(0, StepOutcome::Succeeded, 0);
    s0.detail = Some("triaged".into());
    i.push_step(s0);
    let stored = create(&store, &i, InvestigationPriority::Routine).await;
    assert!(canonical_eq_as_json(&stored.investigation, &i));
    assert_eq!(
        (
            stored.queue.version,
            stored.queue.attempts,
            stored.queue.priority
        ),
        (1, 0, InvestigationPriority::Routine)
    );

    let mut tx = store.begin_write().await.unwrap();
    let mut changed = i.clone();
    changed.policy_id = PolicyId::new("other").unwrap();
    let again = Investigations::create(&mut tx, &t, &changed, InvestigationPriority::Urgent, "x")
        .await
        .unwrap();
    assert!(
        matches!(again, CreateOutcome::Existing(ref s) if s.investigation.policy_id.as_str() == "default")
    );
    drop(tx);

    let mut i2 = stored.investigation.clone();
    i2.start(at(1)).unwrap();
    i2.push_step(step(0, StepOutcome::InProgress, 1));
    let s = checkpoint(&store, 1, &i2).await.unwrap();
    assert_eq!(s.queue.version, 2);
    i2.step_records[1] = step(2, StepOutcome::Succeeded, 1);
    i2.result_refs.push(FindingId::new("fnd_x").unwrap());
    let s = checkpoint(&store, 2, &i2).await.unwrap();
    assert_eq!(
        s.investigation.step_records[1].outcome,
        StepOutcome::Succeeded
    );
    // A finished step cannot be rewritten; a stale version conflicts; bad transitions fail.
    let mut bad = i2.clone();
    bad.step_records[1].detail = Some("rewritten".into());
    assert!(matches!(
        checkpoint(&store, 3, &bad).await.unwrap_err(),
        StateError::InvalidRecord(_)
    ));
    assert!(matches!(
        checkpoint(&store, 2, &i2).await.unwrap_err(),
        StateError::InvestigationVersionConflict {
            expected: 2,
            actual: 3,
            ..
        }
    ));
    let mut back = i2.clone();
    back.status = InvestigationStatus::Queued;
    assert!(matches!(
        checkpoint(&store, 3, &back).await.unwrap_err(),
        StateError::InvalidRecord(_)
    ));
    let mut tx = store.begin_write().await.unwrap();
    Investigations::append_step(
        &mut tx,
        &t,
        &i2.investigation_id,
        &step(3, StepOutcome::InProgress, 2),
    )
    .await
    .unwrap();
    assert!(
        Investigations::append_step(
            &mut tx,
            &t,
            &i2.investigation_id,
            &step(2, StepOutcome::Failed, 2)
        )
        .await
        .is_err()
    );
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let got = Investigations::get(&mut r, &t, &i2.investigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        got.investigation
            .step_records
            .iter()
            .map(|s| s.seq)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(got.queue.version, 3, "append_step is not a checkpoint");
    assert_eq!(
        Investigations::for_finding(&mut r, &t, &FindingId::new("fnd_x").unwrap(), None, 10)
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        Investigations::for_entity(&mut r, &t, &entity("host", "h1"), None, 10)
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    assert!(
        Investigations::get(&mut r, &tenant("other"), &i2.investigation_id)
            .await
            .unwrap()
            .is_none()
    );
    let audits: Vec<String> = AuditLog::list(&mut r, &t, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    assert_eq!(
        audits,
        ["investigation.created", "investigation.status_changed"]
    );
    drop(r);

    {
        let mut tx = store.begin_write().await.unwrap();
        Investigations::create(
            &mut tx,
            &t,
            &inv(&t, "b", 5, vec![], None),
            InvestigationPriority::Urgent,
            "x",
        )
        .await
        .unwrap();
    }
    let mut r = store.read().await.unwrap();
    assert!(
        Investigations::get(&mut r, &t, &InvestigationId::new("inv_b").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    drop(r);
    let kinds: Vec<String> = feed(&store, &t).await.into_iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        ["investigation.created"],
        "running is not announced; rolled-back create left nothing"
    );
}

#[tokio::test]
async fn investigation_list_filters_pagination_counts_and_feed() {
    let (_, store) = store().await;
    let t = tenant("acme");
    for (id, minute, pack) in [
        ("a", 0, "net"),
        ("b", 1, "net"),
        ("c", 2, "identity"),
        ("d", 3, "net"),
        ("e", 4, "net"),
    ] {
        create(
            &store,
            &inv(&t, id, minute, vec![entity("user", id)], Some(pack)),
            InvestigationPriority::Routine,
        )
        .await;
    }
    let mut r = store.read().await.unwrap();
    let load = |id: &str| InvestigationId::new(format!("inv_{id}")).unwrap();
    let mut b = Investigations::get(&mut r, &t, &load("b"))
        .await
        .unwrap()
        .unwrap()
        .investigation;
    let mut c = Investigations::get(&mut r, &t, &load("c"))
        .await
        .unwrap()
        .unwrap()
        .investigation;
    let mut d = Investigations::get(&mut r, &t, &load("d"))
        .await
        .unwrap()
        .unwrap()
        .investigation;
    drop(r);
    b.start(at(10)).unwrap();
    b.begin_wait(WaitingReason::ApprovalRequired, at(10), Duration::hours(1))
        .unwrap();
    checkpoint(&store, 1, &b).await.unwrap();
    c.start(at(10)).unwrap();
    c.finish(InvestigationStatus::Failed, None, at(11)).unwrap();
    checkpoint(&store, 1, &c).await.unwrap();
    d.start(at(10)).unwrap();
    d.begin_wait(
        WaitingReason::RouteUnavailable,
        at(10),
        Duration::minutes(1),
    )
    .unwrap();
    let s = checkpoint(&store, 1, &d).await.unwrap();
    assert!(d.expire_wait(at(12)).unwrap());
    checkpoint(&store, s.queue.version, &d).await.unwrap();

    let mut r = store.read().await.unwrap();
    let list = |f: InvestigationFilter| f;
    let names = |p: &InvestigationPage| {
        p.items
            .iter()
            .map(|s| s.investigation.investigation_id.to_string())
            .collect::<Vec<_>>()
    };
    let mut all = Vec::new();
    let mut after = None;
    loop {
        let page = Investigations::list(
            &mut r,
            &t,
            &InvestigationFilter::default(),
            after.as_ref(),
            2,
        )
        .await
        .unwrap();
        all.extend(names(&page));
        match page.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    assert_eq!(all, ["inv_e", "inv_d", "inv_c", "inv_b", "inv_a"]);
    for (f, want) in [
        (
            list(InvestigationFilter {
                statuses: vec![InvestigationStatus::Queued],
                ..Default::default()
            }),
            vec!["inv_e", "inv_a"],
        ),
        (
            list(InvestigationFilter {
                waiting_reasons: vec![WaitingReason::ApprovalRequired],
                ..Default::default()
            }),
            vec!["inv_b"],
        ),
        (
            list(InvestigationFilter {
                pack_ids: vec![PackId::new("identity").unwrap()],
                ..Default::default()
            }),
            vec!["inv_c"],
        ),
        (
            list(InvestigationFilter {
                trigger_kinds: vec!["manual".into()],
                ..Default::default()
            }),
            vec![],
        ),
        (
            list(InvestigationFilter {
                entity: Some(entity("user", "d")),
                ..Default::default()
            }),
            vec!["inv_d"],
        ),
        (
            list(InvestigationFilter {
                from: Some(at(1)),
                to: Some(at(3)),
                ..Default::default()
            }),
            vec!["inv_c", "inv_b"],
        ),
    ] {
        assert_eq!(
            names(
                &Investigations::list(&mut r, &t, &f, None, 100)
                    .await
                    .unwrap()
            ),
            want,
            "{f:?}"
        );
    }
    let counts = Investigations::counts_by_status(&mut r, &t).await.unwrap();
    assert_eq!(
        counts,
        vec![
            (InvestigationStatus::Queued, 2),
            (InvestigationStatus::Waiting, 1),
            (InvestigationStatus::Completed, 1),
            (InvestigationStatus::Failed, 1)
        ]
    );
    assert_eq!(
        Overview::active_investigations(&mut r, &t).await.unwrap(),
        3
    );
    assert_eq!(
        Overview::active_investigations(&mut r, &tenant("other"))
            .await
            .unwrap(),
        0
    );
    let dstored = Investigations::get(&mut r, &t, &load("d"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        dstored.investigation.incomplete_reason,
        Some(IncompleteReason::WaitExpired)
    );
    drop(r);

    let entries = feed(&store, &t).await;
    let kinds: Vec<&str> = entries.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == "investigation.created")
            .count(),
        5
    );
    assert!(kinds.contains(&"investigation.failed"));
    assert!(kinds.contains(&"investigation.completed"));
    let waiting = entries
        .iter()
        .find(|e| e.kind == "investigation.waiting" && e.subject_id == "inv_b")
        .unwrap();
    assert_eq!(
        waiting.detail["waiting_reason"],
        serde_json::json!("approval_required")
    );
    assert_eq!(
        (
            waiting.min_role,
            waiting.pack_id.as_ref().map(|p| p.as_str())
        ),
        (Role::Viewer, Some("net"))
    );
    assert_eq!(waiting.entities, vec![entity("user", "b")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_claimers_never_share_an_investigation() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for n in 0..60 {
        Investigations::create(
            &mut tx,
            &t,
            &inv(&t, &format!("i{n}"), 0, vec![], None),
            InvestigationPriority::Routine,
            "x",
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let mut handles = Vec::new();
    for w in 0..8 {
        let (store, t) = (store.clone(), t.clone());
        handles.push(tokio::spawn(async move {
            let mut mine = Vec::new();
            loop {
                let got = claim(&store, &t, &opts(&format!("w{w}"), 3, 1000)).await;
                if got.is_empty() {
                    break;
                }
                mine.extend(ids(&got));
            }
            mine
        }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.await.unwrap());
    }
    let unique: std::collections::HashSet<_> = all.iter().collect();
    assert_eq!((all.len(), unique.len()), (60, 60));
}

#[tokio::test]
async fn lease_expiry_reclaim_renew_release_and_concurrency_cap() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    for (id, m) in [("a", 0), ("b", 1), ("c", 2)] {
        create(
            &store,
            &inv(&t, id, m, vec![], None),
            InvestigationPriority::Routine,
        )
        .await;
    }
    let first = claim(&store, &t, &opts("w1", 10, 2)).await;
    assert_eq!(ids(&first), ["inv_a", "inv_b"]);
    assert!(
        first
            .iter()
            .all(|c| c.reason == ClaimReason::Ready && c.lease.attempt == 1)
    );
    assert!(
        claim(&store, &t, &opts("w2", 10, 2)).await.is_empty(),
        "cap reached"
    );

    let mut tx = store.begin_write().await.unwrap();
    let a_lease = Investigations::renew(
        &mut tx,
        &t,
        &InvestigationId::new("inv_a").unwrap(),
        &first[0].lease,
        at(20),
    )
    .await
    .unwrap();
    Investigations::release(
        &mut tx,
        &t,
        &InvestigationId::new("inv_b").unwrap(),
        &first[1].lease,
        Some(at(3)),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(ids(&claim(&store, &t, &opts("w2", 10, 2)).await), ["inv_c"]);

    manual.advance_by(Duration::minutes(6));
    let again = claim(&store, &t, &opts("w3", 10, 3)).await;
    assert_eq!(ids(&again), ["inv_b", "inv_c"]);
    let c = &again[1];
    assert_eq!(
        (c.reason, c.lease.attempt, c.stored.queue.attempts),
        (ClaimReason::Reclaimed, 2, 2)
    );
    assert_eq!(again[0].reason, ClaimReason::Ready);
    let mut tx = store.begin_write().await.unwrap();
    let stale = Lease {
        worker: "w2".into(),
        attempt: 1,
        leased_until: at(5),
    };
    let err = Investigations::release(
        &mut tx,
        &t,
        &InvestigationId::new("inv_c").unwrap(),
        &stale,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::LeaseLost { .. }));
    assert!(
        Investigations::renew(
            &mut tx,
            &t,
            &InvestigationId::new("inv_a").unwrap(),
            &a_lease,
            at(30)
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn urgent_first_fifo_and_routine_is_not_starved() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    create(
        &store,
        &inv(&t, "r_old", 0, vec![], None),
        InvestigationPriority::Routine,
    )
    .await;
    manual.advance_by(Duration::minutes(10));
    create(
        &store,
        &inv(&t, "r_new", 10, vec![], None),
        InvestigationPriority::Routine,
    )
    .await;
    create(
        &store,
        &inv(&t, "u1", 10, vec![], None),
        InvestigationPriority::Urgent,
    )
    .await;
    manual.advance_by(Duration::minutes(1));
    create(
        &store,
        &inv(&t, "u2", 11, vec![], None),
        InvestigationPriority::Urgent,
    )
    .await;

    let mut tx = store.begin_write().await.unwrap();
    let order = ids(&Investigations::claim(&mut tx, &t, &opts("w", 10, 10))
        .await
        .unwrap());
    drop(tx);
    assert_eq!(order, ["inv_u1", "inv_u2", "inv_r_old", "inv_r_new"]);

    manual.advance_by(Duration::minutes(20));
    let mut tx = store.begin_write().await.unwrap();
    let order = ids(&Investigations::claim(&mut tx, &t, &opts("w", 10, 10))
        .await
        .unwrap());
    drop(tx);
    assert_eq!(order, ["inv_r_old", "inv_u1", "inv_u2", "inv_r_new"]);
}

fn request(t: &TenantId, esc: &str, investigation: &str, minute: i64) -> EscalationRequest {
    EscalationRequest {
        schema_version: SchemaVersion::CURRENT,
        escalation_id: EscalationId::new(format!("esc_{esc}")).unwrap(),
        tenant_id: t.clone(),
        investigation_id: InvestigationId::new(format!("inv_{investigation}")).unwrap(),
        observation_refs: vec![],
        from_stage: StageId::new("classifier").unwrap(),
        requested_capability: CapabilityName::new("deep_investigation").unwrap(),
        reason_codes: vec![ReasonCode::new("high_potential_impact").unwrap()],
        reason_summary: "Identity and network anomalies may be related.".into(),
        severity_estimate: Some(Severity::High),
        uncertainty: Uncertainty::High,
        evidence_refs: vec![],
        missing_evidence: vec!["maintenance context".into()],
        created_at: at(minute),
        config_revision: ConfigRevision::new("rev-1").unwrap(),
        origin: EscalationOrigin {
            kind: EscalationOriginKind::Model,
            id: Some("local/small".into()),
        },
        classification: Classification::Internal,
    }
}

fn decision(
    s: &StoredEscalation,
    kind: EscalationDecisionKind,
    reasons: &[&str],
) -> EscalationDecision {
    EscalationDecision {
        schema_version: SchemaVersion::CURRENT,
        escalation_id: s.request.escalation_id.clone(),
        tenant_id: s.request.tenant_id.clone(),
        decision: kind,
        policy_id: PolicyId::new("default").unwrap(),
        policy_revision: ConfigRevision::new("rev-1").unwrap(),
        selected_route: Some(SelectedRoute {
            provider_id: ProviderId::new("hosted").unwrap(),
            model: "big".into(),
            trust_zone: TrustZone::ExternalHosted,
            stage: Some(StageId::new("deep-hosted").unwrap()),
        }),
        reason_codes: reasons
            .iter()
            .map(|r| ReasonCode::new(*r).unwrap())
            .collect(),
        reserved_budget: None,
        data_policy_result: DataPolicyResult {
            outcome: DataPolicyOutcome::Allowed,
            classification: Classification::Internal,
            redaction_profile: None,
        },
        decided_at: t0(),
        status: if kind == EscalationDecisionKind::Denied {
            EscalationStatus::Cancelled
        } else {
            EscalationStatus::Pending
        },
        attempt_refs: vec![],
        idempotency_key: s.idempotency_key.clone(),
    }
}

async fn esc_request(store: &Store, r: &EscalationRequest) -> RequestOutcome {
    let mut tx = store.begin_write().await.unwrap();
    let out = Escalations::request(&mut tx, &r.tenant_id, r, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    out
}

async fn esc_decide(store: &Store, t: &TenantId, d: &EscalationDecision) -> StoredEscalation {
    let mut tx = store.begin_write().await.unwrap();
    let s = Escalations::record_decision(&mut tx, t, d).await.unwrap();
    tx.commit().await.unwrap();
    s
}

#[tokio::test]
async fn escalation_idempotency_decisions_attempts_and_feed() {
    let (_, store) = store().await;
    let t = tenant("acme");
    create(
        &store,
        &inv(&t, "a", 0, vec![entity("host", "h1")], Some("net")),
        InvestigationPriority::Urgent,
    )
    .await;
    let req = request(&t, "1", "a", 1);
    let created = esc_request(&store, &req).await;
    assert!(matches!(created, RequestOutcome::Created(_)));
    let s = created.stored().clone();
    assert!(canonical_eq_as_json(&s.request, &req));
    assert_eq!(s.pack_id.as_ref().map(|p| p.as_str()), Some("net"));
    assert!(matches!(esc_request(&store, &req).await, RequestOutcome::Existing(ref e) if e == &s));
    let mut tx = store.begin_write().await.unwrap();
    let key = IdempotencyKey::new("inv_a:classifier:1").unwrap();
    let mut retry = request(&t, "1-retry", "a", 2);
    let first = Escalations::request(&mut tx, &t, &retry, Some(&key))
        .await
        .unwrap();
    retry.escalation_id = EscalationId::new("esc_1-retry-2").unwrap();
    let second = Escalations::request(&mut tx, &t, &retry, Some(&key))
        .await
        .unwrap();
    assert!(
        matches!(second, RequestOutcome::Existing(ref e) if e.request.escalation_id == first.stored().request.escalation_id)
    );
    let err = Escalations::request(&mut tx, &t, &request(&t, "x", "nope", 1), None)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::NotFound { .. }));
    tx.commit().await.unwrap();

    let d = decision(&s, EscalationDecisionKind::Approved, &[]);
    let after = esc_decide(&store, &t, &d).await;
    assert_eq!(after.decision.as_ref(), Some(&d));
    assert_eq!(
        esc_decide(&store, &t, &d).await,
        after,
        "identical decision is a no-op"
    );
    let mut tx = store.begin_write().await.unwrap();
    let mut other = d.clone();
    other.decision = EscalationDecisionKind::Denied;
    other.reason_codes = vec![ReasonCode::new("budget").unwrap()];
    other.status = EscalationStatus::Cancelled;
    assert!(
        Escalations::record_decision(&mut tx, &t, &other)
            .await
            .is_err(),
        "already decided"
    );
    Escalations::set_status(
        &mut tx,
        &t,
        &s.request.escalation_id,
        EscalationStatus::Dispatched,
    )
    .await
    .unwrap();
    assert!(
        Escalations::set_status(
            &mut tx,
            &t,
            &s.request.escalation_id,
            EscalationStatus::Pending
        )
        .await
        .is_err()
    );
    let attempt = |outcome: AttemptOutcome, finished: bool| EscalationAttempt {
        schema_version: SchemaVersion::CURRENT,
        attempt_id: AttemptId::new("att_1").unwrap(),
        tenant_id: t.clone(),
        escalation_id: s.request.escalation_id.clone(),
        route: d.selected_route.clone().unwrap(),
        started_at: at(2),
        finished_at: finished.then(|| at(3)),
        outcome,
        usage: finished.then_some(TokenUsage {
            input_tokens: 5000,
            output_tokens: 800,
            estimated_cost: Some(UsdMicros(42)),
        }),
        error: None,
    };
    Escalations::record_attempt(&mut tx, &t, &attempt(AttemptOutcome::InProgress, false))
        .await
        .unwrap();
    Escalations::record_attempt(&mut tx, &t, &attempt(AttemptOutcome::Succeeded, true))
        .await
        .unwrap();
    assert!(
        Escalations::record_attempt(&mut tx, &t, &attempt(AttemptOutcome::Failed, true))
            .await
            .is_err()
    );
    Escalations::set_status(
        &mut tx,
        &t,
        &s.request.escalation_id,
        EscalationStatus::Completed,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let got = Escalations::get(&mut r, &t, &s.request.escalation_id)
        .await
        .unwrap()
        .unwrap();
    let dec = got.decision.unwrap();
    assert_eq!(
        (dec.status, dec.attempt_refs.len()),
        (EscalationStatus::Completed, 1)
    );
    let attempts = Escalations::attempts(&mut r, &t, &s.request.escalation_id)
        .await
        .unwrap();
    assert_eq!(attempts, vec![attempt(AttemptOutcome::Succeeded, true)]);
    let history =
        Escalations::list_for_investigation(&mut r, &t, &InvestigationId::new("inv_a").unwrap())
            .await
            .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].request.escalation_id.as_str(), "esc_1");
    assert!(
        Escalations::get(&mut r, &tenant("other"), &s.request.escalation_id)
            .await
            .unwrap()
            .is_none()
    );
    let audits: Vec<String> = AuditLog::list(&mut r, &t, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    assert_eq!(
        audits
            .iter()
            .filter(|a| *a == "escalation.requested")
            .count(),
        2
    );
    assert_eq!(
        audits.iter().filter(|a| *a == "escalation.decided").count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approval_decide_race_wakes_the_investigation_once() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let base = create(
        &store,
        &inv(&t, "a", 0, vec![], Some("net")),
        InvestigationPriority::Routine,
    )
    .await;
    let s = esc_request(&store, &request(&t, "1", "a", 1))
        .await
        .stored()
        .clone();
    esc_decide(
        &store,
        &t,
        &decision(
            &s,
            EscalationDecisionKind::ApprovalRequired,
            &["hosted_destination"],
        ),
    )
    .await;

    let claimed = claim(&store, &t, &opts("w", 1, 5)).await.remove(0);
    let mut i = base.investigation.clone();
    i.start(at(1)).unwrap();
    i.begin_wait(WaitingReason::ApprovalRequired, at(1), Duration::hours(4))
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Investigations::update(&mut tx, &t, 1, &i).await.unwrap();
    Investigations::await_escalation(&mut tx, &t, &i.investigation_id, &s.request.escalation_id)
        .await
        .unwrap();
    Investigations::release(&mut tx, &t, &i.investigation_id, &claimed.lease, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    manual.advance_by(Duration::minutes(2));
    assert!(
        claim(&store, &t, &opts("w", 1, 5)).await.is_empty(),
        "asleep until approved"
    );

    let mut r = store.read().await.unwrap();
    let pending = Escalations::pending_approvals(&mut r, &t, &ApprovalFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(pending.items.len(), 1);
    assert!(
        Escalations::pending_approvals(
            &mut r,
            &t,
            &ApprovalFilter {
                pack_ids: vec![PackId::new("identity").unwrap()],
                ..Default::default()
            },
            None,
            10
        )
        .await
        .unwrap()
        .items
        .is_empty()
    );
    let stored = Investigations::get(&mut r, &t, &i.investigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.queue.awaiting_escalation_id.as_ref(),
        Some(&s.request.escalation_id)
    );
    drop(r);

    let mut handles = Vec::new();
    for (actor, verdict) in [
        ("user:alice", ApprovalVerdict::Approve),
        ("user:bob", ApprovalVerdict::Reject),
    ] {
        let (store, t, id) = (store.clone(), t.clone(), s.request.escalation_id.clone());
        handles.push(tokio::spawn(async move {
            let mut tx = store.begin_write().await.unwrap();
            let out = Escalations::decide(
                &mut tx,
                &t,
                &id,
                &Approval {
                    verdict,
                    actor: actor.into(),
                    reason_codes: vec![ReasonCode::new("operator_decision").unwrap()],
                    comment: Some("checked".into()),
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            out
        }));
    }
    let outcomes: Vec<DecideOutcome> = futures_join(handles).await;
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| matches!(o, DecideOutcome::Decided(_)))
            .count(),
        1
    );
    let loser = outcomes
        .iter()
        .find(|o| matches!(o, DecideOutcome::NotPending { .. }))
        .unwrap();
    assert!(matches!(
        loser,
        DecideOutcome::NotPending {
            current: Some(EscalationDecisionKind::Approved | EscalationDecisionKind::Denied)
        }
    ));

    let woken = claim(&store, &t, &opts("w", 1, 5)).await;
    assert_eq!(woken.len(), 1);
    assert_eq!(woken[0].reason, ClaimReason::Woken);
    let entries = feed(&store, &t).await;
    let approval = entries
        .iter()
        .find(|e| e.kind == "escalation.approval_required")
        .unwrap();
    assert_eq!(
        (
            approval.min_role,
            approval.pack_id.as_ref().map(|p| p.as_str())
        ),
        (Role::Operator, Some("net"))
    );
    assert!(
        entries
            .iter()
            .any(|e| e.kind == "escalation.approved" || e.kind == "escalation.rejected")
    );
    let mut r = store.read().await.unwrap();
    let stats = Escalations::stats(&mut r, &t, TimeRange::new(at(0), at(60)).unwrap())
        .await
        .unwrap();
    assert_eq!(stats.requests, 1);
    assert_eq!(stats.pending_approvals, 0);
    assert_eq!(stats.operator_approved + stats.operator_rejected, 1);
}

async fn futures_join<T: Send + 'static>(hs: Vec<tokio::task::JoinHandle<T>>) -> Vec<T> {
    let mut out = Vec::new();
    for h in hs {
        out.push(h.await.unwrap());
    }
    out
}

#[tokio::test]
async fn wait_deadline_and_cancel_requests_make_investigations_claimable() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let w = create(
        &store,
        &inv(&t, "w", 0, vec![], None),
        InvestigationPriority::Routine,
    )
    .await;
    let q = create(
        &store,
        &inv(&t, "q", 0, vec![], None),
        InvestigationPriority::Routine,
    )
    .await;
    let run = create(
        &store,
        &inv(&t, "r", 0, vec![], None),
        InvestigationPriority::Routine,
    )
    .await;
    let claimed = claim(&store, &t, &long("w1")).await;
    assert_eq!(claimed.len(), 3);
    let lease = |id: &str| {
        claimed
            .iter()
            .find(|c| c.stored.investigation.investigation_id.as_str() == id)
            .unwrap()
            .lease
            .clone()
    };

    let mut wi = w.investigation.clone();
    wi.start(at(0)).unwrap();
    wi.begin_wait(
        WaitingReason::RouteUnavailable,
        at(0),
        Duration::minutes(10),
    )
    .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Investigations::update(&mut tx, &t, 1, &wi).await.unwrap();
    Investigations::release(&mut tx, &t, &wi.investigation_id, &lease("inv_w"), None)
        .await
        .unwrap();
    Investigations::release(
        &mut tx,
        &t,
        &q.investigation.investigation_id,
        &lease("inv_q"),
        Some(at(1000)),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Investigations::request_cancel(
            &mut tx,
            &t,
            &run.investigation.investigation_id,
            "user:alice"
        )
        .await
        .unwrap(),
        CancelOutcome::Requested
    );
    assert_eq!(
        Investigations::request_cancel(
            &mut tx,
            &t,
            &run.investigation.investigation_id,
            "user:alice"
        )
        .await
        .unwrap(),
        CancelOutcome::AlreadyRequested
    );
    Investigations::request_cancel(&mut tx, &t, &q.investigation.investigation_id, "user:alice")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        Investigations::is_cancel_requested(&mut r, &t, &run.investigation.investigation_id)
            .await
            .unwrap()
    );
    assert!(
        !Investigations::is_cancel_requested(&mut r, &t, &wi.investigation_id)
            .await
            .unwrap()
    );
    drop(r);
    let got = claim(&store, &t, &long("w2")).await;
    assert_eq!(ids(&got), ["inv_q"]);
    assert_eq!(got[0].reason, ClaimReason::CancelRequested);

    manual.advance_by(Duration::minutes(10));
    let got = claim(&store, &t, &long("w2")).await;
    assert_eq!(ids(&got), ["inv_w"]);
    assert_eq!(got[0].reason, ClaimReason::WaitExpired);
    let mut done = got[0].stored.investigation.clone();
    assert!(done.expire_wait(manual_now(&manual)).unwrap());
    let fin = checkpoint(&store, got[0].stored.queue.version, &done)
        .await
        .unwrap();
    assert!(fin.queue.lease.is_none(), "terminal clears the lease");
    // Terminal investigations are never claimed and cannot be cancelled.
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Investigations::request_cancel(&mut tx, &t, &done.investigation_id, "x")
            .await
            .unwrap(),
        CancelOutcome::AlreadyFinished
    );
    let now = tx.now();
    assert_eq!(
        Investigations::delete_finished_before(&mut tx, &t, now, 10)
            .await
            .unwrap(),
        0,
        "completed exactly now"
    );
    assert_eq!(
        Investigations::delete_finished_before(&mut tx, &t, now + Duration::seconds(1), 10)
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        Investigations::get(&mut r, &t, &done.investigation_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Investigations::steps(&mut r, &t, &done.investigation_id)
            .await
            .unwrap()
            .is_empty()
    );
}

fn long(worker: &str) -> ClaimOptions {
    ClaimOptions {
        lease_for: Duration::hours(1),
        ..opts(worker, 10, 10)
    }
}

fn manual_now(m: &sfd_contracts::ManualClock) -> chrono::DateTime<chrono::Utc> {
    use sfd_contracts::Clock;
    m.now()
}
