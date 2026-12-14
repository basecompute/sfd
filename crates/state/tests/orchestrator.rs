mod common;

use std::collections::BTreeMap;

use chrono::Duration;
use common::*;
use serde_json::{Value, json};
use sfd_contracts::common::{TimeRange, TokenUsage, TrustZone, UsdMicros};
use sfd_contracts::escalation::{
    AttemptOutcome, DataPolicyOutcome, DataPolicyResult, EscalationAttempt, EscalationDecisionKind,
    EscalationOrigin, EscalationOriginKind, EscalationStatus, SelectedRoute,
};
use sfd_contracts::investigation::{
    BudgetLimits, InvestigationScope, NewInvestigation, Trigger, WaitingReason,
};
use sfd_contracts::{
    AttemptId, CapabilityName, Classification, ConfigRevision, EscalationDecision, EscalationId,
    EscalationRequest, Investigation, InvestigationId, InvestigationStatus, ObservationId,
    PolicyId, ProviderId, ReasonCode, SchemaVersion, Severity, StageId, TenantId, Uncertainty,
};
use sfd_state::*;
use sqlx::Connection;

fn inv(t: &TenantId, id: &str, created_min: i64) -> Investigation {
    Investigation::new(NewInvestigation {
        investigation_id: InvestigationId::new(format!("inv_{id}")).unwrap(),
        tenant_id: t.clone(),
        trigger: Trigger::Observation {
            observation_id: ObservationId::new(format!("obs_{id}")).unwrap(),
        },
        observation_refs: vec![],
        scope: InvestigationScope::default(),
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

fn iid(id: &str) -> InvestigationId {
    InvestigationId::new(format!("inv_{id}")).unwrap()
}

async fn create(
    store: &Store,
    t: &TenantId,
    id: &str,
    p: InvestigationPriority,
) -> StoredInvestigation {
    let mut tx = store.begin_write().await.unwrap();
    let s = Investigations::create(&mut tx, t, &inv(t, id, 0), p, "orchestrator")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    s.stored().clone()
}

fn opts(worker: &str, cap: u32) -> ClaimOptions {
    ClaimOptions {
        worker: worker.into(),
        lease_for: Duration::minutes(5),
        limit: 10,
        max_concurrent: cap,
        starvation_bound: Duration::minutes(30),
    }
}

async fn claim(
    store: &Store,
    t: &TenantId,
    o: &ClaimOptions,
    p: &ClaimPolicy,
) -> Vec<ClaimedInvestigation> {
    let mut tx = store.begin_write().await.unwrap();
    let got = Investigations::claim_with(&mut tx, t, o, p).await.unwrap();
    tx.commit().await.unwrap();
    got
}

fn names(c: &[ClaimedInvestigation]) -> Vec<String> {
    c.iter()
        .map(|c| c.stored.investigation.investigation_id.to_string())
        .collect()
}

fn run_state(phase: &str) -> Value {
    json!({"phase": phase, "stage": "classifier", "retries": {"triage": 1}, "gathered": [], "score": 2.0})
}

async fn checkpoint(
    store: &Store,
    t: &TenantId,
    version: u64,
    i: &Investigation,
    lease: &Lease,
    extras: CheckpointExtras<'_>,
) -> Result<StoredInvestigation> {
    let mut tx = store.begin_write().await?;
    let s = Investigations::update_with(&mut tx, t, version, i, lease, &extras).await?;
    tx.commit().await?;
    Ok(s)
}

#[tokio::test]
async fn fenced_checkpoints_and_working_state() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    create(&store, &t, "a", InvestigationPriority::Routine).await;
    let c1 = claim(&store, &t, &opts("w1", 5), &ClaimPolicy::default())
        .await
        .remove(0);
    let mut i = c1.stored.investigation.clone();
    i.start(at(0)).unwrap();
    let ws = run_state("triage");
    let s = checkpoint(
        &store,
        &t,
        1,
        &i,
        &c1.lease,
        CheckpointExtras {
            working_state: Some(&ws),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(sfd_contracts::canonical::canonical_eq(
        s.working_state.as_ref().unwrap(),
        &ws
    ));
    let s = checkpoint(&store, &t, 2, &i, &c1.lease, CheckpointExtras::default())
        .await
        .unwrap();
    assert!(s.working_state.is_some());

    manual.advance_by(Duration::minutes(6));
    let c2 = claim(&store, &t, &opts("w2", 5), &ClaimPolicy::default())
        .await
        .remove(0);
    assert_eq!((c2.reason, c2.lease.attempt), (ClaimReason::Reclaimed, 2));
    assert!(sfd_contracts::canonical::canonical_eq(
        c2.stored.working_state.as_ref().unwrap(),
        &ws
    ));
    let err = checkpoint(&store, &t, 3, &i, &c1.lease, CheckpointExtras::default())
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::LeaseLost { .. }), "{err:?}");
    let s = checkpoint(
        &store,
        &t,
        3,
        &i,
        &c2.lease,
        CheckpointExtras {
            working_state: Some(&Value::Null),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!((s.working_state, s.queue.version), (None, 4));

    let big = json!({"blob": "x".repeat(MAX_WORKING_STATE_BYTES)});
    let err = checkpoint(
        &store,
        &t,
        4,
        &i,
        &c2.lease,
        CheckpointExtras {
            working_state: Some(&big),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::InvalidRecord(_)));
    let leaky = json!({"pending_call": {"messages": [{"role": "user"}]}});
    let err = checkpoint(
        &store,
        &t,
        4,
        &i,
        &c2.lease,
        CheckpointExtras {
            working_state: Some(&leaky),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::InvalidRecord(_)));

    i.finish(InvestigationStatus::Completed, None, at(7))
        .unwrap();
    let done = checkpoint(
        &store,
        &t,
        4,
        &i,
        &c2.lease,
        CheckpointExtras {
            working_state: Some(&ws),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(done.queue.lease.is_none());
    assert!(matches!(
        checkpoint(&store, &t, 5, &i, &c2.lease, CheckpointExtras::default())
            .await
            .unwrap_err(),
        StateError::LeaseLost { .. }
    ));
    manual.advance_by(Duration::days(1));
    let mut tx = store.begin_write().await.unwrap();
    let now = tx.now();
    assert_eq!(
        Investigations::delete_finished_before(&mut tx, &t, now, 10)
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    let mut raw = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(store.path()),
    )
    .await
    .unwrap();
    let left: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM investigations WHERE working_state IS NOT NULL")
            .fetch_one(&mut raw)
            .await
            .unwrap();
    assert_eq!(left, 0);
    raw.close().await.unwrap();
}

#[tokio::test]
async fn operator_requests_are_listed_consumed_at_checkpoint_and_wake_the_investigation() {
    let (_, store) = store().await;
    let t = tenant("acme");
    create(&store, &t, "a", InvestigationPriority::Routine).await;
    let c = claim(&store, &t, &opts("w", 5), &ClaimPolicy::default())
        .await
        .remove(0);
    let mut i = c.stored.investigation.clone();
    i.start(at(0)).unwrap();
    i.begin_wait(WaitingReason::RouteUnavailable, at(0), Duration::hours(1))
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Investigations::update_with(&mut tx, &t, 1, &i, &c.lease, &CheckpointExtras::default())
        .await
        .unwrap();
    Investigations::release(&mut tx, &t, &i.investigation_id, &c.lease, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        claim(&store, &t, &opts("w", 5), &ClaimPolicy::default())
            .await
            .is_empty(),
        "asleep"
    );

    let mut tx = store.begin_write().await.unwrap();
    let r1 = Investigations::add_operator_request(
        &mut tx,
        &t,
        &i.investigation_id,
        "deeper_analysis",
        "user:alice",
        &json!({"note": "check vpn"}),
    )
    .await
    .unwrap();
    let r2 = Investigations::add_operator_request(
        &mut tx,
        &t,
        &i.investigation_id,
        "deeper_analysis",
        "user:bob",
        &json!({}),
    )
    .await
    .unwrap();
    assert_eq!((r1.seq, r2.seq), (1, 2));
    assert!(
        Investigations::add_operator_request(
            &mut tx,
            &t,
            &i.investigation_id,
            "Bad Kind",
            "x",
            &json!({})
        )
        .await
        .is_err()
    );
    assert!(
        Investigations::add_operator_request(
            &mut tx,
            &t,
            &i.investigation_id,
            "deeper_analysis",
            "x",
            &json!({"prompt": "y"})
        )
        .await
        .is_err()
    );
    tx.commit().await.unwrap();

    let woken = claim(&store, &t, &opts("w", 5), &ClaimPolicy::default())
        .await
        .remove(0);
    assert_eq!(woken.reason, ClaimReason::Woken);
    let mut r = store.read().await.unwrap();
    let pending = Investigations::operator_requests(&mut r, &t, &i.investigation_id)
        .await
        .unwrap();
    assert_eq!(pending, vec![r1.clone(), r2.clone()]);
    assert!(
        Investigations::operator_requests(&mut r, &tenant("other"), &i.investigation_id)
            .await
            .unwrap()
            .is_empty()
    );
    drop(r);
    let mut i2 = woken.stored.investigation.clone();
    i2.resume(at(1)).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Investigations::update_with(
        &mut tx,
        &t,
        woken.stored.queue.version,
        &i2,
        &woken.lease,
        &CheckpointExtras {
            consumed_operator_requests: Some(1),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Investigations::operator_requests(&mut r, &t, &i.investigation_id)
            .await
            .unwrap(),
        vec![r2]
    );
    let actions: Vec<String> = AuditLog::list(&mut r, &t, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "investigation.operator_request")
            .count(),
        2
    );
}

fn request(t: &TenantId, esc: &str, investigation: &str) -> EscalationRequest {
    EscalationRequest {
        schema_version: SchemaVersion::CURRENT,
        escalation_id: EscalationId::new(format!("esc_{esc}")).unwrap(),
        tenant_id: t.clone(),
        investigation_id: iid(investigation),
        observation_refs: vec![],
        from_stage: StageId::new("classifier").unwrap(),
        requested_capability: CapabilityName::new("deep_investigation").unwrap(),
        reason_codes: vec![ReasonCode::new("high_potential_impact").unwrap()],
        reason_summary: "Related anomalies.".into(),
        severity_estimate: Some(Severity::High),
        uncertainty: Uncertainty::High,
        evidence_refs: vec![],
        missing_evidence: vec![],
        created_at: at(1),
        config_revision: ConfigRevision::new("rev-1").unwrap(),
        origin: EscalationOrigin {
            kind: EscalationOriginKind::Model,
            id: None,
        },
        classification: Classification::Internal,
    }
}

#[tokio::test]
async fn escalation_extension_through_request_decision_and_attempt() {
    let (_, store) = store().await;
    let t = tenant("acme");
    create(&store, &t, "a", InvestigationPriority::Urgent).await;
    let req = request(&t, "1", "a");
    let ext0 = json!({"stage": "deep-hosted", "hosted_permitted": false});
    let mut tx = store.begin_write().await.unwrap();
    let s = Escalations::request_with(&mut tx, &t, &req, None, Some(&ext0))
        .await
        .unwrap()
        .stored()
        .clone();
    assert_eq!(s.extension, Some(ext0.clone()));
    let again =
        Escalations::request_with(&mut tx, &t, &req, None, Some(&json!({"stage": "other"})))
            .await
            .unwrap();
    assert!(matches!(again, RequestOutcome::Existing(ref e) if e.extension == Some(ext0.clone())));
    assert!(
        Escalations::set_extension(&mut tx, &t, &req.escalation_id, &json!({"completion": "x"}))
            .await
            .is_err()
    );
    let big = json!({"x": "y".repeat(MAX_ESCALATION_EXTENSION_BYTES)});
    assert!(
        Escalations::set_extension(&mut tx, &t, &req.escalation_id, &big)
            .await
            .is_err()
    );

    let decision = EscalationDecision {
        schema_version: SchemaVersion::CURRENT,
        escalation_id: req.escalation_id.clone(),
        tenant_id: t.clone(),
        decision: EscalationDecisionKind::Approved,
        policy_id: PolicyId::new("default").unwrap(),
        policy_revision: ConfigRevision::new("rev-1").unwrap(),
        selected_route: Some(SelectedRoute {
            provider_id: ProviderId::new("hosted").unwrap(),
            model: "big".into(),
            trust_zone: TrustZone::ExternalHosted,
            stage: Some(StageId::new("deep-hosted").unwrap()),
        }),
        reason_codes: vec![],
        reserved_budget: None,
        data_policy_result: DataPolicyResult {
            outcome: DataPolicyOutcome::Allowed,
            classification: Classification::Internal,
            redaction_profile: None,
        },
        decided_at: at(2),
        status: EscalationStatus::Pending,
        attempt_refs: vec![],
        idempotency_key: s.idempotency_key.clone(),
    };
    let ext1 = json!({"stage": "deep-hosted", "hosted_permitted": true});
    let after = Escalations::record_decision_with(&mut tx, &t, &decision, Some(&ext1))
        .await
        .unwrap();
    assert_eq!(after.extension, Some(ext1));
    let attempt = EscalationAttempt {
        schema_version: SchemaVersion::CURRENT,
        attempt_id: AttemptId::new("att_1").unwrap(),
        tenant_id: t.clone(),
        escalation_id: req.escalation_id.clone(),
        route: decision.selected_route.clone().unwrap(),
        started_at: at(3),
        finished_at: Some(at(4)),
        outcome: AttemptOutcome::Succeeded,
        usage: Some(TokenUsage {
            input_tokens: 4000,
            output_tokens: 600,
            estimated_cost: Some(UsdMicros(120)),
        }),
        error: None,
    };
    let ext2 = json!({"stage": "deep-hosted", "hosted_permitted": true, "latency_ms": 2400, "tokens": 4600, "cost_micros": 120});
    Escalations::record_attempt_with(&mut tx, &t, &attempt, Some(&ext2))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let history = Escalations::list_for_investigation(&mut r, &t, &iid("a"))
        .await
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].extension, Some(ext2));
    assert_eq!(
        history[0].decision.as_ref().unwrap().attempt_refs,
        vec![AttemptId::new("att_1").unwrap()]
    );
}

#[tokio::test]
async fn urgent_only_claims_and_the_urgent_reservation() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    for id in ["r1", "r2", "r3"] {
        create(&store, &t, id, InvestigationPriority::Routine).await;
    }
    manual.advance_by(Duration::minutes(40));
    create(&store, &t, "u1", InvestigationPriority::Urgent).await;
    let reserve = ClaimPolicy {
        class: ClaimClass::Any,
        reserve_urgent: 1,
    };
    let urgent_only = ClaimPolicy {
        class: ClaimClass::UrgentOnly,
        reserve_urgent: 1,
    };

    let got = claim(&store, &t, &opts("u-worker", 3), &urgent_only).await;
    assert_eq!(names(&got), ["inv_u1"]);
    let got = claim(&store, &t, &opts("g-worker", 3), &reserve).await;
    assert_eq!(names(&got), ["inv_r1", "inv_r2"]);
    // The free slot goes to urgent work only: routine already holds its 2 slots, so r3 waits even
    // though it is older.
    let mut tx = store.begin_write().await.unwrap();
    let u1 = iid("u1");
    let lease = Investigations::get(&mut tx, &t, &u1)
        .await
        .unwrap()
        .unwrap()
        .queue
        .lease
        .unwrap();
    Investigations::release(&mut tx, &t, &u1, &lease, Some(at(1000)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    create(&store, &t, "u2", InvestigationPriority::Urgent).await;
    let got = claim(&store, &t, &opts("g-worker", 3), &reserve).await;
    assert_eq!(names(&got), ["inv_u2"]);
    assert!(
        claim(&store, &t, &opts("g-worker", 3), &reserve)
            .await
            .is_empty()
    );
    // Release u2: the reserved slot is free again, but routine work still cannot take it.
    let mut tx = store.begin_write().await.unwrap();
    let u2 = iid("u2");
    let lease = Investigations::get(&mut tx, &t, &u2)
        .await
        .unwrap()
        .unwrap()
        .queue
        .lease
        .unwrap();
    Investigations::release(&mut tx, &t, &u2, &lease, Some(at(1000)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        claim(&store, &t, &opts("g-worker", 3), &reserve)
            .await
            .is_empty(),
        "reserved slot not consumed by routine"
    );
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        names(
            &Investigations::claim(&mut tx, &t, &opts("g-worker", 3))
                .await
                .unwrap()
        ),
        ["inv_r3"]
    );
    drop(tx);
    let mut tx = store.begin_write().await.unwrap();
    let bad = ClaimPolicy {
        class: ClaimClass::Any,
        reserve_urgent: 4,
    };
    assert!(
        Investigations::claim_with(&mut tx, &t, &opts("g", 3), &bad)
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn metric_counters_add_atomically_and_read_by_prefix_and_bucket() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let mut handles = Vec::new();
    for n in 0..40u64 {
        let (store, t) = (store.clone(), t.clone());
        handles.push(tokio::spawn(async move {
            let mut tx = store.begin_write().await.unwrap();
            let key = if n % 4 == 0 {
                "investigation.completed.failed"
            } else {
                "investigation.completed.completed"
            };
            MetricCounters::add(&mut tx, &t, key, Duration::minutes(1), 1)
                .await
                .unwrap();
            MetricCounters::add(
                &mut tx,
                &t,
                "triage.decision.dismiss",
                Duration::minutes(1),
                2,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    manual.advance_by(Duration::minutes(5));
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        MetricCounters::add(
            &mut tx,
            &t,
            "investigation.completed.failed",
            Duration::minutes(1),
            3
        )
        .await
        .unwrap(),
        3
    );
    tx.commit().await.unwrap();
    {
        let mut tx = store.begin_write().await.unwrap();
        MetricCounters::add(
            &mut tx,
            &t,
            "investigation.completed.failed",
            Duration::minutes(1),
            100,
        )
        .await
        .unwrap();
    }

    let mut r = store.read().await.unwrap();
    let range = TimeRange::new(at(0), at(10)).unwrap();
    let totals = MetricCounters::totals(&mut r, &t, "investigation.", range)
        .await
        .unwrap();
    assert_eq!(
        totals,
        vec![
            ("investigation.completed.completed".to_owned(), 30),
            ("investigation.completed.failed".to_owned(), 13)
        ]
    );
    assert_eq!(
        MetricCounters::totals(&mut r, &t, "", range)
            .await
            .unwrap()
            .len(),
        3
    );
    let series = MetricCounters::series(
        &mut r,
        &t,
        "investigation.completed.failed",
        range,
        Duration::minutes(5),
    )
    .await
    .unwrap();
    let points: Vec<(chrono::DateTime<chrono::Utc>, u64)> = series
        .points
        .iter()
        .map(|p| (p.bucket_start, p.value))
        .collect();
    assert_eq!(points, vec![(at(0), 10), (at(5), 3)]);
    assert!(!series.truncated);
    let huge = TimeRange::new(at(0), at(0) + Duration::days(30)).unwrap();
    assert!(
        MetricCounters::series(&mut r, &t, "", huge, Duration::minutes(1))
            .await
            .is_err()
    );
    assert!(
        MetricCounters::totals(&mut r, &tenant("other"), "", range)
            .await
            .unwrap()
            .is_empty()
    );
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        MetricCounters::prune(&mut tx, &t, at(5), 100)
            .await
            .unwrap(),
        3
    );
}

type GroupKey = (bool, usize, Option<String>);
type GroupValue = (u64, chrono::DateTime<chrono::Utc>);

#[tokio::test]
async fn backlog_matches_brute_force() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for n in 0..30 {
        let p = if n % 3 == 0 {
            InvestigationPriority::Urgent
        } else {
            InvestigationPriority::Routine
        };
        Investigations::create(&mut tx, &t, &inv(&t, &format!("i{n}"), 0), p, "x")
            .await
            .unwrap();
        manual.advance_by(Duration::minutes(1));
    }
    tx.commit().await.unwrap();
    let claimed = claim(&store, &t, &opts("w", 100), &ClaimPolicy::default()).await;
    let mut tx = store.begin_write().await.unwrap();
    for (k, c) in claimed.iter().enumerate() {
        let mut i = c.stored.investigation.clone();
        let now = tx.now();
        match k % 5 {
            0 => continue,
            1 => i.start(now).unwrap(),
            2 => {
                i.start(now).unwrap();
                i.begin_wait(WaitingReason::ApprovalRequired, now, Duration::hours(1))
                    .unwrap();
            }
            3 => {
                i.start(now).unwrap();
                i.begin_wait(WaitingReason::RateLimited, now, Duration::hours(1))
                    .unwrap();
            }
            _ => {
                i.start(now).unwrap();
                i.finish(InvestigationStatus::Failed, None, now).unwrap();
            }
        }
        Investigations::update_with(
            &mut tx,
            &t,
            c.stored.queue.version,
            &i,
            &c.lease,
            &CheckpointExtras::default(),
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let now = r_now(&manual);
    let backlog = Investigations::backlog(&mut r, &t).await.unwrap();
    let all = Investigations::list(&mut r, &t, &InvestigationFilter::default(), None, 1000)
        .await
        .unwrap()
        .items;
    let mut want: BTreeMap<GroupKey, GroupValue> = BTreeMap::new();
    for s in all.iter().filter(|s| !s.investigation.status.is_terminal()) {
        let key = (
            s.queue.priority == InvestigationPriority::Routine,
            InvestigationStatus::ALL
                .iter()
                .position(|x| *x == s.investigation.status)
                .unwrap(),
            s.investigation.waiting_reason.map(|w| format!("{w:?}")),
        );
        let e = want.entry(key).or_insert((0, s.queue.enqueued_at));
        e.0 += 1;
        e.1 = e.1.min(s.queue.enqueued_at);
    }
    let got: Vec<(GroupKey, GroupValue)> = backlog
        .groups
        .iter()
        .map(|g| {
            (
                (
                    g.priority == InvestigationPriority::Routine,
                    InvestigationStatus::ALL
                        .iter()
                        .position(|x| *x == g.status)
                        .unwrap(),
                    g.waiting_reason.map(|w| format!("{w:?}")),
                ),
                (g.count, g.oldest_enqueued_at),
            )
        })
        .collect();
    assert_eq!(got, want.into_iter().collect::<Vec<_>>());
    assert!(
        backlog
            .groups
            .iter()
            .all(|g| g.oldest_age == now - g.oldest_enqueued_at)
    );
    let total: u64 = backlog.by_priority.iter().map(|(_, n, _)| n).sum();
    assert_eq!(
        total,
        all.iter()
            .filter(|s| !s.investigation.status.is_terminal())
            .count() as u64
    );
    assert_eq!(backlog.by_priority[0].0, InvestigationPriority::Urgent);
    assert!(
        Investigations::backlog(&mut r, &tenant("other"))
            .await
            .unwrap()
            .groups
            .is_empty()
    );
}

fn r_now(m: &sfd_contracts::ManualClock) -> chrono::DateTime<chrono::Utc> {
    use sfd_contracts::Clock;
    m.now()
}

#[tokio::test]
async fn documents_from_a_newer_build_fail_clearly() {
    let (_, store) = store().await;
    let t = tenant("acme");
    create(&store, &t, "old", InvestigationPriority::Routine).await;
    create(&store, &t, "new", InvestigationPriority::Routine).await;
    let mut tx = store.begin_write().await.unwrap();
    Escalations::request(&mut tx, &t, &request(&t, "1", "new"), None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut raw = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(store.path()),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE investigations SET doc = json_set(doc, '$.incomplete_reason', 'future_reason') WHERE investigation_id = 'inv_new'")
        .execute(&mut raw)
        .await
        .unwrap();
    sqlx::query("UPDATE escalations SET request_doc = json_set(request_doc, '$.origin.kind', 'future_origin')")
        .execute(&mut raw)
        .await
        .unwrap();
    raw.close().await.unwrap();

    let mut r = store.read().await.unwrap();
    let err = Investigations::get(&mut r, &t, &iid("new"))
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, StateError::Corrupt(_))
            && msg.contains("inv_new")
            && msg.contains("future_reason"),
        "{msg}"
    );
    assert!(
        Investigations::get(&mut r, &t, &iid("old"))
            .await
            .unwrap()
            .is_some(),
        "other records still read"
    );
    let err = Investigations::list(&mut r, &t, &InvestigationFilter::default(), None, 10)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("inv_new"));
    let err = Escalations::get(&mut r, &t, &EscalationId::new("esc_1").unwrap())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("esc_1") && err.to_string().contains("future_origin"),
        "{err}"
    );
}
