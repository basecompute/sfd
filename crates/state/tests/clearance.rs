mod common;

use common::*;
use sfd_contracts::common::UsdMicros;
use sfd_contracts::investigation::{BudgetLimits, InvestigationScope, NewInvestigation, Trigger};
use sfd_contracts::{
    Classification, ConfigRevision, EffectiveClassification, Investigation, InvestigationId,
    ObservationId, PolicyId, TenantId,
};
use sfd_state::*;

const VIEWER: EffectiveClassification = EffectiveClassification::Internal;

fn inv(t: &TenantId, id: &str, host: &str, c: Classification) -> Investigation {
    Investigation::new(NewInvestigation {
        investigation_id: InvestigationId::new(format!("inv_{id}")).unwrap(),
        tenant_id: t.clone(),
        trigger: Trigger::Observation {
            observation_id: ObservationId::new(format!("obs_{id}")).unwrap(),
        },
        observation_refs: vec![ObservationId::new(format!("obs_{id}")).unwrap()],
        scope: InvestigationScope {
            entities: vec![entity("host", host)],
            time_range: None,
            pack_id: None,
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
        classification: c,
        created_at: at(1),
    })
}

async fn seed(store: &Store, t: &TenantId) {
    let mut tx = store.begin_write().await.unwrap();
    for (i, (host, c)) in [
        ("db-prod-7", Classification::Restricted),
        ("db-prod-7", Classification::Unknown),
        ("web-1", Classification::Internal),
        ("web-1", Classification::Public),
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = finding(t, &i.to_string(), &format!("d{i}"), 5 + i as i64);
        f.title = format!("exfil from {host}");
        f.entities = vec![entity("host", host)];
        f.classification = c;
        Findings::create(&mut tx, t, &f).await.unwrap();
        let mut o = observation(t, &i.to_string(), 0, 5, "s", &[entity("host", host)]);
        o.classification = c;
        Observations::insert(&mut tx, t, &o).await.unwrap();
        let mut investigation = inv(t, &i.to_string(), host, c);
        if i == 3 {
            investigation.result_refs = vec![sfd_contracts::FindingId::new("fnd_0").unwrap()];
        }
        Investigations::create(
            &mut tx,
            t,
            &investigation,
            InvestigationPriority::Routine,
            "test",
        )
        .await
        .unwrap();
        let mut e = entity_profile(t, "host", &format!("{host}-{i}"), 0, 5);
        e.classification = c;
        Entities::upsert(&mut tx, t, &e).await.unwrap();
    }
    tx.commit().await.unwrap();
}

fn ids(page: &FindingListPage) -> Vec<String> {
    page.items
        .iter()
        .map(|f| f.finding_id.to_string())
        .collect()
}

#[tokio::test]
async fn a1_findings_filters_and_paging_never_see_above_the_clearance() {
    let (_c, store) = store().await;
    let t = tenant("acme");
    seed(&store, &t).await;
    let mut r = store.read().await.unwrap();
    let list = |text: Option<&str>, entity_id: Option<&str>| FindingFilter {
        text: text.map(str::to_owned),
        entity: entity_id.map(|i| entity("host", i)),
        ..FindingFilter::default()
    };
    let x = FindingQueryExtras::default();
    let s = FindingSort::CreatedDesc;
    let open = Findings::list_with(&mut r, &t, &list(Some("db-prod-7"), None), &x, s, None, 50)
        .await
        .unwrap();
    assert_eq!(open.items.len(), 2);
    for f in [
        list(Some("db-prod-7"), None),
        list(Some("zzzz"), None),
        list(None, Some("db-prod-7")),
    ] {
        let p = Findings::list_cleared(&mut r, &t, &f, &x, s, None, 50, VIEWER)
            .await
            .unwrap();
        assert!(p.items.is_empty(), "{f:?}: {:?}", ids(&p));
    }
    // Paging one by one visits only the cleared findings; cursors never name the others.
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let p = Findings::list_cleared(
            &mut r,
            &t,
            &FindingFilter::default(),
            &x,
            s,
            after.as_ref(),
            1,
            VIEWER,
        )
        .await
        .unwrap();
        seen.extend(ids(&p));
        match p.next {
            Some(c) => {
                assert!(["fnd_2", "fnd_3"].contains(&c.finding_id.as_str()), "{c:?}");
                after = Some(c);
            }
            None => break,
        }
    }
    assert_eq!(seen, ["fnd_3", "fnd_2"]);
    let n: u64 = Findings::counts_cleared(&mut r, &t, &[], VIEWER)
        .await
        .unwrap()
        .iter()
        .map(|c| c.count)
        .sum();
    assert_eq!(n, 2);
    let n: u64 = Findings::counts_cleared(&mut r, &t, &[], EffectiveClassification::Restricted)
        .await
        .unwrap()
        .iter()
        .map(|c| c.count)
        .sum();
    assert_eq!(n, 4);
}

#[tokio::test]
async fn a1_observations_investigations_and_entities_honour_the_clearance() {
    let (_c, store) = store().await;
    let t = tenant("acme");
    seed(&store, &t).await;
    let mut r = store.read().await.unwrap();
    let o = Observations::list_cleared(&mut r, &t, at(-60), at(60), None, 50, VIEWER)
        .await
        .unwrap();
    assert_eq!(o.items.len(), 2);
    let o = Observations::list_for_entity_cleared(
        &mut r,
        &t,
        &entity("host", "db-prod-7"),
        None,
        50,
        VIEWER,
    )
    .await
    .unwrap();
    assert!(o.items.is_empty());
    let f = InvestigationFilter {
        entity: Some(entity("host", "db-prod-7")),
        ..InvestigationFilter::default()
    };
    let i = Investigations::list_cleared(&mut r, &t, &f, None, 50, VIEWER)
        .await
        .unwrap();
    assert!(i.items.is_empty());
    let i = Investigations::list_cleared(
        &mut r,
        &t,
        &InvestigationFilter::default(),
        None,
        50,
        VIEWER,
    )
    .await
    .unwrap();
    let ids: Vec<String> = i
        .items
        .iter()
        .map(|s| s.investigation.investigation_id.to_string())
        .collect();
    assert_eq!(ids, ["inv_2"]);
    let db7 = entity("host", "db-prod-7");
    let f = Entities::findings_cleared(&mut r, &t, &db7, None, 50, VIEWER)
        .await
        .unwrap();
    assert!(f.items.is_empty());
    let web = entity("host", "web-1");
    let f = Entities::findings_cleared(&mut r, &t, &web, None, 50, VIEWER)
        .await
        .unwrap();
    assert_eq!(f.items.len(), 2);
    let o = Entities::observations_cleared(&mut r, &t, &db7, None, 50, VIEWER)
        .await
        .unwrap();
    assert!(o.items.is_empty());
    let e = Entities::list_cleared(&mut r, &t, None, "db-prod", None, 50, VIEWER)
        .await
        .unwrap();
    assert!(e.items.is_empty());
    let e = Entities::list_cleared(&mut r, &t, None, "", None, 50, VIEWER)
        .await
        .unwrap();
    assert_eq!(e.items.len(), 2);
    let e = Entities::list_cleared(
        &mut r,
        &t,
        None,
        "db-prod",
        None,
        50,
        EffectiveClassification::Restricted,
    )
    .await
    .unwrap();
    assert_eq!(e.items.len(), 2);
}

#[tokio::test]
async fn a1_overview_aggregates_count_only_cleared_records() {
    use chrono::Duration;
    use sfd_contracts::common::TimeRange;
    let (_c, store) = store().await;
    let t = tenant("acme");
    seed(&store, &t).await;
    let mut tx = store.begin_write().await.unwrap();
    for f in ["0", "2"] {
        Outbox::enqueue(
            &mut tx,
            &t,
            &NewDelivery {
                sink_id: sfd_contracts::SinkId::new("siem").unwrap(),
                finding_id: sfd_contracts::FindingId::new(format!("fnd_{f}")).unwrap(),
                revision: 1,
                event_type: "finding.created".into(),
                event_id: format!("siem:{f}"),
                idempotency_key: sfd_contracts::IdempotencyKey::new(format!("siem:{f}")).unwrap(),
                payload: serde_json::json!({}),
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let range = TimeRange::new(at(0), at(60)).unwrap();
    let total = |b: &[TimeBucket]| b.iter().map(|b| b.counts.total()).sum::<u64>();
    let all = Overview::findings_opened_excluding(&mut r, &t, range, Duration::hours(1), None, &[])
        .await
        .unwrap();
    assert_eq!(total(&all), 4);
    let cleared =
        Overview::findings_opened_cleared(&mut r, &t, range, Duration::hours(1), None, &[], VIEWER)
            .await
            .unwrap();
    assert_eq!(total(&cleared), 2, "unknown and restricted are not counted");
    assert_eq!(cleared.len(), all.len(), "the same buckets");
    let counts: u64 = Overview::finding_counts_cleared(&mut r, &t, &[], VIEWER)
        .await
        .unwrap()
        .iter()
        .map(|c| c.count)
        .sum();
    assert_eq!(counts, 2);
    let recent = Overview::recent_findings_cleared(&mut r, &t, 10, &[], VIEWER)
        .await
        .unwrap();
    assert_eq!(recent.len(), 2);
    let inv: u64 = Overview::investigation_counts_cleared(&mut r, &t, VIEWER)
        .await
        .unwrap()
        .iter()
        .map(|(_, n)| n)
        .sum();
    assert_eq!(inv, 1, "inv_2 only (inv_3 produced the restricted finding)");
    assert_eq!(
        Overview::active_investigations_cleared(&mut r, &t, VIEWER)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        Overview::active_investigations(&mut r, &t).await.unwrap(),
        4
    );
    let d = Overview::delivery_failures(&mut r, &t).await.unwrap();
    assert_eq!(d.pending_total, 2);
    let d = Overview::delivery_failures_cleared(&mut r, &t, VIEWER)
        .await
        .unwrap();
    assert_eq!(d.pending_total, 1);
}

#[tokio::test]
async fn a1_delivery_listing_is_cleared_in_sql() {
    let (_c, store) = store().await;
    let t = tenant("acme");
    seed(&store, &t).await;
    let mut tx = store.begin_write().await.unwrap();
    for f in ["0", "2", "99", "3"] {
        Outbox::enqueue(
            &mut tx,
            &t,
            &NewDelivery {
                sink_id: sfd_contracts::SinkId::new("siem").unwrap(),
                finding_id: sfd_contracts::FindingId::new(format!("fnd_{f}")).unwrap(),
                revision: 1,
                event_type: "finding.created".into(),
                event_id: format!("siem:{f}"),
                idempotency_key: sfd_contracts::IdempotencyKey::new(format!("siem:{f}")).unwrap(),
                payload: serde_json::json!({}),
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let all = Outbox::list(&mut r, &t, &OutboxFilter::default(), None, 50)
        .await
        .unwrap();
    assert_eq!(all.items.len(), 4);
    // One per page: only fnd_3 and fnd_2 (newest first), and the cursor never names others.
    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let p = Outbox::list_cleared(&mut r, &t, &OutboxFilter::default(), before, 1, VIEWER)
            .await
            .unwrap();
        assert!(p.items.len() <= 1);
        seen.extend(p.items.iter().map(|d| d.finding_id.to_string()));
        match p.next_before {
            Some(b) => {
                let at = all.items.iter().find(|d| d.seq == b).unwrap();
                assert!(["fnd_2", "fnd_3"].contains(&at.finding_id.as_str()));
                before = Some(b);
            }
            None => break,
        }
    }
    assert_eq!(seen, ["fnd_3", "fnd_2"]);
    let restricted = Outbox::list_cleared(
        &mut r,
        &t,
        &OutboxFilter::default(),
        None,
        50,
        sfd_contracts::EffectiveClassification::Restricted,
    )
    .await
    .unwrap();
    assert_eq!(restricted.items.len(), 4);
}

#[tokio::test]
async fn tombstones_keep_the_evidence_classification() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for (id, c) in [
        ("a", Classification::Internal),
        ("b", Classification::Restricted),
    ] {
        let mut e = evidence(&t, id, 0, None);
        e.classification = c;
        e.availability = sfd_contracts::EvidenceAvailability::Expired;
        EvidenceStore::insert(&mut tx, &t, &e).await.unwrap();
    }
    tx.commit().await.unwrap();
    clock.advance_by(chrono::Duration::days(1));
    let mut tx = store.begin_write().await.unwrap();
    let cutoff = tx.now();
    assert_eq!(
        EvidenceStore::prune_expired(&mut tx, &t, cutoff, 10)
            .await
            .unwrap(),
        2
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let ids: Vec<sfd_contracts::EvidenceId> = ["ev_a", "ev_b"]
        .iter()
        .map(|i| sfd_contracts::EvidenceId::new(*i).unwrap())
        .collect();
    let set = EvidenceStore::get_many(&mut r, &t, &ids).await.unwrap();
    let c: Vec<_> = set.tombstones.iter().map(|s| s.classification).collect();
    assert_eq!(c, [Classification::Internal, Classification::Restricted]);
}

fn decision(s: &StoredEscalation) -> sfd_contracts::EscalationDecision {
    use sfd_contracts::escalation::{
        DataPolicyOutcome, DataPolicyResult, EscalationDecisionKind, EscalationStatus,
    };
    sfd_contracts::EscalationDecision {
        schema_version: sfd_contracts::SchemaVersion::CURRENT,
        escalation_id: s.request.escalation_id.clone(),
        tenant_id: s.request.tenant_id.clone(),
        decision: EscalationDecisionKind::ApprovalRequired,
        policy_id: PolicyId::new("default").unwrap(),
        policy_revision: ConfigRevision::new("rev-1").unwrap(),
        selected_route: None,
        reason_codes: vec![sfd_contracts::ReasonCode::new("needs_approval").unwrap()],
        reserved_budget: None,
        data_policy_result: DataPolicyResult {
            outcome: DataPolicyOutcome::Allowed,
            classification: Classification::Internal,
            redaction_profile: None,
        },
        decided_at: t0(),
        status: EscalationStatus::Pending,
        attempt_refs: vec![],
        idempotency_key: s.idempotency_key.clone(),
    }
}

#[tokio::test]
async fn a1_pending_approvals_are_cleared_in_sql() {
    use sfd_contracts::escalation::{EscalationOrigin, EscalationOriginKind};
    let (_c, store) = store().await;
    let t = tenant("acme");
    seed(&store, &t).await;
    let reqs = [
        ("0", "0", Classification::Internal),
        ("1", "1", Classification::Internal),
        ("2", "2", Classification::Internal),
        ("3", "3", Classification::Internal),
        ("2r", "2", Classification::Restricted),
    ];
    for (i, (esc, inv_id, c)) in reqs.into_iter().enumerate() {
        let req = sfd_contracts::EscalationRequest {
            schema_version: sfd_contracts::SchemaVersion::CURRENT,
            escalation_id: sfd_contracts::EscalationId::new(format!("esc_{esc}")).unwrap(),
            tenant_id: t.clone(),
            investigation_id: InvestigationId::new(format!("inv_{inv_id}")).unwrap(),
            observation_refs: vec![],
            from_stage: sfd_contracts::StageId::new("classifier").unwrap(),
            requested_capability: sfd_contracts::CapabilityName::new("deep").unwrap(),
            reason_codes: vec![sfd_contracts::ReasonCode::new("impact").unwrap()],
            reason_summary: "needs a closer look".into(),
            severity_estimate: None,
            uncertainty: sfd_contracts::Uncertainty::High,
            evidence_refs: vec![],
            missing_evidence: vec![],
            created_at: at(10 + i as i64),
            config_revision: ConfigRevision::new("rev-1").unwrap(),
            origin: EscalationOrigin {
                kind: EscalationOriginKind::Model,
                id: None,
            },
            classification: c,
        };
        let mut tx = store.begin_write().await.unwrap();
        let s = Escalations::request(&mut tx, &t, &req, None)
            .await
            .unwrap()
            .stored()
            .clone();
        Escalations::record_decision(&mut tx, &t, &decision(&s))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let mut r = store.read().await.unwrap();
    let f = ApprovalFilter::default();
    let all = Escalations::pending_approvals(&mut r, &t, &f, None, 50)
        .await
        .unwrap();
    assert_eq!(all.items.len(), 5);
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let p = Escalations::pending_approvals_cleared(&mut r, &t, &f, after.as_ref(), 1, VIEWER)
            .await
            .unwrap();
        seen.extend(p.items.iter().map(|s| s.request.escalation_id.to_string()));
        match p.next {
            Some(c) => {
                assert_eq!(
                    c.escalation_id.as_str(),
                    "esc_2",
                    "cursor on a visible row only"
                );
                after = Some(c);
            }
            None => break,
        }
    }
    assert_eq!(seen, ["esc_2"]);
    let full = Escalations::pending_approvals_cleared(
        &mut r,
        &t,
        &f,
        None,
        50,
        EffectiveClassification::Restricted,
    )
    .await
    .unwrap();
    assert_eq!(full.items.len(), 5);
}
