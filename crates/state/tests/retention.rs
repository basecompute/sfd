//! Retention by data class, tombstones, audit anchors, purges.

mod common;

use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::{
    AttemptId, Classification, ConfigRevision, EvidenceId, FindingStatus, ManualClock, ProviderId,
    SharedClock, TenantId, TrustZone,
};
use sfd_state::*;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, SqliteConnection};

const DAY: StdDuration = StdDuration::from_secs(86_400);

fn usage_row(n: u32) -> UsageRow {
    UsageRow {
        attempt_id: AttemptId::new(format!("att_{n}")).unwrap(),
        at: at(0),
        provider_id: ProviderId::new("local").unwrap(),
        model: "m".into(),
        trust_zone: TrustZone::Local,
        role: "triage".into(),
        call_kind: "generate".into(),
        pack_id: None,
        priority: "routine".into(),
        outcome: "succeeded".into(),
        error_kind: None,
        input_tokens: Some(10),
        output_tokens: Some(5),
        estimated_cost: None,
        latency_ms: Some(10),
        queue_ms: 1,
        config_revision: ConfigRevision::new("rev-1").unwrap(),
        scope: None,
        record: json!({"attempt": n}),
    }
}

fn raw(i: usize) -> NewRawEvent {
    NewRawEvent {
        event_id: format!("evt-{i}"),
        source_id: "zeek".into(),
        event_time: at(0),
        classification: Classification::Internal,
        payload: json!({"i": i}),
    }
}

async fn close(store: &Store, t: &TenantId, f: &sfd_contracts::Finding, minute: i64) {
    let mut next = f.clone();
    let rev = next
        .transition(FindingStatus::Resolved, at(minute))
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Findings::update(&mut tx, t, f.revision, &next, &[rev])
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

fn class(r: &RetentionReport, c: DataClass) -> &ClassReport {
    r.classes.iter().find(|x| x.class == c).unwrap()
}

#[tokio::test]
async fn retention_by_class_matches_its_dry_run_and_keeps_cited_evidence() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    let exp = at(60);
    for i in 0..3 {
        RawEventBuffer::put(&mut tx, &t, &raw(i), exp)
            .await
            .unwrap();
        ProcessedIds::insert_if_absent(&mut tx, &t, "p", &format!("id{i}"), exp)
            .await
            .unwrap();
        InferenceUsage::insert(&mut tx, &t, &usage_row(i as u32))
            .await
            .unwrap();
    }
    KvState::put_with_expiry(&mut tx, &t, "det", "temp", b"v", KvExpect::Any, exp)
        .await
        .unwrap();
    KvState::put(&mut tx, &t, "det", "keep", b"v", KvExpect::Any)
        .await
        .unwrap();
    for i in 0..5 {
        AuditLog::append(
            &mut tx,
            &t,
            NewAuditRecord::new("op", "x", "y", json!({"i": i})),
        )
        .await
        .unwrap();
    }
    for i in 0..2 {
        Observations::insert(
            &mut tx,
            &t,
            &observation(&t, &format!("o{i}"), 0, 5, "s", &[]),
        )
        .await
        .unwrap();
    }
    for i in 1..=3 {
        EvidenceStore::insert(
            &mut tx,
            &t,
            &evidence(&t, &i.to_string(), 0, Some(json!({"l": i}))),
        )
        .await
        .unwrap();
    }
    let mut f1 = finding(&t, "1", "d1", 5);
    f1.evidence_refs = vec![EvidenceId::new("ev_1").unwrap()];
    let mut f2 = finding(&t, "2", "d2", 5);
    f2.evidence_refs = vec![EvidenceId::new("ev_2").unwrap()];
    Findings::create(&mut tx, &t, &f1).await.unwrap();
    Findings::create(&mut tx, &t, &f2).await.unwrap();
    tx.commit().await.unwrap();
    close(&store, &t, &f2, 20).await;

    clock.advance_by(Duration::days(400));
    let policies = RetentionPolicies {
        audit: AuditRetention {
            max_age: Some(DAY * 30),
            keep_min_records: 2,
        },
        processed_ids: ProcessedIdRetention { min_horizon: DAY },
        ..RetentionPolicies::default()
    };
    let engine = RetentionEngine::new(policies, RetentionBudget::default()).unwrap();
    let dry = engine.dry_run(&store, &t).await.unwrap();
    assert!(dry.dry_run);
    let run = engine.run(&store, &t).await.unwrap();
    assert!(run.complete);
    for c in DataClass::ALL {
        let (d, r) = (class(&dry, c), class(&run, c));
        assert_eq!((d.deleted, d.expired), (r.deleted, r.expired), "{c}");
    }
    let expect = [
        (DataClass::RawEvents, 3),
        (DataClass::ProcessedIds, 3),
        (DataClass::Usage, 3),
        (DataClass::Kv, 1),
        (DataClass::Audit, 3),
        (DataClass::Observations, 2),
        (DataClass::Findings, 1),
        (DataClass::Evidence, 0),
    ];
    for (c, n) in expect {
        assert_eq!(class(&run, c).deleted, n, "{c}");
    }
    assert!(class(&run, DataClass::ChangeFeed).deleted >= 2);
    assert_eq!(class(&run, DataClass::Evidence).expired, 2);
    let mut r = store.read().await.unwrap();
    let ev1 = EvidenceStore::get(&mut r, &t, &EvidenceId::new("ev_1").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(ev1.excerpt.is_some());
    let kv = KvState::get(&mut r, &t, "det", "keep").await.unwrap();
    assert!(kv.is_some());
    let anchor = AuditLog::anchor(&mut r, &t).await.unwrap().unwrap();
    assert_eq!((anchor.seq, anchor.pruned_total), (3, 3));
    assert_eq!(run.audit_anchor.as_ref(), Some(&anchor));
    let st = AuditLog::verify_chain(&mut r, &t).await.unwrap();
    assert!(
        matches!(st, ChainStatus::Intact { records: 3, .. }),
        "{st:?}"
    );
    let tail = AuditLog::list(&mut r, &t, 0, 10).await.unwrap();
    assert_eq!(tail.last().unwrap().action, "audit.pruned");
    drop(r);

    let again = engine.run(&store, &t).await.unwrap();
    for c in DataClass::ALL
        .into_iter()
        .filter(|c| *c != DataClass::Audit)
    {
        assert_eq!(class(&again, c).deleted, 0, "{c}");
    }
    let status = RetentionEngine::status(&store, &t).await.unwrap();
    let raw_status = status
        .iter()
        .find(|s| s.class == DataClass::RawEvents)
        .unwrap();
    assert_eq!(
        (raw_status.total_deleted, raw_status.last_run_deleted),
        (3, 0)
    );
    assert!(raw_status.last_run_complete);
    assert!(store.telemetry().maintenance.retention.contains_key("acme"));
    assert!(
        store
            .telemetry()
            .writers
            .iter()
            .any(|w| w.owner == "maintenance.retention")
    );

    clock.advance_by(Duration::days(100));
    let later = engine.run(&store, &t).await.unwrap();
    assert_eq!(class(&later, DataClass::Evidence).deleted, 2);
    let mut r = store.read().await.unwrap();
    let ids: Vec<EvidenceId> = ["ev_1", "ev_2", "ev_9"]
        .iter()
        .map(|i| EvidenceId::new(*i).unwrap())
        .collect();
    let set = EvidenceStore::get_many(&mut r, &t, &ids).await.unwrap();
    assert_eq!(set.records.len(), 1);
    assert_eq!(set.missing.len(), 2);
    assert_eq!(set.tombstones.len(), 1);
    let stone = &set.tombstones[0];
    assert_eq!(stone.evidence_id.as_str(), "ev_2");
    assert_eq!(stone.policy, "retention.evidence");
    assert!(stone.expired_at.is_some());
    assert_eq!(stone.deleted_at, clock_now(&store));
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    EvidenceStore::insert(&mut tx, &t, &evidence(&t, "2", 0, None))
        .await
        .unwrap();
    assert!(
        EvidenceStore::tombstone(&mut tx, &t, &EvidenceId::new("ev_2").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();
}

fn clock_now(store: &Store) -> chrono::DateTime<chrono::Utc> {
    store.clock().now()
}

#[tokio::test]
async fn batches_are_bounded_and_runs_resume() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for i in 0..2000 {
        ProcessedIds::insert_if_absent(&mut tx, &t, "p", &format!("id{i}"), at(1))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    clock.advance_by(Duration::days(30));
    let policies = RetentionPolicies::default();
    let stalled = RetentionEngine::new(
        policies.clone(),
        RetentionBudget {
            max_run_duration: StdDuration::ZERO,
            ..RetentionBudget::default()
        },
    )
    .unwrap();
    let r = stalled.run(&store, &t).await.unwrap();
    assert!(!r.complete);
    let p = class(&r, DataClass::ProcessedIds);
    assert_eq!((p.deleted, p.backlog, p.complete), (0, 2000, false));
    let status = RetentionEngine::status(&store, &t).await.unwrap();
    let s = status
        .iter()
        .find(|s| s.class == DataClass::ProcessedIds)
        .unwrap();
    assert_eq!((s.backlog, s.last_run_complete), (2000, false));

    let small = RetentionEngine::new(
        policies,
        RetentionBudget {
            batch_rows: 100,
            ..RetentionBudget::default()
        },
    )
    .unwrap();
    let r = small.run(&store, &t).await.unwrap();
    let p = class(&r, DataClass::ProcessedIds);
    assert_eq!((p.deleted, p.backlog), (2000, 0));
    assert!(p.complete);
    assert!(p.transactions >= 21, "{}", p.transactions);
    assert!(p.max_tx_us > 0);
}

#[tokio::test]
async fn processed_ids_respect_the_redelivery_horizon() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    ProcessedIds::insert_if_absent(&mut tx, &t, "p", "a", at(1))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let policies = RetentionPolicies {
        processed_ids: ProcessedIdRetention { min_horizon: DAY },
        ..RetentionPolicies::default()
    };
    assert!(policies.validate(Some(DAY * 2)).is_err());
    assert!(policies.validate(Some(DAY)).is_ok());
    let engine = RetentionEngine::new(policies, RetentionBudget::default()).unwrap();
    clock.advance_by(Duration::hours(2));
    let r = engine.run(&store, &t).await.unwrap();
    assert_eq!(
        class(&r, DataClass::ProcessedIds).deleted,
        0,
        "expired but younger than the horizon"
    );
    clock.advance_by(Duration::days(1));
    let r = engine.run(&store, &t).await.unwrap();
    assert_eq!(class(&r, DataClass::ProcessedIds).deleted, 1);
}

#[tokio::test]
async fn audit_retention_is_anchored_and_refuses_broken_or_unanchored_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(manual.clone());
    let path = dir.path().join("state.db");
    let store = Store::open(&path, clock).await.unwrap();
    let t = tenant("acme");
    for i in 0..6 {
        let mut tx = store.begin_write().await.unwrap();
        AuditLog::append(
            &mut tx,
            &t,
            NewAuditRecord::new("op", "x", "y", json!({"i": i})),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    manual.advance_by(Duration::days(10));
    let mut tx = store.begin_write().await.unwrap();
    let p = AuditLog::prune_before(&mut tx, &t, at(1), 0, 2, "test")
        .await
        .unwrap();
    assert_eq!(p.deleted, 2);
    tx.commit().await.unwrap();

    let mut c = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&path))
        .await
        .unwrap();
    for sql in [
        "DELETE FROM audit_log WHERE tenant_id = 'acme' AND seq = 6",
        "DELETE FROM audit_anchors",
        "UPDATE audit_anchors SET anchor_seq = 1",
    ] {
        let e = sqlx::query(sql).execute(&mut c).await;
        assert!(e.is_err(), "{sql} must be refused");
    }
    sqlx::query("DROP TRIGGER audit_log_no_update")
        .execute(&mut c)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET detail = '{\"i\":99}' WHERE seq = 4")
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    let mut tx = store.begin_write().await.unwrap();
    let err = AuditLog::prune_before(&mut tx, &t, at(1), 0, 10, "test")
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::Corrupt(_)), "{err:?}");
    drop(tx);
    let mut r = store.read().await.unwrap();
    assert_eq!(AuditLog::anchor(&mut r, &t).await.unwrap().unwrap().seq, 2);
    let st = AuditLog::verify_chain(&mut r, &t).await.unwrap();
    assert!(
        matches!(
            st,
            ChainStatus::Broken {
                seq: 4,
                reason: BreakReason::HashMismatch
            }
        ),
        "{st:?}"
    );
}

#[tokio::test]
async fn tenant_purge_removes_one_tenant_and_records_it() {
    let (_clock, store) = store().await;
    let (a, b) = (tenant("acme"), tenant("beta"));
    for t in [&a, &b] {
        let mut tx = store.begin_write().await.unwrap();
        for i in 0..3 {
            AuditLog::append(
                &mut tx,
                t,
                NewAuditRecord::new("op", "x", "y", json!({"i": i})),
            )
            .await
            .unwrap();
            RawEventBuffer::put(&mut tx, t, &raw(i), at(600))
                .await
                .unwrap();
            let ev = evidence(t, &i.to_string(), 0, Some(json!({"l": i})));
            EvidenceStore::insert(&mut tx, t, &ev).await.unwrap();
            let mut f = finding(t, &i.to_string(), &format!("d{i}"), 5);
            f.evidence_refs = vec![ev.evidence_id.clone()];
            Findings::create(&mut tx, t, &f).await.unwrap();
            KvState::put(&mut tx, t, "det", &format!("k{i}"), b"v", KvExpect::Any)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let mut opts = PurgeOptions {
        requested_by: "admin".into(),
        reason: "contract ended".into(),
        include_audit: true,
        batch_rows: 2,
        max_duration: StdDuration::ZERO,
        ..PurgeOptions::default()
    };
    let first = purge_tenant(&store, &a, &opts).await.unwrap();
    assert!(!first.complete);
    opts.max_duration = StdDuration::from_secs(30);
    let done = purge_tenant(&store, &a, &opts).await.unwrap();
    assert!(done.complete);
    assert_eq!(done.purge_id, first.purge_id);
    assert_eq!(done.deleted["findings"], 3);
    assert_eq!(done.deleted["audit_log"], 3);
    assert!(
        done.retained
            .iter()
            .any(|r| r.starts_with("config_revisions"))
    );

    let status = store.storage_status().await.unwrap();
    let acme = status.tenants.iter().find(|u| u.tenant == "acme").unwrap();
    assert_eq!(
        acme.classes.keys().copied().collect::<Vec<_>>(),
        [DataClass::Audit]
    );
    assert_eq!(acme.classes[&DataClass::Audit].rows, 1);
    let beta = status.tenants.iter().find(|u| u.tenant == "beta").unwrap();
    assert_eq!(beta.classes[&DataClass::Findings].rows, 3 + 3);

    let mut r = store.read().await.unwrap();
    let st = AuditLog::verify_chain(&mut r, &a).await.unwrap();
    assert!(
        matches!(st, ChainStatus::Intact { records: 1, .. }),
        "{st:?}"
    );
    let rec = AuditLog::list(&mut r, &a, 0, 10).await.unwrap();
    assert_eq!((rec[0].seq, rec[0].action.as_str()), (4, "tenant.purged"));
    assert_eq!(rec[0].actor, "admin");
    assert!(
        RawEventBuffer::get(&mut r, &b, "evt-1")
            .await
            .unwrap()
            .is_some(),
        "the other tenant is untouched"
    );
    drop(r);
    let list = purges(&store, &a).await.unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].completed_at.is_some());
    assert_eq!(list[0].reason, "contract ended");
}

#[tokio::test]
async fn entity_purge_removes_its_records_and_leaves_tombstones() {
    let (_clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    let (h1, h2) = (entity("host", "h1"), entity("host", "h2"));
    for (i, e) in [(1, &h1), (2, &h1), (3, &h2)] {
        let ev = evidence(&t, &i.to_string(), 0, Some(json!({"l": i})));
        EvidenceStore::insert(&mut tx, &t, &ev).await.unwrap();
        let mut o = observation(&t, &i.to_string(), 0, 5, "s", std::slice::from_ref(e));
        o.evidence_refs = vec![ev.evidence_id.clone()];
        Observations::insert(&mut tx, &t, &o).await.unwrap();
    }
    Entities::upsert(&mut tx, &t, &entity_profile(&t, "host", "h1", 0, 5))
        .await
        .unwrap();
    // A finding naming h1 cites ev_2: that evidence must survive the observation's purge.
    let mut f = finding(&t, "f", "d", 5);
    f.entities = vec![h1.clone()];
    f.evidence_refs = vec![EvidenceId::new("ev_2").unwrap()];
    Findings::create(&mut tx, &t, &f).await.unwrap();
    tx.commit().await.unwrap();

    let opts = PurgeOptions {
        requested_by: "dpo".into(),
        reason: "erasure request".into(),
        ..PurgeOptions::default()
    };
    let r1 = purge_entity(&store, &t, "host", "h1", &opts).await.unwrap();
    assert!(r1.complete);
    assert_eq!(r1.deleted["observations"], 2);
    assert_eq!(r1.deleted["entities"], 1);
    assert_eq!(
        r1.deleted["evidence"], 1,
        "ev_1 only: ev_2 is cited by the finding"
    );
    let mut r = store.read().await.unwrap();
    let ids: Vec<EvidenceId> = ["ev_1", "ev_2", "ev_3"]
        .iter()
        .map(|i| EvidenceId::new(*i).unwrap())
        .collect();
    let set = EvidenceStore::get_many(&mut r, &t, &ids).await.unwrap();
    assert_eq!(set.records.len(), 2);
    assert_eq!(set.tombstones[0].reason, "entity purge");
    assert!(set.tombstones[0].policy.starts_with("purge:"));
    let audit = AuditLog::list(&mut r, &t, 0, 10).await.unwrap();
    let rec = audit.last().unwrap();
    assert_eq!(rec.action, "entity.purged");
    assert!(rec.target.starts_with("entity-digest:"));
    assert!(
        !rec.target.contains("h1"),
        "the purged id is not written to the audit log"
    );
    drop(r);

    let with_derived = PurgeOptions {
        include_derived: true,
        ..opts
    };
    let r2 = purge_entity(&store, &t, "host", "h1", &with_derived)
        .await
        .unwrap();
    assert_eq!(r2.deleted["findings"], 1);
    assert_ne!(r2.purge_id, r1.purge_id);
    let mut r = store.read().await.unwrap();
    let set = EvidenceStore::get_many(&mut r, &t, &ids).await.unwrap();
    assert_eq!(set.records.len(), 1, "ev_3 (h2) remains");
}

struct ExtKv;

impl ExternalRetention for ExtKv {
    fn name(&self) -> &str {
        "entity_state"
    }
    fn horizon(&self) -> StdDuration {
        StdDuration::from_secs(3600)
    }
    fn pass<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        tenant: &'a TenantId,
        cutoff: chrono::DateTime<chrono::Utc>,
        after: Option<String>,
        limit: u32,
    ) -> futures::future::BoxFuture<'a, Result<ExternalPass>> {
        Box::pin(async move {
            let _ = after;
            let n = KvState::prune_namespace_older_than(tx, tenant, "ext", cutoff, limit).await?;
            Ok(ExternalPass {
                deleted: n,
                next_after: (n == u64::from(limit)).then(|| "more".to_owned()),
            })
        })
    }
    fn count<'a>(
        &'a self,
        db: &'a mut ReadConn,
        tenant: &'a TenantId,
        _cutoff: chrono::DateTime<chrono::Utc>,
        _cap: u32,
    ) -> futures::future::BoxFuture<'a, Result<Option<u64>>> {
        Box::pin(async move {
            let mut n = 0;
            for i in 0..50 {
                if KvState::get(db, tenant, "ext", &format!("k{i}"))
                    .await?
                    .is_some()
                {
                    n += 1;
                }
            }
            Ok(Some(n))
        })
    }
}

#[tokio::test]
async fn external_retention_classes_run_bounded_and_dry_runnable() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for i in 0..50 {
        KvState::put(&mut tx, &t, "ext", &format!("k{i}"), b"v", KvExpect::Any)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    clock.advance_by(Duration::hours(2));
    let engine = RetentionEngine::new(
        RetentionPolicies::default(),
        RetentionBudget {
            batch_rows: 10,
            ..RetentionBudget::default()
        },
    )
    .unwrap()
    .with_external(Arc::new(ExtKv))
    .unwrap();
    assert!(
        engine.clone().with_external(Arc::new(ExtKv)).is_err(),
        "names are unique"
    );
    let dry = engine.dry_run(&store, &t).await.unwrap();
    assert_eq!(dry.external[0].due, Some(50));
    assert_eq!(dry.external[0].deleted, 0);
    let run = engine.run(&store, &t).await.unwrap();
    let e = &run.external[0];
    assert_eq!(
        (e.name.as_str(), e.deleted, e.complete),
        ("entity_state", 50, true)
    );
    assert!(e.transactions >= 5, "at most 10 rows per transaction");
    assert_eq!(run.deleted(), 50);
}

#[tokio::test]
async fn a_row_cap_bounds_a_run_and_write_time_aging_spares_late_data() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for i in 0..30 {
        ProcessedIds::insert_if_absent(&mut tx, &t, "p", &format!("id{i}"), at(1))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    clock.advance_by(Duration::days(30));
    let engine = RetentionEngine::new(
        RetentionPolicies::default(),
        RetentionBudget {
            batch_rows: 8,
            ..RetentionBudget::default()
        },
    )
    .unwrap()
    .with_max_rows_per_run(20);
    let r = engine.run(&store, &t).await.unwrap();
    assert_eq!(r.deleted(), 20, "the cap holds exactly");
    assert!(!r.complete);
    assert_eq!(class(&r, DataClass::ProcessedIds).backlog, 10);
    let r = engine.run(&store, &t).await.unwrap();
    assert_eq!(r.deleted(), 10);
    assert!(r.complete);

    let mut tx = store.begin_write().await.unwrap();
    Observations::insert(
        &mut tx,
        &t,
        &observation(&t, "late", -20_000, -19_995, "s", &[]),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let by_write = RetentionEngine::new(RetentionPolicies::default(), RetentionBudget::default())
        .unwrap()
        .age_by_write_time(true);
    let r = by_write.dry_run(&store, &t).await.unwrap();
    assert_eq!(class(&r, DataClass::Observations).deleted, 0);
    let by_event =
        RetentionEngine::new(RetentionPolicies::default(), RetentionBudget::default()).unwrap();
    let r = by_event.dry_run(&store, &t).await.unwrap();
    assert_eq!(class(&r, DataClass::Observations).deleted, 1);
    clock.advance_by(Duration::days(31));
    let r = by_write.run(&store, &t).await.unwrap();
    assert_eq!(class(&r, DataClass::Observations).deleted, 1);
}
