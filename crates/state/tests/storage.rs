//! Storage accounting, quotas, free-page reclamation.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::{Classification, ManualClock, SharedClock, TenantId};
use sfd_state::*;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, SqliteConnection};

fn raw(i: usize, bytes: usize) -> NewRawEvent {
    NewRawEvent {
        event_id: format!("evt-{i}"),
        source_id: "zeek".into(),
        event_time: at(0),
        classification: Classification::Internal,
        payload: json!({"pad": "x".repeat(bytes)}),
    }
}

async fn ro(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path).read_only(true))
        .await
        .unwrap()
}

async fn recount(path: &Path, tenant: &str) -> (i64, i64, i64, i64) {
    let mut c = ro(path).await;
    let (kv_rows, kv_bytes): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(length(key) + length(value)), 0) FROM kv_state WHERE tenant_id = ?",
    )
    .bind(tenant)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let (f_rows, f_bytes): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM findings WHERE tenant_id = ?1) \
              + (SELECT COUNT(*) FROM finding_revisions WHERE tenant_id = ?1), \
                (SELECT COALESCE(SUM(octet_length(doc)), 0) FROM findings WHERE tenant_id = ?1) \
              + (SELECT COALESCE(SUM(octet_length(record) + COALESCE(octet_length(snapshot), 0)), 0) \
                 FROM finding_revisions WHERE tenant_id = ?1)",
    )
    .bind(tenant)
    .fetch_one(&mut c)
    .await
    .unwrap();
    (kv_rows, kv_bytes, f_rows, f_bytes)
}

#[tokio::test]
async fn usage_counters_follow_inserts_updates_and_deletes() {
    let (_clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for i in 0..10 {
        KvState::put(
            &mut tx,
            &t,
            "det",
            &format!("k{i}"),
            &[7u8; 100],
            KvExpect::Any,
        )
        .await
        .unwrap();
    }
    let f = finding(&t, "1", "d1", 5);
    Findings::create(&mut tx, &t, &f).await.unwrap();
    tx.commit().await.unwrap();

    let mut tx = store.begin_write().await.unwrap();
    KvState::put(&mut tx, &t, "det", "k0", &[1u8; 5000], KvExpect::Any)
        .await
        .unwrap();
    KvState::delete(&mut tx, &t, "det", "k1", KvExpect::Any)
        .await
        .unwrap();
    let mut next = f.clone();
    let rev = next
        .transition(sfd_contracts::FindingStatus::Acknowledged, at(6))
        .unwrap();
    Findings::update(&mut tx, &t, 1, &next, &[rev])
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let s = store.storage_status().await.unwrap();
    let u = s.tenants.iter().find(|u| u.tenant == "acme").unwrap();
    let (kv_rows, kv_bytes, f_rows, f_bytes) = recount(store.path(), "acme").await;
    assert_eq!(
        (
            u.classes[&DataClass::Kv].rows,
            u.classes[&DataClass::Kv].bytes
        ),
        (kv_rows as u64, kv_bytes as u64)
    );
    assert_eq!(
        (
            u.classes[&DataClass::Findings].rows,
            u.classes[&DataClass::Findings].bytes
        ),
        (f_rows as u64, f_bytes as u64)
    );
    assert_eq!(kv_rows, 9);
    assert!(s.database.page_count > 0);
    assert_eq!(s.database.auto_vacuum, "incremental");
    assert_eq!(s.level, StorageLevel::Ok);
    assert_eq!(store.telemetry().maintenance.storage.as_ref(), Some(&s));
    assert!(s.classes[&DataClass::ChangeFeed].rows >= 2);
}

#[tokio::test]
async fn hard_limits_refuse_raw_events_first_and_never_other_writes() {
    let (_clock, store) = store().await;
    let (a, b) = (tenant("acme"), tenant("beta"));
    let mut quotas = StorageQuotas::default();
    quotas.tenant_class.insert(
        DataClass::RawEvents,
        Limit {
            soft: 2_000,
            hard: 3_000,
        },
    );
    assert!(
        store
            .set_storage_quotas(StorageQuotas {
                database: Some(Limit { soft: 5, hard: 1 }),
                ..StorageQuotas::default()
            })
            .is_err(),
        "soft above hard is rejected"
    );
    store.set_storage_quotas(quotas).unwrap();

    let put = |t: TenantId, i: usize| {
        let store = store.clone();
        async move {
            let mut tx = store.begin_write().await.unwrap();
            let out = RawEventBuffer::put(&mut tx, &t, &raw(i, 1_000), at(600))
                .await
                .unwrap();
            tx.commit().await.unwrap();
            out
        }
    };
    assert!(matches!(put(a.clone(), 1).await, RawPut::Stored(_)));
    assert!(matches!(put(a.clone(), 2).await, RawPut::Stored(_)));
    let s = store.storage_status().await.unwrap();
    assert_eq!(s.level, StorageLevel::Soft);
    assert!(
        s.admits(&a, DataClass::RawEvents),
        "soft limits refuse nothing"
    );
    let RawPut::Refused(refusal) = put(a.clone(), 3).await else {
        panic!("third event must be refused")
    };
    assert_eq!(refusal.hard_limit, 3_000);
    assert!(matches!(refusal.scope, QuotaScope::TenantClass { .. }));
    assert!(matches!(put(b.clone(), 1).await, RawPut::Stored(_)));
    // Findings and audit records are never refused.
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &a, &finding(&a, "1", "d", 5))
        .await
        .unwrap();
    AuditLog::append(&mut tx, &a, NewAuditRecord::new("op", "x", "y", json!({})))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut q = store.storage_quotas();
    q.tenant_class.insert(
        DataClass::RawEvents,
        Limit {
            soft: 1_000,
            hard: 1_500,
        },
    );
    store.set_storage_quotas(q).unwrap();
    let s = store.storage_status().await.unwrap();
    assert_eq!(s.level, StorageLevel::Hard);
    assert!(!s.admits(&a, DataClass::RawEvents));
    assert!(s.admits(&a, DataClass::Findings));
    assert!(s.admits(&a, DataClass::Audit));
    assert!(s.admits(&b, DataClass::Evidence));
    assert_eq!(s.raw_events_refused, 1);

    store
        .set_storage_quotas(StorageQuotas {
            database: Some(Limit {
                soft: 4096,
                hard: 8192,
            }),
            ..StorageQuotas::default()
        })
        .unwrap();
    let RawPut::Refused(r) = put(b.clone(), 9).await else {
        panic!("database limit must refuse")
    };
    assert_eq!(r.scope, QuotaScope::Database);
    let s = store.storage_status().await.unwrap();
    assert!(!s.admits(&b, DataClass::Evidence));
    assert!(!s.admits(&b, DataClass::Usage));
    assert!(s.admits(&b, DataClass::Observations));
}

#[tokio::test]
async fn free_pages_are_reclaimed_in_bounded_steps() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    for chunk in 0..10 {
        let mut tx = store.begin_write().await.unwrap();
        for i in 0..100 {
            RawEventBuffer::put(&mut tx, &t, &raw(chunk * 100 + i, 8_000), at(60))
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let before = store.storage_status().await.unwrap().database;
    clock.advance_by(Duration::hours(2));
    let engine =
        RetentionEngine::new(RetentionPolicies::default(), RetentionBudget::default()).unwrap();
    let r = engine.run(&store, &t).await.unwrap();
    assert_eq!(
        r.classes
            .iter()
            .find(|c| c.class == DataClass::RawEvents)
            .unwrap()
            .deleted,
        1000
    );
    let mid = store.storage_status().await.unwrap().database;
    assert!(mid.freelist_count > 1000, "{mid:?}");
    assert_eq!(mid.page_count, before.page_count);
    let rep = store
        .reclaim_free_pages(ReclaimOptions {
            pages_per_step: 256,
            max_duration: StdDuration::from_secs(10),
        })
        .await
        .unwrap();
    assert!(rep.completed, "{rep:?}");
    assert_eq!(rep.free_pages_after, 0);
    assert!(rep.steps >= 4);
    let after = store.storage_status().await.unwrap().database;
    assert!(after.page_count + 1000 < before.page_count, "{after:?}");
    assert!(
        store
            .telemetry()
            .writers
            .iter()
            .any(|w| w.owner == "maintenance.vacuum")
    );

    let phys = store
        .storage_physical(StdDuration::from_secs(10))
        .await
        .unwrap();
    assert!(phys.completed);
    let obj = phys
        .objects
        .iter()
        .find(|o| o.name == "raw_event_buffer")
        .unwrap();
    assert_eq!(obj.class, Some(DataClass::RawEvents));
    assert!(
        phys.objects
            .iter()
            .any(|o| o.name == "findings_by_created" && o.table == "findings")
    );
}

#[tokio::test]
async fn an_old_database_converts_to_incremental_vacuum_through_backup_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    {
        let mut c = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
        sqlx::query("PRAGMA user_version = 1")
            .execute(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
    }
    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(manual.clone());
    let store = Store::open(&path, clock.clone()).await.unwrap();
    let rep = store
        .reclaim_free_pages(ReclaimOptions::default())
        .await
        .unwrap();
    assert_eq!(rep.auto_vacuum, "none");
    assert!(rep.note.is_some());
    let bk = dir.path().join("bk");
    let b = store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    assert_eq!(b.manifest.auto_vacuum, "incremental");
    store.close().await;
    let target = dir.path().join("new.db");
    Store::restore_from(&bk, &target, &RestoreOptions::new(clock.clone()))
        .await
        .unwrap();
    let restored = Store::open(&target, clock).await.unwrap();
    assert_eq!(
        restored
            .storage_status()
            .await
            .unwrap()
            .database
            .auto_vacuum,
        "incremental"
    );
}
