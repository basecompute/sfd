//! Writer and reader telemetry, slow-operation logging, and maintenance operations.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use serde_json::json;
use sfd_contracts::{ManualClock, SharedClock};
use sfd_state::*;
use sqlx::Connection;

async fn open(dir: &tempfile::TempDir, mono: &ManualMonotonic) -> Store {
    let clock: SharedClock = Arc::new(ManualClock::new(t0()));
    let options = StoreOptions {
        durability: Durability::Normal,
        telemetry: TelemetryOptions {
            slow_hold: Duration::from_secs(1),
            slow_wait: Duration::from_secs(1),
            log_interval: Duration::from_secs(30),
            monotonic: Some(Arc::new(mono.clone())),
        },
        ..StoreOptions::default()
    };
    Store::open_with(dir.path().join("state.db"), clock, options)
        .await
        .unwrap()
}

fn owner<'a>(s: &'a TelemetrySnapshot, name: &str) -> &'a telemetry::OwnerSnapshot {
    s.writers
        .iter()
        .find(|o| o.owner == name)
        .unwrap_or_else(|| panic!("no owner {name}: {s:?}"))
}

async fn write_one(tx: &mut WriteTx, n: u32) {
    let t = tenant("acme");
    KvState::put(
        tx,
        &t,
        "telemetry.test",
        &format!("k{n}"),
        b"v",
        KvExpect::Any,
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn owners_and_outcomes_are_attributed_under_concurrency() {
    let dir = tempfile::tempdir().unwrap();
    let mono = ManualMonotonic::new();
    let store = open(&dir, &mono).await;
    let mut handles = Vec::new();
    for n in 0..30u32 {
        let store = store.clone();
        handles.push(tokio::spawn(async move {
            let owner: &'static str = ["pipeline", "api.findings", "outbox"][(n % 3) as usize];
            let mut tx = store.begin_write_as(owner).await.unwrap();
            write_one(&mut tx, n).await;
            match n % 5 {
                0 => tx.rollback().await.unwrap(),
                1 => drop(tx),
                _ => tx.commit().await.unwrap(),
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let mut tx = store.begin_write().await.unwrap();
    write_one(&mut tx, 99).await;
    tx.commit().await.unwrap();

    let s = store.telemetry();
    for name in ["pipeline", "api.findings", "outbox"] {
        let o = owner(&s, name);
        assert_eq!(o.count, 10, "{name}");
        assert_eq!(o.committed + o.rolled_back + o.dropped, 10);
        assert_eq!(o.wait.histogram.iter().sum::<u64>(), 10);
        assert_eq!(o.hold.histogram.iter().sum::<u64>(), 10);
    }
    let total = |f: fn(&telemetry::OwnerSnapshot) -> u64| {
        ["pipeline", "api.findings", "outbox"]
            .iter()
            .map(|n| f(owner(&s, n)))
            .sum::<u64>()
    };
    assert_eq!(total(|o| o.rolled_back), 6);
    assert_eq!(total(|o| o.dropped), 6);
    assert_eq!(total(|o| o.committed), 18);
    assert_eq!(
        owner(&s, "unlabelled").committed,
        1,
        "begin_write keeps working, unlabelled"
    );
    assert_eq!(
        s.histogram_bounds_us.len() + 1,
        s.writers[0].hold.histogram.len()
    );
    assert!(s.current_writer.is_none());
    assert_eq!(s.write_waiters, 0);
    let _ = serde_json::to_string(&s).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_and_current_holder_are_measured() {
    let dir = tempfile::tempdir().unwrap();
    let mono = ManualMonotonic::new();
    let store = open(&dir, &mono).await;

    let mut held = store.begin_write_as("pipeline").await.unwrap();
    write_one(&mut held, 1).await;
    let waiter = {
        let store = store.clone();
        tokio::spawn(async move {
            let mut tx = store.begin_write_as("api.audit").await.unwrap();
            write_one(&mut tx, 2).await;
            tx.commit().await.unwrap();
        })
    };
    for _ in 0..500 {
        if store.telemetry().write_waiters == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    mono.advance(Duration::from_secs(8));
    let s = store.telemetry();
    assert_eq!(s.write_waiters, 1);
    let current = s.current_writer.clone().expect("someone holds the writer");
    assert_eq!(
        (current.owner.as_str(), current.held_for_us),
        ("pipeline", 8_000_000)
    );
    held.commit().await.unwrap();
    waiter.await.unwrap();

    let s = store.telemetry();
    assert_eq!(
        owner(&s, "api.audit").wait.max_us,
        8_000_000,
        "queue time measured"
    );
    assert_eq!(
        owner(&s, "pipeline").hold.max_us,
        8_000_000,
        "hold time measured"
    );
    assert_eq!(owner(&s, "api.audit").hold.max_us, 0);
    assert_eq!((s.slow_logged, s.slow_suppressed), (1, 1));
    assert!(s.current_writer.is_none());
}

#[tokio::test]
async fn slow_log_is_rate_limited() {
    let dir = tempfile::tempdir().unwrap();
    let mono = ManualMonotonic::new();
    let store = open(&dir, &mono).await;
    for _ in 0..3 {
        let mut tx = store.begin_write_as("intel").await.unwrap();
        write_one(&mut tx, 1).await;
        mono.advance(Duration::from_secs(2));
        tx.commit().await.unwrap();
    }
    let s = store.telemetry();
    assert_eq!((s.slow_logged, s.slow_suppressed), (1, 2));
    let tx = store.begin_write_as("intel").await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(store.telemetry().slow_suppressed, 2);
    mono.advance(Duration::from_secs(31));
    let tx = store.begin_write_as("intel").await.unwrap();
    mono.advance(Duration::from_secs(5));
    drop(tx);
    let s = store.telemetry();
    assert_eq!((s.slow_logged, s.slow_suppressed), (2, 2));
    assert_eq!(owner(&s, "intel").dropped, 1);
    assert_eq!(owner(&s, "intel").hold.max_us, 5_000_000);
    let bin = |us: u64| s.histogram_bounds_us.iter().position(|b| us < *b).unwrap();
    assert_eq!(owner(&s, "intel").hold.histogram[bin(2_000_000)], 3);
    assert_eq!(owner(&s, "intel").hold.histogram[bin(5_000_000)], 1);
}

#[tokio::test]
async fn reads_are_accounted() {
    let dir = tempfile::tempdir().unwrap();
    let mono = ManualMonotonic::new();
    let store = open(&dir, &mono).await;
    let r1 = store.read().await.unwrap();
    let r2 = store.read().await.unwrap();
    assert_eq!(store.telemetry().readers_in_use, 2);
    mono.advance(Duration::from_millis(300));
    drop(r1);
    drop(r2);
    let s = store.telemetry();
    assert_eq!((s.readers_in_use, s.reads.completed), (0, 2));
    assert_eq!(s.reads.hold.max_us, 300_000);
}

#[tokio::test]
async fn checkpoint_reports_and_long_readers_block_it() {
    let dir = tempfile::tempdir().unwrap();
    let mono = ManualMonotonic::new();
    let store = open(&dir, &mono).await;
    let t = tenant("acme");
    for n in 0..50 {
        let mut tx = store.begin_write().await.unwrap();
        AuditLog::append(
            &mut tx,
            &t,
            NewAuditRecord::new("x", "x.y", format!("t/{n}"), json!({"n": n})),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert!(store.telemetry().wal_bytes.unwrap() > 0);
    let report = store
        .checkpoint(CheckpointMode::Truncate, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!report.busy, "{report:?}");
    assert_eq!(report.wal_bytes_after, Some(0));
    let s = store.telemetry();
    assert_eq!(s.last_checkpoint, Some(report));
    assert_eq!(owner(&s, "maintenance.checkpoint").completed, 1);

    // A reader holding an old snapshot keeps a RESTART/TRUNCATE checkpoint from finishing: the WAL
    // cannot be reset while it reads.
    let mut reader = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(store.path()),
    )
    .await
    .unwrap();
    sqlx::query("BEGIN").execute(&mut reader).await.unwrap();
    let _: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(&mut reader)
        .await
        .unwrap();
    for n in 50..60 {
        let mut tx = store.begin_write().await.unwrap();
        AuditLog::append(
            &mut tx,
            &t,
            NewAuditRecord::new("x", "x.y", format!("t/{n}"), json!({})),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let blocked = store
        .checkpoint(CheckpointMode::Truncate, Duration::from_millis(200))
        .await
        .unwrap();
    assert!(blocked.busy, "{blocked:?}");
    assert!(
        blocked.wal_bytes_after.unwrap() > 0,
        "WAL not truncated while the reader holds its snapshot"
    );
    sqlx::query("COMMIT").execute(&mut reader).await.unwrap();
    reader.close().await.unwrap();
    let done = store
        .checkpoint(CheckpointMode::Truncate, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!done.busy);
    assert_eq!(done.wal_bytes_after, Some(0));
}

#[tokio::test]
async fn integrity_check_and_optimize_run_and_are_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let mono = ManualMonotonic::new();
    let store = open(&dir, &mono).await;
    let report = store
        .integrity_check(10, Duration::from_secs(10))
        .await
        .unwrap();
    assert!(
        report.ok && report.completed && report.messages.is_empty(),
        "{report:?}"
    );
    let opt = store.optimize(Duration::from_secs(10)).await.unwrap();
    assert!(opt.completed);
    let s = store.telemetry();
    assert_eq!(owner(&s, "maintenance.integrity_check").completed, 1);
    assert_eq!(owner(&s, "maintenance.optimize").completed, 1);
}
