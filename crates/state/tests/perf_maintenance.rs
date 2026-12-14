//! Maintenance measurements on a database of realistic size.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration as StdDuration, Instant};

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::{ManualClock, SharedClock};
use sfd_state::*;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, SqliteConnection};

const PROCESSED: i64 = 2_000_000;
const KV: i64 = 1_000_000;
const RAW: i64 = 500_000;

fn ms(d: StdDuration) -> f64 {
    d.as_secs_f64() * 1000.0
}

async fn bulk_load(path: &Path) {
    let mut c = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .pragma("synchronous", "OFF"),
    )
    .await
    .unwrap();
    let t = "2026-12-01T12:00:00.000000Z";
    for (sql, n) in [
        (
            format!(
                "INSERT INTO processed_ids (tenant_id, scope, id, first_seen_at, expires_at) \
                 WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < {PROCESSED}) \
                 SELECT 'acme', 'pipeline', 'evt-' || printf('%012d', i), '{t}', '2026-12-02T12:00:00.000000Z' FROM s"
            ),
            PROCESSED,
        ),
        (
            format!(
                "INSERT INTO kv_state (tenant_id, namespace, key, value, version, updated_at) \
                 WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < {KV}) \
                 SELECT 'acme', 'entity_activity', CAST('host-' || i AS BLOB), randomblob(200), 1, '{t}' FROM s"
            ),
            KV,
        ),
        (
            format!(
                "INSERT INTO raw_event_buffer (tenant_id, event_id, source_id, event_time, buffered_at, \
                   expires_at, classification, content_hash, payload) \
                 WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < {RAW}) \
                 SELECT 'acme', 'raw-' || i, 'zeek', '{t}', '{t}', '2026-12-08T12:00:00.000000Z', 'internal', \
                   printf('%064d', i), json_object('line', hex(randomblob(180))) FROM s"
            ),
            RAW,
        ),
    ] {
        let t0 = Instant::now();
        sqlx::query("BEGIN").execute(&mut c).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut c)
            .await
            .unwrap();
        sqlx::query("COMMIT").execute(&mut c).await.unwrap();
        println!("load: {n} rows in {:.0} ms", ms(t0.elapsed()));
    }
    c.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement; minutes of work on a multi-GB database"]
async fn maintenance_on_a_realistic_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(manual.clone());
    let opts = StoreOptions {
        durability: Durability::Normal,
        ..StoreOptions::default()
    };
    let store = Store::open_with(&path, clock.clone(), opts.clone())
        .await
        .unwrap();
    store.close().await;
    drop(store);
    bulk_load(&path).await;
    let store = Store::open_with(&path, clock.clone(), opts.clone())
        .await
        .unwrap();
    let t = tenant("acme");
    let t0 = Instant::now();
    for b in 0..50 {
        let mut tx = store.begin_write().await.unwrap();
        for i in 0..1000 {
            AuditLog::append(
                &mut tx,
                &t,
                NewAuditRecord::new("op", "bulk", format!("x/{b}/{i}"), json!({"i": i})),
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    println!(
        "audit: 50 000 records appended in {:.0} ms",
        ms(t0.elapsed())
    );

    let s = store.storage_status().await.unwrap();
    println!(
        "storage_status: {} us; file {:.1} MiB, live {:.1} MiB, {} tenants",
        s.duration_us,
        s.database.file_bytes as f64 / 1048576.0,
        s.database.live_bytes as f64 / 1048576.0,
        s.tenants.len()
    );
    for (c, u) in &s.classes {
        println!(
            "  {c}: {} rows, {:.1} MiB logical",
            u.rows,
            u.bytes as f64 / 1048576.0
        );
    }
    let phys = store
        .storage_physical(StdDuration::from_secs(120))
        .await
        .unwrap();
    println!(
        "storage_physical (dbstat): {:.0} ms, completed {}",
        phys.duration_us as f64 / 1000.0,
        phys.completed
    );
    let pid: u64 = phys
        .objects
        .iter()
        .filter(|o| o.table == "processed_ids")
        .map(|o| o.bytes)
        .sum();
    println!(
        "  processed_ids incl. indexes: {:.1} MiB = {:.0} bytes per row",
        pid as f64 / 1048576.0,
        pid as f64 / PROCESSED as f64
    );
    for o in phys.objects.iter().take(8) {
        println!(
            "  {} ({}): {:.1} MiB",
            o.name,
            o.table,
            o.bytes as f64 / 1048576.0
        );
    }

    async fn writer_latencies(store: &Store, stop: Arc<AtomicBool>, tag: &str) -> Vec<f64> {
        let t = tenant("acme");
        let mut lat = Vec::new();
        let mut i = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let s = Instant::now();
            let mut tx = store.begin_write_as("perf.writer").await.unwrap();
            KvState::put(
                &mut tx,
                &t,
                "perf",
                &format!("{tag}-{i}"),
                b"v",
                KvExpect::Any,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            lat.push(ms(s.elapsed()));
            i += 1;
            tokio::time::sleep(StdDuration::from_millis(2)).await;
        }
        lat
    }
    fn summary(mut v: Vec<f64>) -> String {
        v.sort_by(f64::total_cmp);
        let q = |p: f64| v[((v.len() - 1) as f64 * p) as usize];
        format!(
            "n={} p50={:.2} ms p99={:.2} ms max={:.2} ms",
            v.len(),
            q(0.5),
            q(0.99),
            v[v.len() - 1]
        )
    }
    let stop = Arc::new(AtomicBool::new(false));
    let h = tokio::spawn({
        let (s, st) = (store.clone(), stop.clone());
        async move { writer_latencies(&s, st, "base").await }
    });
    tokio::time::sleep(StdDuration::from_secs(3)).await;
    stop.store(true, Ordering::Relaxed);
    println!("writer, idle: {}", summary(h.await.unwrap()));

    let stop = Arc::new(AtomicBool::new(false));
    let h = tokio::spawn({
        let (s, st) = (store.clone(), stop.clone());
        async move { writer_latencies(&s, st, "during").await }
    });
    let bk = dir.path().join("bk");
    let rep = store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    stop.store(true, Ordering::Relaxed);
    println!("writer, during backup: {}", summary(h.await.unwrap()));
    println!(
        "backup: snapshot (VACUUM INTO) {:.0} ms, total {:.0} ms, writer hold {} us, \
         WAL {:?} -> {:?} bytes, file {:.1} MiB",
        rep.snapshot_us as f64 / 1000.0,
        rep.total_us as f64 / 1000.0,
        rep.writer_hold_us,
        rep.wal_bytes_before,
        rep.wal_bytes_after,
        rep.manifest.database_bytes as f64 / 1048576.0
    );
    let t0 = Instant::now();
    let v = Store::verify_backup(&bk).await.unwrap();
    println!("verify_backup: {:.0} ms ok={}", ms(t0.elapsed()), v.ok);
    let t0 = Instant::now();
    let mut ropts = RestoreOptions::new(clock.clone());
    ropts.store_options = opts.clone();
    Store::restore_from(&bk, &dir.path().join("restored.db"), &ropts)
        .await
        .unwrap();
    println!("restore_from: {:.0} ms", ms(t0.elapsed()));

    let t0 = Instant::now();
    let r = store
        .verify_audit(
            &t,
            &AuditVerifyOptions {
                full: true,
                max_duration: StdDuration::from_secs(120),
                ..AuditVerifyOptions::default()
            },
        )
        .await
        .unwrap();
    println!(
        "verify_audit: {} records in {:.0} ms, {} chunks, longest chunk {:.1} ms",
        r.records,
        ms(t0.elapsed()),
        r.chunks,
        r.max_chunk_us as f64 / 1000.0
    );

    manual.advance_by(Duration::days(10));
    let engine = RetentionEngine::new(
        RetentionPolicies {
            processed_ids: ProcessedIdRetention {
                min_horizon: StdDuration::from_secs(86_400),
            },
            ..RetentionPolicies::default()
        },
        RetentionBudget {
            max_run_duration: StdDuration::from_secs(600),
            ..RetentionBudget::default()
        },
    )
    .unwrap();
    let t0 = Instant::now();
    let dry = engine.dry_run(&store, &t).await.unwrap();
    println!("retention dry run: {:.0} ms", ms(t0.elapsed()));
    let _ = dry;
    let t0 = Instant::now();
    let r = engine.run(&store, &t).await.unwrap();
    let took = t0.elapsed();
    for c in r.classes.iter().filter(|c| c.deleted > 0) {
        println!(
            "retention {}: {} rows in {} transactions, longest hold {:.1} ms",
            c.class,
            c.deleted,
            c.transactions,
            c.max_tx_us as f64 / 1000.0
        );
    }
    println!(
        "retention total: {} rows in {:.0} ms ({:.0} rows/s), complete {}",
        r.deleted(),
        ms(took),
        r.deleted() as f64 / took.as_secs_f64(),
        r.complete
    );
    let t0 = Instant::now();
    let rec = store
        .reclaim_free_pages(ReclaimOptions {
            max_duration: StdDuration::from_secs(120),
            ..ReclaimOptions::default()
        })
        .await
        .unwrap();
    println!(
        "reclaim_free_pages: {} -> {} free pages in {} steps, {:.0} ms",
        rec.free_pages_before,
        rec.free_pages_after,
        rec.steps,
        ms(t0.elapsed())
    );
    let w = store
        .telemetry()
        .writers
        .into_iter()
        .find(|w| w.owner == "maintenance.vacuum")
        .unwrap();
    println!("  vacuum step hold max {} us", w.hold.max_us);

    async fn insert_rate(store: &Store, prefix: &str) -> f64 {
        let t = tenant("acme");
        let start = Instant::now();
        for b in 0..100 {
            let mut tx = store.begin_write().await.unwrap();
            let exp = tx.now() + Duration::days(1);
            for i in 0..1000 {
                ProcessedIds::insert_if_absent(&mut tx, &t, "p", &format!("{prefix}-{b}-{i}"), exp)
                    .await
                    .unwrap();
            }
            tx.commit().await.unwrap();
        }
        100_000.0 / start.elapsed().as_secs_f64()
    }
    let with = insert_rate(&store, "with").await;
    store.close().await;
    drop(store);
    {
        let mut c = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap();
        for tr in ["insert", "delete"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP TRIGGER storage_usage_processed_ids_{tr}"
            )))
            .execute(&mut c)
            .await
            .unwrap();
        }
        c.close().await.unwrap();
    }
    let store = Store::open_with(&path, clock, opts).await.unwrap();
    let without = insert_rate(&store, "without").await;
    println!(
        "processed-id inserts: {with:.0}/s with accounting triggers, {without:.0}/s without \
         ({:.1}% overhead)",
        (without / with - 1.0) * 100.0
    );
}
