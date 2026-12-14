//! Backup, verification and restore.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::{Classification, EvidenceId, ManualClock, SharedClock, TenantId};
use sfd_state::*;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, Row, SqliteConnection};

async fn file_store(dir: &Path) -> (ManualClock, Store) {
    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(manual.clone());
    let opts = StoreOptions {
        durability: Durability::Normal,
        ..StoreOptions::default()
    };
    (
        manual,
        Store::open_with(dir.join("state.db"), clock, opts)
            .await
            .unwrap(),
    )
}

async fn populate(store: &Store, t: &TenantId, n: usize) {
    for i in 0..n {
        let mut tx = store.begin_write().await.unwrap();
        AuditLog::append(
            &mut tx,
            t,
            NewAuditRecord::new("op", "test.write", format!("item/{i}"), json!({"i": i})),
        )
        .await
        .unwrap();
        KvState::put(&mut tx, t, "det", &format!("k{i}"), b"value", KvExpect::Any)
            .await
            .unwrap();
        Checkpoints::put(&mut tx, t, "pipeline", "0", format!("{i}").as_bytes())
            .await
            .unwrap();
        let exp = tx.now() + Duration::days(1);
        ProcessedIds::insert_if_absent(&mut tx, t, "pipeline", &format!("evt-{i}"), exp)
            .await
            .unwrap();
        RawEventBuffer::put(
            &mut tx,
            t,
            &NewRawEvent {
                event_id: format!("evt-{i}"),
                source_id: "zeek".into(),
                event_time: at(0),
                classification: Classification::Internal,
                payload: json!({"bytes": i, "host": "h1"}),
            },
            exp,
        )
        .await
        .unwrap();
        let ev = evidence(t, &format!("{i}"), 0, Some(json!({"line": i})));
        EvidenceStore::insert(&mut tx, t, &ev).await.unwrap();
        let mut obs = observation(t, &format!("{i}"), 0, 5, "volume", &[entity("host", "h1")]);
        obs.evidence_refs = vec![ev.evidence_id.clone()];
        Observations::insert(&mut tx, t, &obs).await.unwrap();
        let mut f = finding(t, &format!("{i}"), &format!("d{i}"), 5);
        f.evidence_refs = vec![ev.evidence_id.clone()];
        Findings::create(&mut tx, t, &f).await.unwrap();
        tx.commit().await.unwrap();
    }
}

async fn open_ro(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path).read_only(true))
        .await
        .unwrap()
}

async fn dump(path: &Path) -> Vec<String> {
    let mut c = open_ro(path).await;
    let tables: Vec<(String, String)> = sqlx::query_as(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
         ORDER BY name",
    )
    .fetch_all(&mut c)
    .await
    .unwrap();
    let mut out = Vec::new();
    for (name, sql) in tables {
        out.push(format!("SCHEMA {name}: {sql}"));
        let cols: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info(?) ORDER BY cid")
                .bind(&name)
                .fetch_all(&mut c)
                .await
                .unwrap();
        let expr = cols
            .iter()
            .map(|c| format!("quote(\"{c}\")"))
            .collect::<Vec<_>>()
            .join(" || ',' || ");
        let mut rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {expr} FROM \"{name}\""
        )))
        .fetch_all(&mut c)
        .await
        .unwrap();
        rows.sort();
        out.extend(rows.into_iter().map(|r| format!("{name}: {r}")));
    }
    let others: Vec<String> = sqlx::query_scalar(
        "SELECT type || ' ' || name || ': ' || COALESCE(sql, '') FROM sqlite_master \
         WHERE type IN ('index', 'trigger') ORDER BY name",
    )
    .fetch_all(&mut c)
    .await
    .unwrap();
    out.extend(others);
    out
}

#[tokio::test]
async fn restore_round_trips_every_table_and_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let (clock, store) = file_store(dir.path()).await;
    let (a, b) = (tenant("acme"), tenant("beta"));
    populate(&store, &a, 5).await;
    populate(&store, &b, 3).await;
    clock.advance_by(Duration::minutes(1));

    let backup = dir.path().join("bk1");
    let report = store
        .backup_to(&backup, &BackupOptions::default())
        .await
        .unwrap();
    let m = &report.manifest;
    assert_eq!(report.writer_hold_us, 0);
    assert_eq!(m.created_at, at(1));
    assert_eq!(m.schema_version, latest_schema_version());
    assert_eq!(m.tenants, ["acme", "beta"]);
    assert_eq!(m.row_counts["findings"], 8);
    assert_eq!(m.row_counts["audit_log"], 8);
    assert_eq!(m.audit_chains["acme"].head_seq, 5);
    assert_eq!(m.audit_chains["acme"].verified_records, Some(5));
    assert_eq!(m.auto_vacuum, "incremental");
    assert!(!m.not_included.is_empty());
    assert_eq!(m.checkpoints.len(), 2);
    assert!(Store::verify_backup(&backup).await.unwrap().ok);
    let snap = store.telemetry();
    assert!(snap.maintenance.last_backup.is_some());
    // Recorded as a maintenance operation that never took the writer (no transactions).
    let b = snap
        .writers
        .iter()
        .find(|w| w.owner == "maintenance.backup")
        .unwrap();
    assert_eq!((b.completed, b.committed, b.rolled_back), (1, 0, 0));

    store.close().await;
    let target = dir.path().join("restored.db");
    let mut opts = RestoreOptions::new(Arc::new(clock.clone()));
    opts.record_in_audit = false;
    let restored = Store::restore_from(&backup, &target, &opts).await.unwrap();
    assert!(restored.integrity.ok);
    assert_eq!(
        (restored.schema_from, restored.schema_to),
        (m.schema_version, m.schema_version)
    );
    assert!(restored.audit_chains.values().all(ChainStatus::is_intact));
    assert!(
        restored
            .notice
            .contains("Events that were acknowledged after")
    );
    assert_eq!(
        dump(&dir.path().join("state.db")).await,
        dump(&target).await
    );

    // A non-empty target is refused unless told; with overwrite, the restore is recorded.
    let err = Store::restore_from(&backup, &target, &opts)
        .await
        .unwrap_err();
    assert!(
        matches!(err, StateError::RestoreTargetNotEmpty(_)),
        "{err:?}"
    );
    let mut opts = RestoreOptions::new(Arc::new(clock.clone()));
    opts.overwrite = true;
    Store::restore_from(&backup, &target, &opts).await.unwrap();
    let s2 = Store::open(&target, Arc::new(clock.clone())).await.unwrap();
    let mut r = s2.read().await.unwrap();
    let st = AuditLog::verify_chain(&mut r, &a).await.unwrap();
    assert!(
        matches!(st, ChainStatus::Intact { records: 6, .. }),
        "{st:?}"
    );
    let last = AuditLog::list(&mut r, &a, 5, 10).await.unwrap();
    assert_eq!(last[0].action, "state.restored");
    let ev = EvidenceStore::get(&mut r, &a, &EvidenceId::new("ev_0").unwrap())
        .await
        .unwrap();
    assert!(ev.is_some());
    assert!(
        RawEventBuffer::get(&mut r, &a, "evt-1")
            .await
            .unwrap()
            .is_some()
    );
    drop(r);
    let usage = s2.storage_status().await.unwrap();
    let acme = usage.tenants.iter().find(|u| u.tenant == "acme").unwrap();
    assert_eq!(acme.classes[&DataClass::Findings].rows, 5 + 5);
}

#[tokio::test]
async fn tampered_and_newer_backups_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (clock, store) = file_store(dir.path()).await;
    populate(&store, &tenant("acme"), 3).await;
    let backup = dir.path().join("bk");
    store
        .backup_to(&backup, &BackupOptions::default())
        .await
        .unwrap();
    assert!(
        store
            .backup_to(&backup, &BackupOptions::default())
            .await
            .is_err(),
        "an existing target directory is never overwritten"
    );
    let opts = RestoreOptions::new(Arc::new(clock.clone()));

    let bad = dir.path().join("bad");
    copy_dir(&backup, &bad);
    let db = bad.join(BACKUP_DATABASE_FILE);
    let mut bytes = std::fs::read(&db).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x55;
    std::fs::write(&db, bytes).unwrap();
    let v = Store::verify_backup(&bad).await.unwrap();
    assert!(!v.ok);
    assert!(v.problems.iter().any(|p| p.contains("SHA-256")), "{v:?}");
    let target = dir.path().join("t1.db");
    let err = Store::restore_from(&bad, &target, &opts).await.unwrap_err();
    assert!(matches!(err, StateError::BackupInvalid(_)), "{err:?}");
    assert!(!target.exists(), "nothing is written for a refused restore");

    let bad2 = dir.path().join("bad2");
    copy_dir(&backup, &bad2);
    edit_manifest(&bad2, |m| {
        m["row_counts"]["findings"] = json!(99);
    });
    let v = Store::verify_backup(&bad2).await.unwrap();
    assert!(v.problems.iter().any(|p| p.contains("row counts")), "{v:?}");

    let bad3 = dir.path().join("bad3");
    copy_dir(&backup, &bad3);
    {
        let mut c = SqliteConnection::connect_with(
            &SqliteConnectOptions::new().filename(bad3.join(BACKUP_DATABASE_FILE)),
        )
        .await
        .unwrap();
        sqlx::query("DROP TRIGGER audit_log_no_update")
            .execute(&mut c)
            .await
            .unwrap();
        sqlx::query("UPDATE audit_log SET actor = 'mallory' WHERE seq = 2")
            .execute(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
    }
    let (len, sha) = file_hash(&bad3.join(BACKUP_DATABASE_FILE));
    edit_manifest(&bad3, |m| {
        m["database_bytes"] = json!(len);
        m["database_sha256"] = json!(sha);
    });
    let v = Store::verify_backup(&bad3).await.unwrap();
    assert!(!v.ok);
    assert!(
        v.problems
            .iter()
            .any(|p| p.contains("does not verify") || p.contains("audit_log_no_update")),
        "{v:?}"
    );

    let newer = dir.path().join("newer");
    copy_dir(&backup, &newer);
    edit_manifest(&newer, |m| {
        m["schema_version"] = json!(latest_schema_version() + 1);
    });
    let err = Store::restore_from(&newer, &dir.path().join("t2.db"), &opts)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::SchemaTooNew { .. }), "{err:?}");
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

fn edit_manifest(dir: &Path, f: impl FnOnce(&mut serde_json::Value)) {
    let p = dir.join(BACKUP_MANIFEST_FILE);
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

fn file_hash(p: &Path) -> (u64, String) {
    use sha2::Digest;
    let b = std::fs::read(p).unwrap();
    (b.len() as u64, hex::encode(sha2::Sha256::digest(&b)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_under_concurrent_writes_is_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let (_clock, store) = file_store(dir.path()).await;
    let t = tenant("acme");
    let stop = Arc::new(AtomicBool::new(false));
    let committed = Arc::new(AtomicU64::new(0));
    let mut writers = Vec::new();
    for w in 0..3 {
        let (store, t, stop, committed) =
            (store.clone(), t.clone(), stop.clone(), committed.clone());
        writers.push(tokio::spawn(async move {
            let mut i = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let mut tx = store.begin_write_as("test.writer").await.unwrap();
                let key = format!("{w}-{i}");
                KvState::put(
                    &mut tx,
                    &t,
                    "pairs",
                    &format!("a/{key}"),
                    b"x",
                    KvExpect::Absent,
                )
                .await
                .unwrap();
                AuditLog::append(
                    &mut tx,
                    &t,
                    NewAuditRecord::new("w", "pair", &key, json!({})),
                )
                .await
                .unwrap();
                KvState::put(
                    &mut tx,
                    &t,
                    "pairs",
                    &format!("b/{key}"),
                    b"y",
                    KvExpect::Absent,
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
                committed.fetch_add(1, Ordering::Relaxed);
                i += 1;
            }
        }));
    }
    let mut backups = Vec::new();
    for n in 0..3 {
        while committed.load(Ordering::Relaxed) < 50 * (n + 1) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let p = dir.path().join(format!("bk{n}"));
        store
            .backup_to(&p, &BackupOptions::default())
            .await
            .unwrap();
        backups.push(p);
    }
    stop.store(true, Ordering::Relaxed);
    for w in writers {
        w.await.unwrap();
    }
    let mut last = 0;
    for p in &backups {
        let v = Store::verify_backup(p).await.unwrap();
        assert!(v.ok, "{v:?}");
        let mut c = open_ro(&p.join(BACKUP_DATABASE_FILE)).await;
        let a: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM kv_state WHERE namespace = 'pairs' AND CAST(key AS TEXT) LIKE 'a/%'",
        )
        .fetch_one(&mut c)
        .await
        .unwrap();
        let b: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM kv_state WHERE namespace = 'pairs' AND CAST(key AS TEXT) LIKE 'b/%'",
        )
        .fetch_one(&mut c)
        .await
        .unwrap();
        let audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
            .fetch_one(&mut c)
            .await
            .unwrap();
        assert_eq!((a, b), (audit, audit));
        let orphans: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM kv_state x WHERE namespace = 'pairs' \
               AND CAST(key AS TEXT) LIKE 'a/%' AND NOT EXISTS ( \
                 SELECT 1 FROM kv_state y WHERE y.tenant_id = x.tenant_id AND y.namespace = 'pairs' \
                   AND CAST(y.key AS TEXT) = 'b/' || substr(CAST(x.key AS TEXT), 3))",
        )
        .fetch_one(&mut c)
        .await
        .unwrap();
        assert_eq!(orphans, 0);
        let kv_rows: i64 = sqlx::query_scalar(
            "SELECT rows FROM storage_usage WHERE tenant_id = 'acme' AND class = 'kv'",
        )
        .fetch_one(&mut c)
        .await
        .unwrap();
        assert_eq!(kv_rows, a + b);
        assert!(audit >= last, "later backups hold at least as much");
        last = audit;
        let row = sqlx::query("SELECT COUNT(*) AS n FROM audit_log")
            .fetch_one(&mut c)
            .await
            .unwrap();
        assert_eq!(row.get::<i64, _>("n"), audit);
    }
    assert!(last >= 150);
}

async fn tamper(dir: &Path, sql: &[&str], counts: &[(&str, i64)]) {
    let db = dir.join(BACKUP_DATABASE_FILE);
    let mut c = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db))
        .await
        .unwrap();
    for s in sql {
        sqlx::query(sqlx::AssertSqlSafe(*s))
            .execute(&mut c)
            .await
            .unwrap();
    }
    c.close().await.unwrap();
    let (len, sha) = file_hash(&db);
    edit_manifest(dir, |m| {
        m["database_bytes"] = json!(len);
        m["database_sha256"] = json!(sha);
        for (t, d) in counts {
            let n = m["row_counts"][*t].as_i64().unwrap_or(0) + d;
            m["row_counts"][*t] = json!(n);
        }
    });
}

const FORGED_TOKEN: &str = "INSERT INTO service_tokens (tenant_id, token_id, name, token_hash, \
     scopes, created_by, created_at) VALUES ('acme', 'tok_evil', 'evil', \
     x'0101010101010101010101010101010101010101010101010101010101010101', '[\"admin\"]', \
     'cli:root', '2026-12-01T12:00:00.000000Z')";

#[tokio::test]
async fn d3_a_tampered_schema_is_refused_with_a_consistent_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let (clock, store) = file_store(dir.path()).await;
    populate(&store, &tenant("acme"), 2).await;
    let bk = dir.path().join("bk");
    store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    tamper(
        &bk,
        &[
            "CREATE TRIGGER auto_resolve AFTER INSERT ON findings BEGIN \
           UPDATE findings SET status = 'resolved' WHERE finding_id = NEW.finding_id; END",
        ],
        &[],
    )
    .await;
    let v = Store::verify_backup(&bk).await.unwrap();
    assert!(!v.ok, "{v:?}");
    assert!(
        v.problems.iter().any(|p| p.contains("auto_resolve")),
        "{:?}",
        v.problems
    );
    let mut opts = RestoreOptions::new(Arc::new(clock.clone()));
    opts.overwrite = true;
    let live = dir.path().join("state.db");
    store.close().await;
    let before = file_hash(&live);
    let err = Store::restore_from(&bk, &live, &opts).await.unwrap_err();
    assert!(matches!(err, StateError::BackupInvalid(_)), "{err:?}");
    assert_eq!(
        file_hash(&live),
        before,
        "a refused restore leaves the target untouched"
    );
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".restore-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[tokio::test]
async fn d3_a_keyed_backup_refuses_forged_rows() {
    let dir = tempfile::tempdir().unwrap();
    let key = AuditKey::new("k1", vec![3u8; 32]).unwrap();
    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(manual.clone());
    let opts = StoreOptions {
        durability: Durability::Normal,
        audit_key: Some(key.clone()),
        ..StoreOptions::default()
    };
    let store = Store::open_with(dir.path().join("state.db"), clock.clone(), opts.clone())
        .await
        .unwrap();
    populate(&store, &tenant("acme"), 2).await;
    let bk = dir.path().join("bk");
    let rep = store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    assert_eq!(rep.manifest.mac_key_id.as_deref(), Some("k1"));
    let keys = [key.clone()];
    let v = Store::verify_backup_with(&bk, &keys).await.unwrap();
    assert!(v.ok, "{v:?}");
    assert_eq!(v.authenticated, Some(true));
    let acme = &v.contents.as_ref().unwrap().tenants["acme"];
    assert_eq!((acme.users, acme.live_tokens), (0, 0));
    // Unkeyed verification cannot authenticate and says so.
    let v = Store::verify_backup(&bk).await.unwrap();
    assert!(v.ok);
    assert_eq!(v.authenticated, None);

    let forged = dir.path().join("forged");
    copy_dir(&bk, &forged);
    tamper(&forged, &[FORGED_TOKEN], &[("service_tokens", 1)]).await;
    let v = Store::verify_backup_with(&forged, &keys).await.unwrap();
    assert!(!v.ok);
    assert!(
        v.problems.iter().any(|p| p.contains("MAC")),
        "{:?}",
        v.problems
    );
    let v = Store::verify_backup(&forged).await.unwrap();
    assert!(v.ok);
    assert_eq!(v.contents.unwrap().tenants["acme"].admin_tokens, 1);
    let mut ropts = RestoreOptions::new(clock.clone());
    ropts.store_options = opts.clone();
    let err = Store::restore_from(&forged, &dir.path().join("r1.db"), &ropts)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::BackupInvalid(_)), "{err:?}");

    let stripped = dir.path().join("stripped");
    copy_dir(&bk, &stripped);
    edit_manifest(&stripped, |m| {
        m["mac"] = serde_json::Value::Null;
        m["mac_key_id"] = serde_json::Value::Null;
    });
    let err = Store::restore_from(&stripped, &dir.path().join("r2.db"), &ropts)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::BackupInvalid(_)), "{err:?}");
    let ok = Store::restore_from(&bk, &dir.path().join("r3.db"), &ropts)
        .await
        .unwrap();
    assert!(ok.contents.tenants.contains_key("acme"));
}

/// D5: table names in an untrusted backup are never interpolated into SQL.
#[tokio::test]
async fn d5_hostile_table_names_are_refused_and_never_executed() {
    let dir = tempfile::tempdir().unwrap();
    let (_clock, store) = file_store(dir.path()).await;
    populate(&store, &tenant("acme"), 1).await;
    let bk = dir.path().join("bk");
    store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    let probe = dir.path().join("p.db");
    let name = format!(
        "x\"; ATTACH DATABASE '{}' AS a; CREATE TABLE a.t(x); --",
        probe.display()
    );
    let create = format!("CREATE TABLE \"{}\" (x)", name.replace('"', "\"\""));
    tamper(&bk, &[&create, "CREATE TABLE x (y)"], &[]).await;
    edit_manifest(&bk, |m| {
        m["row_counts"][name.as_str()] = json!(0);
        m["row_counts"]["x"] = json!(0);
    });
    let v = Store::verify_backup(&bk).await.unwrap();
    assert!(!v.ok);
    assert!(!probe.exists(), "the injected statement must not run");
    assert!(
        v.problems.iter().any(|p| p.contains("unexpected table")),
        "{:?}",
        v.problems
    );
}

#[tokio::test]
async fn d3_a_trigger_on_the_migration_table_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_clock, store) = file_store(dir.path()).await;
    populate(&store, &tenant("acme"), 1).await;
    let bk = dir.path().join("bk");
    store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    tamper(
        &bk,
        &["CREATE TRIGGER t AFTER INSERT ON _sqlx_migrations BEGIN \
           UPDATE users SET disabled = 0; END"],
        &[],
    )
    .await;
    let v = Store::verify_backup(&bk).await.unwrap();
    assert!(!v.ok, "{v:?}");
    assert!(
        v.problems.iter().any(|p| p.contains("\"t\"")),
        "{:?}",
        v.problems
    );
}

#[tokio::test]
async fn d3_objects_with_reserved_looking_names_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_clock, store) = file_store(dir.path()).await;
    populate(&store, &tenant("acme"), 1).await;
    let bk = dir.path().join("bk");
    store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    tamper(
        &bk,
        &[
            "PRAGMA writable_schema = ON",
            "INSERT INTO sqlite_schema (type, name, tbl_name, rootpage, sql) VALUES \
             ('trigger', 'sqlite_stat_x', 'users', 0, \
              'CREATE TRIGGER sqlite_stat_x AFTER INSERT ON users BEGIN SELECT 1; END')",
            "PRAGMA writable_schema = OFF",
        ],
        &[],
    )
    .await;
    let v = Store::verify_backup(&bk).await.unwrap();
    assert!(!v.ok, "{v:?}");
    assert!(
        v.problems.iter().any(|p| p.contains("sqlite_stat_x")),
        "{:?}",
        v.problems
    );
}

#[tokio::test]
async fn d3_the_installed_file_is_the_verified_copy() {
    let dir = tempfile::tempdir().unwrap();
    let key = AuditKey::new("k1", vec![5u8; 32]).unwrap();
    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(manual.clone());
    let opts = StoreOptions {
        durability: Durability::Normal,
        audit_key: Some(key.clone()),
        ..StoreOptions::default()
    };
    let store = Store::open_with(dir.path().join("state.db"), clock.clone(), opts.clone())
        .await
        .unwrap();
    populate(&store, &tenant("acme"), 1).await;
    let bk = dir.path().join("bk");
    store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    store.close().await;
    // A forged database file: same backup plus an admin token.
    let forged_dir = dir.path().join("forged");
    copy_dir(&bk, &forged_dir);
    tamper(&forged_dir, &[FORGED_TOKEN], &[("service_tokens", 1)]).await;
    let forged = forged_dir.join(BACKUP_DATABASE_FILE);

    let mut ropts = RestoreOptions::new(clock.clone());
    ropts.store_options = opts.clone();
    let (src, fake) = (bk.join(BACKUP_DATABASE_FILE), forged.clone());
    ropts.after_copy = Some(Arc::new(move |p: &Path| {
        assert_eq!(p, src.as_path());
        std::fs::copy(&fake, p).unwrap();
    }));
    let target = dir.path().join("r1.db");
    let rep = Store::restore_from(&bk, &target, &ropts).await.unwrap();
    assert!(rep.authentication.is_verified(), "{:?}", rep.authentication);
    let mut c = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(&target)
            .read_only(true),
    )
    .await
    .unwrap();
    let tokens: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM service_tokens")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(tokens, 0, "the forged token was not installed");
    c.close().await.unwrap();

    // The source is now the forged file (the hook copied it over): a new restore copies it and
    // refuses it on the copy's hash.
    let mut ropts = RestoreOptions::new(clock.clone());
    ropts.store_options = opts;
    let err = Store::restore_from(&bk, &dir.path().join("r2.db"), &ropts)
        .await
        .unwrap_err();
    assert!(
        matches!(err, StateError::BackupInvalid(ref p) if p.iter().any(|p| p.contains("SHA-256"))),
        "{err:?}"
    );
    let v = Store::verify_backup(&forged_dir).await.unwrap();
    assert_eq!(v.authentication, BackupAuthentication::NotChecked);
    assert!(
        v.verdict().contains("signature NOT checked"),
        "{}",
        v.verdict()
    );
}
