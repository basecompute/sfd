//! Integration tests against real SQLite files in temporary directories.

use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::{Value, json};
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sfd_contracts::{ManualClock, SharedClock, TenantId};
use sfd_state::*;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection, Row};

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap()
}

fn clock() -> (ManualClock, SharedClock) {
    let c = ManualClock::new(t0());
    (c.clone(), Arc::new(c))
}

fn tenant(name: &str) -> TenantId {
    TenantId::new(name).unwrap()
}

fn change(base: Option<u64>, document: Value) -> NewConfigRevision {
    NewConfigRevision {
        base_revision: base,
        document,
        author: "alice".into(),
        comment: "test".into(),
    }
}

async fn raw(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}

async fn exec(conn: &mut SqliteConnection, sql: &'static str) {
    sqlx::query(sql).execute(conn).await.unwrap();
}

async fn append_n(store: &Store, t: &TenantId, n: u64) {
    for i in 0..n {
        let mut tx = store.begin_write().await.unwrap();
        AuditLog::append(
            &mut tx,
            t,
            NewAuditRecord::new("op", "test.action", format!("thing/{i}"), json!({"i": i})),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
}

async fn verify(store: &Store, t: &TenantId) -> ChainStatus {
    AuditLog::verify_chain(&mut store.read().await.unwrap(), t)
        .await
        .unwrap()
}

#[tokio::test]
async fn wal_mode_is_on() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    let store = Store::open(&path, clock).await.unwrap();
    append_n(&store, &tenant("a"), 1).await;

    let mut conn = raw(&path).await;
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(mode, "wal");
    assert!(dir.path().join("state.db-wal").exists());
    conn.close().await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn temporary_store_works_and_is_wal() {
    let (_, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let path = store.path().to_path_buf();
    append_n(&store, &tenant("a"), 2).await;
    assert!(verify(&store, &tenant("a")).await.is_intact());
    let mut conn = raw(&path).await;
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(mode, "wal");
    conn.close().await.unwrap();
    store.close().await;
    drop(store);
    assert!(
        !path.exists(),
        "temporary database is removed with the store"
    );
}

#[tokio::test]
async fn reopen_after_drop_preserves_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let t = tenant("acme");
    {
        let (_, clock) = clock();
        let store = Store::open(&path, clock).await.unwrap();
        store
            .commit_config(&t, change(None, json!({"x": 1})), &AcceptAll)
            .await
            .unwrap();
        let mut tx = store.begin_write().await.unwrap();
        Checkpoints::put(&mut tx, &t, "ingest", "p0", b"\x00\x01seq")
            .await
            .unwrap();
        assert!(
            ProcessedIds::insert_if_absent(
                &mut tx,
                &t,
                "ingest",
                "evt-1",
                t0() + Duration::days(1)
            )
            .await
            .unwrap()
        );
        tx.commit().await.unwrap();
        store.close().await;
    }
    let (_, clock) = clock();
    let store = Store::open(&path, clock).await.unwrap();
    let mut r = store.read().await.unwrap();
    let cur = ConfigRevisions::current(&mut r, &t).await.unwrap().unwrap();
    assert_eq!(cur.summary.revision, 1);
    assert_eq!(cur.document, json!({"x": 1}));
    assert_eq!(cur.summary.created_at, t0());
    let cp = Checkpoints::get(&mut r, &t, "ingest", "p0")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cp.position, b"\x00\x01seq");
    assert!(
        ProcessedIds::get(&mut r, &t, "ingest", "evt-1")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        AuditLog::verify_chain(&mut r, &t).await.unwrap(),
        ChainStatus::Intact {
            records: 1,
            head: Some(ChainHead {
                seq: 1,
                hash: AuditLog::get(&mut r, &t, 1).await.unwrap().unwrap().hash
            })
        }
    );
    drop(r);
    store.close().await;
}

#[tokio::test]
async fn refuses_database_with_newer_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    Store::open(&path, clock.clone())
        .await
        .unwrap()
        .close()
        .await;

    let mut conn = raw(&path).await;
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (?, 'from the future', 1, x'00', 0)",
    )
    .bind(latest_schema_version() + 1)
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();

    match Store::open(&path, clock).await {
        Err(StateError::SchemaTooNew { database, binary }) => {
            assert_eq!(database, latest_schema_version() + 1);
            assert_eq!(binary, latest_schema_version());
        }
        other => panic!("expected SchemaTooNew, got {other:?}"),
    }
}

#[tokio::test]
async fn failing_transaction_rolls_back_all_writes_including_audit() {
    let (_, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");

    async fn unit_of_work(store: &Store, t: &TenantId) -> Result<()> {
        let mut tx = store.begin_write().await?;
        Checkpoints::put(&mut tx, t, "ingest", "0", b"7").await?;
        ProcessedIds::insert_if_absent(&mut tx, t, "ingest", "evt-7", t0() + Duration::days(1))
            .await?;
        AuditLog::append(&mut tx, t, NewAuditRecord::new("op", "x.y", "z", json!({}))).await?;
        ConfigRevisions::commit(&mut tx, t, change(None, json!({"v": 1})), &AcceptAll).await?;
        assert_eq!(
            ConfigRevisions::current(&mut tx, t)
                .await?
                .unwrap()
                .summary
                .revision,
            1
        );
        ConfigRevisions::commit(&mut tx, t, change(None, json!({"v": 2})), &AcceptAll).await?;
        tx.commit().await
    }
    let err = unit_of_work(&store, &t).await.unwrap_err();
    assert!(
        matches!(
            err,
            StateError::RevisionConflict {
                expected: None,
                actual: Some(1)
            }
        ),
        "{err:?}"
    );

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        ConfigRevisions::current(&mut tx, &t)
            .await
            .unwrap()
            .is_none()
    );
    assert!(AuditLog::get(&mut tx, &t, 1).await.unwrap().is_none());
    assert!(
        Checkpoints::get(&mut tx, &t, "ingest", "0")
            .await
            .unwrap()
            .is_none()
    );
    tx.rollback().await.unwrap();

    let mut r = store.read().await.unwrap();
    assert!(
        ConfigRevisions::current(&mut r, &t)
            .await
            .unwrap()
            .is_none()
    );
    assert!(AuditLog::list(&mut r, &t, 0, 100).await.unwrap().is_empty());
    assert_eq!(
        AuditLog::verify_chain(&mut r, &t).await.unwrap(),
        ChainStatus::Intact {
            records: 0,
            head: None
        }
    );
    assert!(
        Checkpoints::get(&mut r, &t, "ingest", "0")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        ProcessedIds::get(&mut r, &t, "ingest", "evt-7")
            .await
            .unwrap()
            .is_none()
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    AuditLog::append(
        &mut tx,
        &t,
        NewAuditRecord::new("op", "x.y", "z", json!({})),
    )
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    let mut tx = store.begin_write().await.unwrap();
    let rec = AuditLog::append(
        &mut tx,
        &t,
        NewAuditRecord::new("op", "x.y", "z", json!({})),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(rec.seq, 1);
    assert_eq!(rec.prev_hash, GENESIS_HASH);
    assert!(verify(&store, &t).await.is_intact());
}

#[tokio::test]
async fn config_optimistic_concurrency_conflict() {
    let (_, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");
    let r1 = store
        .commit_config(&t, change(None, json!({"a": 1})), &AcceptAll)
        .await
        .unwrap();
    assert_eq!(r1.summary.revision, 1);
    assert_eq!(r1.summary.based_on, None);

    let r2 = store
        .commit_config(&t, change(Some(1), json!({"a": 2})), &AcceptAll)
        .await
        .unwrap();
    assert_eq!(r2.summary.revision, 2);
    assert_eq!(r2.summary.based_on, Some(1));
    let err = store
        .commit_config(&t, change(Some(1), json!({"a": 3})), &AcceptAll)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            StateError::RevisionConflict {
                expected: Some(1),
                actual: Some(2)
            }
        ),
        "{err:?}"
    );
    let err = store
        .commit_config(&t, change(None, json!({})), &AcceptAll)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        StateError::RevisionConflict {
            expected: None,
            actual: Some(2)
        }
    ));
    let err = store
        .commit_config(&t, change(Some(9), json!({})), &AcceptAll)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::RevisionConflict { .. }));

    let mut r = store.read().await.unwrap();
    let cur = ConfigRevisions::current(&mut r, &t).await.unwrap().unwrap();
    assert_eq!(cur.summary.revision, 2);
    assert_eq!(cur.document, json!({"a": 2}));
    let audit = AuditLog::list(&mut r, &t, 0, 100).await.unwrap();
    assert_eq!(audit.len(), 2);
    assert!(audit.iter().all(|a| a.action == AUDIT_ACTION_COMMIT));
    assert_eq!(audit[1].target, "config/revision/2");
    assert_eq!(
        audit[1].detail["content_hash"],
        json!(cur.summary.content_hash)
    );
}

#[tokio::test]
async fn config_rollback_creates_new_revision() {
    let (manual, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");
    let v1 = json!({"providers": [{"name": "local", "model": "m1"}]});
    let v2 = json!({"providers": [{"name": "local", "model": "m2"}]});
    let r1 = store
        .commit_config(&t, change(None, v1.clone()), &AcceptAll)
        .await
        .unwrap();
    manual.advance_by(Duration::minutes(5));
    let r2 = store
        .commit_config(&t, change(Some(1), v2.clone()), &AcceptAll)
        .await
        .unwrap();
    assert_ne!(r1.summary.content_hash, r2.summary.content_hash);
    manual.advance_by(Duration::minutes(5));

    let rb = ConfigRollback {
        base_revision: 2,
        target_revision: 1,
        author: "bob".into(),
        comment: "m2 is bad".into(),
    };
    let r3 = store
        .rollback_config(&t, rb.clone(), &AcceptAll)
        .await
        .unwrap();
    assert_eq!(r3.summary.revision, 3);
    assert_eq!(r3.summary.based_on, Some(2));
    assert_eq!(r3.summary.restored_from, Some(1));
    assert_eq!(r3.summary.content_hash, r1.summary.content_hash);
    assert_eq!(r3.summary.created_at, t0() + Duration::minutes(10));
    assert_eq!(r3.document, v1);

    let err = store.rollback_config(&t, rb, &AcceptAll).await.unwrap_err();
    assert!(matches!(
        err,
        StateError::RevisionConflict {
            expected: Some(2),
            actual: Some(3)
        }
    ));
    let err = store
        .rollback_config(
            &t,
            ConfigRollback {
                base_revision: 3,
                target_revision: 42,
                author: "bob".into(),
                comment: String::new(),
            },
            &AcceptAll,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::RevisionNotFound(42)));

    let mut r = store.read().await.unwrap();
    assert_eq!(
        ConfigRevisions::get(&mut r, &t, 2)
            .await
            .unwrap()
            .unwrap()
            .document,
        v2
    );
    assert_eq!(
        ConfigRevisions::current(&mut r, &t)
            .await
            .unwrap()
            .unwrap()
            .summary
            .revision,
        3
    );
    let page = ConfigRevisions::list(&mut r, &t, None, 10).await.unwrap();
    assert_eq!(
        page.items.iter().map(|s| s.revision).collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    assert_eq!(page.next_before, None);
    let audit = AuditLog::list(&mut r, &t, 0, 100).await.unwrap();
    let actions: Vec<_> = audit.iter().map(|a| a.action.as_str()).collect();
    assert_eq!(
        actions,
        vec![
            AUDIT_ACTION_COMMIT,
            AUDIT_ACTION_COMMIT,
            AUDIT_ACTION_ROLLBACK
        ]
    );
    assert_eq!(audit[2].actor, "bob");
    assert_eq!(audit[2].detail["restored_from"], json!(1));
    assert!(
        AuditLog::verify_chain(&mut r, &t)
            .await
            .unwrap()
            .is_intact()
    );
}

#[tokio::test]
async fn config_validator_blocks_invalid_documents() {
    let (_, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");
    let validator = |_: &TenantId, doc: &Value| -> Result<(), ValidationErrors> {
        if doc.get("egress").and_then(Value::as_str) == Some("allow-all") {
            Err(ValidationErrors::single("egress must not be allow-all"))
        } else {
            Ok(())
        }
    };
    store
        .commit_config(&t, change(None, json!({"egress": "deny"})), &validator)
        .await
        .unwrap();
    let err = store
        .commit_config(
            &t,
            change(Some(1), json!({"egress": "allow-all"})),
            &validator,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StateError::InvalidConfig(ref e) if e.0 == ["egress must not be allow-all"]),
        "{err:?}"
    );

    // A revision committed under laxer rules cannot be restored once the rules reject it.
    store
        .commit_config(
            &t,
            change(Some(1), json!({"egress": "allow-all"})),
            &AcceptAll,
        )
        .await
        .unwrap();
    store
        .commit_config(&t, change(Some(2), json!({"egress": "deny"})), &AcceptAll)
        .await
        .unwrap();
    let err = store
        .rollback_config(
            &t,
            ConfigRollback {
                base_revision: 3,
                target_revision: 2,
                author: "a".into(),
                comment: String::new(),
            },
            &validator,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::InvalidConfig(_)));

    let mut r = store.read().await.unwrap();
    assert_eq!(
        ConfigRevisions::current(&mut r, &t)
            .await
            .unwrap()
            .unwrap()
            .summary
            .revision,
        3
    );
    assert_eq!(AuditLog::list(&mut r, &t, 0, 100).await.unwrap().len(), 3);
}

#[tokio::test]
async fn config_list_paginates_newest_first() {
    let (_, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");
    for i in 0..7u64 {
        store
            .commit_config(
                &t,
                change(i.checked_sub(1).map(|_| i), json!({"i": i})),
                &AcceptAll,
            )
            .await
            .unwrap();
    }
    let mut r = store.read().await.unwrap();
    let p1 = ConfigRevisions::list(&mut r, &t, None, 3).await.unwrap();
    assert_eq!(
        p1.items.iter().map(|s| s.revision).collect::<Vec<_>>(),
        vec![7, 6, 5]
    );
    assert_eq!(p1.next_before, Some(5));
    let p2 = ConfigRevisions::list(&mut r, &t, p1.next_before, 3)
        .await
        .unwrap();
    assert_eq!(
        p2.items.iter().map(|s| s.revision).collect::<Vec<_>>(),
        vec![4, 3, 2]
    );
    let p3 = ConfigRevisions::list(&mut r, &t, p2.next_before, 3)
        .await
        .unwrap();
    assert_eq!(
        p3.items.iter().map(|s| s.revision).collect::<Vec<_>>(),
        vec![1]
    );
    assert_eq!(p3.next_before, None);
}

#[tokio::test]
async fn config_document_stored_canonically_and_hash_checked_on_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    let store = Store::open(&path, clock).await.unwrap();
    let t = tenant("acme");
    let rev = store
        .commit_config(
            &t,
            change(None, json!({"b": 1.0, "a": [1, 2.5]})),
            &AcceptAll,
        )
        .await
        .unwrap();
    let canonical = r#"{"a":[1,2.5],"b":1}"#;
    assert_eq!(canonical_json(&rev.document), canonical);
    assert_eq!(rev.summary.content_hash, sha256_hex(canonical.as_bytes()));
    let read_back = ConfigRevisions::get(&mut store.read().await.unwrap(), &t, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read_back, rev);

    let mut conn = raw(&path).await;
    exec(&mut conn, "DROP TRIGGER config_revisions_no_update").await;
    exec(
        &mut conn,
        r#"UPDATE config_revisions SET document = '{"a":[1,2.5],"b":2}'"#,
    )
    .await;
    conn.close().await.unwrap();
    let err = ConfigRevisions::get(&mut store.read().await.unwrap(), &t, 1)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::Corrupt(_)), "{err:?}");
}

#[tokio::test]
async fn audit_log_is_append_only_at_the_sql_level() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    let store = Store::open(&path, clock).await.unwrap();
    let t = tenant("acme");
    append_n(&store, &t, 2).await;
    store
        .commit_config(&t, change(None, json!({})), &AcceptAll)
        .await
        .unwrap();

    let mut conn = raw(&path).await;
    for sql in [
        "UPDATE audit_log SET actor = 'mallory'",
        "DELETE FROM audit_log WHERE seq = 1",
        "UPDATE config_revisions SET author = 'mallory'",
        "DELETE FROM config_revisions",
    ] {
        let err = sqlx::query(sql).execute(&mut conn).await.unwrap_err();
        assert!(err.to_string().contains("append-only"), "{sql}: {err}");
    }
    conn.close().await.unwrap();
}

#[tokio::test]
async fn audit_tamper_detection() {
    let (manual, clock) = clock();
    let t = tenant("acme");

    let cases: [(&str, &[&'static str], ChainStatus); 6] = [
        (
            "edit a field",
            &["UPDATE audit_log SET detail = '{\"i\":99}' WHERE seq = 3"],
            ChainStatus::Broken {
                seq: 3,
                reason: BreakReason::HashMismatch,
            },
        ),
        (
            "edit the timestamp",
            &["UPDATE audit_log SET recorded_at = '2020-01-01T00:00:00.000000000Z' WHERE seq = 5"],
            ChainStatus::Broken {
                seq: 5,
                reason: BreakReason::HashMismatch,
            },
        ),
        (
            "delete a middle record",
            &["DELETE FROM audit_log WHERE seq = 3"],
            ChainStatus::Broken {
                seq: 3,
                reason: BreakReason::Missing,
            },
        ),
        (
            "delete the tail",
            &["DELETE FROM audit_log WHERE seq >= 5"],
            ChainStatus::Broken {
                seq: 5,
                reason: BreakReason::Missing,
            },
        ),
        (
            "edit and re-hash a record",
            &[
                "UPDATE audit_log SET actor = 'mallory', hash = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE seq = 3",
            ],
            ChainStatus::Broken {
                seq: 3,
                reason: BreakReason::HashMismatch,
            },
        ),
        (
            "move a record to another tenant",
            &["UPDATE audit_log SET tenant_id = 'other' WHERE seq = 6"],
            ChainStatus::Broken {
                seq: 6,
                reason: BreakReason::Missing,
            },
        ),
    ];

    for (name, statements, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let store = Store::open(&path, clock.clone()).await.unwrap();
        append_n(&store, &t, 6).await;
        manual.advance_by(Duration::seconds(1));
        assert!(
            verify(&store, &t).await.is_intact(),
            "{name}: intact before tampering"
        );

        let mut conn = raw(&path).await;
        exec(&mut conn, "DROP TRIGGER audit_log_no_update").await;
        exec(&mut conn, "DROP TRIGGER audit_log_no_delete").await;
        for sql in statements {
            exec(&mut conn, sql).await;
        }
        conn.close().await.unwrap();
        assert_eq!(verify(&store, &t).await, expected, "{name}");
        store.close().await;
    }
}

#[tokio::test]
async fn audit_forged_rehash_detected_at_next_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    let store = Store::open(&path, clock).await.unwrap();
    let t = tenant("acme");
    append_n(&store, &t, 5).await;
    let mut r = store.read().await.unwrap();
    let rec = AuditLog::get(&mut r, &t, 3).await.unwrap().unwrap();
    drop(r);
    let forged = AuditHashInput {
        tenant_id: t.as_str(),
        seq: 3,
        recorded_at: &time::encode(rec.recorded_at),
        actor: "mallory",
        action: &rec.action,
        target: &rec.target,
        detail: &canonical_json(&rec.detail),
        prev_hash: &rec.prev_hash,
    }
    .hash_hex();

    let mut conn = raw(&path).await;
    exec(&mut conn, "DROP TRIGGER audit_log_no_update").await;
    sqlx::query("UPDATE audit_log SET actor = 'mallory', hash = ? WHERE seq = 3")
        .bind(&forged)
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    assert_eq!(
        verify(&store, &t).await,
        ChainStatus::Broken {
            seq: 4,
            reason: BreakReason::PrevHashMismatch
        }
    );
}

#[tokio::test]
async fn audit_unanchored_append_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    let store = Store::open(&path, clock).await.unwrap();
    let t = tenant("acme");
    append_n(&store, &t, 2).await;
    let mut r = store.read().await.unwrap();
    let last = AuditLog::get(&mut r, &t, 2).await.unwrap().unwrap();
    drop(r);
    let input = AuditHashInput {
        tenant_id: t.as_str(),
        seq: 3,
        recorded_at: "2026-12-01T12:00:00.000000000Z",
        actor: "mallory",
        action: "x",
        target: "y",
        detail: "{}",
        prev_hash: &last.hash,
    };
    let mut conn = raw(&path).await;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, seq, recorded_at, actor, action, target, detail, \
           prev_hash, hash) VALUES (?, 3, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(t.as_str())
    .bind(input.recorded_at)
    .bind(input.actor)
    .bind(input.action)
    .bind(input.target)
    .bind(input.detail)
    .bind(input.prev_hash)
    .bind(input.hash_hex())
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    assert_eq!(
        verify(&store, &t).await,
        ChainStatus::Broken {
            seq: 3,
            reason: BreakReason::HeadMismatch
        }
    );
}

#[tokio::test]
async fn audit_records_use_injected_clock_and_link() {
    let (manual, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");
    append_n(&store, &t, 1).await;
    manual.advance_by(Duration::milliseconds(1500));
    append_n(&store, &t, 1).await;
    let mut r = store.read().await.unwrap();
    let recs = AuditLog::list(&mut r, &t, 0, 10).await.unwrap();
    assert_eq!(recs[0].recorded_at, t0());
    assert_eq!(recs[1].recorded_at, t0() + Duration::milliseconds(1500));
    assert_eq!(recs[0].prev_hash, GENESIS_HASH);
    assert_eq!(recs[1].prev_hash, recs[0].hash);
    let r1 = &recs[1];
    let expected = AuditHashInput {
        tenant_id: "acme",
        seq: 2,
        recorded_at: "2026-12-01T12:00:01.500000000Z",
        actor: "op",
        action: "test.action",
        target: "thing/0",
        detail: r#"{"i":0}"#,
        prev_hash: &recs[0].hash,
    }
    .hash_hex();
    assert_eq!(r1.hash, expected);
    assert_eq!(AuditLog::list(&mut r, &t, 1, 10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn checkpoints_upsert_and_list() {
    let (manual, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    Checkpoints::put(&mut tx, &t, "nats", "1", b"10")
        .await
        .unwrap();
    Checkpoints::put(&mut tx, &t, "nats", "0", b"5")
        .await
        .unwrap();
    Checkpoints::put(&mut tx, &t, "file", "", b"offset=9")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    manual.advance_by(Duration::seconds(3));
    let mut tx = store.begin_write().await.unwrap();
    Checkpoints::put(&mut tx, &t, "nats", "0", b"6")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let list = Checkpoints::list(&mut r, &t, "nats").await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(
        (list[0].partition.as_str(), list[0].position.as_slice()),
        ("0", &b"6"[..])
    );
    assert_eq!(list[0].updated_at, t0() + Duration::seconds(3));
    assert_eq!(
        (list[1].partition.as_str(), list[1].position.as_slice()),
        ("1", &b"10"[..])
    );
    assert_eq!(list[1].updated_at, t0());
    assert_eq!(
        Checkpoints::get(&mut r, &t, "file", "")
            .await
            .unwrap()
            .unwrap()
            .position,
        b"offset=9"
    );
    assert!(
        Checkpoints::get(&mut r, &t, "nats", "2")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn processed_ids_dedupe_expire_and_prune() {
    let (manual, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");
    let hour = Duration::hours(1);

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        ProcessedIds::insert_if_absent(&mut tx, &t, "c1", "e1", t0() + hour)
            .await
            .unwrap()
    );
    assert!(
        !ProcessedIds::insert_if_absent(&mut tx, &t, "c1", "e1", t0() + hour)
            .await
            .unwrap()
    );
    assert!(
        ProcessedIds::insert_if_absent(&mut tx, &t, "c2", "e1", t0() + hour)
            .await
            .unwrap()
    );
    assert!(
        ProcessedIds::insert_if_absent(&mut tx, &t, "c1", "e2", t0() + hour * 3)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    manual.advance_by(hour * 2);
    let mut tx = store.begin_write().await.unwrap();
    assert!(
        ProcessedIds::insert_if_absent(&mut tx, &t, "c1", "e1", t0() + hour * 4)
            .await
            .unwrap()
    );
    assert!(
        !ProcessedIds::insert_if_absent(&mut tx, &t, "c1", "e2", t0() + hour * 4)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    let got = ProcessedIds::get(&mut store.read().await.unwrap(), &t, "c1", "e1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.first_seen_at, t0() + hour * 2);
    assert_eq!(got.expires_at, t0() + hour * 4);

    let mut tx = store.begin_write().await.unwrap();
    let now = tx.now();
    assert_eq!(ProcessedIds::prune(&mut tx, &t, now, 100).await.unwrap(), 1);
    let horizon = t0() + hour * 4;
    assert_eq!(
        ProcessedIds::prune(&mut tx, &t, horizon, 1).await.unwrap(),
        1
    );
    assert_eq!(
        ProcessedIds::prune(&mut tx, &t, horizon, 1).await.unwrap(),
        1
    );
    assert_eq!(
        ProcessedIds::prune(&mut tx, &t, horizon, 1).await.unwrap(),
        0
    );
    tx.commit().await.unwrap();
    assert!(
        ProcessedIds::get(&mut store.read().await.unwrap(), &t, "c1", "e2")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_writers_do_not_hit_sqlite_busy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    let store = Store::open(&path, clock).await.unwrap();
    let t = tenant("acme");
    const TASKS: u64 = 32;
    const ITERATIONS: u64 = 25;

    let mut handles = Vec::new();
    for task in 0..TASKS {
        let store = store.clone();
        let t = t.clone();
        handles.push(tokio::spawn(async move {
            for i in 0..ITERATIONS {
                let mut tx = store.begin_write().await?;
                let id = format!("{task}-{i}");
                assert!(
                    ProcessedIds::insert_if_absent(
                        &mut tx,
                        &t,
                        "load",
                        &id,
                        t0() + Duration::days(1)
                    )
                    .await?
                );
                Checkpoints::put(&mut tx, &t, "load", &task.to_string(), &i.to_be_bytes()).await?;
                AuditLog::append(
                    &mut tx,
                    &t,
                    NewAuditRecord::new(format!("task-{task}"), "load.step", id, json!({"i": i})),
                )
                .await?;
                tx.commit().await?;
            }
            Ok::<_, StateError>(())
        }));
    }
    for _ in 0..4 {
        let store = store.clone();
        let t = t.clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..20 {
                let mut r = store.read().await?;
                assert!(AuditLog::verify_chain(&mut r, &t).await?.is_intact());
                Checkpoints::list(&mut r, &t, "load").await?;
            }
            Ok(())
        }));
    }
    for h in handles {
        h.await.unwrap().unwrap();
    }

    let mut r = store.read().await.unwrap();
    match AuditLog::verify_chain(&mut r, &t).await.unwrap() {
        ChainStatus::Intact { records, .. } => assert_eq!(records, TASKS * ITERATIONS),
        broken => panic!("{broken:?}"),
    }
    let cps = Checkpoints::list(&mut r, &t, "load").await.unwrap();
    assert_eq!(cps.len() as u64, TASKS);
    assert!(
        cps.iter()
            .all(|c| c.position == (ITERATIONS - 1).to_be_bytes())
    );
}

#[tokio::test]
async fn tenant_isolation_across_repositories() {
    let (_, clock) = clock();
    let store = Store::open_temporary(clock).await.unwrap();
    let a = tenant("tenant-a");
    let b = tenant("tenant-b");

    store
        .commit_config(&a, change(None, json!({"secret": "a"})), &AcceptAll)
        .await
        .unwrap();
    store
        .commit_config(&a, change(Some(1), json!({"secret": "a2"})), &AcceptAll)
        .await
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Checkpoints::put(&mut tx, &a, "nats", "0", b"1")
        .await
        .unwrap();
    assert!(
        ProcessedIds::insert_if_absent(&mut tx, &a, "c", "e1", t0() + Duration::days(1))
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    assert!(
        ConfigRevisions::current(&mut r, &b)
            .await
            .unwrap()
            .is_none()
    );
    assert!(ConfigRevisions::get(&mut r, &b, 1).await.unwrap().is_none());
    assert!(
        ConfigRevisions::list(&mut r, &b, None, 100)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(AuditLog::get(&mut r, &b, 1).await.unwrap().is_none());
    assert!(AuditLog::list(&mut r, &b, 0, 100).await.unwrap().is_empty());
    assert_eq!(
        AuditLog::verify_chain(&mut r, &b).await.unwrap(),
        ChainStatus::Intact {
            records: 0,
            head: None
        }
    );
    assert!(
        Checkpoints::get(&mut r, &b, "nats", "0")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Checkpoints::list(&mut r, &b, "nats")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        ProcessedIds::get(&mut r, &b, "c", "e1")
            .await
            .unwrap()
            .is_none()
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        ProcessedIds::insert_if_absent(&mut tx, &b, "c", "e1", t0() + Duration::days(1))
            .await
            .unwrap()
    );
    assert_eq!(
        ProcessedIds::prune(&mut tx, &b, t0() + Duration::days(30), 100)
            .await
            .unwrap(),
        1
    );
    let rb = ConfigRevisions::commit(
        &mut tx,
        &b,
        change(None, json!({"secret": "b"})),
        &AcceptAll,
    )
    .await
    .unwrap();
    assert_eq!(rb.summary.revision, 1);
    let err = ConfigRevisions::rollback(
        &mut tx,
        &b,
        ConfigRollback {
            base_revision: 1,
            target_revision: 2,
            author: "x".into(),
            comment: String::new(),
        },
        &AcceptAll,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, StateError::RevisionNotFound(2)),
        "B cannot restore A's revision 2"
    );
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    assert_eq!(
        ConfigRevisions::current(&mut r, &a)
            .await
            .unwrap()
            .unwrap()
            .document,
        json!({"secret": "a2"})
    );
    assert_eq!(
        ConfigRevisions::current(&mut r, &b)
            .await
            .unwrap()
            .unwrap()
            .document,
        json!({"secret": "b"})
    );
    assert!(
        ProcessedIds::get(&mut r, &a, "c", "e1")
            .await
            .unwrap()
            .is_some()
    );
    let a_audit = AuditLog::list(&mut r, &a, 0, 100).await.unwrap();
    let b_audit = AuditLog::list(&mut r, &b, 0, 100).await.unwrap();
    assert_eq!(a_audit.len(), 2);
    assert_eq!(b_audit.len(), 1);
    assert_eq!(b_audit[0].prev_hash, GENESIS_HASH);
    assert!(
        AuditLog::verify_chain(&mut r, &a)
            .await
            .unwrap()
            .is_intact()
    );
    assert!(
        AuditLog::verify_chain(&mut r, &b)
            .await
            .unwrap()
            .is_intact()
    );
}

#[tokio::test]
async fn stored_rows_carry_tenant_and_canonical_timestamps() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    let store = Store::open(&path, clock).await.unwrap();
    let t = tenant("acme");
    store
        .commit_config(&t, change(None, json!({})), &AcceptAll)
        .await
        .unwrap();
    let mut conn = raw(&path).await;
    let row = sqlx::query("SELECT tenant_id, recorded_at FROM audit_log")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("tenant_id"), "acme");
    assert_eq!(
        row.get::<String, _>("recorded_at"),
        "2026-12-01T12:00:00.000000000Z"
    );
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != '_sqlx_migrations'",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert!(tables.len() >= 5);
    for table in tables {
        let has: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = 'tenant_id'",
        )
        .bind(&table)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(has, 1, "table {table} lacks tenant_id");
    }
    conn.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_stores_on_one_file_wait_instead_of_failing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let (_, clock) = clock();
    let s1 = Store::open(&path, clock.clone()).await.unwrap();
    let s2 = Store::open(&path, clock).await.unwrap();
    let t = tenant("acme");
    let mut handles = Vec::new();
    for (n, store) in [s1.clone(), s2.clone()].into_iter().enumerate() {
        for task in 0..4 {
            let store = store.clone();
            let t = t.clone();
            handles.push(tokio::spawn(async move {
                for i in 0..20 {
                    let mut tx = store.begin_write().await?;
                    AuditLog::append(
                        &mut tx,
                        &t,
                        NewAuditRecord::new(format!("s{n}-{task}"), "x", "y", json!({"i": i})),
                    )
                    .await?;
                    tx.commit().await?;
                }
                Ok::<_, StateError>(())
            }));
        }
    }
    for h in handles {
        h.await.unwrap().unwrap();
    }
    let status = verify(&s1, &t).await;
    assert!(
        matches!(status, ChainStatus::Intact { records: 160, .. }),
        "{status:?}"
    );
    assert_eq!(verify(&s2, &t).await, status);
}
