mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::{ManualClock, SharedClock, TenantId};
use sfd_state::*;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, SqliteConnection};

const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo";

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn side(p: &Path, suffix: &str) -> std::path::PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

#[tokio::test]
async fn m11_database_files_are_private() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let clock: SharedClock = Arc::new(sfd_contracts::ManualClock::new(t0()));
    let store = Store::open(&path, clock).await.unwrap();
    let mut tx = store.begin_write().await.unwrap();
    AuditLog::append(
        &mut tx,
        &tenant("acme"),
        NewAuditRecord::new("a", "b", "c", json!({})),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(mode(&path), 0o600, "state.db");
    assert_eq!(mode(&side(&path, "-wal")), 0o600, "state.db-wal");
    assert_eq!(mode(&side(&path, "-shm")), 0o600, "state.db-shm");
}

#[tokio::test]
async fn m11_existing_files_are_repaired_or_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let clock: SharedClock = Arc::new(sfd_contracts::ManualClock::new(t0()));
    let store = Store::open(&path, clock.clone()).await.unwrap();
    store.close().await;
    drop(store);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let store = Store::open(&path, clock.clone()).await.unwrap();
    assert_eq!(mode(&path), 0o600, "repaired at open");
    store.close().await;
    drop(store);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let err = Store::open(&path, clock.clone()).await.unwrap_err();
    assert!(matches!(err, StateError::InsecurePermissions(_)), "{err:?}");
    let opts = StoreOptions {
        allow_insecure_permissions: true,
        ..StoreOptions::default()
    };
    let store = Store::open_with(&path, clock.clone(), opts).await.unwrap();
    assert_eq!(mode(&path), 0o600);
    let bk = dir.path().join("bk");
    store
        .backup_to(&bk, &BackupOptions::default())
        .await
        .unwrap();
    assert_eq!(mode(&bk), 0o700);
    assert_eq!(mode(&bk.join(BACKUP_DATABASE_FILE)), 0o600);
    assert_eq!(mode(&bk.join(BACKUP_MANIFEST_FILE)), 0o600);
    store.close().await;
    let target = dir.path().join("restored.db");
    Store::restore_from(&bk, &target, &RestoreOptions::new(clock))
        .await
        .unwrap();
    assert_eq!(mode(&target), 0o600);
}

async fn keyed_store(dir: &Path, key: Option<AuditKey>) -> (ManualClock, Store) {
    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(manual.clone());
    let opts = StoreOptions {
        audit_key: key,
        ..StoreOptions::default()
    };
    let store = Store::open_with(dir.join("state.db"), clock, opts)
        .await
        .unwrap();
    (manual, store)
}

async fn append(store: &Store, t: &TenantId, n: usize) {
    for i in 0..n {
        let mut tx = store.begin_write().await.unwrap();
        AuditLog::append(
            &mut tx,
            t,
            NewAuditRecord::new("op", "x", "y", json!({"i": i})),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
}

async fn forge(path: &Path, tenant: &str, seq: i64) {
    let mut c = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    sqlx::query("DROP TRIGGER audit_log_no_update")
        .execute(&mut c)
        .await
        .unwrap();
    let rows: Vec<(i64, String, String, String, String, String)> = sqlx::query_as(
        "SELECT seq, recorded_at, actor, action, target, detail FROM audit_log \
         WHERE tenant_id = ? ORDER BY seq",
    )
    .bind(tenant)
    .fetch_all(&mut c)
    .await
    .unwrap();
    let mut prev = GENESIS_HASH.to_owned();
    for (s, at, actor, action, target, detail) in rows {
        let actor = if s == seq {
            "mallory".to_owned()
        } else {
            actor
        };
        let hash = AuditHashInput {
            tenant_id: tenant,
            seq: s as u64,
            recorded_at: &at,
            actor: &actor,
            action: &action,
            target: &target,
            detail: &detail,
            prev_hash: &prev,
        }
        .hash_hex();
        sqlx::query("UPDATE audit_log SET actor = ?, prev_hash = ?, hash = ? WHERE tenant_id = ? AND seq = ?")
            .bind(&actor)
            .bind(&prev)
            .bind(&hash)
            .bind(tenant)
            .bind(s)
            .execute(&mut c)
            .await
            .unwrap();
        prev = hash;
    }
    sqlx::query("UPDATE audit_heads SET last_hash = ? WHERE tenant_id = ?")
        .bind(&prev)
        .bind(tenant)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
}

#[tokio::test]
async fn l10_keyed_chain_and_exported_anchors_detect_a_consistent_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    let key = AuditKey::new("k1", vec![7u8; 32]).unwrap();
    let (_clock, store) = keyed_store(dir.path(), Some(key.clone())).await;
    let t = tenant("acme");
    append(&store, &t, 5).await;
    let opts = AuditVerifyOptions::default();
    let ok = store.verify_audit(&t, &opts).await.unwrap();
    assert!(ok.problem.is_none(), "{ok:?}");
    assert_eq!((ok.through_seq, ok.keyed_records), (5, 5));

    let outside = tempfile::tempdir().unwrap();
    let sink = FileAnchorSink::new(outside.path().join("anchors.jsonl"), dir.path()).unwrap();
    assert!(FileAnchorSink::new(dir.path().join("x.jsonl"), dir.path()).is_err());
    let exported = store.export_audit_anchors(&sink).await.unwrap();
    assert_eq!(exported[0].seq, 5);
    store.close().await;
    drop(store);

    forge(&dir.path().join("state.db"), "acme", 2).await;
    let (_clock, store) = keyed_store(dir.path(), Some(key)).await;
    let r = store.verify_audit(&t, &opts).await.unwrap();
    let p = r.problem.expect("a keyed chain detects the rewrite");
    assert_eq!((p.seq, p.kind), (2, AuditProblemKind::MacMismatch));
    assert!(
        store.telemetry().maintenance.audit["acme"]
            .problem
            .is_some(),
        "the result is kept for health"
    );
    // The legacy verifier (unkeyed) cannot see it: the documented limit.
    let mut rd = store.read().await.unwrap();
    assert!(
        AuditLog::verify_chain(&mut rd, &t)
            .await
            .unwrap()
            .is_intact()
    );
    drop(rd);
    let anchors = FileAnchorSink::latest(&outside.path().join("anchors.jsonl")).unwrap();
    let problems = store.check_audit_anchors(&anchors).await.unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(problems[0].kind, AuditProblemKind::AnchorMismatch);
}

#[tokio::test]
async fn l10_downgrade_to_unkeyed_records_is_detected_and_truncation_below_an_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let (_c, store) = keyed_store(dir.path(), None).await;
    let t = tenant("acme");
    append(&store, &t, 2).await;
    let r = store
        .verify_audit(&t, &AuditVerifyOptions::default())
        .await
        .unwrap();
    assert!(r.problem.is_none());
    assert_eq!((r.keyed_records, r.unkeyed_records), (0, 2));
    assert!(!r.keyed);
    let outside = tempfile::tempdir().unwrap();
    let sink = FileAnchorSink::new(outside.path().join("a.jsonl"), dir.path()).unwrap();
    store.close().await;
    drop(store);

    let key = AuditKey::new("k1", vec![9u8; 32]).unwrap();
    let (_c, store) = keyed_store(dir.path(), Some(key.clone())).await;
    append(&store, &t, 3).await;
    store.export_audit_anchors(&sink).await.unwrap();
    let r = store
        .verify_audit(&t, &AuditVerifyOptions::default())
        .await
        .unwrap();
    assert!(r.problem.is_none(), "{r:?}");
    assert_eq!((r.keyed_records, r.unkeyed_records), (3, 2));
    store.close().await;
    drop(store);
    let (_c, store) = keyed_store(dir.path(), None).await;
    append(&store, &t, 1).await;
    store.close().await;
    drop(store);
    let (_c, store) = keyed_store(dir.path(), Some(key)).await;
    let r = store
        .verify_audit(&t, &AuditVerifyOptions::default())
        .await
        .unwrap();
    let p = r.problem.unwrap();
    assert_eq!((p.seq, p.kind), (6, AuditProblemKind::MacMissing));
    store.close().await;
    drop(store);

    let mut c = SqliteConnection::connect_with(
        &SqliteConnectOptions::new().filename(dir.path().join("state.db")),
    )
    .await
    .unwrap();
    for sql in [
        "DROP TRIGGER audit_log_no_delete",
        "DELETE FROM audit_log WHERE seq > 3",
        "UPDATE audit_heads SET last_seq = 3, last_hash = (SELECT hash FROM audit_log WHERE seq = 3)",
    ] {
        sqlx::query(sql).execute(&mut c).await.unwrap();
    }
    c.close().await.unwrap();
    let (_c, store) = keyed_store(dir.path(), None).await;
    let anchors = FileAnchorSink::latest(&outside.path().join("a.jsonl")).unwrap();
    let problems = store.check_audit_anchors(&anchors).await.unwrap();
    assert_eq!(
        problems[0].kind,
        AuditProblemKind::Truncated,
        "{problems:?}"
    );
}

#[tokio::test]
async fn l10_verification_is_chunked_and_incremental() {
    let dir = tempfile::tempdir().unwrap();
    let (_c, store) = keyed_store(dir.path(), Some(AuditKey::new("k", vec![1; 32]).unwrap())).await;
    let t = tenant("acme");
    append(&store, &t, 25).await;
    let opts = AuditVerifyOptions {
        chunk_records: 10,
        ..AuditVerifyOptions::default()
    };
    let r = store.verify_audit(&t, &opts).await.unwrap();
    assert_eq!((r.from_seq, r.through_seq, r.chunks), (0, 25, 3));
    assert!(r.complete);
    append(&store, &t, 2).await;
    let r = store.verify_audit(&t, &opts).await.unwrap();
    assert_eq!(
        (r.from_seq, r.through_seq, r.records),
        (25, 27, 2),
        "incremental"
    );
    let full = AuditVerifyOptions { full: true, ..opts };
    let r = store.verify_audit(&t, &full).await.unwrap();
    assert_eq!((r.from_seq, r.records), (0, 27));
    let stalled = AuditVerifyOptions {
        full: true,
        max_duration: StdDuration::ZERO,
        ..opts
    };
    let r = store.verify_audit(&t, &stalled).await.unwrap();
    assert!(!r.complete);
    let p = RetentionPolicies {
        audit: AuditRetention {
            max_age: Some(StdDuration::from_secs(86_400)),
            keep_min_records: 10,
        },
        ..RetentionPolicies::default()
    };
    assert!(p.validate(None).is_err());
}

async fn user(store: &Store, t: &TenantId, name: &str, role: Role) -> User {
    let mut tx = store.begin_write().await.unwrap();
    let u = Users::create(
        &mut tx,
        t,
        &NewUser {
            username: name.into(),
            password_hash: HASH.into(),
            role,
        },
        "setup",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    u
}

async fn token(
    store: &Store,
    t: &TenantId,
    by: &str,
    h: u8,
    scopes: &[TokenScope],
) -> ServiceToken {
    let mut tx = store.begin_write().await.unwrap();
    let tok = ServiceTokens::create(
        &mut tx,
        t,
        &NewServiceToken {
            name: format!("t{h}"),
            token_hash: vec![h; 32],
            scopes: scopes.iter().copied().collect::<BTreeSet<_>>(),
            expires_at: Some(at(600)),
        },
        by,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    tok
}

#[tokio::test]
async fn l2_tokens_die_with_their_creators_authority() {
    let (_c, store) = store().await;
    let t = tenant("acme");
    let admin = user(&store, &t, "root", Role::Administrator).await;
    let other = user(&store, &t, "ops", Role::Administrator).await;
    let by = format!("user:{}", admin.user_id);
    let a = token(&store, &t, &by, 1, &[TokenScope::Admin]).await;
    let b = token(
        &store,
        &t,
        &format!("token:{}", a.token_id),
        2,
        &[TokenScope::ReadAll],
    )
    .await;
    let c = token(
        &store,
        &t,
        &format!("user:{}", other.user_id),
        3,
        &[TokenScope::ReadAll],
    )
    .await;

    let mut tx = store.begin_write().await.unwrap();
    Users::update(
        &mut tx,
        &t,
        &admin.user_id,
        admin.version,
        &UserChange {
            role: Some(Role::Viewer),
            disabled: None,
            password_hash: None,
        },
        "user:ops",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    for (h, live) in [(1u8, false), (2, false), (3, true)] {
        let found = ServiceTokens::lookup_valid(&mut r, &t, &[h; 32])
            .await
            .unwrap();
        assert_eq!(found.is_some(), live, "token {h}");
    }
    let d = ServiceTokens::details(&mut r, &t, &b.token_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.revoked_reason.as_deref(), Some("creator demoted"));
    drop(r);
    let _ = c;

    let d2 = token(
        &store,
        &t,
        &format!("user:{}", other.user_id),
        4,
        &[TokenScope::Operate],
    )
    .await;
    let mut c = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(store.path()))
        .await
        .unwrap();
    sqlx::query("UPDATE users SET disabled = 1 WHERE user_id = ?")
        .bind(&other.user_id)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        ServiceTokens::lookup_valid(&mut r, &t, &[4; 32])
            .await
            .unwrap()
            .is_none(),
        "lookup checks the creator: {d2:?}"
    );
}

#[tokio::test]
async fn m8_ingest_tokens_are_bound_to_sources() {
    let (_c, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    let tok = ServiceTokens::create_bound(
        &mut tx,
        &t,
        &NewServiceToken {
            name: "collector".into(),
            token_hash: vec![5; 32],
            scopes: BTreeSet::from([TokenScope::Ingest]),
            expires_at: Some(at(600)),
        },
        "cli:admin",
        &["otlp-office".to_owned()],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let (found, details) = ServiceTokens::lookup_valid_with_details(&mut r, &t, &[5; 32])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.token_id, tok.token_id);
    assert_eq!(details.permits("otlp-office"), SourcePermit::Allowed);
    assert_eq!(details.permits("syslog-dmz"), SourcePermit::NotListed);
    drop(r);
    let unbound = token(&store, &t, "cli:admin", 6, &[TokenScope::Ingest]).await;
    let mut r = store.read().await.unwrap();
    let d = ServiceTokens::details(&mut r, &t, &unbound.token_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.permits("any"), SourcePermit::Unbound { legacy: false });
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    ServiceTokens::set_sources(
        &mut tx,
        &t,
        &unbound.token_id,
        Some(&["a".to_owned()]),
        "cli:admin",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let d = ServiceTokens::details(&mut r, &t, &unbound.token_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.source_ids.as_deref(), Some(&["a".to_owned()][..]));
    let actions: Vec<String> = AuditLog::list(&mut r, &t, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    assert!(actions.contains(&"token.sources_changed".to_owned()));
}

#[tokio::test]
async fn l9_kv_namespaces_are_bounded_by_age_and_count() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    for i in 0..10 {
        let mut tx = store.begin_write().await.unwrap();
        KvState::put(
            &mut tx,
            &t,
            "entity_activity",
            &format!("e{i}"),
            b"v",
            KvExpect::Any,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        clock.advance_by(Duration::minutes(1));
    }
    let mut tx = store.begin_write().await.unwrap();
    let n = KvState::prune_namespace_to_count(&mut tx, &t, "entity_activity", 6, 100)
        .await
        .unwrap();
    assert_eq!(n, 4);
    let n = KvState::prune_namespace_older_than(&mut tx, &t, "entity_activity", at(7), 100)
        .await
        .unwrap();
    assert_eq!(n, 3, "e4..e6 were updated before minute 7");
    assert!(
        KvState::get(&mut tx, &t, "entity_activity", "e9")
            .await
            .unwrap()
            .is_some()
    );
    tx.commit().await.unwrap();
    let mut policies = RetentionPolicies::default();
    policies.kv_namespaces.insert(
        "entity_activity".into(),
        KvNamespaceRetention {
            max_age: None,
            max_entries: Some(1),
        },
    );
    let engine = RetentionEngine::new(policies, RetentionBudget::default()).unwrap();
    let r = engine.run(&store, &t).await.unwrap();
    let kv = r.classes.iter().find(|c| c.class == DataClass::Kv).unwrap();
    assert_eq!(kv.deleted, 2);
}

#[tokio::test]
async fn m2_change_feed_entries_are_classified() {
    let (_c, store) = store().await;
    let t = tenant("acme");
    let mut f = finding(&t, "1", "d1", 5);
    f.classification = sfd_contracts::Classification::Confidential;
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &t, &f).await.unwrap();
    ChangeFeed::append(
        &mut tx,
        &t,
        &NewChange {
            kind: "config.committed".into(),
            subject_type: "config".into(),
            subject_id: "rev-2".into(),
            revision: None,
            pack_id: None,
            severity: None,
            status: None,
            entities: vec![],
            min_role: Role::Administrator,
            detail: json!({}),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let FeedRead::Entries { entries, .. } =
        ChangeFeed::read_after(&mut r, &t, 0, 10).await.unwrap()
    else {
        panic!("history available")
    };
    assert_eq!(entries[0].subject_type, "finding");
    assert_eq!(entries[0].entities.len(), 1);
    assert_eq!(
        entries[0].classification,
        sfd_contracts::Classification::Confidential
    );
    assert_eq!(
        entries[1].classification,
        sfd_contracts::Classification::Unknown
    );
}
