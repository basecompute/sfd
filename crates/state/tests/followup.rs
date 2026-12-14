//! Additions requested by the API crate: audit head and newest-first filtered listing, password
//! rehash and unlock, session touch with idle expiry, and expiring key-value rows.

mod common;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::TenantId;
use sfd_state::*;
use sqlx::Connection;

const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo";
const STRONGER: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$c3Ryb25nZXI";

async fn append(
    store: &Store,
    t: &TenantId,
    actor: &str,
    action: &str,
    target: &str,
) -> AuditRecord {
    let mut tx = store.begin_write().await.unwrap();
    let r = AuditLog::append(
        &mut tx,
        t,
        NewAuditRecord::new(actor, action, target, json!({})),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    r
}

#[tokio::test]
async fn audit_head_and_filtered_newest_first_listing() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let mut r = store.read().await.unwrap();
    assert_eq!(AuditLog::head(&mut r, &t).await.unwrap(), None);
    drop(r);
    let mut last = None;
    for i in 0..12 {
        let (actor, action) = match i % 3 {
            0 => ("user:alice", "user.updated"),
            1 => ("user:bob", "user.created"),
            _ => ("policy:default", "escalation.decided"),
        };
        last = Some(append(&store, &t, actor, action, &format!("thing/{}", i % 4)).await);
        manual.advance_by(Duration::minutes(1));
    }
    let last = last.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        AuditLog::head(&mut r, &t).await.unwrap(),
        Some(ChainHead {
            seq: 12,
            hash: last.hash.clone()
        })
    );
    assert_eq!(
        AuditLog::head(&mut r, &tenant("other")).await.unwrap(),
        None
    );

    let seqs = |p: &AuditPage| p.items.iter().map(|a| a.seq).collect::<Vec<_>>();
    let p1 = AuditLog::list_desc(&mut r, &t, &AuditFilter::default(), None, 5)
        .await
        .unwrap();
    assert_eq!(seqs(&p1), [12, 11, 10, 9, 8]);
    drop(r);
    append(&store, &t, "user:alice", "user.updated", "thing/new").await;
    let mut r = store.read().await.unwrap();
    let p2 = AuditLog::list_desc(&mut r, &t, &AuditFilter::default(), p1.next_before, 5)
        .await
        .unwrap();
    assert_eq!(seqs(&p2), [7, 6, 5, 4, 3]);
    let p3 = AuditLog::list_desc(&mut r, &t, &AuditFilter::default(), p2.next_before, 5)
        .await
        .unwrap();
    assert_eq!((seqs(&p3), p3.next_before), (vec![2, 1], None));
    for (f, want) in [
        (
            AuditFilter {
                actor: Some("user:bob".into()),
                ..Default::default()
            },
            vec![11, 8, 5, 2],
        ),
        (
            AuditFilter {
                action_prefix: Some("user.".into()),
                ..Default::default()
            },
            vec![13, 11, 10, 8, 7, 5, 4, 2, 1],
        ),
        (
            AuditFilter {
                action_prefix: Some("escalation".into()),
                ..Default::default()
            },
            vec![12, 9, 6, 3],
        ),
        (
            AuditFilter {
                target: Some("thing/0".into()),
                ..Default::default()
            },
            vec![9, 5, 1],
        ),
        (
            AuditFilter {
                from: Some(at(3)),
                to: Some(at(6)),
                ..Default::default()
            },
            vec![6, 5, 4],
        ),
        (
            AuditFilter {
                actor: Some("user:alice".into()),
                action_prefix: Some("user.up".into()),
                ..Default::default()
            },
            vec![13, 10, 7, 4, 1],
        ),
    ] {
        assert_eq!(
            seqs(
                &AuditLog::list_desc(&mut r, &t, &f, None, 100)
                    .await
                    .unwrap()
            ),
            want,
            "{f:?}"
        );
    }
    assert!(
        AuditLog::list_desc(&mut r, &tenant("other"), &AuditFilter::default(), None, 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    drop(r);

    let mut raw = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new()
            .filename(store.path())
            .read_only(true),
    )
    .await
    .unwrap();
    for (sql, index) in [
        (
            "SELECT * FROM audit_log WHERE tenant_id = 'acme' AND actor = 'x' ORDER BY seq DESC LIMIT 51",
            "audit_log_by_actor",
        ),
        (
            "SELECT * FROM audit_log WHERE tenant_id = 'acme' AND target = 'x' ORDER BY seq DESC LIMIT 51",
            "audit_log_by_target",
        ),
        (
            "SELECT * FROM audit_log WHERE tenant_id = 'acme' AND action >= 'user.' AND action < 'user/' ORDER BY seq DESC LIMIT 51",
            "audit_log_by_action",
        ),
    ] {
        let detail: Vec<String> =
            sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
                .fetch_all(&mut raw)
                .await
                .unwrap()
                .iter()
                .map(|r| sqlx::Row::get::<String, _>(r, "detail"))
                .collect();
        assert!(
            detail.iter().any(|d| d.contains(index)),
            "{sql}: {detail:?}"
        );
    }
    raw.close().await.unwrap();
}

async fn user(store: &Store, t: &TenantId, name: &str) -> User {
    let mut tx = store.begin_write().await.unwrap();
    let u = Users::create(
        &mut tx,
        t,
        &NewUser {
            username: name.into(),
            password_hash: HASH.into(),
            role: Role::Operator,
        },
        "user:admin",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    u
}

async fn session(store: &Store, t: &TenantId, u: &User, h: u8, idle: Option<Duration>) {
    let mut tx = store.begin_write().await.unwrap();
    Sessions::create(
        &mut tx,
        t,
        &NewSession {
            token_hash: vec![h; 32],
            user_id: u.user_id.clone(),
            expires_at: at(600),
            idle_timeout: idle,
            csrf_secret: vec![1; 32],
            user_agent: None,
            client_ip: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn rehash_keeps_sessions_unlock_clears_lockout_and_touch_reports_expiry() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let u = user(&store, &t, "alice").await;
    session(&store, &t, &u, 1, Some(Duration::minutes(30))).await;

    manual.advance_by(Duration::minutes(1));
    let mut tx = store.begin_write().await.unwrap();
    Users::rehash_password(&mut tx, &t, &u.user_id, 1, STRONGER)
        .await
        .unwrap();
    assert!(matches!(
        Users::rehash_password(&mut tx, &t, &u.user_id, 7, STRONGER)
            .await
            .unwrap_err(),
        StateError::UserVersionConflict { .. }
    ));
    assert!(
        Users::rehash_password(&mut tx, &t, &u.user_id, 1, "plaintext")
            .await
            .is_err()
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let creds = Users::credentials_by_username(&mut r, &t, "alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(creds.password_hash, STRONGER);
    assert_eq!(
        (creds.user.version, creds.user.password_changed_at),
        (1, t0())
    );
    assert!(
        Sessions::get_valid(&mut r, &t, &[1; 32])
            .await
            .unwrap()
            .is_some(),
        "sessions survive a rehash"
    );
    drop(r);

    let policy = LockoutPolicy {
        max_failures: 2,
        lock_for: Duration::hours(1),
    };
    let mut tx = store.begin_write().await.unwrap();
    Users::record_login_failure(&mut tx, &t, &u.user_id, &policy)
        .await
        .unwrap();
    let locked = Users::record_login_failure(&mut tx, &t, &u.user_id, &policy)
        .await
        .unwrap();
    assert!(locked.is_locked_at(tx.now()));
    let unlocked = Users::unlock(&mut tx, &t, &u.user_id, "user:admin")
        .await
        .unwrap();
    assert_eq!(
        (
            unlocked.failed_logins,
            unlocked.locked_until,
            unlocked.version
        ),
        (0, None, 1)
    );
    assert!(matches!(
        Users::unlock(&mut tx, &t, "usr_nobody", "user:admin")
            .await
            .unwrap_err(),
        StateError::NotFound { .. }
    ));
    tx.commit().await.unwrap();

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Sessions::touch_with_expiry(&mut tx, &t, &[1; 32], Duration::minutes(5))
            .await
            .unwrap(),
        TouchOutcome::NotDue
    );
    manual.advance_by(Duration::minutes(10));
    let now = tx.now();
    assert_eq!(
        Sessions::touch_with_expiry(&mut tx, &t, &[1; 32], Duration::minutes(5))
            .await
            .unwrap(),
        TouchOutcome::Touched {
            idle_expires_at: Some(now + Duration::minutes(30))
        }
    );
    assert_eq!(
        Sessions::touch_with_expiry(&mut tx, &t, &[9; 32], Duration::minutes(5))
            .await
            .unwrap(),
        TouchOutcome::Invalid
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Sessions::get_valid(&mut r, &t, &[1; 32])
            .await
            .unwrap()
            .unwrap()
            .session
            .idle_expires_at,
        Some(now + Duration::minutes(30))
    );
    let actions: Vec<String> = AuditLog::list(&mut r, &t, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    assert!(actions.contains(&"auth.password_rehashed".to_owned()));
    assert!(actions.contains(&"user.unlocked".to_owned()));
    assert!(
        !actions.contains(&"user.updated".to_owned()),
        "a rehash is not a user update"
    );
    assert!(!actions.iter().any(|a| a == "session.revoked_all"));
}

const NS: &str = "api.idempotency/v1";

#[tokio::test]
async fn expiring_kv_rows_read_as_absent_and_prune_without_changing_digests() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    KvState::put(&mut tx, &t, NS, "forever", b"1", KvExpect::Any)
        .await
        .unwrap();
    KvState::put_with_expiry(&mut tx, &t, NS, "short", b"2", KvExpect::Absent, at(10))
        .await
        .unwrap();
    KvState::put_with_expiry(&mut tx, &t, NS, "long", b"3", KvExpect::Absent, at(100))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        KvState::get(&mut r, &t, NS, "short")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        KvState::expires_at(&mut r, &t, NS, "short").await.unwrap(),
        Some(at(10))
    );
    assert_eq!(
        KvState::expires_at(&mut r, &t, NS, "forever")
            .await
            .unwrap(),
        None
    );
    drop(r);

    let (clock2, other) = store_at_same_time().await;
    let mut tx = other.begin_write().await.unwrap();
    KvState::put(&mut tx, &t, NS, "forever", b"1", KvExpect::Any)
        .await
        .unwrap();
    KvState::put_with_expiry(&mut tx, &t, NS, "long", b"3", KvExpect::Absent, at(100))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    manual.advance_by(Duration::minutes(10));
    clock2.advance_by(Duration::minutes(10));
    let mut r = store.read().await.unwrap();
    assert!(
        KvState::get(&mut r, &t, NS, "short")
            .await
            .unwrap()
            .is_none(),
        "expired at t0+10"
    );
    let keys: Vec<String> = KvState::scan(&mut r, &t, NS, "", None, 100)
        .await
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert_eq!(keys, ["forever", "long"]);
    let d1 = KvState::digest(&mut r, &t, NS).await.unwrap();
    drop(r);
    let d2 = KvState::digest(&mut other.read().await.unwrap(), &t, NS)
        .await
        .unwrap();
    assert_eq!(d1, d2, "expired, unpruned rows do not affect the digest");

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        KvState::put(&mut tx, &t, NS, "short", b"again", KvExpect::Absent)
            .await
            .is_ok()
    );
    assert_eq!(
        KvState::expires_at(&mut tx, &t, NS, "short").await.unwrap(),
        None
    );
    KvState::put_with_expiry(&mut tx, &t, NS, "gone", b"x", KvExpect::Any, at(11))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    manual.advance_by(Duration::minutes(5));
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        KvState::prune_expired(&mut tx, &t, NS, 10).await.unwrap(),
        1,
        "only 'gone' has expired"
    );
    assert_eq!(
        KvState::prune_expired(&mut tx, &t, NS, 10).await.unwrap(),
        0
    );
    assert!(
        !KvState::delete(&mut tx, &t, NS, "gone", KvExpect::Any)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        KvState::scan(&mut r, &t, NS, "", None, 100)
            .await
            .unwrap()
            .entries
            .len(),
        3
    );
}

async fn store_at_same_time() -> (sfd_contracts::ManualClock, Store) {
    store().await
}

#[tokio::test]
async fn metrics_scope_round_trips_and_unknown_scopes_are_errors() {
    use std::collections::BTreeSet;
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    let scraper = ServiceTokens::create(
        &mut tx,
        &t,
        &NewServiceToken {
            name: "prometheus".into(),
            token_hash: vec![0x11; 32],
            scopes: BTreeSet::from([TokenScope::Metrics]),
            expires_at: None,
        },
        "cli:admin",
    )
    .await
    .unwrap();
    let older = ServiceTokens::create(
        &mut tx,
        &t,
        &NewServiceToken {
            name: "collector".into(),
            token_hash: vec![0x22; 32],
            scopes: BTreeSet::from([TokenScope::Ingest, TokenScope::ReadFindings]),
            expires_at: None,
        },
        "cli:admin",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(TokenScope::Metrics.as_str(), "metrics");
    let mut r = store.read().await.unwrap();
    let got = ServiceTokens::lookup_valid(&mut r, &t, &[0x11; 32])
        .await
        .unwrap()
        .unwrap();
    assert!(got.has_scope(TokenScope::Metrics) && !got.has_scope(TokenScope::ReadAll));
    assert_eq!(
        ServiceTokens::get(&mut r, &t, &older.token_id)
            .await
            .unwrap()
            .unwrap()
            .scopes
            .len(),
        2
    );
    drop(r);

    // A scope string this build does not know is an error for that token, never a grant.
    let mut raw = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(store.path()),
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE service_tokens SET scopes = '[\"metrics\",\"superuser\"]' WHERE token_id = ?",
    )
    .bind(&scraper.token_id)
    .execute(&mut raw)
    .await
    .unwrap();
    raw.close().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(matches!(
        ServiceTokens::lookup_valid(&mut r, &t, &[0x11; 32])
            .await
            .unwrap_err(),
        StateError::Corrupt(_)
    ));
    assert!(
        ServiceTokens::lookup_valid(&mut r, &t, &[0x22; 32])
            .await
            .unwrap()
            .is_some(),
        "other tokens unaffected"
    );
}
