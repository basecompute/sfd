//! Users, sessions and service tokens.

mod common;

use std::collections::BTreeSet;

use chrono::Duration;
use common::*;
use sfd_contracts::TenantId;
use sfd_state::*;

const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo";
const HASH2: &str = "$argon2id$v=19$m=19456,t=2,p=1$b3RoZXI$bmV3aGFzaA";

fn new_user(name: &str, role: Role) -> NewUser {
    NewUser {
        username: name.into(),
        password_hash: HASH.into(),
        role,
    }
}

async fn create_user(store: &Store, t: &TenantId, name: &str, role: Role) -> User {
    let mut tx = store.begin_write().await.unwrap();
    let u = Users::create(&mut tx, t, &new_user(name, role), "user:admin")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    u
}

async fn audit_actions(store: &Store, t: &TenantId) -> Vec<String> {
    let mut r = store.read().await.unwrap();
    assert!(AuditLog::verify_chain(&mut r, t).await.unwrap().is_intact());
    AuditLog::list(&mut r, t, 0, 1000)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect()
}

fn session_for(user: &User, hash: u8, expires_min: i64) -> NewSession {
    NewSession {
        token_hash: vec![hash; 32],
        user_id: user.user_id.clone(),
        expires_at: at(expires_min),
        idle_timeout: None,
        csrf_secret: vec![7; 32],
        user_agent: Some("Mozilla/5.0".into()),
        client_ip: Some("10.0.0.5".into()),
    }
}

async fn open_session(store: &Store, t: &TenantId, new: &NewSession) {
    let mut tx = store.begin_write().await.unwrap();
    Sessions::create(&mut tx, t, new).await.unwrap();
    tx.commit().await.unwrap();
}

async fn valid(store: &Store, t: &TenantId, hash: u8) -> Option<ValidSession> {
    Sessions::get_valid(&mut store.read().await.unwrap(), t, &[hash; 32])
        .await
        .unwrap()
}

#[tokio::test]
async fn users_round_trip_case_insensitive_validated_and_audited() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let alice = create_user(&store, &t, "Alice.Smith", Role::Operator).await;
    assert!(alice.user_id.starts_with("usr_"));
    assert_eq!(
        (alice.version, alice.role, alice.disabled),
        (1, Role::Operator, false)
    );
    assert_eq!((alice.created_at, alice.password_changed_at), (t0(), t0()));

    let mut r = store.read().await.unwrap();
    assert_eq!(
        Users::get(&mut r, &t, &alice.user_id).await.unwrap(),
        Some(alice.clone())
    );
    assert_eq!(
        Users::get_by_username(&mut r, &t, "alice.SMITH")
            .await
            .unwrap(),
        Some(alice.clone())
    );
    let creds = Users::credentials_by_username(&mut r, &t, "ALICE.smith")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(creds.password_hash, HASH);
    assert!(
        !format!("{creds:?}").contains("argon2"),
        "Debug redacts the hash"
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    let err = Users::create(&mut tx, &t, &new_user("ALICE.SMITH", Role::Viewer), "x")
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::UsernameTaken(_)), "{err:?}");
    for bad in ["", "-lead", "has space", "a/b", &"x".repeat(65)] {
        let err = Users::create(&mut tx, &t, &new_user(bad, Role::Viewer), "x")
            .await
            .unwrap_err();
        assert!(matches!(err, StateError::InvalidRecord(_)), "{bad:?}");
    }
    let err = Users::create(
        &mut tx,
        &t,
        &NewUser {
            username: "bob".into(),
            password_hash: "hunter2".into(),
            role: Role::Viewer,
        },
        "x",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::InvalidRecord(_)));
    drop(tx);

    {
        let mut tx = store.begin_write().await.unwrap();
        Users::create(&mut tx, &t, &new_user("carol", Role::Viewer), "x")
            .await
            .unwrap();
    }
    let mut r = store.read().await.unwrap();
    assert!(
        Users::get_by_username(&mut r, &t, "carol")
            .await
            .unwrap()
            .is_none()
    );
    drop(r);
    assert_eq!(audit_actions(&store, &t).await, ["user.created"]);
}

#[tokio::test]
async fn users_paginate_and_are_tenant_isolated() {
    let (_, store) = store().await;
    let a = tenant("tenant-a");
    let b = tenant("tenant-b");
    for name in ["dave", "Bob", "alice", "Carol", "eve"] {
        create_user(&store, &a, name, Role::Viewer).await;
    }
    let b_alice = create_user(&store, &b, "alice", Role::Administrator).await;

    let mut r = store.read().await.unwrap();
    let mut names = Vec::new();
    let mut after = None;
    loop {
        let page = Users::list(&mut r, &a, after.as_deref(), 2).await.unwrap();
        names.extend(page.items.iter().map(|u| u.username.clone()));
        match page.next_after {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    assert_eq!(names, ["alice", "Bob", "Carol", "dave", "eve"]);
    assert!(
        Users::get(&mut r, &a, &b_alice.user_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        Users::list(&mut r, &b, None, 10).await.unwrap().items.len(),
        1
    );
    assert_eq!(
        Users::count_enabled_administrators(&mut r, &a)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        Users::count_enabled_administrators(&mut r, &b)
            .await
            .unwrap(),
        1
    );
    assert!(Users::has_users(&mut r, &a).await.unwrap());
    assert!(!Users::has_users(&mut r, &tenant("empty")).await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initial_administrator_race_has_exactly_one_winner() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut handles = Vec::new();
    for i in 0..8 {
        let store = store.clone();
        let t = t.clone();
        handles.push(tokio::spawn(async move {
            let mut tx = store.begin_write().await?;
            let u = Users::create_initial_administrator(&mut tx, &t, &format!("admin{i}"), HASH)
                .await?;
            tx.commit().await?;
            Ok::<_, StateError>(u)
        }));
    }
    let mut wins = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(u) => {
                wins += 1;
                assert_eq!(u.role, Role::Administrator);
            }
            Err(StateError::SetupAlreadyDone) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!(wins, 1);
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Users::list(&mut r, &t, None, 10).await.unwrap().items.len(),
        1
    );
    drop(r);
    assert_eq!(
        audit_actions(&store, &t).await,
        ["user.initial_administrator_created"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn last_administrator_protection_holds_under_concurrency() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let a1 = create_user(&store, &t, "admin1", Role::Administrator).await;
    let a2 = create_user(&store, &t, "admin2", Role::Administrator).await;

    // Two requests race: one disables admin1, the other demotes admin2.
    let disable = {
        let (store, t, id) = (store.clone(), t.clone(), a1.user_id.clone());
        tokio::spawn(async move {
            let mut tx = store.begin_write().await?;
            let ch = UserChange {
                disabled: Some(true),
                ..Default::default()
            };
            let u = Users::update(&mut tx, &t, &id, 1, &ch, "user:x").await?;
            tx.commit().await?;
            Ok::<_, StateError>(u)
        })
    };
    let demote = {
        let (store, t, id) = (store.clone(), t.clone(), a2.user_id.clone());
        tokio::spawn(async move {
            let mut tx = store.begin_write().await?;
            let ch = UserChange {
                role: Some(Role::Operator),
                ..Default::default()
            };
            let u = Users::update(&mut tx, &t, &id, 1, &ch, "user:y").await?;
            tx.commit().await?;
            Ok::<_, StateError>(u)
        })
    };
    let results = [disable.await.unwrap(), demote.await.unwrap()];
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .any(|r| matches!(r, Err(StateError::LastAdministrator)))
    );
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Users::count_enabled_administrators(&mut r, &t)
            .await
            .unwrap(),
        1
    );
    // The survivor cannot be deleted either.
    let survivor = Users::list(&mut r, &t, None, 10)
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|u| u.role == Role::Administrator && !u.disabled)
        .unwrap();
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    let err = Users::delete(&mut tx, &t, &survivor.user_id, survivor.version, "x")
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::LastAdministrator));
    let err = Users::update(
        &mut tx,
        &t,
        &survivor.user_id,
        99,
        &UserChange::default(),
        "x",
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        StateError::UserVersionConflict { expected: 99, .. }
    ));
}

#[tokio::test]
async fn login_success_and_failure_counters_with_lockout() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let u = create_user(&store, &t, "alice", Role::Viewer).await;
    let policy = LockoutPolicy {
        max_failures: 3,
        lock_for: Duration::minutes(15),
    };
    let mut tx = store.begin_write().await.unwrap();
    for n in 1..=2 {
        let after = Users::record_login_failure(&mut tx, &t, &u.user_id, &policy)
            .await
            .unwrap();
        assert_eq!((after.failed_logins, after.locked_until), (n, None));
    }
    let locked = Users::record_login_failure(&mut tx, &t, &u.user_id, &policy)
        .await
        .unwrap();
    assert_eq!(locked.failed_logins, 3);
    assert_eq!(locked.locked_until, Some(at(15)));
    assert!(locked.is_locked_at(at(14)) && !locked.is_locked_at(at(15)));
    assert_eq!(
        locked.version, 1,
        "login bookkeeping does not bump the version"
    );
    tx.commit().await.unwrap();

    manual.advance_by(Duration::minutes(20));
    let mut tx = store.begin_write().await.unwrap();
    let ok = Users::record_login_success(&mut tx, &t, &u.user_id)
        .await
        .unwrap();
    assert_eq!(
        (ok.failed_logins, ok.locked_until, ok.last_login_at),
        (0, None, Some(at(20)))
    );
    tx.commit().await.unwrap();
    let actions = audit_actions(&store, &t).await;
    assert_eq!(
        actions.iter().filter(|a| *a == "auth.login_failed").count(),
        3
    );
    assert_eq!(actions.last().unwrap(), "auth.login_succeeded");
}

#[tokio::test]
async fn session_lookup_rejects_expired_revoked_idle_and_disabled_users() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let admin = create_user(&store, &t, "admin", Role::Administrator).await;
    let u = create_user(&store, &t, "alice", Role::Operator).await;
    open_session(&store, &t, &session_for(&u, 1, 60)).await;
    open_session(&store, &t, &session_for(&u, 2, 10)).await;
    open_session(
        &store,
        &t,
        &NewSession {
            idle_timeout: Some(Duration::minutes(5)),
            ..session_for(&u, 3, 60)
        },
    )
    .await;
    open_session(&store, &t, &session_for(&u, 4, 60)).await;
    open_session(&store, &t, &session_for(&admin, 5, 60)).await;

    let s = valid(&store, &t, 1).await.unwrap();
    assert_eq!(s.user.user_id, u.user_id);
    assert_eq!(s.user.role, Role::Operator);
    assert_eq!(s.session.csrf_secret, vec![7; 32]);
    assert_eq!(s.session.client_ip.as_deref(), Some("10.0.0.5"));
    assert!(valid(&store, &t, 9).await.is_none(), "unknown token");
    assert!(
        valid(&store, &tenant("other"), 1).await.is_none(),
        "other tenant"
    );

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        Sessions::revoke(&mut tx, &t, &[4; 32], "user:alice")
            .await
            .unwrap()
    );
    assert!(
        !Sessions::revoke(&mut tx, &t, &[4; 32], "user:alice")
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    assert!(valid(&store, &t, 4).await.is_none());

    manual.advance_by(Duration::minutes(4));
    let mut tx = store.begin_write().await.unwrap();
    assert!(
        Sessions::touch(&mut tx, &t, &[3; 32], Duration::minutes(1))
            .await
            .unwrap()
    );
    assert!(
        !Sessions::touch(&mut tx, &t, &[3; 32], Duration::minutes(1))
            .await
            .unwrap(),
        "too soon"
    );
    tx.commit().await.unwrap();
    assert_eq!(
        valid(&store, &t, 3).await.unwrap().session.idle_expires_at,
        Some(at(9))
    );
    manual.advance_by(Duration::minutes(5));
    assert!(valid(&store, &t, 3).await.is_none(), "idle-expired");
    manual.advance_by(Duration::minutes(1));
    assert!(valid(&store, &t, 2).await.is_none(), "expired");
    assert!(valid(&store, &t, 1).await.is_some());

    let mut tx = store.begin_write().await.unwrap();
    let up = Users::update(
        &mut tx,
        &t,
        &u.user_id,
        1,
        &UserChange {
            disabled: Some(true),
            ..Default::default()
        },
        "user:admin",
    )
    .await
    .unwrap();
    assert_eq!(
        up.sessions_revoked, 3,
        "sessions 1, 2 and 3 were not yet revoked"
    );
    tx.commit().await.unwrap();
    assert!(valid(&store, &t, 1).await.is_none(), "disabled user");
    assert!(
        valid(&store, &t, 5).await.is_some(),
        "other users unaffected"
    );

    // A disabled user cannot get a new session; prune removes dead ones.
    let mut tx = store.begin_write().await.unwrap();
    assert!(
        Sessions::create(&mut tx, &t, &session_for(&u, 6, 100))
            .await
            .is_err()
    );
    let now = tx.now();
    assert_eq!(
        Sessions::prune_expired(&mut tx, &t, now, 100)
            .await
            .unwrap(),
        4
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn password_change_revokes_sessions_atomically() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let u = create_user(&store, &t, "alice", Role::Operator).await;
    open_session(&store, &t, &session_for(&u, 1, 60)).await;
    open_session(&store, &t, &session_for(&u, 2, 60)).await;

    {
        let mut tx = store.begin_write().await.unwrap();
        let ch = UserChange {
            password_hash: Some(HASH2.into()),
            ..Default::default()
        };
        let up = Users::update(&mut tx, &t, &u.user_id, 1, &ch, "user:alice")
            .await
            .unwrap();
        assert_eq!(up.sessions_revoked, 2);
        assert!(
            Sessions::get_valid(&mut tx, &t, &[1; 32])
                .await
                .unwrap()
                .is_none(),
            "revoked inside the tx"
        );
    }
    assert!(
        valid(&store, &t, 1).await.is_some(),
        "rolled back: still valid"
    );
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Users::credentials_by_username(&mut r, &t, "alice")
            .await
            .unwrap()
            .unwrap()
            .password_hash,
        HASH
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    let ch = UserChange {
        password_hash: Some(HASH2.into()),
        ..Default::default()
    };
    let up = Users::update(&mut tx, &t, &u.user_id, 1, &ch, "user:alice")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(up.user.version, 2);
    assert!(valid(&store, &t, 1).await.is_none() && valid(&store, &t, 2).await.is_none());
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Users::credentials_by_username(&mut r, &t, "alice")
            .await
            .unwrap()
            .unwrap()
            .password_hash,
        HASH2
    );
    drop(r);
    let actions = audit_actions(&store, &t).await;
    assert_eq!(
        &actions[actions.len() - 2..],
        ["session.revoked_all", "user.updated"]
    );

    let mut tx = store.begin_write().await.unwrap();
    let same = Users::update(
        &mut tx,
        &t,
        &u.user_id,
        2,
        &UserChange {
            role: Some(Role::Operator),
            ..Default::default()
        },
        "x",
    )
    .await
    .unwrap();
    assert_eq!((same.user.version, same.sessions_revoked), (2, 0));
}

#[tokio::test]
async fn service_tokens_never_return_the_hash() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let hash = vec![0xAB; 32];
    let mut tx = store.begin_write().await.unwrap();
    let tok = ServiceTokens::create(
        &mut tx,
        &t,
        &NewServiceToken {
            name: "otel collector".into(),
            token_hash: hash.clone(),
            scopes: BTreeSet::from([TokenScope::Ingest]),
            expires_at: Some(at(60)),
        },
        "cli:admin",
    )
    .await
    .unwrap();
    manual.advance_by(Duration::seconds(1));
    let reader = ServiceTokens::create(
        &mut tx,
        &t,
        &NewServiceToken {
            name: "siem".into(),
            token_hash: vec![0xCD; 32],
            scopes: BTreeSet::from([TokenScope::ReadFindings, TokenScope::ReadAll]),
            expires_at: None,
        },
        "cli:admin",
    )
    .await
    .unwrap();
    let err = ServiceTokens::create(
        &mut tx,
        &t,
        &NewServiceToken {
            name: "dup".into(),
            token_hash: hash.clone(),
            scopes: BTreeSet::from([TokenScope::Admin]),
            expires_at: None,
        },
        "x",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::InvalidRecord(_)));
    tx.commit().await.unwrap();
    assert!(tok.token_id.starts_with("tok_"));
    assert!(tok.has_scope(TokenScope::Ingest) && !tok.has_scope(TokenScope::ReadFindings));

    let mut r = store.read().await.unwrap();
    let found = ServiceTokens::lookup_valid(&mut r, &t, &hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found, tok);
    assert!(
        ServiceTokens::lookup_valid(&mut r, &tenant("other"), &hash)
            .await
            .unwrap()
            .is_none()
    );
    let page = ServiceTokens::list(&mut r, &t, None, 1).await.unwrap();
    assert_eq!(page.items, vec![tok.clone()]);
    let page2 = ServiceTokens::list(&mut r, &t, page.next_after.as_deref(), 1)
        .await
        .unwrap();
    assert_eq!(page2.items, vec![reader.clone()]);
    let hex_hash = "abababababababab";
    for shown in [
        serde_json::to_string(&found).unwrap(),
        format!("{found:?}"),
        serde_json::to_string(&page.items).unwrap(),
        serde_json::to_string(&ServiceTokens::get(&mut r, &t, &tok.token_id).await.unwrap())
            .unwrap(),
    ] {
        assert!(
            !shown.contains(hex_hash) && !shown.contains("171,171"),
            "{shown}"
        );
    }
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        ServiceTokens::touch_last_used(&mut tx, &t, &tok.token_id, Duration::minutes(5))
            .await
            .unwrap()
    );
    assert!(
        !ServiceTokens::touch_last_used(&mut tx, &t, &tok.token_id, Duration::minutes(5))
            .await
            .unwrap()
    );
    assert!(
        ServiceTokens::revoke(&mut tx, &t, &reader.token_id, "user:admin")
            .await
            .unwrap()
    );
    assert!(
        !ServiceTokens::revoke(&mut tx, &t, &reader.token_id, "user:admin")
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        ServiceTokens::lookup_valid(&mut r, &t, &[0xCD; 32])
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        ServiceTokens::get(&mut r, &t, &tok.token_id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(t0() + Duration::seconds(1))
    );
    drop(r);
    manual.advance_by(Duration::minutes(61));
    let mut r = store.read().await.unwrap();
    assert!(
        ServiceTokens::lookup_valid(&mut r, &t, &hash)
            .await
            .unwrap()
            .is_none(),
        "expired"
    );
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    let now = tx.now();
    assert_eq!(ServiceTokens::prune(&mut tx, &t, now, 10).await.unwrap(), 2);
    tx.commit().await.unwrap();
    assert_eq!(
        audit_actions(&store, &t).await,
        [
            "token.created",
            "token.created",
            "token.revoked",
            "token.pruned"
        ]
    );
}
