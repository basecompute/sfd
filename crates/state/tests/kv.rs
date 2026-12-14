//! Key-value state: versions, compare-and-set, limits, prefix scans, content digest, tenancy.

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use sfd_contracts::{ManualClock, SharedClock, TenantId};
use sfd_state::*;

const NS: &str = "detector.test/v1";

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap()
}

fn clock_at(start: DateTime<Utc>) -> (ManualClock, SharedClock) {
    let c = ManualClock::new(start);
    (c.clone(), Arc::new(c))
}

fn tenant(name: &str) -> TenantId {
    TenantId::new(name).unwrap()
}

async fn store() -> (ManualClock, Store) {
    let (manual, clock) = clock_at(t0());
    (manual, Store::open_temporary(clock).await.unwrap())
}

async fn put(store: &Store, t: &TenantId, ns: &str, key: &str, value: &[u8]) -> KvEntry {
    let mut tx = store.begin_write().await.unwrap();
    let e = KvState::put(&mut tx, t, ns, key, value, KvExpect::Any)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    e
}

async fn delete(store: &Store, t: &TenantId, ns: &str, key: &str) -> bool {
    let mut tx = store.begin_write().await.unwrap();
    let d = KvState::delete(&mut tx, t, ns, key, KvExpect::Any)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    d
}

async fn digest(store: &Store, t: &TenantId, ns: &str) -> String {
    KvState::digest(&mut store.read().await.unwrap(), t, ns)
        .await
        .unwrap()
}

#[tokio::test]
async fn put_get_versions_and_timestamps() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let e1 = put(&store, &t, NS, "user:alice", b"1").await;
    assert_eq!(e1.updated_at, t0());
    manual.advance_by(Duration::seconds(10));
    let e2 = put(&store, &t, NS, "user:alice", b"2").await;
    let other = put(&store, &t, NS, "user:bob", b"x").await;
    let e3 = put(&store, &t, NS, "user:alice", b"3").await;
    assert!(e1.version < e2.version && e2.version < e3.version);
    assert_ne!(other.version, e2.version);

    let got = KvState::get(&mut store.read().await.unwrap(), &t, NS, "user:alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, e3);
    assert_eq!(got.value, b"3");
    assert_eq!(got.updated_at, t0() + Duration::seconds(10));
    assert!(
        KvState::get(&mut store.read().await.unwrap(), &t, NS, "nope")
            .await
            .unwrap()
            .is_none()
    );

    assert!(delete(&store, &t, NS, "user:alice").await);
    assert!(!delete(&store, &t, NS, "user:alice").await);
    assert!(
        KvState::get(&mut store.read().await.unwrap(), &t, NS, "user:alice")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn compare_and_set() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    let v1 = KvState::put(&mut tx, &t, NS, "k", b"a", KvExpect::Absent)
        .await
        .unwrap();
    let err = KvState::put(&mut tx, &t, NS, "k", b"b", KvExpect::Absent)
        .await
        .unwrap_err();
    assert!(
        matches!(err, StateError::KvVersionConflict { expected: KvExpect::Absent, actual: Some(v), .. } if v == v1.version),
        "{err:?}"
    );
    let err = KvState::put(
        &mut tx,
        &t,
        NS,
        "k",
        b"b",
        KvExpect::Version(v1.version + 100),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::KvVersionConflict { .. }));
    let v2 = KvState::put(&mut tx, &t, NS, "k", b"b", KvExpect::Version(v1.version))
        .await
        .unwrap();
    let err = KvState::put(&mut tx, &t, NS, "k", b"c", KvExpect::Version(v1.version))
        .await
        .unwrap_err();
    assert!(
        matches!(err, StateError::KvVersionConflict { actual: Some(v), .. } if v == v2.version)
    );
    let err = KvState::delete(&mut tx, &t, NS, "k", KvExpect::Version(v1.version))
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::KvVersionConflict { .. }));
    assert!(
        KvState::delete(&mut tx, &t, NS, "k", KvExpect::Version(v2.version))
            .await
            .unwrap()
    );
    let err = KvState::delete(&mut tx, &t, NS, "k", KvExpect::Version(v2.version))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        StateError::KvVersionConflict { actual: None, .. }
    ));
    assert!(
        !KvState::delete(&mut tx, &t, NS, "k", KvExpect::Absent)
            .await
            .unwrap()
    );

    let v3 = KvState::put(&mut tx, &t, NS, "k", b"a", KvExpect::Absent)
        .await
        .unwrap();
    assert!(v3.version > v2.version);
    for stale in [v1.version, v2.version] {
        let err = KvState::put(&mut tx, &t, NS, "k", b"z", KvExpect::Version(stale))
            .await
            .unwrap_err();
        assert!(matches!(err, StateError::KvVersionConflict { .. }));
    }
    tx.commit().await.unwrap();

    let got = KvState::get(&mut store.read().await.unwrap(), &t, NS, "k")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((got.value.as_slice(), got.version), (&b"a"[..], v3.version));
}

#[tokio::test]
async fn kv_writes_roll_back_with_the_transaction() {
    let (_, store) = store().await;
    let t = tenant("acme");
    put(&store, &t, NS, "keep", b"1").await;
    let before = digest(&store, &t, NS).await;
    {
        let mut tx = store.begin_write().await.unwrap();
        KvState::put(&mut tx, &t, NS, "new", b"x", KvExpect::Any)
            .await
            .unwrap();
        KvState::delete(&mut tx, &t, NS, "keep", KvExpect::Any)
            .await
            .unwrap();
        assert!(
            KvState::get(&mut tx, &t, NS, "new")
                .await
                .unwrap()
                .is_some()
        );
        assert_ne!(KvState::digest(&mut tx, &t, NS).await.unwrap(), before);
    }
    assert_eq!(digest(&store, &t, NS).await, before);
    let mut r = store.read().await.unwrap();
    assert!(KvState::get(&mut r, &t, NS, "new").await.unwrap().is_none());
    assert!(
        KvState::get(&mut r, &t, NS, "keep")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn value_size_limit_is_configurable() {
    let dir = tempfile::tempdir().unwrap();
    let (_, clock) = clock_at(t0());
    let options = StoreOptions {
        kv_max_value_bytes: 16,
        ..StoreOptions::default()
    };
    let store = Store::open_with(dir.path().join("s.db"), clock, options)
        .await
        .unwrap();
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    KvState::put(&mut tx, &t, NS, "k", &[7u8; 16], KvExpect::Any)
        .await
        .unwrap();
    KvState::put(&mut tx, &t, NS, "empty", b"", KvExpect::Any)
        .await
        .unwrap();
    let err = KvState::put(&mut tx, &t, NS, "k", &[7u8; 17], KvExpect::Any)
        .await
        .unwrap_err();
    assert!(
        matches!(err, StateError::KvValueTooLarge { size: 17, max: 16 }),
        "{err:?}"
    );
    tx.commit().await.unwrap();
    assert_eq!(StoreOptions::default().kv_max_value_bytes, 64 * 1024);
}

#[tokio::test]
async fn names_are_validated_everywhere() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let long_key = "k".repeat(KV_MAX_KEY_BYTES + 1);
    let mut tx = store.begin_write().await.unwrap();
    for (ns, key) in [
        ("Bad", "k"),
        ("", "k"),
        (NS, ""),
        (NS, "a\tb"),
        (NS, long_key.as_str()),
    ] {
        let err = KvState::put(&mut tx, &t, ns, key, b"v", KvExpect::Any)
            .await
            .unwrap_err();
        assert!(
            matches!(err, StateError::InvalidKvName(_)),
            "{ns:?} {key:?}: {err:?}"
        );
        let err = KvState::delete(&mut tx, &t, ns, key, KvExpect::Any)
            .await
            .unwrap_err();
        assert!(matches!(err, StateError::InvalidKvName(_)));
        let err = KvState::get(&mut tx, &t, ns, key).await.unwrap_err();
        assert!(matches!(err, StateError::InvalidKvName(_)));
    }
    let err = KvState::scan(&mut tx, &t, NS, "a\nb", None, 10)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::InvalidKvName(_)));
    let err = KvState::digest(&mut tx, &t, "UPPER").await.unwrap_err();
    assert!(matches!(err, StateError::InvalidKvName(_)));
}

#[tokio::test]
async fn scan_by_prefix_with_continuation() {
    let (_, store) = store().await;
    let t = tenant("acme");
    for key in [
        "user:carol",
        "host:1",
        "user:alice",
        "user;x",
        "usera",
        "user:bob",
        "user:é",
        "user:",
    ] {
        put(&store, &t, NS, key, key.as_bytes()).await;
    }
    put(&store, &t, "other.ns", "user:zed", b"z").await;
    let mut r = store.read().await.unwrap();

    let keys = |p: &KvPage| p.entries.iter().map(|e| e.key.clone()).collect::<Vec<_>>();
    let p1 = KvState::scan(&mut r, &t, NS, "user:", None, 2)
        .await
        .unwrap();
    assert_eq!(keys(&p1), ["user:", "user:alice"]);
    assert_eq!(p1.next_after.as_deref(), Some("user:alice"));
    let p2 = KvState::scan(&mut r, &t, NS, "user:", p1.next_after.as_deref(), 2)
        .await
        .unwrap();
    assert_eq!(keys(&p2), ["user:bob", "user:carol"]);
    let p3 = KvState::scan(&mut r, &t, NS, "user:", p2.next_after.as_deref(), 2)
        .await
        .unwrap();
    assert_eq!(keys(&p3), ["user:é"]);
    assert_eq!(p3.next_after, None);
    assert_eq!(p3.entries[0].value, "user:é".as_bytes());

    let all = KvState::scan(&mut r, &t, NS, "", None, 100).await.unwrap();
    assert_eq!(
        keys(&all),
        [
            "host:1",
            "user:",
            "user:alice",
            "user:bob",
            "user:carol",
            "user:é",
            "user;x",
            "usera"
        ]
    );
    assert_eq!(all.next_after, None);
    let p = KvState::scan(&mut r, &t, NS, "user:\u{e9}", None, 10)
        .await
        .unwrap();
    assert_eq!(keys(&p), ["user:é"]);
    let p = KvState::scan(&mut r, &t, NS, "user:", None, 5)
        .await
        .unwrap();
    assert_eq!(p.entries.len(), 5);
    assert_eq!(p.next_after, None);
}

#[tokio::test]
async fn digest_matches_specification() {
    let (_, store) = store().await;
    let t = tenant("acme");
    assert_eq!(
        digest(&store, &t, NS).await,
        "15500321d3d216826a536a4b9ca841d0cb06cf05fcdc429cca90f4cad48a4a44"
    );
    put(&store, &t, NS, "é", b"xyz").await;
    put(&store, &t, NS, "b", b"").await;
    put(&store, &t, NS, "a", b"\x00\x01").await;
    assert_eq!(
        digest(&store, &t, NS).await,
        "4676a0ccf879f825e238b65acfbc28d0d2a58f81ba8433b472381eece401fd86"
    );
}

#[tokio::test]
async fn digest_depends_only_on_final_content() {
    let content: [(&str, &[u8]); 4] = [
        ("user:alice", b"\x01\x02\x03"),
        ("user:bob", b""),
        ("host:web-1", b"baseline"),
        ("ключ", b"\xff"),
    ];

    let (_, store_a) = store().await;
    let (manual_b, clock_b) = clock_at(t0() + Duration::days(400));
    let store_b = Store::open_temporary(clock_b).await.unwrap();
    let ta = tenant("live");
    let tb = tenant("replay");

    let mut tx = store_a.begin_write().await.unwrap();
    for (k, v) in content {
        KvState::put(&mut tx, &ta, NS, k, v, KvExpect::Any)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    for (k, _) in content.iter().rev() {
        put(&store_b, &tb, "replay.ns", k, b"stale").await;
        manual_b.advance_by(Duration::seconds(1));
    }
    put(&store_b, &tb, "replay.ns", "transient", b"gone soon").await;
    for (k, v) in content.iter().rev() {
        put(&store_b, &tb, "replay.ns", k, b"stale again").await;
        put(&store_b, &tb, "replay.ns", k, v).await;
    }
    assert!(delete(&store_b, &tb, "replay.ns", "transient").await);

    let da = digest(&store_a, &ta, NS).await;
    let db = digest(&store_b, &tb, "replay.ns").await;
    assert_eq!(
        da, db,
        "same content, different history, tenant, namespace, clock"
    );

    let va = KvState::get(&mut store_a.read().await.unwrap(), &ta, NS, "user:bob")
        .await
        .unwrap()
        .unwrap();
    let vb = KvState::get(
        &mut store_b.read().await.unwrap(),
        &tb,
        "replay.ns",
        "user:bob",
    )
    .await
    .unwrap()
    .unwrap();
    assert_ne!((va.version, va.updated_at), (vb.version, vb.updated_at));

    let variants: Vec<Vec<(&str, Vec<u8>)>> = vec![
        vec![("user:alice", b"\x01\x02\x04".to_vec())],
        vec![("user:bob", b"\x00".to_vec())],
        vec![("user:alicf", b"\x01\x02\x03".to_vec())],
        vec![("zzz", Vec::new())],
    ];
    for (i, changes) in variants.into_iter().enumerate() {
        let ns = format!("variant.{i}");
        let mut tx = store_a.begin_write().await.unwrap();
        for (k, v) in content {
            KvState::put(&mut tx, &ta, &ns, k, v, KvExpect::Any)
                .await
                .unwrap();
        }
        for (k, v) in &changes {
            if *k == "user:alicf" {
                KvState::delete(&mut tx, &ta, &ns, "user:alice", KvExpect::Any)
                    .await
                    .unwrap();
            }
            KvState::put(&mut tx, &ta, &ns, k, v, KvExpect::Any)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        assert_ne!(
            digest(&store_a, &ta, &ns).await,
            da,
            "variant {i}: {changes:?}"
        );
    }

    put(&store_a, &ta, "split.one", "ab", b"c").await;
    put(&store_a, &ta, "split.two", "a", b"bc").await;
    assert_ne!(
        digest(&store_a, &ta, "split.one").await,
        digest(&store_a, &ta, "split.two").await
    );
}

#[tokio::test]
async fn kv_tenant_isolation() {
    let (_, store) = store().await;
    let a = tenant("tenant-a");
    let b = tenant("tenant-b");
    let empty = digest(&store, &b, NS).await;
    let ea = put(&store, &a, NS, "shared-key", b"a-secret").await;
    put(&store, &a, NS, "only-a", b"1").await;
    let digest_a = digest(&store, &a, NS).await;

    let mut r = store.read().await.unwrap();
    assert!(
        KvState::get(&mut r, &b, NS, "shared-key")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        KvState::scan(&mut r, &b, NS, "", None, 100)
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(KvState::digest(&mut r, &b, NS).await.unwrap(), empty);
    drop(r);

    // B's CAS cannot see A's row; B's writes and deletes leave A untouched.
    let mut tx = store.begin_write().await.unwrap();
    let err = KvState::put(
        &mut tx,
        &b,
        NS,
        "shared-key",
        b"x",
        KvExpect::Version(ea.version),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        StateError::KvVersionConflict { actual: None, .. }
    ));
    let eb = KvState::put(&mut tx, &b, NS, "shared-key", b"b-value", KvExpect::Absent)
        .await
        .unwrap();
    assert!(
        !KvState::delete(&mut tx, &b, NS, "only-a", KvExpect::Any)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    assert_eq!(eb.version, 1);

    let mut r = store.read().await.unwrap();
    assert_eq!(KvState::digest(&mut r, &a, NS).await.unwrap(), digest_a);
    assert_eq!(
        KvState::get(&mut r, &a, NS, "shared-key")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"a-secret"
    );
    assert_eq!(
        KvState::get(&mut r, &b, NS, "shared-key")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"b-value"
    );
    assert_eq!(
        KvState::scan(&mut r, &b, NS, "", None, 100)
            .await
            .unwrap()
            .entries
            .len(),
        1
    );
}
