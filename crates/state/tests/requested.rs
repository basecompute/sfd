mod common;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{FindingId, IdempotencyKey, SinkId, TenantId};
use sfd_state::*;
use sqlx::Connection;

fn delivery(sink: &str, finding: &str, revision: u32) -> NewDelivery {
    NewDelivery {
        sink_id: SinkId::new(sink).unwrap(),
        finding_id: FindingId::new(format!("fnd_{finding}")).unwrap(),
        revision,
        event_type: "finding.updated".into(),
        event_id: format!("{sink}:{finding}:{revision}"),
        idempotency_key: IdempotencyKey::new(format!("{sink}:{finding}:{revision}")).unwrap(),
        payload: json!({"revision": revision}),
    }
}

async fn enqueue(store: &Store, t: &TenantId, ds: &[NewDelivery]) {
    let mut tx = store.begin_write().await.unwrap();
    for d in ds {
        Outbox::enqueue(&mut tx, t, d).await.unwrap();
    }
    tx.commit().await.unwrap();
}

async fn claim(store: &Store, t: &TenantId, sink: Option<&str>) -> Vec<Delivery> {
    let mut tx = store.begin_write().await.unwrap();
    let sink = sink.map(|s| SinkId::new(s).unwrap());
    let got = Outbox::claim(&mut tx, t, "w", sink.as_ref(), Duration::minutes(5), 100)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    got
}

async fn feed_kinds(store: &Store, t: &TenantId) -> Vec<String> {
    match ChangeFeed::read_after(&mut store.read().await.unwrap(), t, 0, 1000)
        .await
        .unwrap()
    {
        FeedRead::Entries { entries, .. } => entries.into_iter().map(|e| e.kind).collect(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn renew_extends_a_held_lease_only() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    enqueue(&store, &t, &[delivery("webhook", "f1", 1)]).await;
    let d = claim(&store, &t, None).await.remove(0);
    let lease = d.lease.clone().unwrap();

    manual.advance_by(Duration::minutes(4));
    let mut tx = store.begin_write().await.unwrap();
    let renewed = Outbox::renew(&mut tx, &t, &d.event_id, &lease, at(20))
        .await
        .unwrap();
    assert_eq!((renewed.leased_until, renewed.attempt), (at(20), 1));
    assert!(matches!(
        Outbox::renew(&mut tx, &t, &d.event_id, &lease, at(1))
            .await
            .unwrap_err(),
        StateError::InvalidRecord(_)
    ));
    tx.commit().await.unwrap();
    manual.advance_by(Duration::minutes(10));
    assert!(claim(&store, &t, None).await.is_empty());

    // After the renewed lease runs out it is re-claimed; the old lease cannot renew.
    manual.advance_by(Duration::minutes(10));
    let again = claim(&store, &t, None).await;
    assert_eq!(again.len(), 1);
    let mut tx = store.begin_write().await.unwrap();
    let err = Outbox::renew(&mut tx, &t, &d.event_id, &renewed, at(60))
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::LeaseLost { .. }), "{err:?}");
}

#[tokio::test]
async fn checked_success_tolerates_a_mapping_conflict_and_records_recovery() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &t, &finding(&t, "f1", "k1", 0))
        .await
        .unwrap();
    Findings::create(&mut tx, &t, &finding(&t, "f2", "k2", 0))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    enqueue(
        &store,
        &t,
        &[delivery("jira", "f1", 1), delivery("jira", "f2", 1)],
    )
    .await;
    let c = claim(&store, &t, None).await;
    let (d1, d2) = (&c[0], &c[1]);
    let success = DeliverySuccess {
        external_id: Some("SEC-1".into()),
        external_url: None,
        detail: None,
    };

    let mut tx = store.begin_write().await.unwrap();
    let o1 = Outbox::record_success_checked(
        &mut tx,
        &t,
        &d1.event_id,
        d1.lease.as_ref().unwrap(),
        &success,
    )
    .await
    .unwrap();
    assert_eq!(o1.mapping, ExternalMapping::Recorded);
    let o2 = Outbox::record_success_checked(
        &mut tx,
        &t,
        &d2.event_id,
        d2.lease.as_ref().unwrap(),
        &success,
    )
    .await
    .unwrap();
    assert_eq!(
        o2.mapping,
        ExternalMapping::ConflictsWith {
            finding_id: d1.finding_id.clone()
        }
    );
    assert_eq!(o2.delivery.state, OutboxState::Delivered);
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        Findings::get(&mut r, &t, &d2.finding_id)
            .await
            .unwrap()
            .unwrap()
            .external_refs
            .is_empty()
    );
    assert_eq!(
        Findings::find_by_external_ref(&mut r, &t, &d1.sink_id, "SEC-1")
            .await
            .unwrap(),
        Some(d1.finding_id.clone())
    );
    drop(r);

    enqueue(&store, &t, &[delivery("jira", "f2", 2)]).await;
    let d3 = claim(&store, &t, None).await.remove(0);
    let mut tx = store.begin_write().await.unwrap();
    let err = Outbox::record_success(
        &mut tx,
        &t,
        &d3.event_id,
        d3.lease.as_ref().unwrap(),
        &success,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::InvalidRecord(_)), "{err:?}");
    drop(tx);

    let mut tx = store.begin_write().await.unwrap();
    Outbox::record_failure(
        &mut tx,
        &t,
        &d3.event_id,
        d3.lease.as_ref().unwrap(),
        "503",
        at(1),
        5,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    manual.advance_by(Duration::minutes(1));
    let d3 = claim(&store, &t, None).await.remove(0);
    let mut tx = store.begin_write().await.unwrap();
    Outbox::record_success_checked(
        &mut tx,
        &t,
        &d3.event_id,
        d3.lease.as_ref().unwrap(),
        &DeliverySuccess::default(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let kinds = feed_kinds(&store, &t).await;
    assert_eq!(
        kinds.iter().filter(|k| *k == "delivery.recovered").count(),
        1
    );
    let FeedRead::Entries { entries, .. } =
        ChangeFeed::read_after(&mut store.read().await.unwrap(), &t, 0, 100)
            .await
            .unwrap()
    else {
        unreachable!()
    };
    let rec = entries
        .iter()
        .find(|e| e.kind == "delivery.recovered")
        .unwrap();
    assert_eq!(rec.min_role, Role::Operator);
    assert_eq!(
        rec.pack_id.as_ref().map(|p| p.as_str()),
        Some("network-security")
    );
    assert_eq!(rec.detail["finding_id"], json!("fnd_f2"));
}

#[tokio::test]
async fn retry_dead_checked_refuses_when_superseded() {
    let (_, store) = store().await;
    let t = tenant("acme");
    enqueue(
        &store,
        &t,
        &[
            delivery("webhook", "f1", 1),
            delivery("webhook", "f1", 2),
            delivery("webhook", "f9", 1),
        ],
    )
    .await;
    let c = claim(&store, &t, None).await;
    assert_eq!(c.len(), 2, "rev 2 waits for rev 1");
    let mut tx = store.begin_write().await.unwrap();
    for d in &c {
        Outbox::dead_letter(&mut tx, &t, &d.event_id, d.lease.as_ref().unwrap(), "400")
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let rev2 = claim(&store, &t, None).await.remove(0);
    let mut tx = store.begin_write().await.unwrap();
    Outbox::record_success(
        &mut tx,
        &t,
        &rev2.event_id,
        rev2.lease.as_ref().unwrap(),
        &DeliverySuccess::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        Outbox::retry_dead_checked(&mut tx, &t, "webhook:f1:1")
            .await
            .unwrap(),
        RetryOutcome::Superseded {
            delivered_revision: 2
        }
    );
    assert_eq!(
        Outbox::retry_dead_checked(&mut tx, &t, "webhook:f9:1")
            .await
            .unwrap(),
        RetryOutcome::Retried
    );
    assert_eq!(
        Outbox::retry_dead_checked(&mut tx, &t, "webhook:f9:1")
            .await
            .unwrap(),
        RetryOutcome::NotDead {
            state: OutboxState::Pending
        }
    );
    assert!(matches!(
        Outbox::retry_dead_checked(&mut tx, &t, "nope")
            .await
            .unwrap_err(),
        StateError::NotFound { .. }
    ));
    assert!(
        Outbox::retry_dead(&mut tx, &t, "webhook:f1:1")
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    assert_eq!(
        feed_kinds(&store, &t).await,
        ["delivery.dead_lettered", "delivery.dead_lettered"]
    );
}

#[tokio::test]
async fn dead_letter_sink_is_bounded_and_has_delivery_checks_existence() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut ds: Vec<_> = (0..5)
        .map(|i| delivery("old-sink", &format!("f{i}"), 1))
        .collect();
    ds.push(delivery("webhook", "f0", 1));
    enqueue(&store, &t, &ds).await;
    let inflight = claim(&store, &t, Some("old-sink")).await.remove(0);

    let mut r = store.read().await.unwrap();
    let old = SinkId::new("old-sink").unwrap();
    assert!(
        Outbox::has_delivery(&mut r, &t, &old, &FindingId::new("fnd_f3").unwrap())
            .await
            .unwrap()
    );
    assert!(
        !Outbox::has_delivery(&mut r, &t, &old, &FindingId::new("fnd_f9").unwrap())
            .await
            .unwrap()
    );
    assert!(
        !Outbox::has_delivery(
            &mut r,
            &tenant("other"),
            &old,
            &FindingId::new("fnd_f3").unwrap()
        )
        .await
        .unwrap()
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Outbox::dead_letter_sink(&mut tx, &t, &old, "removed by admin", 3)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        Outbox::dead_letter_sink(&mut tx, &t, &old, "removed by admin", 3)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        Outbox::dead_letter_sink(&mut tx, &t, &old, "removed by admin", 3)
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();
    let mut tx = store.begin_write().await.unwrap();
    let err = Outbox::record_success(
        &mut tx,
        &t,
        &inflight.event_id,
        inflight.lease.as_ref().unwrap(),
        &DeliverySuccess::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::LeaseLost { .. }));
    drop(tx);
    let mut r = store.read().await.unwrap();
    let stats = Outbox::stats(&mut r, &t).await.unwrap();
    let old_stats = stats.iter().find(|s| s.sink_id == old).unwrap();
    assert_eq!(
        (old_stats.dead, old_stats.pending, old_stats.leased),
        (5, 0, 0)
    );
    let webhook = stats
        .iter()
        .find(|s| s.sink_id.as_str() == "webhook")
        .unwrap();
    assert_eq!(webhook.pending, 1, "other sinks untouched");
    let dead = Outbox::get(&mut r, &t, "old-sink:f1:1")
        .await
        .unwrap()
        .unwrap();
    assert!(dead.dead_reason.unwrap().contains("sink removed"));
    let failures = Overview::delivery_failures(&mut r, &t).await.unwrap();
    assert_eq!((failures.dead_total, failures.pending_total), (5, 1));
    drop(r);
    assert_eq!(feed_kinds(&store, &t).await.len(), 5);
}

#[tokio::test]
async fn kv_namespaces_are_listed_with_prefix_and_continuation() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for ns in ["det.b/v1", "det.a/v1", "corr.x/v1", "det.c/v2", "dets"] {
        KvState::put(&mut tx, &t, ns, "k", b"v", KvExpect::Any)
            .await
            .unwrap();
    }
    KvState::put(
        &mut tx,
        &tenant("other"),
        "det.z/v1",
        "k",
        b"v",
        KvExpect::Any,
    )
    .await
    .unwrap();
    KvState::delete(&mut tx, &t, "det.c/v2", "k", KvExpect::Any)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let p1 = KvState::list_namespaces(&mut r, &t, "det.", None, 2)
        .await
        .unwrap();
    assert_eq!(p1.namespaces, ["det.a/v1", "det.b/v1"]);
    let p2 = KvState::list_namespaces(&mut r, &t, "det.", p1.next_after.as_deref(), 2)
        .await
        .unwrap();
    assert_eq!(p2.namespaces, ["det.c/v2"]);
    assert_eq!(p2.next_after, None);
    let all = KvState::list_namespaces(&mut r, &t, "", None, 100)
        .await
        .unwrap();
    assert_eq!(
        all.namespaces,
        ["corr.x/v1", "det.a/v1", "det.b/v1", "det.c/v2", "dets"]
    );
    assert_eq!(
        KvState::list_namespaces(&mut r, &tenant("other"), "", None, 100)
            .await
            .unwrap()
            .namespaces,
        ["det.z/v1"]
    );
}

async fn kv_keys(tx: &mut WriteTx, t: &TenantId) -> Vec<String> {
    KvState::scan(tx, t, "ns.test", "", None, 100)
        .await
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.key)
        .collect()
}

async fn put(tx: &mut WriteTx, t: &TenantId, key: &str) -> Result<()> {
    KvState::put(tx, t, "ns.test", key, b"v", KvExpect::Any)
        .await
        .map(|_| ())
}

async fn failing_step(tx: &mut WriteTx, t: &TenantId) -> Result<()> {
    let mut sp = tx.savepoint().await?;
    put(&mut sp, t, "from-failed-step").await?;
    Err(StateError::InvalidRecord("plugin failed".into()))
}

#[tokio::test]
async fn savepoints_nest_roll_back_and_compose_with_the_outer_commit() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    put(&mut tx, &t, "outer-1").await.unwrap();

    let mut sp = tx.savepoint().await.unwrap();
    put(&mut sp, &t, "sp-kept").await.unwrap();
    {
        let mut inner = sp.savepoint().await.unwrap();
        put(&mut inner, &t, "inner-dropped").await.unwrap();
        assert!(
            kv_keys(&mut inner, &t)
                .await
                .contains(&"inner-dropped".to_owned())
        );
        inner.rollback().await.unwrap();
    }
    {
        let mut inner = sp.savepoint().await.unwrap();
        put(&mut inner, &t, "inner-kept").await.unwrap();
        inner.release().await.unwrap();
    }
    sp.release().await.unwrap();

    assert!(failing_step(&mut tx, &t).await.is_err());
    put(&mut tx, &t, "outer-2").await.unwrap();
    {
        let mut sp = tx.savepoint().await.unwrap();
        put(&mut sp, &t, "dropped").await.unwrap();
    }
    {
        let mut sp = tx.savepoint().await.unwrap();
        AuditLog::append(&mut sp, &t, NewAuditRecord::new("x", "x.y", "z", json!({})))
            .await
            .unwrap();
        sp.rollback().await.unwrap();
    }
    assert_eq!(
        kv_keys(&mut tx, &t).await,
        ["inner-kept", "outer-1", "outer-2", "sp-kept"]
    );
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let keys: Vec<String> = KvState::scan(&mut r, &t, "ns.test", "", None, 100)
        .await
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert_eq!(keys, ["inner-kept", "outer-1", "outer-2", "sp-kept"]);
    assert!(AuditLog::list(&mut r, &t, 0, 10).await.unwrap().is_empty());
    drop(r);

    {
        let mut tx = store.begin_write().await.unwrap();
        let mut sp = tx.savepoint().await.unwrap();
        put(&mut sp, &t, "released-then-outer-rollback")
            .await
            .unwrap();
        sp.release().await.unwrap();
    }
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(kv_keys(&mut tx, &t).await.len(), 4);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn observation_find_orders_by_start_end_id_and_uses_an_index() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let h = entity("host", "h1");
    let mut tx = store.begin_write().await.unwrap();
    for (id, s, e) in [
        ("a_long", 0, 30),
        ("b_mid", 0, 20),
        ("c_short", 0, 10),
        ("d_later", 5, 6),
    ] {
        Observations::insert(
            &mut tx,
            &t,
            &observation(&t, id, s, e, "net.volume", std::slice::from_ref(&h)),
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    for entity in [None, Some(h.clone())] {
        let q = ObservationQuery {
            entity: entity.clone(),
            entity_type: None,
            signal_types: vec![],
            window: TimeRange::new(at(0), at(100)).unwrap(),
            limit: 2,
        };
        let got: Vec<String> = Observations::find(&mut r, &t, &q)
            .await
            .unwrap()
            .into_iter()
            .map(|o| o.observation_id.to_string())
            .collect();
        assert_eq!(
            got,
            ["obs_c_short", "obs_b_mid"],
            "entity filter: {}",
            entity.is_some()
        );
    }
    drop(r);

    let mut raw = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new()
            .filename(store.path())
            .read_only(true),
    )
    .await
    .unwrap();
    for (label, sql) in [
        (
            "entity",
            "EXPLAIN QUERY PLAN SELECT o.doc FROM observation_entities e \
               INDEXED BY observation_entities_by_entity_window \
             JOIN observations o ON o.tenant_id = e.tenant_id AND o.observation_id = e.observation_id \
             WHERE e.tenant_id = ?1 AND e.entity_type = ?2 AND e.entity_id = ?3 \
               AND e.window_end >= ?4 AND e.window_start <= ?5 \
             ORDER BY e.window_start, e.window_end, e.observation_id LIMIT 10",
        ),
        (
            "window",
            "EXPLAIN QUERY PLAN SELECT o.doc FROM observations o INDEXED BY observations_by_window_end \
             WHERE o.tenant_id = ?1 AND o.window_end >= ?4 AND o.window_start <= ?5 \
             ORDER BY o.window_start, o.window_end, o.observation_id LIMIT 10",
        ),
    ] {
        let rows = sqlx::query(sql)
            .bind("acme")
            .bind("host")
            .bind("h1")
            .bind("2026-12-01T12:00:00.000000000Z")
            .bind("2026-12-01T13:00:00.000000000Z")
            .fetch_all(&mut raw)
            .await
            .unwrap();
        let plan: Vec<String> = rows
            .iter()
            .map(|r| sqlx::Row::get::<String, _>(r, "detail"))
            .collect();
        println!("{label} plan: {plan:#?}");
        let want = if label == "entity" {
            "observation_entities_by_entity_window (tenant_id=? AND entity_type=? AND entity_id=? AND window_end>?)"
        } else {
            "observations_by_window_end (tenant_id=? AND window_end>?)"
        };
        assert!(plan.iter().any(|p| p.contains(want)), "{label}: {plan:?}");
        assert!(
            !plan
                .iter()
                .any(|p| p.starts_with("SCAN o") || p.starts_with("SCAN e")),
            "{label}: {plan:?}"
        );
    }
    raw.close().await.unwrap();
}
