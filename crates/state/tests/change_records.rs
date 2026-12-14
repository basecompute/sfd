//! Change records (operational context) and the recurrence history query.

mod common;

use chrono::Duration;
use common::{at, entity, observation, store, tenant};
use sfd_contracts::common::TimeRange;
use sfd_contracts::{
    ChangeKind, ChangeRecord, Classification, EffectiveClassification, EntitySelector, EntityType,
    EventId, SignalType, SourceId,
};
use sfd_state::{ChangeRecords, Observations};

fn record(id: &str, start: i64, end: i64, entities: &[(&str, &str)]) -> ChangeRecord {
    ChangeRecord {
        change_id: id.into(),
        kind: ChangeKind::Deployment,
        entities: entities.iter().map(|(t, i)| entity(t, i)).collect(),
        selectors: Vec::new(),
        starts_at: at(start),
        ends_at: at(end),
        description: "rolling update".into(),
        recorded_by: "ci".into(),
        source_id: SourceId::new("ci").unwrap(),
        event_id: EventId::new(format!("evt_{}", id.to_lowercase().replace('-', ""))).unwrap(),
        event_time: at(start),
        classification: Classification::Internal,
    }
}

#[tokio::test]
async fn stored_by_entity_and_window_replaced_by_id_and_cleared() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    let a = record("CHG-1", 0, 30, &[("host", "h1")]);
    let mut b = record("CHG-2", 20, 60, &[("host", "h2")]);
    b.selectors = vec![EntitySelector {
        entity_type: EntityType::new("host").unwrap(),
        id_prefix: "web-".into(),
    }];
    let mut secret = record("CHG-3", 0, 30, &[("host", "h1")]);
    secret.classification = Classification::Restricted;
    for r in [&a, &b, &secret] {
        let out = ChangeRecords::upsert(&mut tx, &t, r, 100).await.unwrap();
        assert!(out.created && out.evicted == 0);
    }
    // Another tenant's record is never returned.
    ChangeRecords::upsert(&mut tx, &tenant("other"), &a, 100)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let w = |s, e| TimeRange::new(at(s), at(e)).unwrap();
    let ids = |v: &[ChangeRecord]| v.iter().map(|c| c.change_id.clone()).collect::<Vec<_>>();
    let (found, more) =
        ChangeRecords::for_entity(&mut r, &t, &entity("host", "h1"), &w(10, 15), None, 8)
            .await
            .unwrap();
    assert_eq!(ids(&found), ["CHG-1", "CHG-3"]);
    assert!(!more);
    let (found, _) = ChangeRecords::for_entity(
        &mut r,
        &t,
        &entity("host", "h1"),
        &w(10, 15),
        Some(EffectiveClassification::Internal),
        8,
    )
    .await
    .unwrap();
    assert_eq!(ids(&found), ["CHG-1"]);
    let (found, _) =
        ChangeRecords::for_entity(&mut r, &t, &entity("host", "h1"), &w(30, 40), None, 8)
            .await
            .unwrap();
    assert!(found.is_empty());
    let (found, _) =
        ChangeRecords::for_entity(&mut r, &t, &entity("host", "web-7"), &w(25, 26), None, 8)
            .await
            .unwrap();
    assert_eq!(ids(&found), ["CHG-2"]);
    for other in [entity("host", "db-1"), entity("service", "web-7")] {
        let (found, _) = ChangeRecords::for_entity(&mut r, &t, &other, &w(25, 26), None, 8)
            .await
            .unwrap();
        assert!(found.is_empty(), "{other:?}");
    }
    let page = ChangeRecords::list(
        &mut r,
        &t,
        Some(EffectiveClassification::Internal),
        None,
        10,
    )
    .await
    .unwrap();
    assert_eq!(ids(&page.items), ["CHG-2", "CHG-1"]);
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    let moved = record("CHG-1", 100, 130, &[("host", "h9")]);
    let out = ChangeRecords::upsert(&mut tx, &t, &moved, 100)
        .await
        .unwrap();
    assert!(!out.created);
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let (found, _) =
        ChangeRecords::for_entity(&mut r, &t, &entity("host", "h1"), &w(10, 15), None, 8)
            .await
            .unwrap();
    assert_eq!(ids(&found), ["CHG-3"]);
    assert_eq!(
        ChangeRecords::get(&mut r, &t, "CHG-1").await.unwrap(),
        Some(moved)
    );
    assert_eq!(ChangeRecords::count(&mut r, &t).await.unwrap(), 3);
}

#[tokio::test]
async fn rows_per_tenant_are_bounded_whatever_the_arrival_order() {
    let mut kept = Vec::new();
    for order in [[0, 1, 2, 3, 4], [4, 2, 0, 3, 1]] {
        let (_, store) = store().await;
        let t = tenant("acme");
        let mut evicted = 0;
        for i in order {
            let mut tx = store.begin_write().await.unwrap();
            let r = record(&format!("c{i}"), i * 10, i * 10 + 5, &[("host", "h1")]);
            evicted += ChangeRecords::upsert(&mut tx, &t, &r, 3)
                .await
                .unwrap()
                .evicted;
            tx.commit().await.unwrap();
        }
        assert_eq!(evicted, 2);
        let mut r = store.read().await.unwrap();
        let page = ChangeRecords::list(&mut r, &t, None, None, 10)
            .await
            .unwrap();
        kept.push(
            page.items
                .iter()
                .map(|c| c.change_id.clone())
                .collect::<Vec<_>>(),
        );
        let status = store.storage_status().await.unwrap();
        let usage = status.tenants.iter().find(|u| u.tenant == "acme").unwrap();
        assert_eq!(usage.classes[&sfd_state::DataClass::Observations].rows, 3);
    }
    assert_eq!(
        kept[0],
        ["c4", "c3", "c2"],
        "the latest-ending records stay"
    );
    assert_eq!(kept[0], kept[1]);
}

#[tokio::test]
async fn recurrence_history_is_recent_first_filtered_by_signal_and_scan_capped() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let h = entity("host", "h1");
    let mut tx = store.begin_write().await.unwrap();
    for day in 1..=10_i64 {
        let start = -day * 24 * 60;
        let o = observation(
            &t,
            &format!("v{day:02}"),
            start,
            start + 30,
            "net.volume",
            std::slice::from_ref(&h),
        );
        Observations::insert(&mut tx, &t, &o).await.unwrap();
        let other = observation(
            &t,
            &format!("d{day:02}"),
            start,
            start + 1,
            "net.dns",
            std::slice::from_ref(&h),
        );
        Observations::insert(&mut tx, &t, &other).await.unwrap();
    }
    let elsewhere = observation(&t, "x", -60, -30, "net.volume", &[entity("host", "h2")]);
    Observations::insert(&mut tx, &t, &elsewhere).await.unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let signal = SignalType::new("net.volume").unwrap();
    let ids = |v: &[sfd_contracts::Observation]| {
        v.iter()
            .map(|o| o.observation_id.to_string())
            .collect::<Vec<_>>()
    };
    let since = at(0) - Duration::days(30);
    let (all, truncated) =
        Observations::recent_for_entity_signal(&mut r, &t, &h, &signal, since, at(0), 2000, 512)
            .await
            .unwrap();
    assert!(!truncated);
    assert_eq!(all.len(), 10);
    assert_eq!(ids(&all)[..2], ["obs_v01", "obs_v02"]);
    let (week, _) = Observations::recent_for_entity_signal(
        &mut r,
        &t,
        &h,
        &signal,
        at(0) - Duration::days(7),
        at(0),
        2000,
        512,
    )
    .await
    .unwrap();
    assert_eq!(
        week.len(),
        7,
        "the windows of days 1..=7 end within the last 7 days"
    );
    let (older, _) = Observations::recent_for_entity_signal(
        &mut r,
        &t,
        &h,
        &signal,
        since,
        at(-3 * 24 * 60),
        2000,
        2,
    )
    .await
    .unwrap();
    assert_eq!(ids(&older), ["obs_v04", "obs_v05"]);
    let (capped, truncated) =
        Observations::recent_for_entity_signal(&mut r, &t, &h, &signal, since, at(0), 6, 512)
            .await
            .unwrap();
    assert!(truncated);
    assert_eq!(ids(&capped), ["obs_v01", "obs_v02", "obs_v03"]);
}
