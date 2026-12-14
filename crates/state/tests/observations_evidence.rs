//! Observations and evidence repositories.

mod common;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::canonical::canonical_eq_as_json;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{EntityType, EvidenceAvailability, EvidenceId, ObservationId, SignalType};
use sfd_state::*;

fn ids(obs: &[sfd_contracts::Observation]) -> Vec<&str> {
    obs.iter().map(|o| o.observation_id.as_str()).collect()
}

fn query(start: i64, end: i64) -> ObservationQuery {
    ObservationQuery {
        entity: None,
        entity_type: None,
        signal_types: vec![],
        window: TimeRange::new(at(start), at(end)).unwrap(),
        limit: 100,
    }
}

#[tokio::test]
async fn observation_round_trip_idempotent_and_rolls_back() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let o = observation(&t, "a", 0, 5, "net.volume", &[entity("host", "h1")]);

    let mut tx = store.begin_write().await.unwrap();
    assert!(Observations::insert(&mut tx, &t, &o).await.unwrap());
    let mut changed = o.clone();
    changed.score = 0.1;
    assert!(!Observations::insert(&mut tx, &t, &changed).await.unwrap());
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let got = Observations::get(&mut r, &t, &o.observation_id)
        .await
        .unwrap()
        .unwrap();
    assert!(canonical_eq_as_json(&got, &o), "{got:?} vs {o:?}");
    assert_eq!(
        Observations::find(&mut r, &t, &query(0, 10))
            .await
            .unwrap()
            .len(),
        1
    );
    drop(r);

    let o2 = observation(&t, "b", 0, 5, "net.volume", &[entity("host", "h1")]);
    {
        let mut tx = store.begin_write().await.unwrap();
        assert!(Observations::insert(&mut tx, &t, &o2).await.unwrap());
    }
    let mut r = store.read().await.unwrap();
    assert!(
        Observations::get(&mut r, &t, &o2.observation_id)
            .await
            .unwrap()
            .is_none()
    );
    let found = Observations::find(
        &mut r,
        &t,
        &ObservationQuery {
            entity: Some(entity("host", "h1")),
            ..query(0, 10)
        },
    )
    .await
    .unwrap();
    assert_eq!(ids(&found), ["obs_a"], "entity index rolled back too");

    let mut tx = store.begin_write().await.unwrap();
    let err = Observations::insert(&mut tx, &tenant("other"), &o2)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::TenantMismatch { .. }), "{err:?}");
    let mut bad = o2.clone();
    bad.score = f64::NAN;
    assert!(matches!(
        Observations::insert(&mut tx, &t, &bad).await.unwrap_err(),
        StateError::InvalidRecord(_)
    ));
}

#[tokio::test]
async fn observation_query_overlap_order_filters_and_uncommitted_rows() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let h1 = entity("host", "h1");
    let h2 = entity("host", "h2");
    let u1 = entity("user", "alice");
    let all = [
        observation(&t, "c", 10, 20, "net.volume", std::slice::from_ref(&h1)),
        observation(&t, "a", 10, 15, "net.volume", &[h1.clone(), u1.clone()]),
        observation(&t, "b", 0, 9, "net.volume", std::slice::from_ref(&h1)),
        observation(&t, "d", 21, 30, "auth.fail", std::slice::from_ref(&u1)),
        observation(&t, "e", 5, 25, "auth.fail", std::slice::from_ref(&h2)),
        observation(&t, "f", 40, 50, "net.volume", std::slice::from_ref(&h1)),
    ];
    let mut tx = store.begin_write().await.unwrap();
    for o in &all {
        Observations::insert(&mut tx, &t, o).await.unwrap();
    }

    let cases = query_cases(&h1, &h2);
    run_cases(&mut tx, &t, &cases, "in transaction").await;
    assert!(
        Observations::find(&mut store.read().await.unwrap(), &t, &query(0, 100))
            .await
            .unwrap()
            .is_empty(),
        "readers see nothing before commit"
    );
    tx.commit().await.unwrap();
    run_cases(&mut store.read().await.unwrap(), &t, &cases, "after commit").await;
}

fn query_cases(
    h1: &sfd_contracts::common::EntityRef,
    h2: &sfd_contracts::common::EntityRef,
) -> Vec<(ObservationQuery, Vec<&'static str>)> {
    vec![
        (query(10, 20), vec!["obs_e", "obs_a", "obs_c"]),
        // Touching endpoints do not overlap: b ends at 9 (excluded), a and c start at 10.
        (query(9, 10), vec!["obs_e"]),
        (query(30, 40), vec![]),
        (query(29, 41), vec!["obs_d", "obs_f"]),
        (
            ObservationQuery {
                entity: Some(h1.clone()),
                ..query(0, 100)
            },
            vec!["obs_b", "obs_a", "obs_c", "obs_f"],
        ),
        (
            ObservationQuery {
                entity_type: Some(EntityType::new("user").unwrap()),
                ..query(0, 100)
            },
            vec!["obs_a", "obs_d"],
        ),
        (
            ObservationQuery {
                entity: Some(h1.clone()),
                entity_type: Some(EntityType::new("user").unwrap()),
                ..query(0, 100)
            },
            vec![],
        ),
        (
            ObservationQuery {
                entity: Some(h2.clone()),
                signal_types: vec![SignalType::new("auth.fail").unwrap()],
                ..query(0, 100)
            },
            vec!["obs_e"],
        ),
        (
            ObservationQuery {
                signal_types: vec![SignalType::new("auth.fail").unwrap()],
                ..query(0, 100)
            },
            vec!["obs_e", "obs_d"],
        ),
        (
            ObservationQuery {
                limit: 2,
                ..query(0, 100)
            },
            vec!["obs_b", "obs_e"],
        ),
    ]
}

async fn run_cases<D: Db>(
    db: &mut D,
    t: &sfd_contracts::TenantId,
    cases: &[(ObservationQuery, Vec<&'static str>)],
    label: &str,
) {
    for (i, (q, want)) in cases.iter().enumerate() {
        let got = Observations::find(db, t, q).await.unwrap();
        assert_eq!(ids(&got), *want, "{label}: query {i}");
    }
}

#[tokio::test]
async fn observation_listing_pages_stably_and_retention_deletes() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let h1 = entity("host", "h1");
    let mut tx = store.begin_write().await.unwrap();
    for (id, start) in [
        ("a", 0),
        ("b", 10),
        ("c", 10),
        ("d", 10),
        ("e", 20),
        ("f", 30),
        ("g", 40),
    ] {
        let ents = if id == "e" { vec![] } else { vec![h1.clone()] };
        Observations::insert(
            &mut tx,
            &t,
            &observation(&t, id, start, start + 5, "net.volume", &ents),
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = Observations::list(&mut r, &t, at(0), at(40), cursor.as_ref(), 2)
            .await
            .unwrap();
        seen.extend(page.items.iter().map(|o| o.observation_id.to_string()));
        match page.next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, ["obs_f", "obs_e", "obs_d", "obs_c", "obs_b", "obs_a"]);

    let p = Observations::list_for_entity(&mut r, &t, &h1, None, 3)
        .await
        .unwrap();
    assert_eq!(ids(&p.items), ["obs_g", "obs_f", "obs_d"]);
    let p = Observations::list_for_entity(&mut r, &t, &h1, p.next.as_ref(), 3)
        .await
        .unwrap();
    assert_eq!(ids(&p.items), ["obs_c", "obs_b", "obs_a"]);
    assert_eq!(p.next, None);
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Observations::delete_older_than(&mut tx, &t, at(16), 3)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        Observations::delete_older_than(&mut tx, &t, at(16), 3)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        Observations::delete_older_than(&mut tx, &t, at(16), 3)
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let left = Observations::find(
        &mut r,
        &t,
        &ObservationQuery {
            entity: Some(h1.clone()),
            ..query(0, 100)
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ids(&left),
        ["obs_f", "obs_g"],
        "entity index rows went with them"
    );
}

#[tokio::test]
async fn evidence_round_trip_sets_quota_and_rollback() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let e1 = evidence(
        &t,
        "one",
        0,
        Some(json!({"bytes": 2500.0, "dst": "203.0.113.9"})),
    );
    let e2 = evidence(&t, "two", 0, None);
    let mut o = observation(&t, "a", 0, 5, "net.volume", &[]);
    o.evidence_refs = vec![
        e2.evidence_id.clone(),
        EvidenceId::new("ev_gone").unwrap(),
        e1.evidence_id.clone(),
    ];

    let mut tx = store.begin_write().await.unwrap();
    assert!(EvidenceStore::insert(&mut tx, &t, &e1).await.unwrap());
    assert!(EvidenceStore::insert(&mut tx, &t, &e2).await.unwrap());
    assert!(!EvidenceStore::insert(&mut tx, &t, &e1).await.unwrap());
    Observations::insert(&mut tx, &t, &o).await.unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let got = EvidenceStore::get(&mut r, &t, &e1.evidence_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        canonical_eq_as_json(&got, &e1),
        "excerpt 2500.0 reads back as 2500"
    );
    let set = EvidenceStore::list_for_observation(&mut r, &t, &o.observation_id)
        .await
        .unwrap();
    assert!(
        canonical_eq_as_json(&set.records, &vec![e2.clone(), e1.clone()]),
        "in reference order"
    );
    assert_eq!(set.missing, vec![EvidenceId::new("ev_gone").unwrap()]);
    let set = EvidenceStore::get_many(
        &mut r,
        &t,
        &[e1.evidence_id.clone(), e1.evidence_id.clone()],
    )
    .await
    .unwrap();
    assert_eq!(set.records.len(), 1);
    let excerpt_len = r#"{"bytes":2500,"dst":"203.0.113.9"}"#.len() as u64;
    assert_eq!(
        EvidenceStore::stored_excerpt_bytes(&mut r, &t)
            .await
            .unwrap(),
        excerpt_len
    );
    let err =
        EvidenceStore::list_for_observation(&mut r, &t, &ObservationId::new("obs_nope").unwrap())
            .await
            .unwrap_err();
    assert!(matches!(err, StateError::NotFound { .. }));
    drop(r);

    {
        let mut tx = store.begin_write().await.unwrap();
        EvidenceStore::insert(&mut tx, &t, &evidence(&t, "three", 0, Some(json!("x"))))
            .await
            .unwrap();
    }
    let mut r = store.read().await.unwrap();
    assert!(
        EvidenceStore::get(&mut r, &t, &EvidenceId::new("ev_three").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        EvidenceStore::stored_excerpt_bytes(&mut r, &t)
            .await
            .unwrap(),
        excerpt_len
    );
}

#[tokio::test]
async fn evidence_expiry_reports_expired_not_missing() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let with_excerpt = evidence(&t, "snap", 0, Some(json!({"bytes": 2500})));
    let mut reference_only = evidence(&t, "ref", 0, None);
    reference_only.source_expires_at = Some(at(60));
    let fresh = evidence(&t, "fresh", 100, Some(json!({"bytes": 1})));
    let mut tx = store.begin_write().await.unwrap();
    for e in [&with_excerpt, &reference_only, &fresh] {
        EvidenceStore::insert(&mut tx, &t, e).await.unwrap();
    }
    tx.commit().await.unwrap();

    let get = |id: &str| EvidenceId::new(format!("ev_{id}")).unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        EvidenceStore::get(&mut r, &t, &get("ref"))
            .await
            .unwrap()
            .unwrap()
            .availability,
        EvidenceAvailability::Available
    );
    drop(r);

    manual.advance_by(Duration::minutes(61));
    let mut r = store.read().await.unwrap();
    let e = EvidenceStore::get(&mut r, &t, &get("ref"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(e.availability, EvidenceAvailability::Expired);
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        EvidenceStore::expire_lapsed(&mut tx, &t, Some(at(50)), 100)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        EvidenceStore::expire_lapsed(&mut tx, &t, Some(at(50)), 100)
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let snap = EvidenceStore::get(&mut r, &t, &get("snap"))
        .await
        .unwrap()
        .expect("expired, not missing");
    assert_eq!(snap.availability, EvidenceAvailability::Expired);
    assert_eq!(snap.excerpt, None);
    assert_eq!(snap.content_hash, with_excerpt.content_hash, "hash kept");
    assert_eq!(snap.reference, with_excerpt.reference, "reference kept");
    assert!(
        snap.availability_note
            .as_deref()
            .unwrap()
            .contains("retention")
    );
    let set = EvidenceStore::get_many(&mut r, &t, &[get("snap"), get("ref")])
        .await
        .unwrap();
    assert!(set.missing.is_empty());
    assert!(
        set.records
            .iter()
            .all(|e| e.availability == EvidenceAvailability::Expired)
    );
    assert_eq!(
        EvidenceStore::stored_excerpt_bytes(&mut r, &t)
            .await
            .unwrap(),
        r#"{"bytes":1}"#.len() as u64,
        "only the fresh excerpt still counts"
    );
    drop(r);

    manual.advance_by(Duration::days(30));
    let mut tx = store.begin_write().await.unwrap();
    let now = tx.now();
    assert_eq!(
        EvidenceStore::prune_expired(&mut tx, &t, now, 1)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        EvidenceStore::prune_expired(&mut tx, &t, now, 10)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        EvidenceStore::prune_expired(&mut tx, &t, now, 10)
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        EvidenceStore::get(&mut r, &t, &get("fresh"))
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn observations_and_evidence_are_tenant_isolated() {
    let (_, store) = store().await;
    let a = tenant("tenant-a");
    let b = tenant("tenant-b");
    let o = observation(&a, "x", 0, 5, "net.volume", &[entity("host", "h1")]);
    let e = evidence(&a, "x", 0, Some(json!({"secret": true})));
    let mut tx = store.begin_write().await.unwrap();
    Observations::insert(&mut tx, &a, &o).await.unwrap();
    EvidenceStore::insert(&mut tx, &a, &e).await.unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    assert!(
        Observations::get(&mut r, &b, &o.observation_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Observations::find(&mut r, &b, &query(0, 100))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        Observations::find(
            &mut r,
            &b,
            &ObservationQuery {
                entity: Some(entity("host", "h1")),
                ..query(0, 100)
            }
        )
        .await
        .unwrap()
        .is_empty()
    );
    assert!(
        Observations::list(&mut r, &b, at(-100), at(100), None, 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        Observations::list_for_entity(&mut r, &b, &entity("host", "h1"), None, 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        EvidenceStore::get(&mut r, &b, &e.evidence_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        EvidenceStore::stored_excerpt_bytes(&mut r, &b)
            .await
            .unwrap(),
        0
    );
    assert!(matches!(
        EvidenceStore::list_for_observation(&mut r, &b, &o.observation_id)
            .await
            .unwrap_err(),
        StateError::NotFound { .. }
    ));
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        Observations::insert(&mut tx, &b, &observation(&b, "x", 0, 5, "net.volume", &[]))
            .await
            .unwrap()
    );
    assert_eq!(
        Observations::delete_older_than(&mut tx, &b, at(1000), 100)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        EvidenceStore::expire_lapsed(&mut tx, &b, Some(at(1000)), 100)
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        Observations::get(&mut r, &a, &o.observation_id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        EvidenceStore::get(&mut r, &a, &e.evidence_id)
            .await
            .unwrap()
            .unwrap()
            .excerpt
            .is_some()
    );
}

#[tokio::test]
async fn observation_query_agrees_with_time_range_overlaps() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let h = entity("host", "h1");
    let windows: &[(&str, i64, i64)] = &[
        ("w00_05", 0, 5),
        ("w05_10", 5, 10),
        ("w03_07", 3, 7),
        ("w10_15", 10, 15),
        ("i00", 0, 0),
        ("i05", 5, 5),
        ("i10", 10, 10),
        ("i07", 7, 7),
        ("w05_06", 5, 6),
        ("w00_20", 0, 20),
    ];
    let mut tx = store.begin_write().await.unwrap();
    let mut stored = Vec::new();
    for (id, s, e) in windows {
        let o = observation(&t, id, *s, *e, "net.volume", std::slice::from_ref(&h));
        Observations::insert(&mut tx, &t, &o).await.unwrap();
        stored.push(o);
    }
    tx.commit().await.unwrap();

    let queries: &[(i64, i64)] = &[
        (0, 5),
        (5, 10),
        (4, 5),
        (5, 6),
        (5, 5),
        (0, 0),
        (10, 10),
        (9, 10),
        (10, 11),
        (15, 15),
        (20, 20),
        (7, 7),
        (6, 7),
        (7, 8),
        (-5, 0),
        (-5, -5),
        (0, 20),
        (3, 7),
    ];
    let mut r = store.read().await.unwrap();
    for (qs, qe) in queries {
        let range = TimeRange::new(at(*qs), at(*qe)).unwrap();
        let mut expected: Vec<&sfd_contracts::Observation> = stored
            .iter()
            .filter(|o| o.window.overlaps(&range))
            .collect();
        expected.sort_by(|a, b| {
            (a.window.start, a.observation_id.as_str())
                .cmp(&(b.window.start, b.observation_id.as_str()))
        });
        let expected: Vec<&str> = expected.iter().map(|o| o.observation_id.as_str()).collect();
        for with_entity in [false, true] {
            let q = ObservationQuery {
                entity: with_entity.then(|| h.clone()),
                window: range,
                ..query(0, 0)
            };
            let got = Observations::find(&mut r, &t, &q).await.unwrap();
            assert_eq!(
                ids(&got),
                expected,
                "query [{qs}, {qe}) entity={with_entity}"
            );
        }
    }
    let a = TimeRange::new(at(0), at(5)).unwrap();
    let b = TimeRange::new(at(5), at(10)).unwrap();
    assert!(!a.overlaps(&b));
    assert!(TimeRange::new(at(5), at(5)).unwrap().overlaps(&b));
    assert!(!TimeRange::new(at(5), at(5)).unwrap().overlaps(&a));
}

#[tokio::test]
async fn observation_retention_uses_half_open_boundaries() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for (id, s, e) in [
        ("ends_at", 0, 10),
        ("ends_after", 0, 11),
        ("instant_before", 9, 9),
        ("instant_at", 10, 10),
    ] {
        Observations::insert(&mut tx, &t, &observation(&t, id, s, e, "net.volume", &[]))
            .await
            .unwrap();
    }
    assert_eq!(
        Observations::delete_older_than(&mut tx, &t, at(10), 100)
            .await
            .unwrap(),
        2
    );
    let left = Observations::find(&mut tx, &t, &query(-100, 100))
        .await
        .unwrap();
    assert_eq!(ids(&left), ["obs_ends_after", "obs_instant_at"]);
}
