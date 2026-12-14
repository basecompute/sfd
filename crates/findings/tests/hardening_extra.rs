mod common;

use common::*;
use sfd_contracts::common::TimeRange;
use sfd_findings::{FindingEngine, Outcome};
use sfd_state::Findings;

const HOURLY: &str = r#"
pack_id: network-security
rules:
  - id: hourly
    match: {signal_types: [network.outbound.volume]}
    finding:
      type: security.test
      title: "x {entity}"
      summary: "y"
      update_interval_seconds: 3600
"#;

fn window(o: &mut sfd_contracts::Observation, start_min: i64, end_min: i64) {
    o.window = TimeRange::new(t0() + mins(start_min), t0() + mins(end_min)).unwrap();
}

#[tokio::test]
async fn a_late_observation_does_not_flush_the_current_bucket_early() {
    let (store, clock) = store_at(t0() + mins(30)).await;
    let e = FindingEngine::new(policies(HOURLY), routing(&["webhook"]));
    let mut first = obs(1, "k", 0);
    window(&mut first, 10, 11);
    let id = match &run(&e, &store, &clock, &[first]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let mut on_time = obs(2, "k", 0);
    window(&mut on_time, 20, 21);
    run(&e, &store, &clock, &[on_time]).await;
    let mut late = obs(3, "k", 0);
    window(&mut late, -40, -39);
    run(&e, &store, &clock, &[late]).await;
    let mut tx = store.begin_write().await.unwrap();
    e.process_with_watermark(&mut tx, &tenant(), &clock, &[], Some(t0() + mins(30)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut conn = store.read().await.unwrap();
    let f = Findings::get(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    drop(conn);
    assert_eq!(f.revision, 1, "flushed before its bucket ended");
    assert_eq!(
        outbox_all(&store).await.len(),
        1,
        "an early finding.updated delivery"
    );
    let mut tx = store.begin_write().await.unwrap();
    e.process_with_watermark(&mut tx, &tenant(), &clock, &[], Some(t0() + mins(60)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut conn = store.read().await.unwrap();
    let f = Findings::get(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.revision, 2);
    assert_eq!(f.evidence_refs.len(), 3);
    assert_eq!(f.first_observed_at, t0() - mins(40));
    assert_eq!(f.last_observed_at, t0() + mins(21));
}

fn evidence(id: &str, source: &str) -> sfd_contracts::Evidence {
    sfd_contracts::Evidence {
        schema_version: sfd_contracts::SchemaVersion::CURRENT,
        evidence_id: sfd_contracts::EvidenceId::new(id).unwrap(),
        tenant_id: tenant(),
        source_id: sfd_contracts::SourceId::new(source).unwrap(),
        reference: sfd_contracts::evidence::EvidenceReference::Event {
            event_id: sfd_contracts::EventId::new("evt_001").unwrap(),
        },
        time_range: None,
        retrieved_at: t0(),
        content_hash: None,
        classification: sfd_contracts::Classification::Internal,
        excerpt: None,
        availability: sfd_contracts::EvidenceAvailability::Available,
        availability_note: None,
        source_expires_at: None,
    }
}

#[tokio::test]
async fn per_source_future_bounds_widen_only_for_that_source() {
    use sfd_contracts::finding::RevisionActor;
    let (store, clock) = store_at(t0() + mins(30)).await;
    let mut tx = store.begin_write().await.unwrap();
    for (id, src) in [("ev_skewed", "skewed-src"), ("ev_plain", "plain-src")] {
        sfd_state::EvidenceStore::insert(&mut tx, &tenant(), &evidence(id, src))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let mut per_source = std::collections::BTreeMap::new();
    per_source.insert(
        sfd_contracts::SourceId::new("skewed-src").unwrap(),
        chrono::Duration::hours(1),
    );
    let e = FindingEngine::new(policies(POLICY), routing(&["webhook"])).with_config(
        sfd_findings::EngineConfig {
            max_future_skew_per_source: per_source,
            ..Default::default()
        },
    );
    let ahead = |n: u64, key: &str, refs: &[&str]| {
        let mut o = obs(n, key, 0);
        o.window = TimeRange::new(t0() + mins(59), t0() + mins(60)).unwrap();
        o.evidence_refs = refs
            .iter()
            .map(|r| sfd_contracts::EvidenceId::new(*r).unwrap())
            .collect();
        o
    };
    let id = match &run(&e, &store, &clock, &[ahead(1, "a", &["ev_skewed"])]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("from the skewed source alone: {other:?}"),
    };
    for (n, refs) in [
        (2, vec!["ev_plain"]),
        (3, vec!["ev_skewed", "ev_plain"]),
        (4, vec![]),
        (5, vec!["ev_unknown"]),
    ] {
        assert_eq!(
            run(&e, &store, &clock, &[ahead(n, &format!("b{n}"), &refs)]).await[0],
            Outcome::FutureRefused,
            "{refs:?} keeps the default bound"
        );
    }
    assert_eq!(
        run(
            &engine(&["webhook"]),
            &store,
            &clock,
            &[ahead(6, "c", &["ev_skewed"])]
        )
        .await[0],
        Outcome::FutureRefused
    );
    let mut later = obs(7, "a", 20);
    later.evidence_refs = vec![sfd_contracts::EvidenceId::new("ev_plain").unwrap()];
    run(&e, &store, &clock, &[later]).await;
    let ops = sfd_findings::FindingOps::new(store.clone(), e.routing().clone());
    let mut conn = store.read().await.unwrap();
    let f = Findings::get(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    drop(conn);
    ops.resolve(
        &tenant(),
        &id,
        f.revision,
        RevisionActor::Operator { id: "alice".into() },
    )
    .await
    .unwrap();
    let mut conn = store.read().await.unwrap();
    let f = Findings::get(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.last_observed_at, t0() + mins(60), "never clamped");
    let repairs = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .iter()
        .filter(|r| {
            r.actor
                == Some(RevisionActor::Engine {
                    component: Some(sfd_contracts::finding::OBSERVED_TIME_REPAIR_COMPONENT.into()),
                })
        })
        .count();
    assert_eq!(repairs, 0);
    assert_eq!(e.metrics().observed_time_repairs, 0);
}
