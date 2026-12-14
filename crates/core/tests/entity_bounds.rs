//! L9: entity-activity rows are bounded.

mod common;

use std::sync::Arc;

use common::*;
use sfd_contracts::Clock;
use sfd_core::source::EventSink;
use sfd_core::{EntityActivity, EventPipeline, EventProcessor};

fn users(n: u64) -> Vec<sfd_contracts::Event> {
    (0..n)
        .map(|i| {
            event(
                "okta",
                i,
                i as i64 * 10,
                0,
                "auth.login",
                &[("user", &*format!("u{i:02}")), ("host", "h")],
            )
        })
        .collect()
}

async fn run(max_batch: usize, cap: usize) -> (Harness, EntityActivity) {
    let h = Harness::with_config(|c| {
        c.max_batch = max_batch;
        c.max_ack_pending = max_batch;
    })
    .await;
    let sink = h.sink().await;
    sink.accept(batch("okta", users(10), None)).await.unwrap();
    let ea = EntityActivity::new().with_max_entities_per_type(cap);
    let procs: Vec<Arc<dyn EventProcessor>> = vec![Arc::new(ea.clone())];
    let mut p = EventPipeline::new(
        h.config.clone(),
        h.dyn_stream(),
        h.store.clone(),
        h.shared_clock.clone(),
        procs,
        Arc::clone(&h.metrics),
    )
    .await
    .unwrap();
    p.run_until_idle(100).await.unwrap();
    (h, ea)
}

#[tokio::test]
async fn distinct_entities_per_type_are_capped_and_overflow_is_counted() {
    let (h, ea) = run(64, 4).await;
    let mut conn = h.store.read().await.unwrap();
    let user = sfd_contracts::EntityType::new("user").unwrap();
    let c = ea.type_counts(&mut conn, &tenant(), &user).await.unwrap();
    assert_eq!((c.entities, c.overflow), (4, 6));
    for i in 0..10 {
        let rec = ea
            .get(&mut conn, &tenant(), &entity("user", &format!("u{i:02}")))
            .await
            .unwrap();
        assert_eq!(rec.is_some(), i < 4, "u{i:02}");
    }
    let host = sfd_contracts::EntityType::new("host").unwrap();
    assert_eq!(
        ea.type_counts(&mut conn, &tenant(), &host)
            .await
            .unwrap()
            .entities,
        1
    );

    // Batch boundaries do not change who is admitted.
    let digest = h.entity_digest().await;
    for size in [1, 7] {
        let (other, _) = run(size, 4).await;
        assert_eq!(other.entity_digest().await, digest, "max_batch {size}");
    }
}

#[tokio::test]
async fn expiry_removes_rows_last_seen_before_the_cutoff_and_frees_budget() {
    let (h, ea) = run(64, 100).await;
    let mut tx = h.store.begin_write().await.unwrap();
    let mut deleted = 0;
    let mut after: Option<String> = None;
    loop {
        let pass = ea
            .expire(&mut tx, &tenant(), at(45), after.as_deref(), 2)
            .await
            .unwrap();
        deleted += pass.deleted;
        match pass.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    tx.commit().await.unwrap();
    assert_eq!(deleted, 5, "u00..u04 (last seen before 45 s)");
    let mut conn = h.store.read().await.unwrap();
    for i in 0..10 {
        let rec = ea
            .get(&mut conn, &tenant(), &entity("user", &format!("u{i:02}")))
            .await
            .unwrap();
        assert_eq!(rec.is_some(), i >= 5, "u{i:02}");
    }
    let user = sfd_contracts::EntityType::new("user").unwrap();
    assert_eq!(
        ea.type_counts(&mut conn, &tenant(), &user)
            .await
            .unwrap()
            .entities,
        5
    );
}

const DAY: i64 = 86_400;

async fn process(h: &Harness, ea: &EntityActivity, events: Vec<sfd_contracts::Event>) {
    let sink = h.sink().await;
    sink.accept(batch("okta", events, None)).await.unwrap();
    let procs: Vec<Arc<dyn EventProcessor>> = vec![Arc::new(ea.clone())];
    let mut p = EventPipeline::new(
        h.config.clone(),
        h.dyn_stream(),
        h.store.clone(),
        h.shared_clock.clone(),
        procs,
        Arc::clone(&h.metrics),
    )
    .await
    .unwrap();
    p.run_until_idle(100).await.unwrap();
}

async fn expire_all(
    h: &Harness,
    ea: &EntityActivity,
    by_write_time: bool,
    cutoff: chrono::DateTime<chrono::Utc>,
) -> u64 {
    let mut tx = h.store.begin_write().await.unwrap();
    let mut deleted = 0;
    let mut after: Option<String> = None;
    loop {
        let pass = if by_write_time {
            ea.expire_by_write_time(&mut tx, &tenant(), cutoff, after.as_deref(), 2)
                .await
        } else {
            ea.expire(&mut tx, &tenant(), cutoff, after.as_deref(), 2)
                .await
        }
        .unwrap();
        deleted += pass.deleted;
        match pass.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    tx.commit().await.unwrap();
    deleted
}

fn backfill(n: u64, user: &str) -> sfd_contracts::Event {
    event(
        "okta",
        n,
        -365 * DAY + n as i64,
        0,
        "auth.login",
        &[("user", user)],
    )
}

#[tokio::test]
async fn write_time_expiry_keeps_a_fresh_backfill_and_event_time_expiry_does_not() {
    let fresh = |h: &Harness| h.clock.now() - chrono::Duration::days(30);
    let ea = EntityActivity::new();

    let h = Harness::new().await;
    process(
        &h,
        &ea,
        (0..3).map(|n| backfill(n, &format!("u{n}"))).collect(),
    )
    .await;
    assert_eq!(expire_all(&h, &ea, false, fresh(&h)).await, 3);

    let h = Harness::new().await;
    process(
        &h,
        &ea,
        (0..3).map(|n| backfill(n, &format!("u{n}"))).collect(),
    )
    .await;
    assert_eq!(expire_all(&h, &ea, true, fresh(&h)).await, 0);

    h.clock.advance_by(chrono::Duration::days(31));
    process(&h, &ea, vec![backfill(10, "u1")]).await;
    assert_eq!(expire_all(&h, &ea, true, fresh(&h)).await, 2);
    let mut conn = h.store.read().await.unwrap();
    for (u, kept) in [("u0", false), ("u1", true), ("u2", false)] {
        let rec = ea
            .get(&mut conn, &tenant(), &entity("user", u))
            .await
            .unwrap();
        assert_eq!(rec.is_some(), kept, "{u}");
    }
    let user = sfd_contracts::EntityType::new("user").unwrap();
    assert_eq!(
        ea.type_counts(&mut conn, &tenant(), &user)
            .await
            .unwrap()
            .entities,
        1
    );
}
